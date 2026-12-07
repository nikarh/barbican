//! Splitting what an input reads into lines, holding at most a line's worth of it: a line longer than the limit
//! isn't kept, nor parsed; its bytes are dropped as they arrive, and it is reported once its end comes. Lines that
//! aren't UTF-8 are taken with the bytes that aren't replaced (U+FFFD): one bad byte doesn't stop an input.

use std::borrow::Cow;

/// The longest line parsed. Log lines are a few hundred bytes, web requests with long URLs or headers some KiB; the
/// built-in parsers read a line this long in about a tenth of a millisecond.
pub const MAX: usize = 64 * 1024;

/// How the line [`Splitter::next`] found ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// A line: [`Splitter::line`].
    Line,
    /// A line longer than the limit, dropped.
    TooLong,
}

pub struct Splitter {
    max: usize,
    line: Vec<u8>,
    /// The line so far is over the limit: the rest of it is dropped up to its newline.
    dropping: bool,
    /// `line` is a complete line, handed out: cleared before the next is read.
    done: bool,
}

impl Splitter {
    #[must_use]
    pub fn new(max: usize) -> Self {
        Self {
            max,
            line: Vec::new(),
            dropping: false,
            done: false,
        }
    }

    /// The longest line kept.
    #[must_use]
    pub fn max(&self) -> usize {
        self.max
    }

    fn append(&mut self, part: &[u8]) {
        if self.dropping {
            return;
        }
        if self.line.len() + part.len() > self.max {
            self.dropping = true;
            self.line.clear();
        } else {
            self.line.extend_from_slice(part);
        }
    }

    /// Reads from `bytes` up to the end of the next line, and moves `bytes` past it. `None` when `bytes` ran out
    /// first: what there was of a line is kept for the next call.
    pub fn next(&mut self, bytes: &mut &[u8]) -> Option<Ended> {
        if self.done {
            self.line.clear();
            self.done = false;
        }
        let Some(end) = memchr::memchr(b'\n', bytes) else {
            self.append(bytes);
            *bytes = &[];
            return None;
        };
        let (head, rest) = bytes.split_at(end);
        *bytes = rest.get(1..).unwrap_or_default();
        self.append(head);
        Some(self.end())
    }

    fn end(&mut self) -> Ended {
        self.done = true;
        if std::mem::take(&mut self.dropping) {
            return Ended::TooLong;
        }
        if self.line.last() == Some(&b'\r') {
            self.line.pop();
        }
        Ended::Line
    }

    /// At the end of the input: the last line, if it had no newline.
    pub fn finish(&mut self) -> Option<Ended> {
        if self.done {
            self.line.clear();
            self.done = false;
        }
        (self.dropping || !self.line.is_empty()).then(|| self.end())
    }

    /// The line [`Self::next`] or [`Self::finish`] found, without its line break.
    #[must_use]
    pub fn line(&self) -> Cow<'_, str> {
        // Nearly every line is valid: checking that is several times quicker than `from_utf8_lossy`'s scan, which
        // goes through it in chunks.
        match std::str::from_utf8(&self.line) {
            Ok(line) => Cow::Borrowed(line),
            Err(_) => String::from_utf8_lossy(&self.line),
        }
    }

    /// Its bytes, as they came.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.line
    }
}

/// The lines of a reader, through a [`Splitter`]: its buffer is the only other memory taken.
pub struct Reader<R> {
    inner: R,
    split: Splitter,
    /// Bytes read up to the end of the last line handed out.
    position: u64,
    read: u64,
}

impl<R: std::io::BufRead> Reader<R> {
    pub fn new(inner: R, max: usize) -> Self {
        Self {
            inner,
            split: Splitter::new(max),
            position: 0,
            read: 0,
        }
    }

    /// The next line; `None` at the end of what there is to read for now (what came of a line without its newline
    /// stays, for when the rest of it is written, or for [`Self::finish`]).
    pub fn next(&mut self) -> std::io::Result<Option<Ended>> {
        loop {
            let buffer = self.inner.fill_buf()?;
            if buffer.is_empty() {
                return Ok(None);
            }
            let mut rest = buffer;
            let ended = self.split.next(&mut rest);
            let used = buffer.len() - rest.len();
            self.inner.consume(used);
            self.read += used as u64;
            if ended.is_some() {
                self.position = self.read;
                return Ok(ended);
            }
        }
    }

    /// At the end of the input: its last line, if it had no newline.
    pub fn finish(&mut self) -> Option<Ended> {
        let ended = self.split.finish();
        if ended.is_some() {
            self.position = self.read;
        }
        ended
    }

    #[must_use]
    pub fn line(&self) -> Cow<'_, str> {
        self.split.line()
    }

    /// Bytes read up to the end of the last line handed out: where reading goes on from after a restart.
    #[must_use]
    pub fn position(&self) -> u64 {
        self.position
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every line of `input` fed in pieces of `piece`, then finished.
    fn split(input: &[u8], max: usize, piece: usize) -> Vec<Option<String>> {
        let mut splitter = Splitter::new(max);
        let mut out = Vec::new();
        let mut take = |ended: Ended, s: &Splitter| {
            out.push((ended == Ended::Line).then(|| s.line().into_owned()));
        };
        for mut chunk in input.chunks(piece) {
            while let Some(ended) = splitter.next(&mut chunk) {
                take(ended, &splitter);
            }
        }
        if let Some(ended) = splitter.finish() {
            take(ended, &splitter);
        }
        out
    }

    #[test]
    fn lines_however_the_bytes_arrive() {
        let input = b"one\r\ntwo\n\nbad \xff byte\nnul\0inside\nlast";
        let want = [
            Some("one".to_owned()),
            Some("two".to_owned()),
            Some(String::new()),
            Some("bad \u{fffd} byte".to_owned()),
            Some("nul\0inside".to_owned()),
            Some("last".to_owned()),
        ];
        for piece in 1..=input.len() {
            assert_eq!(split(input, 64, piece), want, "in pieces of {piece}");
        }
    }

    #[test]
    fn a_line_over_the_limit_is_dropped_and_reported_and_the_next_is_whole() {
        // Exactly the limit is kept; one byte more isn't, wherever the pieces end.
        let input = b"12345678\n123456789\nafter\n123456789";
        let want = [
            Some("12345678".to_owned()),
            None,
            Some("after".to_owned()),
            None,
        ];
        for piece in 1..=input.len() {
            assert_eq!(split(input, 8, piece), want, "in pieces of {piece}");
        }
    }

    #[test]
    fn a_huge_line_takes_no_more_memory_than_the_limit() {
        let mut splitter = Splitter::new(MAX);
        let piece = vec![b'a'; 1 << 20];
        for _ in 0..1024 {
            let mut bytes = piece.as_slice();
            assert_eq!(splitter.next(&mut bytes), None);
            assert!(splitter.line.capacity() <= 2 * MAX);
        }
        let mut end: &[u8] = b"\nnext\n";
        assert_eq!(splitter.next(&mut end), Some(Ended::TooLong));
        assert_eq!(splitter.next(&mut end), Some(Ended::Line));
        assert_eq!(splitter.line(), "next");
    }

    #[test]
    fn a_reader_says_where_its_last_whole_line_ended() {
        // A line still being written isn't handed out until its newline comes.
        let mut reader = Reader::new(
            std::io::BufReader::with_capacity(4, &b"ab\ncdef\ngh"[..]),
            64,
        );
        assert_eq!(reader.next().unwrap(), Some(Ended::Line));
        assert_eq!((reader.line().as_ref(), reader.position()), ("ab", 3));
        assert_eq!(reader.next().unwrap(), Some(Ended::Line));
        assert_eq!((reader.line().as_ref(), reader.position()), ("cdef", 8));
        assert_eq!(reader.next().unwrap(), None);
        assert_eq!(reader.position(), 8);
        assert_eq!(reader.finish(), Some(Ended::Line));
        assert_eq!((reader.line().as_ref(), reader.position()), ("gh", 10));
    }
}
