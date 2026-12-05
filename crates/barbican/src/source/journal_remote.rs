//! What `systemd-journal-upload` sends (as `systemd-journal-remote` takes it): `POST /upload` of journal entries in
//! the journal export format, over HTTP or HTTPS, the body streamed for as long as the uploader follows the journal.
//! An entry's message goes to the sources whose host, unit and identifier it is of, at the entry's time.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;

use super::receive::{Connection, Hosts, Listener, Routes, Strays};
use crate::app::App;
use crate::config::Receiver;

/// What a text field's line holds besides its value: its name and `=`.
const NAME: usize = 256;
const CONTENT_TYPE: &str = "application/vnd.fdo.journal";

/// What a source takes: entries of a host, a unit (`sshd` for `sshd.service`) and a syslog identifier, any left
/// out for any.
pub struct Filter {
    pub host: Option<String>,
    pub unit: Option<String>,
    pub identifier: Option<String>,
}

impl Filter {
    fn takes(&self, entry: &Entry) -> bool {
        let unit = |want: &str| {
            entry
                .unit
                .as_deref()
                .is_some_and(|u| u == want || u.strip_suffix(".service") == Some(want))
        };
        self.host.as_deref().is_none_or(|h| {
            entry
                .host
                .as_deref()
                .is_some_and(|e| e.eq_ignore_ascii_case(h))
        }) && self.unit.as_deref().is_none_or(unit)
            && self
                .identifier
                .as_deref()
                .is_none_or(|i| entry.identifier.as_deref() == Some(i))
    }
}

/// What an entry says that sources use.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Unix seconds.
    pub at: Option<i64>,
    pub host: Option<String>,
    pub unit: Option<String>,
    pub identifier: Option<String>,
    pub message: Option<String>,
    /// The message was longer than the reader's limit, and skipped.
    pub too_long: bool,
}

impl Entry {
    /// A field longer than the reader's limit was read past.
    fn skipped(&mut self, name: &[u8]) {
        if name == b"MESSAGE" {
            self.message = None;
            self.too_long = true;
        }
    }

    fn set(&mut self, name: &[u8], value: &[u8], max: usize) {
        let text = || Some(String::from_utf8_lossy(value).into_owned());
        match name {
            b"__REALTIME_TIMESTAMP" => {
                self.at = std::str::from_utf8(value)
                    .ok()
                    .and_then(|v| v.parse::<i64>().ok())
                    .map(|micros| micros / 1_000_000);
            }
            b"_HOSTNAME" => self.host = text(),
            b"_SYSTEMD_UNIT" => self.unit = text(),
            b"SYSLOG_IDENTIFIER" => self.identifier = text(),
            b"MESSAGE" if value.len() > max => self.skipped(name),
            b"MESSAGE" => self.message = text(),
            _ => {}
        }
    }
}

/// The export format, read as it arrives: `NAME=text\n` fields, `NAME\n<little-endian u64 length><bytes>\n` ones
/// (for values with newlines or that aren't text), an empty line after each entry.
pub struct Reader {
    /// The longest field kept, a message as long as a line. Longer ones (core dumps, say) are read past as they
    /// arrive.
    max: usize,
    buffer: Vec<u8>,
    entry: Entry,
    fields: usize,
    skip: Skip,
    /// The bytes at the start of the buffer already searched for a newline, so that one isn't searched again with
    /// every piece of a line that comes in many.
    searched: usize,
}

/// The rest of a field too long to keep, read past.
#[derive(Default)]
enum Skip {
    #[default]
    Nothing,
    /// Of a binary field: its bytes and its newline.
    Bytes(u64),
    /// Of a text field: up to its newline.
    Line,
}

impl Reader {
    #[must_use]
    pub fn new(max: usize) -> Self {
        Self {
            max,
            buffer: Vec::new(),
            entry: Entry::default(),
            fields: 0,
            skip: Skip::Nothing,
            searched: 0,
        }
    }

    /// Takes the next bytes of the upload; the entries they complete go to `out`.
    pub fn feed(&mut self, mut bytes: &[u8], out: &mut Vec<Entry>) -> Result<(), String> {
        match self.skip {
            Skip::Nothing => {}
            Skip::Bytes(left) => {
                let (_, rest) = bytes
                    .split_at(usize::try_from(left).map_or(bytes.len(), |l| l.min(bytes.len())));
                let left = left - (bytes.len() - rest.len()) as u64;
                bytes = rest;
                if left > 0 {
                    self.skip = Skip::Bytes(left);
                    return Ok(());
                }
                self.skip = Skip::Nothing;
            }
            Skip::Line => {
                let Some(newline) = bytes.iter().position(|b| *b == b'\n') else {
                    return Ok(());
                };
                bytes = bytes.get(newline + 1..).unwrap_or_default();
                self.skip = Skip::Nothing;
            }
        }
        self.buffer.extend_from_slice(bytes);
        let mut at = 0;
        let mut searched = std::mem::take(&mut self.searched);
        let result = loop {
            let rest = self.buffer.get(at..).unwrap_or_default();
            let from = std::mem::take(&mut searched).min(rest.len());
            let newline = rest
                .get(from..)
                .and_then(|r| r.iter().position(|b| *b == b'\n'));
            let Some(newline) = newline.map(|n| from + n) else {
                self.searched = rest.len();
                if rest.len() > self.max + NAME {
                    // A text field too long to keep; a field's name is never this long.
                    let Some(equals) = rest.iter().position(|b| *b == b'=') else {
                        break Err(format!(
                            "a field name longer than {} bytes",
                            self.max + NAME
                        ));
                    };
                    self.entry.skipped(rest.get(..equals).unwrap_or_default());
                    self.fields += 1;
                    self.skip = Skip::Line;
                    self.searched = 0;
                    at = self.buffer.len();
                }
                break Ok(());
            };
            let (line, after) = rest.split_at(newline);
            let after = after.get(1..).unwrap_or_default();
            if line.is_empty() {
                if self.fields > 0 {
                    out.push(std::mem::take(&mut self.entry));
                    self.fields = 0;
                }
                at += 1;
                continue;
            }
            if let Some(equals) = line.iter().position(|b| *b == b'=') {
                let (name, value) = line.split_at(equals);
                self.entry
                    .set(name, value.get(1..).unwrap_or_default(), self.max);
                self.fields += 1;
                at += newline + 1;
                continue;
            }
            // A binary field: its name, then its length and value.
            let Some((length, after)) = after.split_first_chunk::<8>() else {
                break Ok(());
            };
            let length = u64::from_le_bytes(*length);
            let value_at = at + newline + 1 + 8;
            if let Some(length) = usize::try_from(length).ok().filter(|l| *l <= self.max) {
                let Some((value, end)) = after.split_at_checked(length) else {
                    break Ok(());
                };
                match end.first() {
                    None => break Ok(()),
                    Some(b'\n') => {}
                    Some(_) => break Err("a binary field doesn't end with a newline".to_owned()),
                }
                self.entry.set(line, value, self.max);
                self.fields += 1;
                at = value_at + length + 1;
                continue;
            }
            self.entry.skipped(line);
            self.fields += 1;
            // Its value and newline: what of them is here, and the rest as it comes.
            let (here, with_newline) = (
                (self.buffer.len() - value_at) as u64,
                length.saturating_add(1),
            );
            if here >= with_newline {
                at = value_at + usize::try_from(with_newline).unwrap_or(usize::MAX);
                continue;
            }
            self.skip = Skip::Bytes(with_newline - here);
            at = self.buffer.len();
            break Ok(());
        };
        self.buffer.drain(..at);
        result
    }

    /// At the end of the upload: the last entry, if the uploader didn't end it with an empty line.
    pub fn finish(&mut self, out: &mut Vec<Entry>) {
        if self.fields > 0 {
            out.push(std::mem::take(&mut self.entry));
            self.fields = 0;
        }
    }
}

fn respond(status: StatusCode, text: &str) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(format!("{text}\n"))));
    *response.status_mut() = status;
    response
}

/// Hands the entries of the hosts the sender sends for to their sources, and drops the others.
async fn send(
    routes: &Routes<Filter>,
    hosts: &Hosts,
    strays: &mut Strays,
    entries: &mut Vec<Entry>,
) -> bool {
    for entry in entries.drain(..) {
        if !hosts.allows(entry.host.as_deref()) {
            strays.dropped(entry.host.as_deref());
            continue;
        }
        if entry.too_long && !routes.too_long(|f| f.takes(&entry)).await {
            return false;
        }
        let Some(message) = &entry.message else {
            continue;
        };
        let at = entry.at.unwrap_or_else(crate::app::now);
        for line in message.lines() {
            if !routes.send(|f| f.takes(&entry), line, at).await {
                return false;
            }
        }
    }
    true
}

async fn upload(
    routes: Arc<Routes<Filter>>,
    max_line: usize,
    request: Request<Incoming>,
    peer: SocketAddr,
    hosts: Hosts,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if request.uri().path() != "/upload" {
        return Ok(respond(StatusCode::NOT_FOUND, "Not found."));
    }
    if request.method() != hyper::Method::POST {
        return Ok(respond(StatusCode::METHOD_NOT_ALLOWED, "Only POST."));
    }
    let content_type = request
        .headers()
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if content_type.split(';').next().map(str::trim) != Some(CONTENT_TYPE) {
        return Ok(respond(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            &format!("Content-Type must be {CONTENT_TYPE}."),
        ));
    }
    let mut strays = Strays::new("journal-remote", peer);
    let mut body = request.into_body();
    let mut reader = Reader::new(max_line);
    let mut entries = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = match frame {
            Ok(frame) => frame,
            Err(e) => {
                tracing::debug!(%peer, error = %e, "journal-remote: an upload ended early");
                return Ok(respond(StatusCode::BAD_REQUEST, "The upload ended early."));
            }
        };
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if let Err(e) = reader.feed(&data, &mut entries) {
            tracing::warn!(%peer, error = %e, "journal-remote: refused an upload");
            return Ok(respond(StatusCode::BAD_REQUEST, &e));
        }
        if !send(&routes, &hosts, &mut strays, &mut entries).await {
            return Ok(respond(StatusCode::SERVICE_UNAVAILABLE, "Shutting down."));
        }
    }
    reader.finish(&mut entries);
    send(&routes, &hosts, &mut strays, &mut entries).await;
    Ok(respond(StatusCode::ACCEPTED, "OK."))
}

async fn connection(
    routes: Arc<Routes<Filter>>,
    stream: Connection,
    peer: SocketAddr,
    hosts: Hosts,
    max_line: usize,
) {
    let service = hyper::service::service_fn(move |request| {
        upload(Arc::clone(&routes), max_line, request, peer, hosts.clone())
    });
    if let Err(e) = hyper::server::conn::http1::Builder::new()
        .serve_connection(TokioIo::new(stream), service)
        .await
    {
        tracing::debug!(%peer, error = %e, "journal-remote: a connection failed");
    }
}

/// Receives journal uploads for `routes` (the sources named `names`).
pub async fn run(app: Arc<App>, receiver: Receiver, routes: Routes<Filter>, names: Vec<String>) {
    let listener = match Listener::bind(&receiver, "journal-remote").await {
        Ok(listener) => listener,
        Err(e) => {
            return super::receive::status(&app, &names, Some(&format!("journal_remote: {e}")));
        }
    };
    super::receive::status(&app, &names, None);
    serve(listener, routes, app.config.lines.max()).await;
}

async fn serve(listener: Listener, routes: Routes<Filter>, max_line: usize) {
    let routes = Arc::new(routes);
    listener
        .serve("journal-remote", move |stream, peer, hosts| {
            connection(Arc::clone(&routes), stream, peer, hosts, max_line)
        })
        .await;
}

#[cfg(test)]
mod tests {
    use tokio::sync::mpsc;

    use super::super::receive::tests::{Pki, failed_root, hit, hub, receiver, sender};
    use super::*;

    /// A limit below the default, as `lines.max_kib` sets one.
    const MAX_FIELD: usize = 1024;
    /// The longest text field's line kept.
    const MAX_LINE: usize = MAX_FIELD + NAME;

    async fn listen(
        receiver: Receiver,
        filters: Vec<Filter>,
        sources: &[&str],
    ) -> (SocketAddr, mpsc::Receiver<crate::signal::Hit>) {
        let (feeders, rx) = hub(sources).await;
        let mut routes = Routes::default();
        for (filter, feeder) in filters.into_iter().zip(feeders) {
            routes.add(filter, feeder);
        }
        let listener = Listener::bind(&receiver, "journal-remote").await.unwrap();
        let address = listener.address();
        tokio::spawn(serve(listener, routes, MAX_FIELD));
        (address, rx)
    }

    fn unit(unit: &str) -> Filter {
        Filter {
            host: None,
            unit: Some(unit.to_owned()),
            identifier: None,
        }
    }

    #[tokio::test]
    async fn an_upload_is_taken_as_it_streams_in() {
        let (to, mut rx) = listen(
            receiver(
                vec![sender(&["web1"], &["127.0.0.1/32"], None)],
                None,
                false,
            ),
            vec![unit("ssh"), unit("other")],
            &["ssh", "other"],
        )
        .await;
        // As systemd-journal-upload following the journal: one request, its body sent as entries come.
        let (tx, chunks) = mpsc::channel::<Vec<u8>>(4);
        let body =
            reqwest::Body::wrap_stream(futures_util::stream::unfold(chunks, |mut chunks| async {
                chunks
                    .recv()
                    .await
                    .map(|c| (Ok::<_, std::io::Error>(c), chunks))
            }));
        let upload = tokio::spawn(
            crate::app::http_client()
                .post(format!("http://{to}/upload"))
                .header("content-type", CONTENT_TYPE)
                .body(body)
                .send(),
        );
        tx.send(export(
            1_800_000_000,
            "ssh.service",
            &failed_root("192.0.2.20"),
            false,
        ))
        .await
        .unwrap();
        let first = hit(&mut rx)
            .await
            .expect("an entry is taken before the upload ends");
        assert_eq!(
            (first.ip.to_string(), first.source, first.at),
            ("192.0.2.20".to_owned(), 0, 1_800_000_000)
        );
        // A message of two lines, binary, of another unit; then one of no source's unit.
        let message = format!(
            "{}\n{}",
            failed_root("192.0.2.21"),
            failed_root("192.0.2.22")
        );
        tx.send(export(1_800_000_001, "other.service", &message, true))
            .await
            .unwrap();
        tx.send(export(
            1_800_000_002,
            "cron.service",
            &failed_root("192.0.2.23"),
            false,
        ))
        .await
        .unwrap();
        drop(tx);
        let response = upload.await.unwrap().unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::ACCEPTED);
        let mut rest = Vec::new();
        while let Some(hit) = hit(&mut rx).await {
            rest.push((hit.ip.to_string(), hit.source));
        }
        assert_eq!(
            rest,
            [("192.0.2.21".to_owned(), 1), ("192.0.2.22".to_owned(), 1)]
        );
    }

    #[tokio::test]
    async fn https_with_a_client_certificate_and_what_isnt_an_upload() {
        let pki = Pki::new();
        let (to, mut rx) = listen(
            receiver(
                vec![sender(&["web1"], &[], Some("sender"))],
                Some(&pki),
                true,
            ),
            vec![unit("ssh")],
            &["ssh"],
        )
        .await;
        let request = |path: &str, content_type: &str, body: Vec<u8>| {
            format!(
                "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes()
            .into_iter()
            .chain(body)
            .collect::<Vec<u8>>()
        };
        let status = |request: Vec<u8>| {
            let pki = &pki;
            async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut tls = pki.connect(to, Some(pki.identity())).await.unwrap();
                tls.write_all(&request).await.unwrap();
                let mut response = String::new();
                let _ = tls.read_to_string(&mut response).await;
                response.lines().next().unwrap_or_default().to_owned()
            }
        };
        let entry = export(
            1_800_000_000,
            "ssh.service",
            &failed_root("192.0.2.30"),
            false,
        );
        assert_eq!(
            status(request("/upload", "text/plain", entry.clone())).await,
            "HTTP/1.1 415 Unsupported Media Type"
        );
        assert_eq!(
            status(request("/other", CONTENT_TYPE, entry.clone())).await,
            "HTTP/1.1 404 Not Found"
        );
        assert!(hit(&mut rx).await.is_none());
        // An entry of a host the sender doesn't send for is dropped, the rest of the upload taken.
        let other = String::from_utf8(export(
            1_800_000_000,
            "ssh.service",
            &failed_root("192.0.2.31"),
            false,
        ))
        .unwrap()
        .replace("_HOSTNAME=web1", "_HOSTNAME=db1");
        let upload = [other.into_bytes(), entry].concat();
        assert_eq!(
            status(request("/upload", CONTENT_TYPE, upload)).await,
            "HTTP/1.1 202 Accepted"
        );
        assert_eq!(hit(&mut rx).await.unwrap().ip.to_string(), "192.0.2.30");
        assert!(hit(&mut rx).await.is_none());
    }

    /// An entry as `journalctl -o export` writes it, the message binary when asked.
    fn export(at: i64, unit: &str, message: &str, binary: bool) -> Vec<u8> {
        let mut out = format!(
            "__CURSOR=s=1;i=2\n__REALTIME_TIMESTAMP={}\n_HOSTNAME=web1\n_SYSTEMD_UNIT={unit}\nSYSLOG_IDENTIFIER=sshd\n",
            at * 1_000_000 + 123_456
        )
        .into_bytes();
        if binary {
            out.extend_from_slice(b"MESSAGE\n");
            out.extend_from_slice(&(message.len() as u64).to_le_bytes());
            out.extend_from_slice(message.as_bytes());
            out.push(b'\n');
        } else {
            out.extend_from_slice(format!("MESSAGE={message}\n").as_bytes());
        }
        out.extend_from_slice(b"_PID=42\n\n");
        out
    }

    fn entry(at: i64, unit: &str, message: &str) -> Entry {
        Entry {
            at: Some(at),
            host: Some("web1".to_owned()),
            unit: Some(unit.to_owned()),
            identifier: Some("sshd".to_owned()),
            message: Some(message.to_owned()),
            too_long: false,
        }
    }

    /// The entries of `upload`, fed in pieces of `piece`.
    fn read(upload: &[u8], piece: usize) -> Result<Vec<Entry>, String> {
        let mut reader = Reader::new(MAX_FIELD);
        let mut out = Vec::new();
        for piece in upload.chunks(piece) {
            reader.feed(piece, &mut out)?;
        }
        reader.finish(&mut out);
        Ok(out)
    }

    #[test]
    fn entries_are_read_whatever_the_bytes_arrive_in() {
        let mut upload = export(
            1_800_000_000,
            "ssh.service",
            "Failed password for root",
            false,
        );
        // A binary message whose length has a newline byte in it (10), and a newline in the message.
        let binary = "a\nb".repeat(3) + "x";
        assert_eq!(binary.len(), 10);
        upload.extend(export(1_800_000_001, "ssh.service", &binary, true));
        upload.extend(export(
            1_800_000_002,
            "cron.service",
            "=at the start",
            false,
        ));
        let want = [
            entry(1_800_000_000, "ssh.service", "Failed password for root"),
            entry(1_800_000_001, "ssh.service", &binary),
            entry(1_800_000_002, "cron.service", "=at the start"),
        ];
        for chunk in [1, 2, 7, upload.len()] {
            let mut reader = Reader::new(MAX_FIELD);
            let mut out = Vec::new();
            for piece in upload.chunks(chunk) {
                reader.feed(piece, &mut out).unwrap();
            }
            reader.finish(&mut out);
            assert_eq!(out, want, "in pieces of {chunk}");
        }
    }

    #[test]
    fn the_last_entry_counts_without_its_empty_line() {
        let mut upload = export(1_800_000_000, "ssh.service", "x", false);
        upload.pop();
        let mut reader = Reader::new(MAX_FIELD);
        let mut out = Vec::new();
        reader.feed(&upload, &mut out).unwrap();
        assert_eq!(out, []);
        reader.finish(&mut out);
        assert_eq!(out, [entry(1_800_000_000, "ssh.service", "x")]);
    }

    #[test]
    fn fields_too_long_to_keep_are_read_past() {
        let mut upload = export(1_800_000_000, "ssh.service", "before", false);
        // A core dump, all newlines, before the entry's message.
        upload.extend_from_slice(b"_SYSTEMD_UNIT=ssh.service\nCOREDUMP\n");
        upload.extend_from_slice(&(1u64 << 20).to_le_bytes());
        upload.resize(upload.len() + (1 << 20), b'\n');
        upload.extend_from_slice(b"\nMESSAGE=dumped\n\n");
        // Messages over the limit: as text, binary, and a line longer than any kept.
        let long = "a".repeat(MAX_FIELD + 1);
        upload.extend(export(1_800_000_001, "ssh.service", &long, false));
        upload.extend(export(1_800_000_002, "ssh.service", &long, true));
        let longer = "=".repeat(MAX_LINE);
        upload.extend(export(1_800_000_003, "ssh.service", &longer, false));
        upload.extend(export(1_800_000_004, "ssh.service", "after", false));

        let skipped = |at| Entry {
            message: None,
            too_long: true,
            ..entry(at, "ssh.service", "")
        };
        let want = [
            entry(1_800_000_000, "ssh.service", "before"),
            Entry {
                unit: Some("ssh.service".to_owned()),
                message: Some("dumped".to_owned()),
                ..Entry::default()
            },
            skipped(1_800_000_001),
            skipped(1_800_000_002),
            skipped(1_800_000_003),
            entry(1_800_000_004, "ssh.service", "after"),
        ];
        for piece in [1, 7, 4096, upload.len()] {
            assert_eq!(
                read(&upload, piece),
                Ok(want.to_vec()),
                "in pieces of {piece}"
            );
        }
        // Exactly the limit is kept.
        let limit = "a".repeat(MAX_FIELD);
        for binary in [false, true] {
            let upload = export(1_800_000_000, "ssh.service", &limit, binary);
            assert_eq!(
                read(&upload, 4096),
                Ok(vec![entry(1_800_000_000, "ssh.service", &limit)])
            );
        }
    }

    #[test]
    fn broken_uploads_are_refused() {
        let mut unended = b"MESSAGE\n".to_vec();
        unended.extend_from_slice(&2u64.to_le_bytes());
        unended.extend_from_slice(b"abX");
        assert_eq!(
            read(&unended, 1),
            Err("a binary field doesn't end with a newline".to_owned())
        );
        let endless = vec![b'a'; MAX_LINE + 1];
        assert_eq!(
            read(&endless, 4096),
            Err(format!("a field name longer than {MAX_LINE} bytes"))
        );
    }

    #[test]
    fn filters() {
        let e = entry(0, "ssh.service", "x");
        let filter = |host: Option<&str>, unit: Option<&str>, identifier: Option<&str>| Filter {
            host: host.map(str::to_owned),
            unit: unit.map(str::to_owned),
            identifier: identifier.map(str::to_owned),
        };
        assert!(filter(None, None, None).takes(&e));
        assert!(filter(Some("WEB1"), Some("ssh"), Some("sshd")).takes(&e));
        assert!(filter(None, Some("ssh.service"), None).takes(&e));
        assert!(!filter(None, Some("ss"), None).takes(&e));
        assert!(!filter(Some("web2"), None, None).takes(&e));
        assert!(!filter(None, None, Some("sshd-session")).takes(&e));
    }
}
