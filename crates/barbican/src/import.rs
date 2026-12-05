//! `barbican import`: old logs into the hub's own database, through its rules, as if they had been read live at
//! their times. Events are counted in their hours, bans start when their lines happened and end as they would have
//! (an old probe's year-long ban is still on; most others are long over). For the history of a log before the hub
//! first reads it: from a file of timestamped lines, or from the log store a source reads (VictoriaLogs, Loki,
//! Quickwit). Run it while the hub is stopped: a running hub wouldn't see the new bans until it restarts.
//!
//! `barbican history` prints what an import from a store would read, as timestamped lines (for `barbican replay`).

use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use futures_util::StreamExt;
use tokio::sync::mpsc;

use crate::app::App;
use crate::config::{Config, Input};
use crate::db::{self, Db};
use crate::engine::{Engine, Prefilter};
use crate::parse::Parser;
use crate::signal::Hit;
use crate::source::pull::{Line, SECOND};
use crate::source::stores::{self, LogStore};

/// Windows of a store fetched at a time.
const PARALLEL: usize = 4;

pub struct ImportInput {
    /// The name of a source in the configuration: its parser reads the lines, its events are counted under it.
    pub source: String,
    /// A file of timestamped lines; `None`: the log store the source reads.
    pub path: Option<PathBuf>,
}

/// What to fetch from log stores: unix seconds; `until` is now when not given.
#[derive(Debug, Clone, Copy)]
pub struct Range {
    pub since: i64,
    pub until: Option<i64>,
}

#[derive(Debug, Default)]
pub struct Summary {
    pub lines: u64,
    /// Without a time, or longer than `lines.max_kib`.
    pub skipped: u64,
    pub hits: u64,
    pub bans: u64,
    pub active: u64,
    /// Sources that will go on from the end of their import.
    pub cursors: Vec<String>,
}

/// A file's lines: its next timed line, read ahead.
struct Lines<R> {
    reader: crate::lines::Reader<R>,
    next: Option<(i64, String)>,
    spare: String,
    ended: bool,
}

impl<R: std::io::BufRead> Lines<R> {
    fn new(reader: R, max_line: usize) -> Self {
        Self {
            reader: crate::lines::Reader::new(reader, max_line),
            next: None,
            spare: String::new(),
            ended: false,
        }
    }

    /// Reads up to the next line with a time (lines without one, or too long, are counted and skipped).
    fn advance(&mut self, summary: &mut Summary) -> Result<(), String> {
        loop {
            if self.ended {
                return Ok(());
            }
            let next = self.reader.next().map_err(|e| e.to_string())?;
            let Some(ended) = next.or_else(|| {
                self.ended = true;
                self.reader.finish()
            }) else {
                return Ok(());
            };
            summary.lines += 1;
            if ended == crate::lines::Ended::TooLong {
                summary.skipped += 1;
                continue;
            }
            let line = self.reader.line();
            if let Some((at, rest)) = crate::time::split_timestamped(&line) {
                let mut owned = std::mem::take(&mut self.spare);
                owned.clear();
                owned.push_str(rest);
                self.next = Some((at, owned));
                return Ok(());
            }
            summary.skipped += 1;
        }
    }
}

/// A store's lines as its history task hands them on, a window at a time.
struct Fetched {
    windows: mpsc::Receiver<Result<Vec<Line>, String>>,
    lines: std::vec::IntoIter<Line>,
    next: Option<(i64, String)>,
}

impl Fetched {
    async fn advance(&mut self, summary: &mut Summary) -> Result<(), String> {
        loop {
            if let Some(line) = self.lines.next() {
                summary.lines += 1;
                self.next = Some((crate::source::pull::seconds(line.ns), line.text));
                return Ok(());
            }
            match self.windows.recv().await {
                Some(window) => self.lines = window?.into_iter(),
                None => return Ok(()),
            }
        }
    }
}

enum Feed {
    File(Lines<std::io::BufReader<std::fs::File>>),
    Store(Fetched),
}

/// One input: a source, and where its lines come from.
struct Reader {
    source: u16,
    feed: Feed,
}

impl Reader {
    fn next(&self) -> Option<i64> {
        match &self.feed {
            Feed::File(l) => l.next.as_ref().map(|(at, _)| *at),
            Feed::Store(f) => f.next.as_ref().map(|(at, _)| *at),
        }
    }

    fn take(&mut self) -> Option<(i64, String)> {
        match &mut self.feed {
            Feed::File(l) => l.next.take(),
            Feed::Store(f) => f.next.take(),
        }
    }

    async fn advance(&mut self, summary: &mut Summary) -> Result<(), String> {
        match &mut self.feed {
            Feed::File(l) => l.advance(summary),
            Feed::Store(f) => f.advance(summary).await,
        }
    }

    /// Gives a line's buffer back, for the next one.
    fn recycle(&mut self, line: String) {
        if let Feed::File(l) = &mut self.feed {
            l.spare = line;
        }
    }
}

/// Parses `traefik:/path/to/log` (a file), or `traefik` (the store the source reads).
#[must_use]
pub fn input(arg: &str) -> ImportInput {
    match arg.split_once(':') {
        Some((source, path)) => ImportInput {
            source: source.to_owned(),
            path: Some(PathBuf::from(path)),
        },
        None => ImportInput {
            source: arg.to_owned(),
            path: None,
        },
    }
}

/// The time of a store source's cursor (unix nanoseconds), to say where the hub has got to.
fn cursor_time(cursor: &str) -> String {
    cursor.parse::<i128>().map_or_else(
        |_| cursor.to_owned(),
        barbican_common::time::format_rfc3339_nanos,
    )
}

pub async fn run(config: Config, inputs: &[ImportInput], range: Range) -> Result<Summary, String> {
    let db = Db::open(&config.database.path)
        .await
        .map_err(|e| format!("{}: {e}", config.database.path.display()))?;
    crate::run::seed(&db).await?;
    let geo = crate::run::open_geo(&config);
    let app = App::new(config, db, crate::app::http_client());
    if let Ok(mut current) = app.geo.write() {
        *current = Arc::new(geo);
    }
    crate::run::load(&app).await?;
    crate::publish::rebuild_rules(&app);
    import(&app, inputs, range, crate::app::now()).await
}

/// Imports into `app`'s database; `now` is the end of what stores are asked for, unless `range` says.
async fn import(
    app: &Arc<App>,
    inputs: &[ImportInput],
    range: Range,
    now: i64,
) -> Result<Summary, String> {
    let until = range.until.unwrap_or(now);
    if range.since >= until {
        return Err("--since must be before --until".to_owned());
    }
    let mut readers = Vec::new();
    let mut prefilters = Vec::new();
    // The sources read from their stores, which go on from `until` (when the hub hasn't read them yet).
    let mut fetched = Vec::new();
    for input in inputs {
        let (reader, prefilter, new) = open(app, input, range, until).await?;
        if new {
            fetched.push(reader.source);
        }
        prefilters.push((reader.source, prefilter));
        readers.push(reader);
    }

    let mut summary = Summary::default();
    let before = db::bans_count(&app.db.pool)
        .await
        .map_err(|e| e.to_string())?;
    let mut engine = Engine::new(Arc::clone(app), app.rules.subscribe());
    let mut batch: Vec<Hit> = Vec::with_capacity(512);
    let mut last: Vec<(u16, i64)> = Vec::new();
    let mut report = 1_000_000;
    // Each input is read as it goes (files can be pipes, and far bigger than memory), merged by time: the input whose
    // next line is the oldest goes next.
    for r in &mut readers {
        r.advance(&mut summary).await?;
    }
    while let Some(r) = readers
        .iter_mut()
        .filter(|r| r.next().is_some())
        .min_by_key(|r| r.next())
    {
        let Some((at, line)) = r.take() else {
            break;
        };
        let source = r.source;
        match last.iter_mut().find(|(s, _)| *s == source) {
            Some((_, t)) => *t = (*t).max(at),
            None => last.push((source, at)),
        }
        if let Some((_, p)) = prefilters.iter_mut().find(|(s, _)| *s == source)
            && let Some(hit) = p.line(&line, at)
        {
            batch.push(hit);
        }
        r.recycle(line);
        r.advance(&mut summary).await?;
        if batch.len() == 512 {
            summary.hits += batch.len() as u64;
            engine.process(&batch).await.map_err(|e| e.to_string())?;
            batch.clear();
        }
        if summary.lines >= report {
            report += 1_000_000;
            tracing::info!(lines = summary.lines, hits = summary.hits, "Importing");
        }
    }
    summary.hits += batch.len() as u64;
    engine.process(&batch).await.map_err(|e| e.to_string())?;
    let after = db::bans_count(&app.db.pool)
        .await
        .map_err(|e| e.to_string())?;
    summary.bans = u64::try_from(after - before).unwrap_or(0);
    summary.active = db::bans_active(&app.db.pool, crate::app::now())
        .await
        .map_err(|e| e.to_string())?
        .len() as u64;

    summary.cursors = continue_after(app, &last, &fetched, until).await?;
    Ok(summary)
}

/// An input's reader and prefilter, and whether it is a store source the hub hasn't read yet.
async fn open(
    app: &Arc<App>,
    input: &ImportInput,
    range: Range,
    until: i64,
) -> Result<(Reader, Prefilter, bool), String> {
    let index = app
        .config
        .sources
        .iter()
        .position(|s| s.name == input.source)
        .ok_or_else(|| format!("no source {:?} in the configuration", input.source))?;
    let source = app.config.sources.get(index).ok_or("no source")?;
    let parser = Parser::for_source(source).map_err(|e| format!("{}: {e}", source.name))?;
    let id = u16::try_from(index).map_err(|e| e.to_string())?;
    let prefilter = Prefilter::new(id, parser, app.rules.subscribe());
    if let Some(path) = &input.path {
        let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let feed = Feed::File(Lines::new(
            std::io::BufReader::with_capacity(1 << 20, file),
            app.config.lines.max(),
        ));
        return Ok((Reader { source: id, feed }, prefilter, false));
    }
    let store = LogStore::of(&source.input, app.config.lines.max()).ok_or_else(|| {
        format!(
            "{} doesn't read a log store: import a file for it, {}:<file>",
            source.name, source.name
        )
    })?;
    let cursor = db::cursor(&app.db.pool, &source.name)
        .await
        .map_err(|e| e.to_string())?;
    if let (Some(cursor), None) = (&cursor, range.until) {
        return Err(format!(
            "the hub reads {} already (up to {}): to import what came before it did, give --until",
            source.name,
            cursor_time(cursor)
        ));
    }
    let (tx, windows) = mpsc::channel(PARALLEL);
    let history = stores::history(
        Arc::new(store),
        app.http.clone(),
        i128::from(range.since) * SECOND,
        i128::from(until) * SECOND,
        PARALLEL,
    );
    tokio::spawn(async move {
        let mut history = std::pin::pin!(history);
        while let Some(window) = history.next().await {
            if tx.send(window).await.is_err() {
                break;
            }
        }
    });
    let feed = Feed::Store(Fetched {
        windows,
        lines: Vec::new().into_iter(),
        next: None,
    });
    Ok((Reader { source: id, feed }, prefilter, cursor.is_none()))
}

/// A source the hub hasn't read yet starts after the imported history, not an hour back: a source read from its
/// store at `until`, a docker or store source read from a file after its last line. Returns their names.
async fn continue_after(
    app: &App,
    last: &[(u16, i64)],
    fetched: &[u16],
    until: i64,
) -> Result<Vec<String>, String> {
    let mut cursors = Vec::new();
    for (index, s) in app.config.sources.iter().enumerate() {
        let Ok(id) = u16::try_from(index) else {
            continue;
        };
        if fetched.contains(&id) {
            cursors.push((&s.name, (i128::from(until) * SECOND).to_string()));
            continue;
        }
        let Some(&(_, at)) = last.iter().find(|(source, _)| *source == id) else {
            continue;
        };
        if db::cursor(&app.db.pool, &s.name)
            .await
            .map_err(|e| e.to_string())?
            .is_some()
        {
            continue;
        }
        match s.input {
            Input::Docker { .. } => cursors.push((&s.name, format!("{}.000000000", at + 1))),
            Input::VictoriaLogs { .. } | Input::Loki { .. } | Input::Quickwit { .. } => {
                cursors.push((&s.name, (i128::from(at + 1) * SECOND).to_string()));
            }
            Input::File { .. }
            | Input::Journald { .. }
            | Input::Syslog { .. }
            | Input::JournalRemote { .. } => {}
        }
    }
    let mut conn = app.db.pool.acquire().await.map_err(|e| e.to_string())?;
    let mut names = Vec::new();
    for (name, cursor) in cursors {
        db::set_cursor(&mut conn, name, &cursor)
            .await
            .map_err(|e| e.to_string())?;
        names.push(name.clone());
    }
    Ok(names)
}

/// `barbican history`: the lines a source's store has of `range`, oldest first, as `<RFC 3339 time> <line>` (a
/// line's own line breaks as spaces). Returns how many.
pub async fn history(config: &Config, source: &str, range: Range) -> Result<u64, String> {
    let input = &config
        .sources
        .iter()
        .find(|s| s.name == source)
        .ok_or_else(|| format!("no source {source:?} in the configuration"))?
        .input;
    let store = LogStore::of(input, config.lines.max())
        .ok_or_else(|| format!("{source} doesn't read a log store"))?;
    let until = range.until.unwrap_or_else(crate::app::now);
    let history = stores::history(
        Arc::new(store),
        crate::app::http_client(),
        i128::from(range.since) * SECOND,
        i128::from(until) * SECOND,
        PARALLEL,
    );
    let mut history = std::pin::pin!(history);
    let mut out = std::io::BufWriter::with_capacity(1 << 20, std::io::stdout().lock());
    let mut count = 0;
    let mut write = |line: &Line| -> std::io::Result<()> {
        out.write_all(barbican_common::time::format_rfc3339_nanos(line.ns).as_bytes())?;
        out.write_all(b" ")?;
        for (i, part) in line.text.split(['\n', '\r']).enumerate() {
            if i > 0 {
                out.write_all(b" ")?;
            }
            out.write_all(part.as_bytes())?;
        }
        out.write_all(b"\n")
    };
    while let Some(window) = history.next().await {
        for line in window? {
            match write(&line) {
                Ok(()) => count += 1,
                // The reader is gone (`| head`): nothing more is wanted.
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => return Ok(count),
                Err(e) => return Err(e.to_string()),
            }
        }
    }
    match out.flush() {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => Err(e.to_string()),
        _ => Ok(count),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::loki::tests::{Logged, fake};

    // In the past: the engine dates nothing after the real now.
    const NOW: i64 = 1_790_000_000;
    const DAY: i64 = 86_400;

    async fn hub(sources: &str) -> Arc<App> {
        let config: Config =
            toml::from_str(&format!("[geoip]\ndownload = false\n{sources}")).unwrap();
        let db = Db::memory().await;
        crate::run::seed(&db).await.unwrap();
        let app = App::new(config, db, crate::app::http_client());
        crate::run::load(&app).await.unwrap();
        crate::publish::rebuild_rules(&app);
        app
    }

    fn failed_root(at: i64, ip: &str) -> Logged {
        Logged {
            stream: "a",
            line: Line {
                ns: i128::from(at) * SECOND + 250_000_000,
                text: format!("Failed password for root from {ip} port 4242 ssh2"),
            },
        }
    }

    fn loki_source(url: &str) -> String {
        format!(
            "[[source]]\nname = \"ssh\"\nparser = \"sshd\"\nloki = {{ url = \"{url}\", query = '{{job=\"sshd\"}}' }}\n\
             [[source]]\nname = \"web\"\nparser = \"traefik\"\ndocker = {{ container = \"traefik\" }}\n"
        )
    }

    #[tokio::test]
    async fn history_from_a_store_bans_as_at_its_time_and_the_source_goes_on_after_it() {
        let lines = [
            failed_root(NOW - 3 * DAY, "198.51.100.7"),
            failed_root(NOW - 2 * DAY, "203.0.113.9"),
            // Before --since, and after the import's end (now): neither is read.
            failed_root(NOW - 40 * DAY, "192.0.2.1"),
            failed_root(NOW + 10, "192.0.2.2"),
        ];
        let app = hub(&loki_source(&fake(&lines).await)).await;
        let range = Range {
            since: NOW - 30 * DAY,
            until: None,
        };
        let summary = import(&app, &[input("ssh")], range, NOW).await.unwrap();
        assert_eq!((summary.lines, summary.bans), (2, 2));
        let bans = db::bans_active(&app.db.pool, NOW).await.unwrap();
        let mut banned: Vec<_> = bans
            .iter()
            .map(|b| (b.net.to_string(), b.created))
            .collect();
        banned.sort();
        assert_eq!(
            banned,
            [
                ("198.51.100.7".to_owned(), NOW - 3 * DAY),
                ("203.0.113.9".to_owned(), NOW - 2 * DAY)
            ]
        );
        // Live reading starts where the import ended, not an hour back.
        assert_eq!(summary.cursors, ["ssh"]);
        assert_eq!(
            db::cursor(&app.db.pool, "ssh").await.unwrap(),
            Some((i128::from(NOW) * SECOND).to_string())
        );
    }

    #[tokio::test]
    async fn a_source_the_hub_reads_already_takes_until_and_keeps_its_cursor() {
        let lines = [failed_root(NOW - 2 * DAY, "203.0.113.9")];
        let app = hub(&loki_source(&fake(&lines).await)).await;
        let cursor = (i128::from(NOW - DAY) * SECOND).to_string();
        let mut conn = app.db.pool.acquire().await.unwrap();
        db::set_cursor(&mut conn, "ssh", &cursor).await.unwrap();
        drop(conn);
        let since = NOW - 30 * DAY;
        let refused = import(&app, &[input("ssh")], Range { since, until: None }, NOW).await;
        assert_eq!(
            refused.unwrap_err(),
            "the hub reads ssh already (up to 2026-09-20T14:13:20.000000000Z): to import what came before it \
             did, give --until"
        );
        let range = Range {
            since,
            until: Some(NOW - DAY),
        };
        let summary = import(&app, &[input("ssh")], range, NOW).await.unwrap();
        assert_eq!((summary.lines, summary.bans), (1, 1));
        assert_eq!(summary.cursors, Vec::<String>::new());
        assert_eq!(db::cursor(&app.db.pool, "ssh").await.unwrap(), Some(cursor));
    }

    #[tokio::test]
    async fn broken_lines_in_a_file_are_skipped_and_the_rest_imported() {
        // Lines of more than a KiB are skipped.
        let app = hub(&format!(
            "[lines]\nmax_kib = 1\n{}",
            loki_source("http://127.0.0.1:9")
        ))
        .await;
        let time = |at: i64| barbican_common::time::format_rfc3339_nanos(i128::from(at) * SECOND);
        let root = |at: i64, ip: &str| {
            format!(
                "{} Failed password for root from {ip} port 1 ssh2",
                time(at)
            )
        };
        let mut file = Vec::new();
        file.extend(root(NOW - 4 * DAY, "198.51.100.40").into_bytes());
        file.extend(b"\r\n\xff\xfe not text\n\0\0\0\n");
        file.extend(format!("{} ", time(NOW - 3 * DAY)).into_bytes());
        file.extend(vec![b'a'; 1024]);
        file.push(b'\n');
        // The last line without its newline.
        file.extend(root(NOW - 2 * DAY, "198.51.100.41").into_bytes());
        let path = std::env::temp_dir().join(format!("barbican-import-{}.log", std::process::id()));
        std::fs::write(&path, file).unwrap();
        let input = ImportInput {
            source: "ssh".to_owned(),
            path: Some(path.clone()),
        };
        let range = Range {
            since: NOW - 10 * DAY,
            until: None,
        };
        let summary = import(&app, &[input], range, NOW).await;
        std::fs::remove_file(&path).unwrap();
        let summary = summary.unwrap();
        assert_eq!((summary.lines, summary.skipped), (5, 3));
        let mut banned: Vec<String> = db::bans_active(&app.db.pool, NOW)
            .await
            .unwrap()
            .iter()
            .map(|b| b.net.to_string())
            .collect();
        banned.sort();
        assert_eq!(banned, ["198.51.100.40", "198.51.100.41"]);
    }

    #[tokio::test]
    async fn a_source_without_a_store_needs_a_file() {
        let app = hub(&loki_source("http://127.0.0.1:9")).await;
        let range = Range {
            since: NOW - DAY,
            until: None,
        };
        let Err(e) = import(&app, &[input("web")], range, NOW).await else {
            panic!("a docker source can't be read from a store");
        };
        assert_eq!(
            e,
            "web doesn't read a log store: import a file for it, web:<file>"
        );
        let Err(e) = import(&app, &[input("nope")], range, NOW).await else {
            panic!("no such source");
        };
        assert_eq!(e, "no source \"nope\" in the configuration");
    }
}
