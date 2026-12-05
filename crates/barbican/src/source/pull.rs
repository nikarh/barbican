//! Sources that ask a log store for its lines a window of time at a time: Loki and Quickwit. A window ends `delay`
//! behind now, so that what the store gets late (shippers send in batches, Quickwit commits every so often) is in
//! it by the time it is read; each window is read whole, oldest line first, and where it ended is the cursor. After a
//! restart reading goes on from there, a window at a time, so nothing is read twice or skipped.

use std::future::Future;
use std::time::Duration;

use super::{Backoff, Feeder};

pub const SECOND: i128 = 1_000_000_000;
/// How often a source that has caught up asks again.
const POLL: Duration = Duration::from_secs(2);
/// The longest window: catching up goes a window at a time, so that one is never more than a store returns at once.
const MAX_WINDOW: i128 = 30 * SECOND;
/// On the first start, how far back reading begins.
const FIRST: i128 = 3600 * SECOND;
/// After a restart, how far back reading goes at most.
const RESUME: i128 = 86_400 * SECOND;

/// A line of a store, at its time in unix nanoseconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub ns: i128,
    pub text: String,
}

/// A log store that can be asked for a window of time.
pub trait Store: Send + Sync {
    /// Every line with a time in `[start, end)` (unix nanoseconds, whole seconds), oldest first.
    fn window(
        &self,
        http: &reqwest::Client,
        start: i128,
        end: i128,
    ) -> impl Future<Output = Result<Vec<Line>, String>> + Send;

    /// How long after its time a line is surely in the store.
    fn delay(&self) -> Duration;

    /// The length of a window of history (`barbican import`), in nanoseconds: what is fetched in one go.
    fn span(&self) -> i128 {
        600 * SECOND
    }
}

/// The next window to read from `start`: up to `delay` before `now`, at most [`MAX_WINDOW`] long, in whole seconds
/// (Quickwit's ranges are no finer by default); `None` while there is no whole second to read yet.
#[must_use]
pub fn next_window(start: i128, now: i128, delay: Duration) -> Option<(i128, i128)> {
    let delay = i128::try_from(delay.as_nanos()).unwrap_or(i128::MAX);
    let end = whole_second(now.saturating_sub(delay)).min(start.saturating_add(MAX_WINDOW));
    (end > start).then_some((start, end))
}

/// Where reading starts: after the saved cursor (at most [`RESUME`] back), or [`FIRST`] back.
#[must_use]
pub fn first_start(saved: Option<i128>, now: i128) -> i128 {
    whole_second(saved.map_or(now - FIRST, |cursor| cursor.max(now - RESUME)))
}

fn whole_second(ns: i128) -> i128 {
    ns.div_euclid(SECOND) * SECOND
}

pub fn now_ns() -> i128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i128::try_from(d.as_nanos()).unwrap_or(0))
}

/// Unix seconds of a time in nanoseconds.
#[must_use]
pub fn seconds(ns: i128) -> i64 {
    i64::try_from(ns.div_euclid(SECOND)).unwrap_or(0)
}

/// The biggest answer read: a page of the longest lines, as JSON, fits.
const MAX_BODY: usize = 128 << 20;

/// Drops the lines longer than `max_line`, and warns about them.
pub fn too_long(lines: &mut Vec<Line>, max_line: usize, store: &str) {
    let before = lines.len();
    lines.retain(|l| l.text.len() <= max_line);
    let dropped = before - lines.len();
    if dropped > 0 {
        tracing::warn!(
            dropped,
            "Skipped lines of {store} longer than {} KiB",
            max_line / 1024
        );
    }
}

/// A response's body (at most [`MAX_BODY`] of it), or the error it says (the start of it), for a status that isn't
/// success.
pub async fn body(mut response: reqwest::Response) -> Result<Vec<u8>, String> {
    let status = response.status();
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(format!(
                "an answer bigger than {} MiB",
                MAX_BODY / (1 << 20)
            ));
        }
        body.extend_from_slice(&chunk);
    }
    if status.is_success() {
        return Ok(body);
    }
    let text = String::from_utf8_lossy(&body);
    let text = text.trim();
    let text: String = text.chars().take(300).collect();
    Err(if text.is_empty() {
        format!("HTTP {status}")
    } else {
        format!("HTTP {status}: {text}")
    })
}

/// Reads the store a window at a time, for good.
pub async fn run(mut feeder: Feeder, store: impl Store) {
    let saved = feeder
        .saved_cursor()
        .await
        .and_then(|c| c.parse::<i128>().ok());
    let mut start = first_start(saved, now_ns());
    let mut backoff = Backoff::default();
    let mut ok = false;
    loop {
        let Some((from, to)) = next_window(start, now_ns(), store.delay()) else {
            tokio::time::sleep(POLL).await;
            continue;
        };
        match store.window(&feeder.app().http, from, to).await {
            Ok(lines) => {
                if !ok {
                    feeder.connected();
                    ok = true;
                    backoff.reset();
                }
                for line in lines {
                    if !feeder.line(&line.text, seconds(line.ns)).await {
                        return;
                    }
                }
                start = to;
                feeder.cursor(to.to_string()).await;
            }
            Err(e) => {
                feeder.failed(&e);
                ok = false;
                backoff.wait().await;
            }
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    const T: i128 = 1_800_000_000 * SECOND;

    #[test]
    fn windows_end_a_delay_behind_now_in_whole_seconds() {
        let delay = Duration::from_secs(5);
        // Caught up: the next window is the seconds that have become old enough.
        assert_eq!(
            next_window(T, T + 7 * SECOND + 400_000_000, delay),
            Some((T, T + 2 * SECOND))
        );
        // Not a whole second old enough yet.
        assert_eq!(next_window(T, T + 5 * SECOND + 999_999_999, delay), None);
        assert_eq!(next_window(T, T + SECOND, delay), None);
        // Behind: a window at a time.
        assert_eq!(
            next_window(T, T + 3600 * SECOND, delay),
            Some((T, T + MAX_WINDOW))
        );
    }

    #[test]
    fn reading_goes_on_from_the_cursor_but_not_from_too_long_ago() {
        let now = T + 123_456_789;
        assert_eq!(first_start(None, now), T - FIRST);
        assert_eq!(first_start(Some(T - 600 * SECOND), now), T - 600 * SECOND);
        assert_eq!(first_start(Some(T - 30 * 86_400 * SECOND), now), T - RESUME);
    }

    /// A store's lines in `[start, end)`, as a reference for what a window must return.
    pub fn expected(all: &[Line], start: i128, end: i128) -> Vec<Line> {
        let mut lines: Vec<Line> = all
            .iter()
            .filter(|l| l.ns >= start && l.ns < end)
            .cloned()
            .collect();
        lines.sort_by_key(|l| l.ns);
        lines
    }

    /// Serves `router` on a free port of 127.0.0.1, for as long as the test runs.
    pub async fn serve(router: axum::Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });
        format!("http://{address}")
    }
}
