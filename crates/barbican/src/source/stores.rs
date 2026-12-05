//! The log stores a source can read (VictoriaLogs, Loki, Quickwit) as one, and their history: what `barbican import`
//! and `barbican history` read. The time range is cut into windows, several fetched at a time (each in a task of its
//! own, so that they are parsed on several cores) and handed on in order.

use std::sync::Arc;
use std::time::Duration;

use futures_util::{Stream, StreamExt};

use super::loki::Loki;
use super::pull::{Line, SECOND, Store};
use super::quickwit::Quickwit;
use super::victorialogs;
use crate::config::Input;

/// Attempts per window before giving up.
const TRIES: u32 = 5;
/// The pause after a window's first failure; it grows with each.
const PAUSE: Duration = if cfg!(test) {
    Duration::from_millis(1)
} else {
    Duration::from_secs(2)
};

pub enum LogStore {
    VictoriaLogs(victorialogs::History),
    Loki(Loki),
    Quickwit(Quickwit),
}

impl LogStore {
    /// The store a source reads; `None` for an input that isn't one.
    #[must_use]
    pub fn of(input: &Input, max_line: usize) -> Option<Self> {
        // Checked as the configuration was loaded.
        let headers = input.headers().unwrap_or_default();
        Some(match input.clone() {
            Input::VictoriaLogs { url, query, .. } => Self::VictoriaLogs(victorialogs::History {
                url,
                query,
                headers,
                max_line,
            }),
            Input::Loki {
                url,
                query,
                delay_secs,
                ..
            } => Self::Loki(Loki {
                url,
                query,
                headers,
                delay: Duration::from_secs(delay_secs),
                max_line,
            }),
            Input::Quickwit {
                url,
                index,
                query,
                timestamp,
                message,
                delay_secs,
                ..
            } => Self::Quickwit(Quickwit {
                url,
                index,
                query,
                timestamp,
                message,
                headers,
                delay: Duration::from_secs(delay_secs),
                max_line,
            }),
            Input::Docker { .. }
            | Input::File { .. }
            | Input::Journald { .. }
            | Input::Syslog { .. }
            | Input::JournalRemote { .. } => return None,
        })
    }
}

impl Store for LogStore {
    async fn window(
        &self,
        http: &reqwest::Client,
        start: i128,
        end: i128,
    ) -> Result<Vec<Line>, String> {
        match self {
            Self::VictoriaLogs(s) => s.window(http, start, end).await,
            Self::Loki(s) => s.window(http, start, end).await,
            Self::Quickwit(s) => s.window(http, start, end).await,
        }
    }

    fn delay(&self) -> Duration {
        match self {
            Self::VictoriaLogs(s) => s.delay(),
            Self::Loki(s) => s.delay(),
            Self::Quickwit(s) => s.delay(),
        }
    }

    fn span(&self) -> i128 {
        match self {
            Self::VictoriaLogs(s) => s.span(),
            Self::Loki(s) => s.span(),
            Self::Quickwit(s) => s.span(),
        }
    }
}

/// The windows of `[since, until)`, `span` long (the last one shorter).
fn windows(since: i128, until: i128, span: i128) -> impl Iterator<Item = (i128, i128)> {
    let span = span.max(SECOND);
    (0..)
        .map(move |i| since + i * span)
        .take_while(move |start| *start < until)
        .map(move |start| (start, (start + span).min(until)))
}

/// The lines of `[since, until)` (unix nanoseconds), oldest first, a window's at a time; `parallel` windows are
/// fetched at once, and a window that fails is tried again a few times.
pub fn history<S: Store + 'static>(
    store: Arc<S>,
    http: reqwest::Client,
    since: i128,
    until: i128,
    parallel: usize,
) -> impl Stream<Item = Result<Vec<Line>, String>> {
    futures_util::stream::iter(windows(since, until, store.span()))
        .map(move |(start, end)| {
            let (store, http) = (Arc::clone(&store), http.clone());
            tokio::spawn(async move { fetch(&*store, &http, start, end).await })
        })
        .buffered(parallel.max(1))
        .map(|joined| joined.map_err(|e| e.to_string())?)
}

async fn fetch<S: Store>(
    store: &S,
    http: &reqwest::Client,
    start: i128,
    end: i128,
) -> Result<Vec<Line>, String> {
    let mut tries = 0;
    loop {
        match store.window(http, start, end).await {
            Ok(lines) => return Ok(lines),
            Err(e) => {
                tries += 1;
                let window = format!(
                    "{}..{}",
                    barbican_common::time::format_rfc3339_nanos(start),
                    barbican_common::time::format_rfc3339_nanos(end)
                );
                if tries >= TRIES {
                    return Err(format!("{window}: {e}"));
                }
                tracing::warn!(error = %e, "Fetching {window} failed; trying again");
                tokio::time::sleep(PAUSE * tries).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[test]
    fn windows_cover_the_range_once() {
        let w: Vec<_> = windows(0, 25 * SECOND, 10 * SECOND).collect();
        assert_eq!(
            w,
            [
                (0, 10 * SECOND),
                (10 * SECOND, 20 * SECOND),
                (20 * SECOND, 25 * SECOND)
            ]
        );
        assert_eq!(windows(5, 5, SECOND).count(), 0);
    }

    /// A store whose windows answer the later the earlier they are, and fail now and then.
    struct Slow {
        failures: Mutex<Vec<i128>>,
    }

    impl Store for Slow {
        async fn window(
            &self,
            _: &reqwest::Client,
            start: i128,
            end: i128,
        ) -> Result<Vec<Line>, String> {
            let wait = u64::try_from((100 * SECOND - start) / SECOND).unwrap_or(0);
            tokio::time::sleep(Duration::from_millis(wait)).await;
            {
                let mut failures = self.failures.lock().unwrap();
                if let Some(i) = failures.iter().position(|f| *f == start) {
                    failures.remove(i);
                    return Err("down".to_owned());
                }
            }
            Ok((start..end)
                .step_by(usize::try_from(SECOND / 2).unwrap())
                .map(|ns| Line {
                    ns,
                    text: ns.to_string(),
                })
                .collect())
        }

        fn delay(&self) -> Duration {
            Duration::ZERO
        }

        fn span(&self) -> i128 {
            10 * SECOND
        }
    }

    #[tokio::test]
    async fn history_is_handed_on_in_order_though_windows_come_back_in_any() {
        let store = Arc::new(Slow {
            failures: Mutex::new(vec![10 * SECOND, 10 * SECOND, 40 * SECOND]),
        });
        let lines: Vec<Line> = history(store, crate::app::http_client(), 0, 95 * SECOND, 4)
            .map(|w| w.unwrap())
            .concat()
            .await;
        let times: Vec<i128> = lines.iter().map(|l| l.ns).collect();
        let want: Vec<i128> = (0..95 * SECOND)
            .step_by(usize::try_from(SECOND / 2).unwrap())
            .collect();
        assert_eq!(times, want);
    }

    #[tokio::test]
    async fn a_window_that_keeps_failing_ends_the_history_with_its_error() {
        let store = Arc::new(Slow {
            failures: Mutex::new(vec![20 * SECOND; 5]),
        });
        let results: Vec<_> = history(store, crate::app::http_client(), 0, 40 * SECOND, 2)
            .collect()
            .await;
        assert!(results[0].is_ok() && results[1].is_ok());
        let error = results[2].as_ref().unwrap_err();
        assert_eq!(
            error,
            "1970-01-01T00:00:20.000000000Z..1970-01-01T00:00:30.000000000Z: down"
        );
    }
}
