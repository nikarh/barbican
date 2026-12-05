//! A VictoriaLogs query followed live (`/select/logsql/tail`). After a reconnect the last minutes are asked for
//! again, and lines up to the last time already read are skipped.

use futures_util::StreamExt;
use serde::Deserialize;

use std::time::Duration;

use super::pull::{Line, SECOND, Store, body, seconds};
use super::{Backoff, Feeder};
use crate::parse::Text;

#[derive(Deserialize)]
struct Tailed<'a> {
    #[serde(borrow, rename = "_time")]
    time: Option<Text<'a>>,
    #[serde(borrow, rename = "_msg")]
    msg: Option<Text<'a>>,
}

fn tail_url(base: &str, query: &str, offset: &str) -> Result<reqwest::Url, String> {
    let mut url = reqwest::Url::parse(base).map_err(|e| e.to_string())?;
    url.set_path(&format!(
        "{}/select/logsql/tail",
        url.path().trim_end_matches('/')
    ));
    url.query_pairs_mut()
        .append_pair("query", query)
        .append_pair("start_offset", offset);
    Ok(url)
}

pub async fn run(
    mut feeder: Feeder,
    base: String,
    query: String,
    headers: reqwest::header::HeaderMap,
) {
    let mut backoff = Backoff::default();
    // The time of the last line read, in nanoseconds: what isn't newer was read already.
    let mut last: Option<i128> = feeder.saved_cursor().await.and_then(|c| c.parse().ok());
    loop {
        let offset = if last.is_some() { "15m" } else { "1h" };
        let url = match tail_url(&base, &query, offset) {
            Ok(u) => u,
            Err(e) => {
                feeder.failed(&e);
                return;
            }
        };
        let response = feeder
            .app()
            .http
            .get(url)
            .headers(headers.clone())
            .send()
            .await;
        let response = match response {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                feeder.failed(&format!("HTTP {}", r.status()));
                backoff.wait().await;
                continue;
            }
            Err(e) => {
                feeder.failed(&e.to_string());
                backoff.wait().await;
                continue;
            }
        };
        feeder.connected();
        let mut stream = response.bytes_stream();
        let mut split = crate::lines::Splitter::new(row_max(feeder.max_line()));
        while let Some(Ok(chunk)) = stream.next().await {
            backoff.reset();
            let mut chunk = chunk.as_ref();
            while let Some(ended) = split.next(&mut chunk) {
                if ended == crate::lines::Ended::TooLong {
                    feeder.too_long();
                    continue;
                }
                let Ok(line) = serde_json::from_slice::<Tailed<'_>>(split.bytes()) else {
                    continue;
                };
                let (Some(time), Some(msg)) = (&line.time, &line.msg) else {
                    continue;
                };
                if msg.len() > feeder.max_line() {
                    feeder.too_long();
                    continue;
                }
                let nanos = barbican_common::time::rfc3339_nanos(time);
                if let (Some(n), Some(l)) = (nanos, last)
                    && n <= l
                {
                    continue;
                }
                let at = nanos.map_or_else(crate::app::now, |n| {
                    i64::try_from(n / 1_000_000_000).unwrap_or(0)
                });
                if !feeder.line(msg, at).await {
                    return;
                }
                if let Some(n) = nanos {
                    last = Some(n);
                    feeder.cursor(n.to_string()).await;
                }
            }
        }
        feeder.flush_cursor().await;
        feeder.failed("the tail ended");
        backoff.wait().await;
    }
}

/// The longest row of an answer read: a line of `max_line` as JSON (escaped), and its time.
fn row_max(max_line: usize) -> usize {
    8 * max_line
}

/// A VictoriaLogs query's history (`/select/logsql/query`), for `barbican import` and `barbican history`: a window
/// is answered whole, unsorted, and sorted here (VictoriaLogs' own sort has a memory limit that a busy hour exceeds).
pub struct History {
    pub url: String,
    pub query: String,
    pub headers: reqwest::header::HeaderMap,
    /// The longest line taken.
    pub max_line: usize,
}

#[derive(Deserialize)]
struct Row<'a> {
    #[serde(borrow, rename = "_time")]
    time: Text<'a>,
    #[serde(borrow, rename = "_msg", default)]
    msg: Option<Text<'a>>,
}

impl History {
    fn url(&self) -> Result<reqwest::Url, String> {
        let mut url = reqwest::Url::parse(&self.url).map_err(|e| format!("{}: {e}", self.url))?;
        url.set_path(&format!(
            "{}/select/logsql/query",
            url.path().trim_end_matches('/')
        ));
        Ok(url)
    }
}

/// A row of a query's answer (a JSON object on one line) as a line; rows without a time are skipped.
fn row(raw: &[u8]) -> Option<Line> {
    let row = serde_json::from_slice::<Row<'_>>(raw).ok()?;
    Some(Line {
        ns: barbican_common::time::rfc3339_nanos(&row.time)?,
        text: row.msg.map(|m| String::from(&*m)).unwrap_or_default(),
    })
}

impl Store for History {
    async fn window(
        &self,
        http: &reqwest::Client,
        start: i128,
        end: i128,
    ) -> Result<Vec<Line>, String> {
        // Both ends are inclusive: a line at exactly `end` belongs to the next window.
        let end = end - 1;
        let mut url = self.url()?;
        url.query_pairs_mut()
            .append_pair("query", &format!("{} | fields _time, _msg", self.query))
            .append_pair("start", &seconds(start).to_string())
            .append_pair(
                "end",
                &format!("{}.{:09}", seconds(end), end.rem_euclid(SECOND)),
            );
        let response = http
            .post(url)
            .headers(self.headers.clone())
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !response.status().is_success() {
            return Err(body(response).await.err().unwrap_or_default());
        }
        let mut lines = Vec::new();
        let mut too_long = 0u64;
        let mut stream = response.bytes_stream();
        let mut split = crate::lines::Splitter::new(row_max(self.max_line));
        let mut take = |ended: crate::lines::Ended, split: &crate::lines::Splitter| match ended {
            crate::lines::Ended::TooLong => too_long += 1,
            crate::lines::Ended::Line => match row(split.bytes()) {
                Some(line) if line.text.len() > self.max_line => too_long += 1,
                Some(line) => lines.push(line),
                None => {}
            },
        };
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| e.to_string())?;
            let mut chunk = chunk.as_ref();
            while let Some(ended) = split.next(&mut chunk) {
                take(ended, &split);
            }
        }
        if let Some(ended) = split.finish() {
            take(ended, &split);
        }
        if too_long > 0 {
            tracing::warn!(
                too_long,
                "Skipped lines of VictoriaLogs longer than {} KiB",
                self.max_line / 1024
            );
        }
        lines.sort_by_key(|l| l.ns);
        Ok(lines)
    }

    fn delay(&self) -> Duration {
        Duration::ZERO
    }

    fn span(&self) -> i128 {
        6 * 3600 * SECOND
    }
}

#[cfg(test)]
mod tests {
    use super::super::pull::tests::serve;
    use super::*;

    /// A limit below the default, as `lines.max_kib` sets one.
    const MAX_LINE: usize = 1024;

    #[test]
    fn rows_become_lines() {
        assert_eq!(
            row(br#"{"_time":"2026-11-01T00:00:26.5Z","_msg":"Invalid user a\nfrom 192.0.2.1 port 1"}"#),
            Some(Line {
                ns: 1_793_491_226_500_000_000,
                text: "Invalid user a\nfrom 192.0.2.1 port 1".to_owned()
            })
        );
        assert_eq!(
            row(br#"{"_time":"2026-11-01T00:00:27Z","_msg":"esc\u00e9 \"q\""}"#).map(|l| l.text),
            Some("escé \"q\"".to_owned())
        );
        assert_eq!(row(br#"{"_msg":"no time"}"#), None);
        assert_eq!(row(b"not json"), None);
    }

    #[tokio::test]
    async fn a_window_of_history_is_asked_for_with_both_ends_in_it_and_sorted() {
        let router = axum::Router::new().route(
            "/vl/select/logsql/query",
            axum::routing::post(
                |form: axum::extract::Query<std::collections::BTreeMap<String, String>>| async move {
                    assert_eq!(form["query"], "app:sshd | fields _time, _msg");
                    assert_eq!(form["start"], "1800000000");
                    assert_eq!(form["end"], "1800000009.999999999");
                    // A line longer than the source takes, and a row too long to read, between them.
                    format!(
                        "{{\"_time\":\"2027-01-15T08:00:05Z\",\"_msg\":\"later\"}}\n\
                         {{\"_time\":\"2027-01-15T08:00:01Z\",\"_msg\":\"{long}\"}}\n\
                         {{\"_time\":\"2027-01-15T08:00:02Z\",\"_msg\":\"{longer}\"}}\n\
                         {{\"_time\":\"2027-01-15T08:00:00.5Z\",\"_msg\":\"earlier\"}}",
                        long = "a".repeat(MAX_LINE + 1),
                        longer = "a".repeat(row_max(MAX_LINE)),
                    )
                },
            ),
        );
        let history = History {
            url: format!("{}/vl/", serve(router).await),
            query: "app:sshd".to_owned(),
            headers: reqwest::header::HeaderMap::new(),
            max_line: MAX_LINE,
        };
        let lines = history
            .window(
                &crate::app::http_client(),
                1_800_000_000 * SECOND,
                1_800_000_010 * SECOND,
            )
            .await
            .unwrap();
        let texts: Vec<_> = lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(texts, ["earlier", "later"]);
    }

    #[test]
    fn urls() {
        let url = tail_url("http://127.0.0.1:9428", "container_name:sftpd", "1h").unwrap();
        assert_eq!(
            url.as_str(),
            "http://127.0.0.1:9428/select/logsql/tail?query=container_name%3Asftpd&start_offset=1h"
        );
        let url = tail_url("https://logs.example.com/vl/", "a b", "15m").unwrap();
        assert_eq!(url.path(), "/vl/select/logsql/tail");
    }
}
