//! A Loki query (`/loki/api/v1/query_range`), read a window of time at a time (see [`super::pull`]). Loki answers
//! at most `limit` lines, oldest first across its streams; a window with more is read in pages, each from the time
//! of the last line before, skipping the lines of that very nanosecond it returned already.

use std::collections::HashMap;
use std::time::Duration;

use reqwest::header::HeaderMap;
use serde::Deserialize;

use super::pull::{Line, Store, body};

/// Lines per request: Loki's own limit (`max_entries_limit_per_query`) is 5000 by default.
const LIMIT: usize = 1000;
const TIMEOUT: Duration = Duration::from_secs(30);

pub struct Loki {
    pub url: String,
    pub query: String,
    pub headers: HeaderMap,
    pub delay: Duration,
    /// The longest line taken.
    pub max_line: usize,
}

#[derive(Deserialize)]
struct Response {
    data: Data,
}

#[derive(Deserialize)]
struct Data {
    #[serde(default)]
    result: Vec<Stream>,
}

#[derive(Deserialize)]
struct Stream {
    /// The stream's labels: two streams can have the same line at the same time.
    #[serde(default)]
    stream: serde_json::Map<String, serde_json::Value>,
    /// `[time in nanoseconds, line]`, and a third element (structured metadata) on request.
    #[serde(default)]
    values: Vec<Vec<serde_json::Value>>,
}

/// A line, and what tells it apart from others at the same time: its stream.
struct Entry {
    line: Line,
    stream: usize,
}

impl Loki {
    fn url(&self, start: i128, end: i128) -> Result<reqwest::Url, String> {
        let mut url = reqwest::Url::parse(&self.url).map_err(|e| format!("{}: {e}", self.url))?;
        url.set_path(&format!(
            "{}/loki/api/v1/query_range",
            url.path().trim_end_matches('/')
        ));
        url.query_pairs_mut()
            .append_pair("query", &self.query)
            .append_pair("start", &start.to_string())
            .append_pair("end", &end.to_string())
            .append_pair("limit", &LIMIT.to_string())
            .append_pair("direction", "forward");
        Ok(url)
    }

    /// One request: at most [`LIMIT`] lines from `start` (inclusive) to `end`, oldest first, and how many there were.
    async fn page(
        &self,
        http: &reqwest::Client,
        start: i128,
        end: i128,
        streams: &mut Vec<String>,
    ) -> Result<(Vec<Entry>, usize), String> {
        let response = http
            .get(self.url(start, end)?)
            .headers(self.headers.clone())
            .timeout(TIMEOUT)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let body = body(response).await?;
        let response: Response =
            serde_json::from_slice(&body).map_err(|e| format!("not Loki's answer: {e}"))?;
        let mut entries = Vec::new();
        for stream in response.data.result {
            let labels = serde_json::Value::Object(stream.stream).to_string();
            let index = streams
                .iter()
                .position(|s| *s == labels)
                .unwrap_or_else(|| {
                    streams.push(labels);
                    streams.len() - 1
                });
            for value in stream.values {
                let (Some(ns), Some(text)) = (
                    value
                        .first()
                        .and_then(|v| v.as_str())
                        .and_then(|v| v.parse().ok()),
                    value.get(1).and_then(|v| v.as_str()),
                ) else {
                    continue;
                };
                entries.push(Entry {
                    line: Line {
                        ns,
                        text: text.to_owned(),
                    },
                    stream: index,
                });
            }
        }
        // Each stream's lines are in order; these are the oldest of all of them.
        entries.sort_by_key(|e| e.line.ns);
        let count = entries.len();
        Ok((entries, count))
    }
}

impl Store for Loki {
    async fn window(
        &self,
        http: &reqwest::Client,
        start: i128,
        end: i128,
    ) -> Result<Vec<Line>, String> {
        let mut lines = Vec::new();
        let mut streams = Vec::new();
        let mut from = start;
        // The lines at `from` read already, by stream and text, and how many of each.
        let mut taken: HashMap<(usize, String), usize> = HashMap::new();
        loop {
            let (entries, count) = self.page(http, from, end, &mut streams).await?;
            let last = entries.last().map(|e| e.line.ns);
            let mut at_last: HashMap<(usize, String), usize> = HashMap::new();
            for entry in entries {
                let key = (entry.stream, entry.line.text);
                if entry.line.ns == from
                    && let Some(n) = taken.get_mut(&key)
                    && *n > 0
                {
                    *n -= 1;
                    continue;
                }
                if Some(entry.line.ns) == last {
                    *at_last.entry(key.clone()).or_default() += 1;
                }
                lines.push(Line {
                    ns: entry.line.ns,
                    text: key.1,
                });
            }
            // The next page starts at the last time, where it returns the lines of that time read here again.
            let Some(last) = last.filter(|_| count == LIMIT) else {
                super::pull::too_long(&mut lines, self.max_line, "Loki");
                return Ok(lines);
            };
            if last == from {
                // A whole page of one nanosecond: the next can't start any later, so the rest of it is skipped.
                tracing::warn!(
                    query = %self.query,
                    "More than {LIMIT} lines of Loki have the same time; some of them are skipped"
                );
                from = last + 1;
                taken.clear();
            } else {
                from = last;
                taken = at_last;
            }
        }
    }

    fn delay(&self) -> Duration {
        self.delay
    }
}

#[cfg(test)]
pub mod tests {
    use std::collections::BTreeMap;

    use axum::extract::{Query, State};
    use axum::routing::get;

    use super::super::pull::tests::{expected, serve};
    use super::super::pull::{Line, SECOND, Store};
    use super::*;

    const T: i128 = 1_800_000_000 * SECOND;

    /// A line of the fake Loki, in a stream.
    #[derive(Clone)]
    pub struct Logged {
        pub stream: &'static str,
        pub line: Line,
    }

    /// What Loki's `query_range` does with `start`, `end`, `limit` and `direction=forward`: the oldest `limit` lines of
    /// `[start, end)` across the streams, grouped by stream.
    async fn query_range(
        State(all): State<Vec<Logged>>,
        Query(q): Query<BTreeMap<String, String>>,
    ) -> axum::Json<serde_json::Value> {
        assert_eq!(q["direction"], "forward");
        assert_eq!(q["query"], "{job=\"sshd\"}");
        let (start, end): (i128, i128) = (q["start"].parse().unwrap(), q["end"].parse().unwrap());
        let limit: usize = q["limit"].parse().unwrap();
        let mut hits: Vec<&Logged> = all
            .iter()
            .filter(|l| l.line.ns >= start && l.line.ns < end)
            .collect();
        hits.sort_by_key(|l| l.line.ns);
        hits.truncate(limit);
        let mut streams: BTreeMap<&str, Vec<serde_json::Value>> = BTreeMap::new();
        for hit in hits {
            streams
                .entry(hit.stream)
                .or_default()
                .push(serde_json::json!([hit.line.ns.to_string(), hit.line.text]));
        }
        let result: Vec<_> = streams
            .into_iter()
            .map(|(stream, values)| {
                serde_json::json!({"stream": {"job": "sshd", "host": stream}, "values": values})
            })
            .collect();
        axum::Json(
            serde_json::json!({"status": "success", "data": {"resultType": "streams", "result": result}}),
        )
    }

    /// A fake Loki with these lines, answering `{job="sshd"}`: its URL.
    pub async fn fake(all: &[Logged]) -> String {
        let router = axum::Router::new()
            .route("/logs/loki/api/v1/query_range", get(query_range))
            .with_state(all.to_vec());
        format!("{}/logs/", serve(router).await)
    }

    async fn loki(all: &[Logged]) -> Loki {
        Loki {
            url: fake(all).await,
            query: "{job=\"sshd\"}".to_owned(),
            headers: HeaderMap::new(),
            delay: Duration::from_secs(5),
            max_line: crate::lines::MAX,
        }
    }

    fn logged(stream: &'static str, ns: i128, text: &str) -> Logged {
        Logged {
            stream,
            line: Line {
                ns,
                text: text.to_owned(),
            },
        }
    }

    #[tokio::test]
    async fn a_window_is_read_whole_oldest_first_across_streams() {
        let all = [
            logged("b", T + 2, "b2"),
            logged("a", T + 1, "a1"),
            logged("a", T + 3, "a3"),
            logged("a", T - 1, "before"),
            logged("b", T + SECOND, "after"),
            logged("a", T + 4, &"x".repeat(crate::lines::MAX + 1)),
        ];
        // Not the line too long to parse.
        let lines: Vec<Line> = all.iter().map(|l| l.line.clone()).take(5).collect();
        let loki = loki(&all).await;
        let read = loki
            .window(&crate::app::http_client(), T, T + SECOND)
            .await
            .unwrap();
        assert_eq!(read, expected(&lines, T, T + SECOND));
    }

    #[tokio::test]
    async fn pages_neither_repeat_nor_lose_lines_at_the_time_they_meet() {
        // More than a page, with runs of the same nanosecond across page boundaries, in two streams, and the same
        // text twice at one time in one stream (two requests logged alike).
        let mut all = Vec::new();
        for i in 0..(LIMIT as i128 * 3 + 17) {
            let ns = T + i / 7;
            let stream = if i % 3 == 0 { "a" } else { "b" };
            let text = if i % 11 == 0 {
                "same".to_owned()
            } else {
                format!("line {i}")
            };
            all.push(Logged {
                stream,
                line: Line { ns, text },
            });
        }
        let loki = loki(&all).await;
        let mut read = loki
            .window(&crate::app::http_client(), T, T + SECOND)
            .await
            .unwrap();
        let mut want: Vec<Line> = all.iter().map(|l| l.line.clone()).collect();
        // Within one nanosecond the order is the server's: compare as sets of (time, text) with their counts.
        read.sort_by(|a, b| (a.ns, &a.text).cmp(&(b.ns, &b.text)));
        want.sort_by(|a, b| (a.ns, &a.text).cmp(&(b.ns, &b.text)));
        assert_eq!(read.len(), want.len());
        assert_eq!(read, want);
    }

    #[tokio::test]
    async fn an_error_says_what_loki_said() {
        let router = axum::Router::new().route(
            "/loki/api/v1/query_range",
            get(|| async {
                (
                    axum::http::StatusCode::BAD_REQUEST,
                    "parse error at line 1, col 1: syntax error: unexpected IDENTIFIER\n",
                )
            }),
        );
        let loki = Loki {
            url: serve(router).await,
            query: "sshd".to_owned(),
            headers: HeaderMap::new(),
            delay: Duration::from_secs(5),
            max_line: crate::lines::MAX,
        };
        let error = loki
            .window(&crate::app::http_client(), T, T + SECOND)
            .await
            .unwrap_err();
        assert_eq!(
            error,
            "HTTP 400 Bad Request: parse error at line 1, col 1: syntax error: unexpected IDENTIFIER"
        );
    }

    #[tokio::test]
    async fn headers_are_sent() {
        let router = axum::Router::new().route(
            "/loki/api/v1/query_range",
            get(|headers: axum::http::HeaderMap| async move {
                if headers.get("x-scope-orgid").is_some_and(|v| v == "home") {
                    axum::Json(serde_json::json!({"data": {"result": []}})).into_response()
                } else {
                    (axum::http::StatusCode::UNAUTHORIZED, "no org id").into_response()
                }
            }),
        );
        let mut headers = HeaderMap::new();
        headers.insert("x-scope-orgid", "home".parse().unwrap());
        let loki = Loki {
            url: serve(router).await,
            query: "{}".to_owned(),
            headers,
            delay: Duration::from_secs(5),
            max_line: crate::lines::MAX,
        };
        assert_eq!(
            loki.window(&crate::app::http_client(), T, T + SECOND).await,
            Ok(Vec::new())
        );
    }

    use axum::response::IntoResponse;
}
