//! A Quickwit index, searched a window of time at a time (see [`super::pull`]) through its Elasticsearch-compatible
//! API (`/api/v1/_elastic/<index>/_search`), sorted by the index's timestamp field and read in pages. Quickwit keeps
//! times in its range filters only to the field's `fast_precision` (whole seconds by default), which is why windows
//! are whole seconds. A window is closed by the time it is read (its lines are committed), so its pages, by offset,
//! don't shift.

use std::time::Duration;

use reqwest::header::HeaderMap;
use serde::Deserialize;

use super::pull::{Line, SECOND, Store, body};

/// Hits per request.
const PAGE: usize = 1000;
const TIMEOUT: Duration = Duration::from_secs(30);

pub struct Quickwit {
    pub url: String,
    pub index: String,
    pub query: String,
    pub timestamp: String,
    /// The field with the line, `a.b` for a field of an object; empty for the whole document.
    pub message: String,
    pub headers: HeaderMap,
    pub delay: Duration,
    /// The longest line taken.
    pub max_line: usize,
}

#[derive(Deserialize)]
struct Response {
    hits: Hits,
}

#[derive(Deserialize)]
struct Hits {
    #[serde(default)]
    hits: Vec<Hit>,
}

#[derive(Deserialize)]
struct Hit {
    #[serde(rename = "_source", default)]
    source: serde_json::Value,
    /// The timestamp, in nanoseconds as asked.
    #[serde(default)]
    sort: Vec<serde_json::Value>,
}

impl Quickwit {
    fn url(&self) -> Result<reqwest::Url, String> {
        let mut url = reqwest::Url::parse(&self.url).map_err(|e| format!("{}: {e}", self.url))?;
        url.path_segments_mut()
            .map_err(|()| format!("{}: not a base URL", self.url))?
            .pop_if_empty()
            .extend(["api", "v1", "_elastic", &self.index, "_search"]);
        Ok(url)
    }

    fn request(&self, start: i128, end: i128, from: usize) -> serde_json::Value {
        // Milliseconds: what a range of a date takes as a number.
        let millis = |ns: i128| ns / 1_000_000;
        serde_json::json!({
            "query": {"bool": {
                "must": [{"query_string": {"query": self.query}}],
                "filter": [{"range": {&self.timestamp: {"gte": millis(start), "lt": millis(end)}}}],
            }},
            "sort": [{&self.timestamp: {"order": "asc", "format": "epoch_nanos_int"}}],
            "from": from,
            "size": PAGE,
        })
    }

    /// A hit's line: the message field's text (other values as JSON), or the whole document.
    fn line(&self, hit: &Hit) -> Option<Line> {
        let ns = hit.sort.first().and_then(|v| {
            v.as_i64()
                .map(i128::from)
                .or_else(|| v.as_u64().map(i128::from))
        })?;
        let value = if self.message.is_empty() {
            Some(&hit.source)
        } else {
            self.message
                .split('.')
                .try_fold(&hit.source, |value, key| value.get(key))
        }?;
        let text = match value {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Null => return None,
            other => other.to_string(),
        };
        Some(Line { ns, text })
    }
}

impl Store for Quickwit {
    async fn window(
        &self,
        http: &reqwest::Client,
        start: i128,
        end: i128,
    ) -> Result<Vec<Line>, String> {
        debug_assert!(start % SECOND == 0 && end % SECOND == 0);
        let url = self.url()?;
        let mut lines = Vec::new();
        let mut from = 0;
        loop {
            let response = http
                .post(url.clone())
                .headers(self.headers.clone())
                .timeout(TIMEOUT)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(self.request(start, end, from).to_string())
                .send()
                .await
                .map_err(|e| e.to_string())?;
            let body = body(response).await?;
            let response: Response =
                serde_json::from_slice(&body).map_err(|e| format!("not Quickwit's answer: {e}"))?;
            let count = response.hits.hits.len();
            lines.extend(response.hits.hits.iter().filter_map(|h| self.line(h)));
            if count < PAGE {
                super::pull::too_long(&mut lines, self.max_line, "Quickwit");
                return Ok(lines);
            }
            from += count;
        }
    }

    fn delay(&self) -> Duration {
        self.delay
    }
}

#[cfg(test)]
mod tests {
    use axum::extract::{Path, State};
    use axum::routing::post;

    use super::super::pull::tests::{expected, serve};
    use super::*;

    const T: i128 = 1_800_000_000 * SECOND;

    /// What Quickwit's search does with the request [`Quickwit::request`] makes, on an index whose timestamp field
    /// `ts` has the default `fast_precision` (seconds): the range's bounds and the documents' times are compared in
    /// whole seconds, the hits are sorted by their full time and paged by `from` and `size`.
    async fn search(
        State(all): State<Vec<(i128, serde_json::Value)>>,
        Path(index): Path<String>,
        axum::Json(request): axum::Json<serde_json::Value>,
    ) -> axum::Json<serde_json::Value> {
        assert_eq!(index, "otel-logs-v0_7");
        let range = &request["query"]["bool"]["filter"][0]["range"]["ts"];
        let second = |ms: i64| i128::from(ms.div_euclid(1000));
        let (gte, lt) = (
            second(range["gte"].as_i64().unwrap()),
            second(range["lt"].as_i64().unwrap()),
        );
        assert_eq!(
            request["query"]["bool"]["must"][0]["query_string"]["query"],
            "service_name:sshd"
        );
        assert_eq!(request["sort"][0]["ts"]["format"], "epoch_nanos_int");
        let mut hits: Vec<&(i128, serde_json::Value)> = all
            .iter()
            .filter(|(ns, _)| (gte..lt).contains(&ns.div_euclid(SECOND)))
            .collect();
        hits.sort_by_key(|(ns, _)| *ns);
        let from = usize::try_from(request["from"].as_u64().unwrap()).unwrap();
        let size = usize::try_from(request["size"].as_u64().unwrap()).unwrap();
        let hits: Vec<_> = hits
            .into_iter()
            .skip(from)
            .take(size)
            .map(|(ns, doc)| serde_json::json!({"_index": index, "_source": doc, "sort": [ns]}))
            .collect();
        axum::Json(serde_json::json!({"hits": {"total": {"value": hits.len()}, "hits": hits}}))
    }

    async fn quickwit(all: &[(i128, serde_json::Value)], message: &str) -> Quickwit {
        let router = axum::Router::new()
            .route("/qw/api/v1/_elastic/{index}/_search", post(search))
            .with_state(all.to_vec());
        Quickwit {
            url: format!("{}/qw", serve(router).await),
            index: "otel-logs-v0_7".to_owned(),
            query: "service_name:sshd".to_owned(),
            timestamp: "ts".to_owned(),
            message: message.to_owned(),
            headers: HeaderMap::new(),
            delay: Duration::from_secs(65),
            max_line: crate::lines::MAX,
        }
    }

    fn doc(text: &str) -> serde_json::Value {
        serde_json::json!({"service_name": "sshd", "body": {"message": text}})
    }

    #[tokio::test]
    async fn a_window_is_read_whole_in_pages_oldest_first() {
        let mut all = Vec::new();
        // Many lines a second, so that a window is several pages, plus some on either side of it.
        for i in 0..(PAGE as i128 * 2 + 345) {
            all.push((T + i * 9_876_543, doc(&format!("line {i}"))));
        }
        all.push((T - 1, doc("before")));
        all.push((T + 30 * SECOND, doc("after")));
        all.reverse();
        let quickwit = quickwit(&all, "body.message").await;
        let read = quickwit
            .window(&crate::app::http_client(), T, T + 30 * SECOND)
            .await
            .unwrap();
        let lines: Vec<Line> = all
            .iter()
            .map(|(ns, d)| Line {
                ns: *ns,
                text: d["body"]["message"].as_str().unwrap().to_owned(),
            })
            .collect();
        assert_eq!(read.len(), PAGE * 2 + 345);
        assert_eq!(read, expected(&lines, T, T + 30 * SECOND));
    }

    #[tokio::test]
    async fn the_message_is_a_field_a_field_of_an_object_or_the_whole_document() {
        let all = vec![
            (T, serde_json::json!({"message": "plain", "n": 1})),
            (T + 1, serde_json::json!({"body": {"message": "nested"}})),
            (T + 2, serde_json::json!({"body": {"message": {"k": "v"}}})),
            (T + 3, serde_json::json!({"other": "no message"})),
        ];
        let read = |message: &'static str| {
            let all = all.clone();
            async move {
                quickwit(&all, message)
                    .await
                    .window(&crate::app::http_client(), T, T + SECOND)
                    .await
                    .unwrap()
                    .into_iter()
                    .map(|l| l.text)
                    .collect::<Vec<_>>()
            }
        };
        assert_eq!(read("message").await, ["plain"]);
        assert_eq!(read("body.message").await, ["nested", r#"{"k":"v"}"#]);
        assert_eq!(
            read("").await,
            [
                r#"{"message":"plain","n":1}"#,
                r#"{"body":{"message":"nested"}}"#,
                r#"{"body":{"message":{"k":"v"}}}"#,
                r#"{"other":"no message"}"#
            ]
        );
    }

    #[test]
    fn the_url_keeps_a_path_prefix() {
        let mut quickwit = Quickwit {
            url: "https://logs.example.com/quickwit/".to_owned(),
            index: "otel-logs-v0_7".to_owned(),
            query: "*".to_owned(),
            timestamp: "timestamp_nanos".to_owned(),
            message: String::new(),
            headers: HeaderMap::new(),
            delay: Duration::from_secs(65),
            max_line: crate::lines::MAX,
        };
        assert_eq!(
            quickwit.url().unwrap().as_str(),
            "https://logs.example.com/quickwit/api/v1/_elastic/otel-logs-v0_7/_search"
        );
        quickwit.url = "http://127.0.0.1:7280".to_owned();
        assert_eq!(
            quickwit.url().unwrap().as_str(),
            "http://127.0.0.1:7280/api/v1/_elastic/otel-logs-v0_7/_search"
        );
    }
}
