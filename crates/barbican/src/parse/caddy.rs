//! Caddy's access log (the `log` directive), in its default JSON format: a line of the `http.log.access` logger
//! (`http.log.access.<name>` for a named one), with the request, its status and the authenticated user.
//!
//! The client is `client_ip`: the peer, or the client a [trusted proxy](https://caddyserver.com/docs/caddyfile/options#trusted-proxies)
//! forwarded for. The user is the one basic authentication (or another authentication handler) accepted, so unlike
//! Traefik's and nginx's it is never one a client merely sent.

use std::net::IpAddr;
use std::sync::LazyLock;

use memchr::memmem;
use serde::Deserialize;

use super::Text;
use crate::signal::{Event, Http};

#[derive(Debug, Default)]
pub struct Caddy {
    /// Unescaped JSON fields: path, host, agent, method, user.
    buffers: [String; 5],
}

#[derive(Deserialize)]
struct Line<'a> {
    #[serde(borrow, default)]
    logger: Option<Text<'a>>,
    #[serde(borrow, default)]
    request: Option<Request<'a>>,
    #[serde(default)]
    status: Option<u16>,
    #[serde(borrow, default)]
    user_id: Option<Text<'a>>,
}

#[derive(Deserialize)]
struct Request<'a> {
    #[serde(borrow, default)]
    remote_ip: Option<Text<'a>>,
    #[serde(borrow, default)]
    client_ip: Option<Text<'a>>,
    #[serde(borrow, default)]
    method: Option<Text<'a>>,
    #[serde(borrow, default)]
    host: Option<Text<'a>>,
    #[serde(borrow, default)]
    uri: Option<Text<'a>>,
    #[serde(borrow, default)]
    headers: Option<Headers<'a>>,
}

/// Caddy logs a header as the list of its values, under its canonical name.
#[derive(Deserialize)]
struct Headers<'a> {
    #[serde(borrow, default, rename = "User-Agent")]
    user_agent: Option<First<'a>>,
}

/// The first of a list of strings, without keeping the others.
struct First<'a>(Option<Text<'a>>);

impl<'de: 'a, 'a> Deserialize<'de> for First<'a> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = First<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a list of strings")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let first = seq.next_element()?;
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(First(first))
            }
        }
        deserializer.deserialize_seq(Visitor)
    }
}

/// The host without the port the client wrote with it (`example.com:8443`, `[2001:db8::1]:8443`).
pub(crate) fn without_port(host: &str) -> &str {
    match host.rsplit_once(':') {
        Some((name, port))
            if !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
                && (!name.contains(':') || name.ends_with(']')) =>
        {
            name
        }
        _ => host,
    }
}

static ACCESS: LazyLock<memmem::Finder<'static>> =
    LazyLock::new(|| memmem::Finder::new("\"http.log.access"));

impl Caddy {
    pub fn parse<'s>(&'s mut self, line: &'s str) -> Option<(IpAddr, Event<'s>)> {
        // Caddy's other lines (its own, and the errors of requests, which have a request too) are passed over
        // without being read.
        ACCESS.find(line.as_bytes())?;
        let parsed: Line<'s> = serde_json::from_str(line).ok()?;
        let logger = parsed.logger?;
        if !(&*logger == "http.log.access" || logger.starts_with("http.log.access.")) {
            return None;
        }
        let request = parsed.request?;
        let ip = super::ip(
            request
                .client_ip
                .as_deref()
                .or(request.remote_ip.as_deref())?,
        )?;
        // 0 when no handler wrote a response: the client got an empty 200.
        let status = match parsed.status? {
            0 => 200,
            status => status,
        };
        let [path, host, agent, method, user] = &mut self.buffers;
        let some = |s: &'s str| (!s.is_empty()).then_some(s);
        Some((
            ip,
            Event::Http(Http {
                method: super::text(request.method, method).unwrap_or(""),
                path: super::text(request.uri, path).unwrap_or(""),
                status,
                host: super::text(request.host, host)
                    .map(without_port)
                    .and_then(some),
                routed: None,
                router: None,
                user_agent: super::text(request.headers.and_then(|h| h.user_agent?.0), agent)
                    .and_then(some),
                user: super::text(parsed.user_id, user).and_then(some),
            }),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ip, method, host, path, status, agent, user
    type Fields = (
        String,
        String,
        Option<String>,
        String,
        u16,
        Option<String>,
        Option<String>,
    );

    fn http(line: &str) -> Fields {
        match Caddy::default().parse(line) {
            Some((ip, Event::Http(h))) => (
                ip.to_string(),
                h.method.to_owned(),
                h.host.map(str::to_owned),
                h.path.to_owned(),
                h.status,
                h.user_agent.map(str::to_owned),
                h.user.map(str::to_owned),
            ),
            other => panic!("{other:?}"),
        }
    }

    fn s(s: &str) -> String {
        s.to_owned()
    }

    #[test]
    fn access_log() {
        assert_eq!(
            http(
                r#"{"level":"info","ts":1796494542.8385723,"logger":"http.log.access","msg":"handled request","request":{"remote_ip":"203.0.113.5","remote_port":"40416","client_ip":"203.0.113.5","proto":"HTTP/1.1","method":"GET","host":"app.example.com:8443","uri":"/ok?a=1","headers":{"Accept":["*/*"],"User-Agent":["Mozilla/5.0 \"quoted\" agent","second"],"Referer":["https://example.com/"]}},"bytes_read":0,"user_id":"","duration":0.000073417,"size":2,"status":404,"resp_headers":{"Server":["Caddy"]}}"#
            ),
            (
                s("203.0.113.5"),
                s("GET"),
                Some(s("app.example.com")),
                s("/ok?a=1"),
                404,
                Some(s("Mozilla/5.0 \"quoted\" agent")),
                None
            )
        );
        // A named logger, a user basic authentication accepted, and the client a trusted proxy forwarded for.
        assert_eq!(
            http(
                r#"{"level":"info","ts":1796494543.5,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"198.51.100.2","remote_port":"40442","client_ip":"2001:db8::7","proto":"HTTP/2.0","method":"POST","host":"[2001:db8::1]:443","uri":"/secret/x","headers":{"Authorization":["REDACTED"]}},"bytes_read":0,"user_id":"alice","duration":0.6,"size":0,"status":200}"#
            ),
            (
                s("2001:db8::7"),
                s("POST"),
                Some(s("[2001:db8::1]")),
                s("/secret/x"),
                200,
                None,
                Some(s("alice"))
            )
        );
        // Before Caddy 2.7, without client_ip; and a request no handler answered.
        let f = http(
            r#"{"level":"info","ts":1.5,"logger":"http.log.access","msg":"NOP","request":{"remote_ip":"192.0.2.4","method":"GET","host":"example.com","uri":"/x"},"user_id":"","status":0}"#,
        );
        assert_eq!((f.0.as_str(), f.4), ("192.0.2.4", 200));
    }

    #[test]
    fn what_isnt_an_access_log_line() {
        for line in [
            // A request's error: its access log line follows.
            r#"{"level":"error","ts":1.5,"logger":"http.log.error","msg":"dial tcp 127.0.0.1:9: connect: connection refused","request":{"remote_ip":"203.0.113.5","client_ip":"203.0.113.5","method":"GET","host":"example.com","uri":"/down/x"},"duration":0.0001,"status":502}"#,
            r#"{"level":"info","ts":1.5,"logger":"http.log","msg":"server running","name":"srv0","protocols":["h1","h2","h3"]}"#,
            r#"{"level":"info","ts":1.5,"logger":"http.log.accessx","request":{"client_ip":"203.0.113.5"},"status":200}"#,
            // A client can't make one of a header.
            r#"{"level":"info","ts":1.5,"logger":"http.log.error","msg":"x","request":{"client_ip":"203.0.113.5","headers":{"User-Agent":["\"http.log.access"]}},"status":502}"#,
            "2026/12/05 18:15:41.000 INFO http.log.access handled request",
        ] {
            assert!(Caddy::default().parse(line).is_none(), "{line}");
        }
    }

    #[test]
    fn ports_come_off_hosts() {
        assert_eq!(without_port("example.com"), "example.com");
        assert_eq!(without_port("example.com:8080"), "example.com");
        assert_eq!(without_port("[2001:db8::1]:443"), "[2001:db8::1]");
        assert_eq!(without_port("2001:db8::1"), "2001:db8::1");
        assert_eq!(without_port("example.com:"), "example.com:");
    }
}
