//! HAProxy's HTTP log (`option httplog`, or `option httpslog`, which adds TLS fields after the request):
//!
//! `<client>:<port> [<time>] <frontend> <backend>/<server> <timers> <status> <bytes> <cookies> <state> <conns>
//! <queues> {<captured request headers>} {<captured response headers>} "<request>" ...`
//!
//! with or without a syslog prefix (`Dec  5 18:15:49 host haproxy[8]: `). HAProxy encodes what a client writes:
//! `"` and `#` in the request line, and `"#{|}` in captured headers (`#22` is a quote), so the request is the first
//! quoted field, after fields that HAProxy writes itself. Captured headers are passed over, since only the
//! configuration says which is which; the request's host and user agent are therefore unknown.

use std::net::IpAddr;

use crate::signal::{Event, Http};

#[derive(Debug, Default)]
pub struct Haproxy;

/// A token of numbers (or `-1`, `+12`) separated by `slashes` slashes: HAProxy's timers, connections and queues.
fn counters(s: &str, slashes: usize) -> bool {
    !s.is_empty()
        && s.bytes().filter(|b| *b == b'/').count() == slashes
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'/' | b'-' | b'+'))
}

/// The line without a syslog prefix. Every line of HAProxy's has ` [` (its time) before the request, the only
/// field a client writes, so a prefix ends at the first `]: ` before any ` [`.
fn message(line: &str) -> &str {
    // Most lines have none: they start with the client's address and port, then the time. A prefix starts with a
    // time, which is never followed by a `[`.
    if let Some((client, rest)) = line.split_once(' ')
        && client.contains(':')
        && rest.starts_with('[')
    {
        return line;
    }
    match memchr::memmem::find(line.as_bytes(), b"]: ") {
        Some(end) if !line[..end].contains(" [") => &line[end + 3..],
        _ => line,
    }
}

impl Haproxy {
    pub fn parse(line: &str) -> Option<(IpAddr, Event<'_>)> {
        let line = message(line);
        let (client, rest) = line.split_once(' ')?;
        let rest = rest.strip_prefix('[')?;
        // An IPv6 address isn't in brackets: the port is after its last colon.
        let (ip, port) = client.rsplit_once(':')?;
        let (_time, rest) = rest.split_once("] ")?;
        let mut fields = rest.splitn(11, ' ');
        let mut next = || fields.next();
        let frontend = next()?;
        let (backend, server) = next()?.split_once('/')?;
        let timers = next()?;
        let code = next()?;
        let _bytes = next()?;
        let _request_cookie = next()?;
        let _response_cookie = next()?;
        let state = next()?;
        let connections = next()?;
        let queues = next()?;
        let rest = next()?;
        if port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || !counters(timers, 4)
            || state.len() != 4
            || !counters(connections, 4)
            || !counters(queues, 1)
        {
            return None;
        }
        // Captured headers hold no quote: the first one opens the request.
        let (captures, rest) = rest.split_once('"')?;
        if !(captures.is_empty() || captures.starts_with('{')) {
            return None;
        }
        let (request_line, _) = rest.split_once('"')?;
        // -1: the connection ended before a response.
        let status = if code == "-1" {
            0
        } else if code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()) {
            code.parse().ok()?
        } else {
            return None;
        };
        // A request HAProxy couldn't read, whatever made it so: garbage, headers over its buffer (431), a client that
        // left or was too slow (`CR--`). Which it was isn't logged, so it isn't taken.
        if request_line == "<BADREQ>" || request_line.is_empty() {
            return None;
        }
        let (method, path) = super::nginx::request(request_line);
        // A request the frontend answered itself (`http-request deny`, a redirect) has the frontend in the backend's
        // place (`web/<NOSRV>`).
        let chose = !(server == "<NOSRV>" && backend == frontend.trim_end_matches('~'));
        Some((
            ip.parse().ok()?,
            Event::Http(Http {
                method,
                path,
                status,
                host: None,
                routed: None,
                router: chose.then_some(backend),
                user_agent: None,
                user: None,
            }),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ip, method, path, status, router
    fn http(line: &str) -> (String, &str, &str, u16, Option<&str>) {
        match Haproxy::parse(line) {
            Some((ip, Event::Http(h))) => (ip.to_string(), h.method, h.path, h.status, h.router),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn httplog() {
        assert_eq!(
            http(
                r#"203.0.113.5:37298 [05/Dec/2026:18:15:49.241] web app/s1 0/0/0/0/0 200 126 - - ---- 1/1/0/0/0 0/0 {app.example.com|Mozilla/5.0 #22quoted#22 agent} "GET /ok?a=1 HTTP/1.1""#
            ),
            (s("203.0.113.5"), "GET", "/ok?a=1", 200, Some("app"))
        );
        // No captures; a server that refused the connection.
        assert_eq!(
            http(
                r#"2001:db8::7:37316 [05/Dec/2026:18:15:49.258] web~ down/s2 0/0/-1/-1/3000 503 0 - - SC-- 1/1/0/0/3 0/0 "GET /down/x HTTP/1.1""#
            ),
            (s("2001:db8::7"), "GET", "/down/x", 503, Some("down"))
        );
        // A request the client gave up on.
        assert_eq!(
            http(
                r#"203.0.113.5:37334 [05/Dec/2026:18:15:52.267] web~ web/<NOSRV> 0/-1/-1/-1/0 403 192 - - PR-- 1/1/0/0/0 0/0 "GET /.env HTTP/1.1""#
            ),
            (s("203.0.113.5"), "GET", "/.env", 403, None)
        );
        let f = http(
            r#"203.0.113.5:37356 [05/Dec/2026:18:15:54.274] web app/s1 10/0/0/-1/+999 -1 0 - - CD-- 1/1/0/0/0 0/0 {|} {} "GET /stream HTTP/1.1""#,
        );
        assert_eq!((f.3, f.4), (0, Some("app")));
    }

    #[test]
    fn httpslog_and_syslog_prefixes() {
        for line in [
            r#"203.0.113.5:37200 [05/Dec/2026:18:15:55.279] webs~ app/s1 0/0/0/0/0 200 126 - - ---- 1/1/0/0/0 0/0 "GET /ok HTTP/1.1" 0/-/-/-/0 -/-/-"#,
            r#"Dec  5 18:15:55 lb1 haproxy[8]: 203.0.113.5:37200 [05/Dec/2026:18:15:55.279] web app/s1 0/0/0/0/0 200 126 - - ---- 1/1/0/0/0 0/0 "GET /ok HTTP/1.1""#,
            r#"2026-12-05T18:15:55+00:00 lb1 haproxy[8]: 203.0.113.5:37200 [05/Dec/2026:18:15:55.279] web app/s1 0/0/0/0/0 200 126 - - ---- 1/1/0/0/0 0/0 "GET /ok HTTP/1.1""#,
        ] {
            assert_eq!(
                http(line),
                (s("203.0.113.5"), "GET", "/ok", 200, Some("app")),
                "{line}"
            );
        }
    }

    #[test]
    fn what_a_client_writes_stays_in_its_field() {
        // Quotes and braces in headers and the request, as HAProxy writes them.
        let f = http(
            r#"203.0.113.5:37304 [05/Dec/2026:18:15:49.247] web app/s1 0/0/0/0/0 200 126 - - ---- 1/1/0/0/0 0/0 {a#22b|x#22 404 0 #7B#22y} "GET /a%22b/#22c/d|e]:#20x HTTP/1.1""#,
        );
        assert_eq!((f.2, f.3), ("/a%22b/#22c/d|e]:#20x", 200));
        // A request whose path reads like a syslog prefix and the rest of a line.
        let f = http(
            r#"203.0.113.5:1 [05/Dec/2026:18:15:49.247] web app/s1 0/0/0/0/0 404 0 - - ---- 1/1/0/0/0 0/0 "GET /x]: 192.0.2.1:2 [05/Dec/2026:18:15:49.247] web app/s1 0/0/0/0/0 200 HTTP/1.1""#,
        );
        assert_eq!((f.0.as_str(), f.3), ("203.0.113.5", 404));
    }

    #[test]
    fn what_isnt_an_http_log_line() {
        for line in [
            // Requests HAProxy couldn't read: garbage, headers too long, a client that sent half a request.
            r#"203.0.113.5:37334 [05/Dec/2026:18:15:52.267] web web/<NOSRV> -1/-1/-1/-1/0 400 0 - - PR-- 1/1/0/0/0 0/0 "<BADREQ>""#,
            r#"203.0.113.5:59908 [05/Dec/2026:18:20:38.297] web web/<NOSRV> -1/-1/-1/-1/0 431 0 - - PR-- 1/1/0/0/0 0/0 "<BADREQ>""#,
            r#"203.0.113.5:59920 [05/Dec/2026:18:20:38.299] web web/<NOSRV> -1/-1/-1/-1/1999 400 0 - - CR-- 1/1/0/0/0 0/0 "<BADREQ>""#,
            "[NOTICE]   (1) : Loading success.",
            "[WARNING]  (8) : Server app/s1 is DOWN, reason: Layer4 connection problem, info: \"Connection refused\", check duration: 0ms. 0 active and 0 backup servers left.",
            // option tcplog
            "203.0.113.5:37298 [05/Dec/2026:18:15:49.241] db db/s1 1/0/5007 212 -- 1/1/0/0/0 0/0",
            r#"203.0.113.5:37298 [05/Dec/2026:18:15:49.241] web app/s1 0/0/0/0/0 200 126 - - ---- 1/1/0/0/0 0/0 x "GET / HTTP/1.1""#,
            r#"example.com:37298 [05/Dec/2026:18:15:49.241] web app/s1 0/0/0/0/0 200 126 - - ---- 1/1/0/0/0 0/0 "GET / HTTP/1.1""#,
            r#"203.0.113.5:37298 [05/Dec/2026:18:15:49.241] web app/s1 0/0/0/0/0 200 126 - - ---- 1/1/0/0/0 0/0 "GET / HTTP/1.1"#,
        ] {
            assert!(Haproxy::parse(line).is_none(), "{line}");
        }
    }

    fn s(s: &str) -> String {
        s.to_owned()
    }
}
