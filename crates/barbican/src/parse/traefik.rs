//! Traefik's access log, in either of its formats: the common log format (Traefik's default, with its own extra
//! fields) or JSON (`accessLog.format: json`). Only JSON has the request's host, and the user agent only when
//! Traefik is told to keep the header.
//!
//! Both have the user name of basic (and digest) authentication: the one the client sent, logged before Traefik
//! checks the password, so a request that got 401 had it wrong. On a route without authentication the name is the
//! one in the request's URL (`GET http://name@host/`): anyone can write it.

use std::borrow::Cow;
use std::net::IpAddr;

use serde::Deserialize;

use crate::signal::{Event, Http};

/// The client of a request that came through proxies: Traefik writes the whole `X-Forwarded-For` it trusted
/// (`visitor, proxy`). The last address is the one the trusted proxy itself saw connect; the ones before it are what
/// that peer claimed, which anyone can write (blaming them would let a client get any address banned). Behind a CDN
/// that last hop is the CDN's edge, which an allow list (Cloudflare's ranges) keeps from being banned.
fn last_hop(client: &str) -> &str {
    client.rsplit(',').next().unwrap_or(client).trim()
}

#[derive(Debug, Default)]
pub struct Traefik {
    /// Unescaped JSON fields: path, host, agent, method, user.
    buffers: [String; 5],
}

/// A JSON line; the fields borrow from the line unless they had escapes.
#[derive(Deserialize)]
#[allow(non_snake_case)]
struct Line<'a> {
    #[serde(borrow, default)]
    ClientHost: Option<super::Text<'a>>,
    #[serde(borrow, default)]
    ClientAddr: Option<super::Text<'a>>,
    #[serde(borrow, default)]
    ClientUsername: Option<super::Text<'a>>,
    #[serde(borrow, default)]
    RequestMethod: Option<super::Text<'a>>,
    #[serde(borrow, default)]
    RequestPath: Option<super::Text<'a>>,
    #[serde(borrow, default)]
    RequestHost: Option<super::Text<'a>>,
    #[serde(default)]
    DownstreamStatus: Option<u16>,
    #[serde(default)]
    OriginStatus: Option<u16>,
    #[serde(borrow, default)]
    RouterName: Option<super::Text<'a>>,
    #[serde(borrow, default, rename = "request_User-Agent")]
    user_agent: Option<super::Text<'a>>,
}

/// The clients up to the first space that doesn't follow a comma, and what comes after that space.
fn clients(line: &str) -> Option<(&str, &str)> {
    let end = line
        .as_bytes()
        .windows(2)
        .position(|pair| matches!(pair, [before, b' '] if *before != b','))?;
    let (client, rest) = line.split_at_checked(end + 1)?;
    Some((client, rest.strip_prefix(' ')?))
}

/// The request's path, and what comes after the request's closing quote and its space. The path has no spaces; it
/// is followed by the protocol, or, in a garbage request without one, by the closing quote and the status.
fn request_target(rest: &str) -> Option<(&str, &str)> {
    let (target, after) = rest.split_once(' ')?;
    if let Some(path) = target.strip_suffix('"')
        && after
            .split_once(' ')
            .and_then(|(code, _)| status(code))
            .is_some()
        && !path.is_empty()
    {
        return Some((path, after));
    }
    let (_proto, after) = after.split_once("\" ")?;
    (!target.is_empty()).then_some((target, after))
}

/// A status: one to three digits.
fn status(s: &str) -> Option<u16> {
    (matches!(s.len(), 1..=3) && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

fn dash(s: &str) -> Option<&str> {
    (!s.is_empty() && s != "-").then_some(s)
}

/// The text of a field: the line's own when it had no escapes, otherwise a copy in `buffer`.
fn text<'s>(field: Option<super::Text<'s>>, buffer: &'s mut String) -> Option<&'s str> {
    match field?.0 {
        Cow::Borrowed(s) => Some(s),
        Cow::Owned(s) => {
            *buffer = s;
            Some(buffer.as_str())
        }
    }
}

impl Traefik {
    pub fn parse<'s>(&'s mut self, line: &'s str) -> Option<(IpAddr, Event<'s>)> {
        if line.starts_with('{') {
            self.parse_json(line)
        } else {
            Self::parse_clf(line)
        }
    }

    /// `<client> - <user> [<time>] "<method> <path> <proto>" <status> <size> "<referer>" "<agent>" <count>
    /// "<router>" "<backend>" <duration>ms`, read without a regex. Garbage request lines (no protocol) are taken too;
    /// aborted requests have status 0. The client is a list (`a, b`) when Traefik trusts a proxy's `X-Forwarded-For`
    /// (see [`last_hop`]).
    ///
    /// The client writes the path, the referer and the agent: the path has no spaces, but it and the two headers may
    /// have quotes. So what comes before the request is read from the start, what Traefik writes after the headers
    /// (count, router, backend, duration) from the end, and only the agent is left in between: whatever a client
    /// writes in these doesn't change its address, its status, or the router it hit.
    fn parse_clf(line: &str) -> Option<(IpAddr, Event<'_>)> {
        let (client, rest) = clients(line)?;
        let (_ident, rest) = rest.split_once(' ')?;
        let (user, rest) = rest.split_once(' ')?;
        let (_time, rest) = rest.strip_prefix('[')?.split_once("] \"")?;
        let (method, rest) = rest.split_once(' ')?;
        let (path, rest) = request_target(rest)?;
        let (code, rest) = rest.split_once(' ')?;
        let (_size, rest) = rest.split_once(' ')?;

        let (rest, duration) = rest.trim_end().rsplit_once(' ')?;
        let (rest, _backend) = rest.strip_suffix('"')?.rsplit_once(" \"")?;
        let (rest, router) = rest.strip_suffix('"')?.rsplit_once(" \"")?;
        let (headers, count) = rest.rsplit_once(' ')?;
        let (_referer, agent) = headers
            .strip_prefix('"')?
            .strip_suffix('"')?
            .split_once("\" \"")?;
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        if method.is_empty() || !digits(count) || !duration.strip_suffix("ms").is_some_and(digits) {
            return None;
        }
        Some((
            super::ip(last_hop(client))?,
            Event::Http(Http {
                method,
                path,
                status: status(code)?,
                host: None,
                routed: Some(dash(router).is_some()),
                router: dash(router),
                user_agent: dash(agent),
                user: dash(user),
            }),
        ))
    }

    fn parse_json<'s>(&'s mut self, line: &'s str) -> Option<(IpAddr, Event<'s>)> {
        let parsed: Line<'s> = serde_json::from_str(line).ok()?;
        let ip = super::ip(last_hop(
            parsed
                .ClientHost
                .as_deref()
                .or(parsed.ClientAddr.as_deref())?,
        ))?;
        let status = parsed.DownstreamStatus.or(parsed.OriginStatus)?;
        let routed = parsed.RouterName.as_ref().is_some_and(|r| !r.0.is_empty());
        let [path, host, agent, method, user] = &mut self.buffers;
        Some((
            ip,
            Event::Http(Http {
                method: text(parsed.RequestMethod, method).unwrap_or(""),
                path: text(parsed.RequestPath, path).unwrap_or(""),
                status,
                host: text(parsed.RequestHost, host).and_then(dash),
                routed: Some(routed),
                // The host says it.
                router: None,
                user_agent: text(parsed.user_agent, agent).and_then(dash),
                user: text(parsed.ClientUsername, user).and_then(dash),
            }),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ip, method, path, status, routed, agent, host
    type Fields = (
        String,
        String,
        String,
        u16,
        Option<bool>,
        Option<String>,
        Option<String>,
    );

    fn http(parser: &mut Traefik, line: &str) -> Fields {
        match parser.parse(line) {
            Some((ip, Event::Http(h))) => (
                ip.to_string(),
                h.method.to_owned(),
                h.path.to_owned(),
                h.status,
                h.routed,
                h.user_agent.map(str::to_owned),
                h.host.map(str::to_owned),
            ),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn common_log_format() {
        let mut p = Traefik::default();
        let f = http(
            &mut p,
            r#"203.0.113.5 - - [19/Oct/2026:12:17:57 +0000] "GET /www/.git/config HTTP/1.1" 404 19 "-" "-" 161616 "-" "-" 0ms"#,
        );
        assert_eq!(
            (f.0.as_str(), f.1.as_str(), f.2.as_str(), f.3, f.4, f.5),
            (
                "203.0.113.5",
                "GET",
                "/www/.git/config",
                404,
                Some(false),
                None
            )
        );

        let f = http(
            &mut p,
            r#"198.51.100.4 - - [02/Nov/2026:16:07:32 +0000] "GET /api/items?page=2 HTTP/1.1" 200 100 "-" "Mozilla/5.0 (X11)" 123719 "app@docker" "http://app:8080" 1ms"#,
        );
        assert_eq!(
            (f.2.as_str(), f.4, f.5.as_deref()),
            ("/api/items?page=2", Some(true), Some("Mozilla/5.0 (X11)"))
        );

        // A request line without a protocol, as scanners send, and an aborted request.
        let f = http(
            &mut p,
            r#"2001:db8::7 - - [09/Nov/2026:02:07:04 +0000] "CFKQ /" 405 0 "-" "-" 1 "-" "-" 0ms"#,
        );
        assert_eq!(f.1, "CFKQ");
        let f = http(
            &mut p,
            r#"192.0.2.1 - - [14/Oct/2026:10:34:25 +0000] "GET /api/events HTTP/1.1" 0 0 "-" "-" 3 "app@docker" "http://172.18.0.3:8080" 6584ms"#,
        );
        assert_eq!(f.3, 0);

        assert!(
            p.parse("2026-11-10T15:42:51Z DBG github.com/traefik/... Service selected by WRR")
                .is_none()
        );
    }

    #[test]
    fn a_forwarded_chain_blames_the_last_hop() {
        let mut p = Traefik::default();
        let line = r#"203.0.113.9, 198.51.100.254 - - [11/Nov/2026:16:58:36 +0000] "GET /.env HTTP/1.1" 404 19 "-" "curl/8" 778 "app@docker" "http://app:8080" 3ms"#;
        let f = http(&mut p, line);
        assert_eq!(f.0, "198.51.100.254");
        assert_eq!((f.1.as_str(), f.2.as_str(), f.3), ("GET", "/.env", 404));
        // A client writing its own X-Forwarded-For doesn't choose whom to blame.
        let forged = r#"192.0.2.1, 192.0.2.2, 203.0.113.50 - - [11/Nov/2026:16:58:36 +0000] "GET / HTTP/1.1" 200 1 "-" "-" 1 "-" "-" 0ms"#;
        assert_eq!(http(&mut p, forged).0, "203.0.113.50");
        let json = r#"{"ClientHost":"192.0.2.44, 198.51.100.7","RequestMethod":"GET","RequestPath":"/","DownstreamStatus":200}"#;
        assert_eq!(http(&mut p, json).0, "198.51.100.7");
    }

    #[test]
    fn what_a_client_writes_cant_change_its_address_status_or_router() {
        let mut p = Traefik::default();
        // A scanner's request that no router took, with quotes in the path and headers that read like the fields
        // after them: the real ones are at the end of the line.
        let fake = r#"" 200 1 "-" "-" 1 "admin@docker" "http://admin:80" 0ms"#;
        let lines = [
            format!(
                r#"203.0.113.5 - - [11/Nov/2026:16:58:36 +0000] "GET /a"{} HTTP/1.1" 404 19 "-" "-" 778 "-" "-" 3ms"#,
                fake.replace(' ', "%20")
            ),
            format!(
                r#"203.0.113.5 - - [11/Nov/2026:16:58:36 +0000] "GET /a HTTP/1.1" 404 19 "x{fake}" "-" 778 "-" "-" 3ms"#
            ),
            format!(
                r#"203.0.113.5 - - [11/Nov/2026:16:58:36 +0000] "GET /a HTTP/1.1" 404 19 "-" "x{fake}" 778 "-" "-" 3ms"#
            ),
            // A garbage request without a protocol, whose path ends in a quote.
            r#"203.0.113.5 - - [11/Nov/2026:16:58:36 +0000] "CFKQ /a"" 404 0 "-" "-" 1 "-" "-" 0ms"#.to_owned(),
        ];
        for line in &lines {
            let Some((ip, Event::Http(h))) = p.parse(line) else {
                panic!("{line}");
            };
            assert_eq!(
                (ip.to_string().as_str(), h.status, h.routed, h.router),
                ("203.0.113.5", 404, Some(false), None),
                "{line}"
            );
            assert!(h.path.starts_with("/a"), "{line}");
        }
        // Lines cut short, or with something else where Traefik writes numbers, aren't taken.
        for line in [
            r#"203.0.113.5 - - [11/Nov/2026:16:58:36 +0000] "GET / HTTP/1.1" 404 19 "-" "-" 778 "-" "-""#,
            r#"203.0.113.5 - - [11/Nov/2026:16:58:36 +0000] "GET / HTTP/1.1" 404 19 "-" "-" x "-" "-" 3ms"#,
            r#"203.0.113.5 - - [11/Nov/2026:16:58:36 +0000] "GET / HTTP/1.1" 4040 19 "-" "-" 1 "-" "-" 3ms"#,
            r#"203.0.113.5 - - [11/Nov/2026:16:58:36 +0000] "GET / HTTP/1.1" 404"#,
            r#"203.0.113.5 - - "GET / HTTP/1.1" 404 19 "-" "-" 1 "-" "-" 3ms"#,
        ] {
            assert!(p.parse(line).is_none(), "{line}");
        }
    }

    fn user<'s>(parser: &'s mut Traefik, line: &'s str) -> Option<&'s str> {
        match parser.parse(line) {
            Some((_, Event::Http(h))) => h.user,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn basic_auth_users() {
        let mut p = Traefik::default();
        let clf = |user: &str, status: u16| {
            format!(
                r#"192.0.2.7 - {user} [10/Nov/2026:12:00:00 +0000] "GET /downloads/ HTTP/1.1" {status} 1 "-" "-" 1 "downloads@docker" "http://downloads:8080" 1ms"#
            )
        };
        assert_eq!(user(&mut p, &clf("alice", 200)), Some("alice"));
        assert_eq!(user(&mut p, &clf("-", 401)), None);
        let f = http(&mut p, &clf("alice", 206));
        assert_eq!(
            (f.0.as_str(), f.2.as_str(), f.3),
            ("192.0.2.7", "/downloads/", 206)
        );
        // The user of a forwarded chain.
        assert_eq!(
            user(
                &mut p,
                r#"203.0.113.9, 198.51.100.254 - bob [11/Nov/2026:16:58:36 +0000] "GET / HTTP/1.1" 200 19 "-" "-" 778 "app@docker" "http://app:8080" 3ms"#
            ),
            Some("bob")
        );
        let json = |user: &str| {
            format!(
                r#"{{"ClientHost":"192.0.2.44","ClientUsername":"{user}","RequestMethod":"GET","RequestPath":"/","DownstreamStatus":200,"RouterName":"downloads@docker"}}"#
            )
        };
        assert_eq!(user(&mut p, &json("alice")), Some("alice"));
        assert_eq!(user(&mut p, &json("-")), None);
        assert_eq!(user(&mut p, &json(r"alice")), Some("alice"));
    }

    #[test]
    fn json_format() {
        let mut p = Traefik::default();
        let f = http(
            &mut p,
            r#"{"ClientHost":"192.0.2.44","RequestMethod":"POST","RequestPath":"/a?b=1&c=2","RequestHost":"example.com","DownstreamStatus":404,"RouterName":"blog@docker","request_User-Agent":"curl/8","Duration":1}"#,
        );
        assert_eq!(
            (f.0.as_str(), f.1.as_str(), f.2.as_str()),
            ("192.0.2.44", "POST", "/a?b=1&c=2")
        );
        assert_eq!(
            (f.4, f.5.as_deref(), f.6.as_deref()),
            (Some(true), Some("curl/8"), Some("example.com"))
        );

        let f = http(
            &mut p,
            r#"{"ClientAddr":"192.0.2.44:5555","RequestMethod":"GET","RequestPath":"/","DownstreamStatus":404}"#,
        );
        assert_eq!(f.4, Some(false));
        assert!(p.parse(r#"{"level":"debug","msg":"x"}"#).is_none());
    }
}
