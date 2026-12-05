//! nginx's access log in the `combined` format, or in one that adds fields after it, as the `main` format of nginx's
//! own configuration does (`"$http_x_forwarded_for"`):
//!
//! `<client> - <user> [<time>] "<request>" <status> <size> "<referer>" "<agent>" ...`
//!
//! nginx escapes what it writes of a request (`"` as `\x22`, `\` as `\x5C`, control characters), so a quoted field
//! never holds a quote and every field is read from the start of the line, up to the quote that ends it. Text keeps
//! nginx's escapes.
//!
//! The user name is the one the client sent for basic authentication, logged whether or not it was right: a request
//! that got 401 had it wrong, and on a location without `auth_basic` anyone can write it. It is the only field that
//! may hold spaces before the request.

use std::net::IpAddr;

use crate::signal::{Event, Http};

#[derive(Debug, Default)]
pub struct Nginx;

/// `dd/Mon/yyyy:hh:mm:ss +zzzz`.
fn local_time(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 26
        && [(2, b'/'), (6, b'/'), (11, b':'), (20, b' ')]
            .iter()
            .all(|(at, byte)| b.get(*at) == Some(byte))
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// A request line's method and target. A request line that isn't one (`GARBAGE`, a TLS handshake sent to a plain
/// port) is its method, with no target.
pub(crate) fn request(line: &str) -> (&str, &str) {
    let Some((method, target)) = line.split_once(' ') else {
        return (line, "");
    };
    match target.rsplit_once(' ') {
        Some((path, proto)) if proto.starts_with("HTTP/") => (method, path),
        _ => (method, target),
    }
}

impl Nginx {
    pub fn parse<'s>(line: &'s str) -> Option<(IpAddr, Event<'s>)> {
        let (client, rest) = line.split_once(' ')?;
        let rest = rest.strip_prefix("- ")?;
        let client: IpAddr = client.parse().ok()?;
        // The time is followed by the request's opening quote, and the user name holds no quote: the first `] "`
        // ends the time, and the time has no ` [`.
        let (head, rest) = super::split(rest, "] \"")?;
        let (user, time) = head.rsplit_once(" [")?;
        let (request_line, rest) = super::split(rest, "\" ")?;
        let (code, rest) = rest.split_once(' ')?;
        let (size, rest) = rest.split_once(' ')?;
        let rest = rest.strip_prefix('"')?;
        let (_referer, rest) = super::split(rest, "\" \"")?;
        let (agent, after) = rest.split_once('"')?;
        if !local_time(time)
            || code.len() != 3
            || !digits(code)
            || !digits(size)
            || !(after.is_empty() || after.starts_with(' '))
        {
            return None;
        }
        // A client that sent an empty line, or nothing before the timeout.
        if request_line.is_empty() {
            return None;
        }
        let (method, path) = request(request_line);
        let dash = |s: &'s str| (!s.is_empty() && s != "-").then_some(s);
        Some((
            client,
            Event::Http(Http {
                method,
                path,
                status: code.parse().ok()?,
                host: None,
                routed: None,
                router: None,
                user_agent: dash(agent),
                user: dash(user),
            }),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ip, method, path, status, agent, user
    fn http(line: &str) -> (String, &str, &str, u16, Option<&str>, Option<&str>) {
        match Nginx::parse(line) {
            Some((ip, Event::Http(h))) => (
                ip.to_string(),
                h.method,
                h.path,
                h.status,
                h.user_agent,
                h.user,
            ),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn combined_and_main() {
        assert_eq!(
            http(
                r#"203.0.113.5 - - [05/Dec/2026:18:15:41 +0000] "GET /ok?a=1 HTTP/1.1" 200 3 "https://example.com/" "Mozilla/5.0 (X11; Linux x86_64)""#
            ),
            (
                "203.0.113.5".to_owned(),
                "GET",
                "/ok?a=1",
                200,
                Some("Mozilla/5.0 (X11; Linux x86_64)"),
                None
            )
        );
        // `main` adds the X-Forwarded-For the client sent, which isn't read.
        assert_eq!(
            http(
                r#"2001:db8::7 - alice [05/Dec/2026:18:15:41 +0000] "POST /login HTTP/2.0" 401 158 "-" "curl/8.23.0" "198.51.100.9""#
            ),
            (
                "2001:db8::7".to_owned(),
                "POST",
                "/login",
                401,
                Some("curl/8.23.0"),
                Some("alice")
            )
        );
    }

    #[test]
    fn requests_that_arent_http() {
        let f =
            http(r#"203.0.113.5 - - [05/Dec/2026:18:15:41 +0000] "GARBAGE" 400 158 "-" "-" "-""#);
        assert_eq!((f.1, f.2, f.3, f.4), ("GARBAGE", "", 400, None));
        let f = http(
            r#"203.0.113.5 - - [05/Dec/2026:18:15:41 +0000] "\x16\x03\x01\x00" 400 158 "-" "-""#,
        );
        assert_eq!((f.1, f.2), (r"\x16\x03\x01\x00", ""));
    }

    #[test]
    fn what_a_client_writes_stays_in_its_field() {
        // Quotes in the path, the referer, the agent and the user name, as nginx writes them.
        let f = http(
            r#"203.0.113.5 - al\x22ice [05/Dec/2026:18:15:41 +0000] "GET /a%22b/\x22c/d|e HTTP/1.1" 200 3 "https://example.com/\x22x" "x\x22 404 1 \x22y" "-""#,
        );
        assert_eq!(
            (f.2, f.3, f.4, f.5),
            (
                r"/a%22b/\x22c/d|e",
                200,
                Some(r"x\x22 404 1 \x22y"),
                Some(r"al\x22ice")
            )
        );
        // A user name with spaces, and one that reads like the rest of a line.
        let f = http(
            r#"203.0.113.5 - a b [01/Jan/2026:00:00:00 +0000] x [05/Dec/2026:18:15:41 +0000] "GET / HTTP/1.1" 401 0 "-" "-""#,
        );
        assert_eq!(
            (f.0.as_str(), f.3, f.5),
            (
                "203.0.113.5",
                401,
                Some("a b [01/Jan/2026:00:00:00 +0000] x")
            )
        );
    }

    #[test]
    fn what_isnt_an_access_log_line() {
        for line in [
            "2026/12/05 18:15:41 [error] 29#29: *1 open() \"/usr/share/nginx/html/x\" failed (2: No such file or directory), client: 203.0.113.5, server: localhost, request: \"GET /x HTTP/1.1\", host: \"localhost\"",
            "/docker-entrypoint.sh: Configuration complete; ready for start up",
            r#"example.com - - [05/Dec/2026:18:15:41 +0000] "GET / HTTP/1.1" 200 3 "-" "-""#,
            r#"203.0.113.5 - - [05/Dec/2026:18:15:41 +0000] "GET / HTTP/1.1" 200 3 "-""#,
            r#"203.0.113.5 - - [05/Dec/2026:18:15:41 +0000] "GET / HTTP/1.1" OK 3 "-" "-""#,
            r#"203.0.113.5 - - [05/Dec/2026:18:15:41 +0000] "GET / HTTP/1.1" 200 3 "-" "a"b""#,
            // Nothing to say what the client wanted.
            r#"203.0.113.5 - - [05/Dec/2026:18:15:41 +0000] "" 400 0 "-" "-""#,
        ] {
            assert!(Nginx::parse(line).is_none(), "{line}");
        }
    }
}
