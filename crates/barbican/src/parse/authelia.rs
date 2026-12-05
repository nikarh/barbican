//! Authelia, in its text (logfmt) or JSON log format: failed and successful logins, and, at the debug level, every
//! authorization of a signed-in user, which keeps that user's address trusted.
//!
//! Text lines aren't split into all their fields: only `msg` and `remote_ip` are looked for.

use std::borrow::Cow;
use std::net::IpAddr;

use serde::Deserialize;

use crate::signal::Event;

const SUBJECT: &str = "Check authorization of subject username=";

#[derive(Debug, Default)]
pub struct Authelia {
    /// An unescaped JSON `msg`.
    buffer: String,
}

#[derive(Deserialize)]
struct Line<'a> {
    #[serde(borrow, default)]
    msg: Option<super::Text<'a>>,
    #[serde(borrow, default)]
    remote_ip: Option<super::Text<'a>>,
}

/// The value of `key=` in a logfmt line: up to the closing quote (escapes left in) or the next space. The fields
/// are read in turn, so a quoted value (the message, with the user name a client sent) can't pass for a field.
fn logfmt<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let mut rest = line;
    loop {
        rest = rest.trim_start();
        let end = rest.find(|c: char| c == '=' || c.is_ascii_whitespace())?;
        let (name, after) = rest.split_at(end);
        let Some(after) = after.strip_prefix('=') else {
            // A word without a value.
            rest = after;
            continue;
        };
        let (value, next) = if let Some(quoted) = after.strip_prefix('"') {
            let end = closing_quote(quoted);
            (
                quoted.get(..end)?,
                quoted.get(end + 1..).unwrap_or_default(),
            )
        } else {
            after.split_at(
                after
                    .find(|c: char| c.is_ascii_whitespace())
                    .unwrap_or(after.len()),
            )
        };
        if name == key {
            return Some(value);
        }
        rest = next;
    }
}

/// Where a quoted value ends: its first quote that isn't escaped, or the end of the line.
fn closing_quote(quoted: &str) -> usize {
    let mut escaped = false;
    for (i, b) in quoted.bytes().enumerate() {
        match b {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'"' => return i,
            _ => {}
        }
    }
    quoted.len()
}

/// The user of `<kind> ... authentication attempt [made ]by user '<user>'`.
fn attempt<'a>(msg: &'a str, kind: &str) -> Option<&'a str> {
    let (_, rest) = msg
        .strip_prefix(kind)?
        .split_once("authentication attempt ")?;
    let rest = rest.strip_prefix("made ").unwrap_or(rest);
    Some(rest.strip_prefix("by user '")?.split_once('\'')?.0)
}

impl Authelia {
    pub fn parse<'s>(&'s mut self, line: &'s str) -> Option<(IpAddr, Event<'s>)> {
        let (msg, remote_ip): (&'s str, Option<&'s str>) = if line.starts_with('{') {
            let parsed: Line<'s> = serde_json::from_str(line).ok()?;
            // Addresses have nothing to escape.
            let remote_ip = match parsed.remote_ip.map(|t| t.0) {
                Some(Cow::Borrowed(ip)) => Some(ip),
                _ => None,
            };
            let msg = match parsed.msg?.0 {
                Cow::Borrowed(m) => m,
                Cow::Owned(m) => {
                    self.buffer = m;
                    self.buffer.as_str()
                }
            };
            (msg, remote_ip)
        } else {
            (logfmt(line, "msg")?, logfmt(line, "remote_ip"))
        };

        if let Some(rest) = msg.strip_prefix(SUBJECT) {
            // `<user> groups=<groups> ip=<ip> and object ...`
            let (user, rest) = rest.split_once(' ')?;
            if user.is_empty() {
                return None;
            }
            let ip = rest.split(' ').find_map(|t| t.strip_prefix("ip="))?;
            return Some((super::ip(ip)?, Event::Session { user }));
        }
        let ip = super::ip(remote_ip?)?;
        let event = if let Some(user) = attempt(msg, "Unsuccessful ") {
            Event::AuthFailure {
                user: (!user.is_empty()).then_some(user),
            }
        } else {
            Event::AuthSuccess {
                user: attempt(msg, "Successful ")?,
            }
        };
        Some((ip, event))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(line: &str) -> Option<(String, String)> {
        let mut parser = Authelia::default();
        parser
            .parse(line)
            .map(|(ip, e)| (ip.to_string(), format!("{e:?}")))
    }

    #[test]
    fn text_format() {
        assert_eq!(
            p(
                r#"time="2026-10-12T21:00:59Z" level=error msg="Unsuccessful 1FA authentication attempt by user 'alice'" method=POST path=/api/firstfactor remote_ip=203.0.113.20 stack="a\nb""#
            ),
            Some((
                "203.0.113.20".into(),
                r#"AuthFailure { user: Some("alice") }"#.into()
            ))
        );
        assert_eq!(
            p(
                r#"time="2026-10-12T21:01:10Z" level=debug msg="Successful 1FA authentication attempt made by user 'alice'" method=POST path=/api/firstfactor remote_ip=192.0.2.8"#
            ),
            Some((
                "192.0.2.8".into(),
                r#"AuthSuccess { user: "alice" }"#.into()
            ))
        );
        assert_eq!(
            p(
                r#"time="2026-10-12T21:01:10Z" level=debug msg="Check authorization of subject username=alice groups=admins,users ip=192.0.2.8 and object https://app.example.com/ (method GET)." method=GET path=/api/authz/forward-auth remote_ip=192.0.2.3"#
            ),
            Some(("192.0.2.8".into(), r#"Session { user: "alice" }"#.into()))
        );
        assert_eq!(
            p(
                r#"level=debug msg="Check authorization of subject username= groups= ip=203.0.113.1 and object https://a.example.com/ (method GET).""#
            ),
            None
        );
        assert_eq!(
            p(
                r#"level=debug msg="Mark 1FA authentication attempt made by user 'alice'" remote_ip=192.0.2.8"#
            ),
            None
        );
    }

    #[test]
    fn json_format() {
        assert_eq!(
            p(
                r#"{"level":"error","msg":"Unsuccessful 2FA TOTP authentication attempt by user 'bob'","remote_ip":"2001:db8::9","time":"2026-01-01T00:00:00Z"}"#
            ),
            Some((
                "2001:db8::9".into(),
                r#"AuthFailure { user: Some("bob") }"#.into()
            ))
        );
        assert_eq!(
            p(
                r#"{"msg":"Unsuccessful 1FA authentication attempt by user 'böb'","remote_ip":"192.0.2.1"}"#
            ),
            Some((
                "192.0.2.1".into(),
                r#"AuthFailure { user: Some("böb") }"#.into()
            ))
        );
    }

    #[test]
    fn a_user_name_cant_name_another_address() {
        // Authelia writes the message, with the name as the client sent it, before the address.
        for user in [
            "x remote_ip=192.0.2.66",
            r#"x\" remote_ip=192.0.2.66 y=\""#,
            "x' remote_ip=192.0.2.66 '",
        ] {
            let escaped = user.replace('\\', r"\\").replace('"', r#"\""#);
            let line = format!(
                r#"time="2026-10-12T21:00:59Z" level=error msg="Unsuccessful 1FA authentication attempt by user '{escaped}'" method=POST path=/api/firstfactor remote_ip=203.0.113.20"#
            );
            assert_eq!(
                p(&line).map(|(ip, _)| ip).as_deref(),
                Some("203.0.113.20"),
                "{line}"
            );
        }
        // Nor pass a failure off as a success.
        let line = r#"level=error msg="Unsuccessful 1FA authentication attempt by user 'Successful 1FA authentication attempt by user 'admin''" remote_ip=203.0.113.20"#;
        assert!(p(line).is_some_and(|(_, e)| e.starts_with("AuthFailure")));
    }

    #[test]
    fn logfmt_values() {
        let line = r#"a=1 b="two words" c="esc \"q\"" xmsg=no msg=yes d="#;
        assert_eq!(logfmt(line, "a"), Some("1"));
        assert_eq!(logfmt(line, "b"), Some("two words"));
        assert_eq!(logfmt(line, "c"), Some(r#"esc \"q\""#));
        assert_eq!(logfmt(line, "msg"), Some("yes"));
        assert_eq!(logfmt(line, "d"), Some(""));
        assert_eq!(logfmt(line, "e"), None);
        assert_eq!(logfmt(r#"bare word="x y" k=v"#, "k"), Some("v"));
        assert_eq!(logfmt(r#"a="unterminated k=v"#, "k"), None);
    }
}
