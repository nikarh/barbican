//! Authelia, in its text (logfmt) or JSON log format: failed and successful logins, and, at the debug level, every
//! authorization of a signed-in user, which keeps that user's address trusted.
//!
//! Text lines aren't split into all their fields: only `msg` and `remote_ip` are looked for.

use std::borrow::Cow;
use std::net::IpAddr;
use std::sync::LazyLock;

use memchr::memmem;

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

/// The fields of a logfmt line, in turn: `name=value`, the value up to the next space or, quoted, up to its closing
/// quote (escapes left in). Words without `=` are passed over. Read in turn, a quoted value (the message, with the
/// user name a client sent) can't pass for a field.
struct Fields<'a> {
    rest: &'a str,
}

impl<'a> Iterator for Fields<'a> {
    type Item = (&'a str, &'a str);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let rest = self.rest.trim_start_matches(' ');
            let end = rest.bytes().position(|b| b == b'=' || b == b' ')?;
            let (name, after) = rest.split_at(end);
            let Some(after) = after.strip_prefix('=') else {
                // A word without a value.
                self.rest = after;
                continue;
            };
            let (value, next) = if let Some(quoted) = after.strip_prefix('"') {
                let end = closing_quote(quoted);
                (
                    quoted.get(..end)?,
                    quoted.get(end + 1..).unwrap_or_default(),
                )
            } else {
                after.split_at(after.bytes().position(|b| b == b' ').unwrap_or(after.len()))
            };
            self.rest = next;
            return Some((name, value));
        }
    }
}

/// Where a quoted value ends: its first quote that isn't escaped, or the end of the line. Escapes come in runs (the
/// quotes of a user name): the bytes just after one are looked at in turn, the rest searched.
fn closing_quote(quoted: &str) -> usize {
    const NEAR: usize = 16;
    let bytes = quoted.as_bytes();
    let mut at = 0;
    loop {
        let rest = bytes.get(at..).unwrap_or_default();
        let found = rest
            .iter()
            .take(NEAR)
            .position(|b| matches!(b, b'"' | b'\\'))
            .or_else(|| {
                let far = rest.get(NEAR..)?;
                memchr::memchr2(b'"', b'\\', far).map(|i| NEAR + i)
            });
        let Some(found) = found else {
            return bytes.len();
        };
        at += found;
        if bytes.get(at) == Some(&b'"') {
            return at;
        }
        // An escape: the next byte is part of the value.
        at += 2;
    }
}

/// The `msg` and `remote_ip` of a logfmt line, as far as they are needed: reading stops at a message that makes no
/// event, and at one that has its own address.
fn text_fields(line: &str) -> Option<(&str, Option<&str>)> {
    let (mut msg, mut remote_ip) = (None, None);
    for (name, value) in (Fields { rest: line }) {
        match name {
            "msg" if msg.is_none() => {
                if value.starts_with(SUBJECT) {
                    return Some((value, None));
                }
                if !(value.starts_with("Unsuccessful ") || value.starts_with("Successful ")) {
                    return None;
                }
                msg = Some(value);
            }
            "remote_ip" if remote_ip.is_none() => remote_ip = Some(value),
            _ => {}
        }
        if msg.is_some() && remote_ip.is_some() {
            break;
        }
    }
    Some((msg?, remote_ip))
}

/// Every message an event is made of has one of these: lines without either are passed over before they are read,
/// with a search much faster than reading them.
static ATTEMPT: LazyLock<memmem::Finder<'static>> =
    LazyLock::new(|| memmem::Finder::new("authentication attempt "));
static CHECK: LazyLock<memmem::Finder<'static>> = LazyLock::new(|| memmem::Finder::new(SUBJECT));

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
        if ATTEMPT.find(line.as_bytes()).is_none() && CHECK.find(line.as_bytes()).is_none() {
            return None;
        }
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
            text_fields(line)?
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

    fn logfmt<'a>(line: &'a str, key: &str) -> Option<&'a str> {
        Fields { rest: line }
            .find(|(name, _)| *name == key)
            .map(|(_, value)| value)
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
