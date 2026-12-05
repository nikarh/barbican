//! Parsers: from a log line to an address and what it did. A line a parser doesn't know is skipped.
//!
//! Every line of every source goes through a parser, so they don't allocate: events borrow from the line, or,
//! when a field had to be unescaped, from a buffer the parser keeps, and regex captures go into reused buffers.
//! A parser is therefore used by one task at a time (`&mut self`).

use std::net::IpAddr;

use crate::config::{ParserKind, Source};
use crate::signal::Event;

mod authelia;
mod authentik;
mod caddy;
mod haproxy;
mod keycloak;
mod nginx;
mod pattern;
mod sshd;
mod supertokens;
mod traefik;

pub use pattern::Pattern;

#[derive(Debug)]
pub enum Parser {
    Traefik(traefik::Traefik),
    Nginx(nginx::Nginx),
    Caddy(caddy::Caddy),
    Haproxy(haproxy::Haproxy),
    Sshd(sshd::Sshd),
    Authelia(authelia::Authelia),
    Keycloak(keycloak::Keycloak),
    Authentik(authentik::Authentik),
    Supertokens(supertokens::Supertokens),
    Regex(Pattern),
}

#[derive(Debug, thiserror::Error)]
#[error("source {source_name:?}: {message}")]
pub struct Error {
    pub source_name: String,
    pub message: String,
}

impl Parser {
    #[must_use]
    pub fn builtin(kind: ParserKind) -> Option<Self> {
        match kind {
            ParserKind::Traefik => Some(Self::Traefik(traefik::Traefik::default())),
            ParserKind::Nginx => Some(Self::Nginx(nginx::Nginx)),
            ParserKind::Caddy => Some(Self::Caddy(caddy::Caddy::default())),
            ParserKind::Haproxy => Some(Self::Haproxy(haproxy::Haproxy)),
            ParserKind::Sshd => Some(Self::Sshd(sshd::Sshd)),
            ParserKind::Authelia => Some(Self::Authelia(authelia::Authelia::default())),
            ParserKind::Keycloak => Some(Self::Keycloak(keycloak::Keycloak::default())),
            ParserKind::Authentik => Some(Self::Authentik(authentik::Authentik::default())),
            ParserKind::Supertokens => Some(Self::Supertokens(supertokens::Supertokens::default())),
            ParserKind::Regex => None,
        }
    }

    pub fn for_source(source: &Source) -> Result<Self, Error> {
        if let Some(parser) = Self::builtin(source.parser) {
            return Ok(parser);
        }
        let error = |message: String| Error {
            source_name: source.name.clone(),
            message,
        };
        let (Some(pattern), Some(kind)) = (&source.pattern, source.kind) else {
            return Err(error(
                "a regex source needs `pattern` and `kind`".to_owned(),
            ));
        };
        Ok(Self::Regex(Pattern::new(pattern, kind).map_err(error)?))
    }

    pub fn parse<'s>(&'s mut self, line: &'s str) -> Option<(IpAddr, Event<'s>)> {
        let line = line.trim_end_matches(['\r', '\n']);
        let (ip, event) = match self {
            Self::Traefik(p) => p.parse(line),
            Self::Nginx(_) => nginx::Nginx::parse(line),
            Self::Caddy(p) => p.parse(line),
            Self::Haproxy(_) => haproxy::Haproxy::parse(line),
            Self::Sshd(p) => p.parse(line),
            Self::Authelia(p) => p.parse(line),
            Self::Keycloak(p) => p.parse(line),
            Self::Authentik(p) => p.parse(line),
            Self::Supertokens(p) => p.parse(line),
            Self::Regex(p) => p.parse(line),
        }?;
        Some((barbican_common::net::canonical(ip), event))
    }
}

/// An address as logs write it: bare, in brackets, or with a port.
pub(crate) fn ip(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    if let Ok(ip) = s.parse() {
        return Some(ip);
    }
    if let Some(rest) = s.strip_prefix('[') {
        return rest.split(']').next()?.parse().ok();
    }
    // 192.0.2.1:443 (one colon, so not IPv6).
    if s.bytes().filter(|b| *b == b':').count() == 1 {
        return s.split(':').next()?.parse().ok();
    }
    None
}

/// `str::split_once` with a pattern of several bytes, but faster on a long line: `memchr`'s search instead of the
/// standard library's.
pub(crate) fn split<'a>(s: &'a str, pattern: &str) -> Option<(&'a str, &'a str)> {
    let at = memchr::memmem::find(s.as_bytes(), pattern.as_bytes())?;
    Some((s.get(..at)?, s.get(at + pattern.len()..)?))
}

/// The text of a JSON field: the line's own when it had no escapes, otherwise a copy in `buffer`.
pub(crate) fn text<'s>(field: Option<Text<'s>>, buffer: &'s mut String) -> Option<&'s str> {
    match field?.0 {
        std::borrow::Cow::Borrowed(s) => Some(s),
        std::borrow::Cow::Owned(s) => {
            *buffer = s;
            Some(buffer.as_str())
        }
    }
}

/// A JSON string that borrows from the line when it has no escapes. (`Cow<str>` inside an `Option` is always
/// copied by serde.)
#[derive(Debug)]
pub(crate) struct Text<'a>(pub std::borrow::Cow<'a, str>);

impl std::ops::Deref for Text<'_> {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl<'de: 'a, 'a> serde::Deserialize<'de> for Text<'a> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Text<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a string")
            }
            fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(Text(std::borrow::Cow::Borrowed(v)))
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(Text(std::borrow::Cow::Owned(v.to_owned())))
            }
        }
        deserializer.deserialize_str(Visitor)
    }
}

/// The text of capture group `group` after `regex.captures_read(locations, text)`.
pub(crate) fn group<'t>(
    locations: &regex::CaptureLocations,
    group: Option<usize>,
    text: &'t str,
) -> Option<&'t str> {
    let (start, end) = locations.get(group?)?;
    text.get(start..end)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The worst lines the parsers can be given: as long as a line can be, made of what their patterns look for,
    /// repeated (the material of slow regexes, and of deep JSON).
    fn hostile() -> Vec<String> {
        let fill = |prefix: &str, unit: &str| {
            let mut s = prefix.to_owned();
            while s.len() + unit.len() <= crate::lines::MAX {
                s.push_str(unit);
            }
            s
        };
        vec![
            fill("", "a"),
            fill("", " "),
            fill("", "\""),
            fill("", "["),
            fill("", "{\"a\":"),
            fill("Failed password for ", "x from 192.0.2.1 port 1 "),
            fill("Invalid user ", "a from 192.0.2.1 port 1 "),
            fill(
                "Connection closed by authenticating user ",
                "a 192.0.2.1 port 1 ",
            ),
            fill("PAM: Authentication failure for ", "a from 192.0.2.1 "),
            fill("192.0.2.1 - - [", "]\" \"GET / "),
            fill("192.0.2.1", ", 192.0.2.1"),
            fill(
                "{\"ClientHost\":\"192.0.2.1\",",
                "\"RequestPath\":\"\\\"\",",
            ),
            fill(
                "level=error msg=\"Unsuccessful 1FA authentication attempt by user '",
                "' remote_ip=192.0.2.1 ",
            ),
            fill(
                "type=\"LOGIN_ERROR\", ",
                "ipAddress=\"192.0.2.1\", username=\"\\\", ",
            ),
            fill(
                "{\"event\": \"invalid_login\", ",
                "\"client_ip\": \"192.0.2.1\", ",
            ),
            fill("192.0.2.1 - ", "a [05/Dec/2026:18:15:41 +0000] x "),
            fill(
                "192.0.2.1 - - [05/Dec/2026:18:15:41 +0000] \"GET /",
                "\\x22 ",
            ),
            fill(
                "192.0.2.1:1 [05/Dec/2026:18:15:49.247] web app/s1 0/0/0/0/0 200 1 - - ---- 1/1/0/0/0 0/0 ",
                "{a|b} ",
            ),
            fill("", "]: "),
            fill(
                "{\"logger\":\"http.log.access\",\"request\":{\"headers\":{\"User-Agent\":[",
                "\"\\\"\",",
            ),
        ]
    }

    #[test]
    fn the_longest_hostile_lines_are_parsed_in_time_in_proportion_to_their_length() {
        let lines = hostile();
        let mut worst = (std::time::Duration::ZERO, "", 0);
        for (name, kind) in ParserKind::BUILTIN {
            let mut parser = Parser::builtin(kind).unwrap();
            for (i, line) in lines.iter().enumerate() {
                let started = std::time::Instant::now();
                let _ = parser.parse(line);
                let took = started.elapsed();
                if took > worst.0 {
                    worst = (took, name, i);
                }
            }
        }
        // Parsing takes time in proportion to the line's length (the built-in parsers read text by hand, the regex
        // crate never backtracks, serde_json stops at 128 levels of nesting): the worst of these takes about a tenth
        // of a millisecond in a release build. The bound leaves a wide margin for debug builds
        // and slow machines; a parser that went quadratic would take seconds.
        assert!(
            worst.0 < std::time::Duration::from_millis(50),
            "{} took {:?} on hostile line {}",
            worst.1,
            worst.0,
            worst.2
        );
    }

    #[test]
    fn text_borrows_without_escapes() {
        #[derive(serde::Deserialize)]
        struct T<'a> {
            #[serde(borrow)]
            a: Option<Text<'a>>,
            #[serde(borrow)]
            b: Option<Text<'a>>,
        }
        let t: T<'_> = serde_json::from_str(r#"{"a":"plain","b":"e\u0026"}"#).unwrap();
        assert!(matches!(
            t.a,
            Some(Text(std::borrow::Cow::Borrowed("plain")))
        ));
        assert!(matches!(t.b, Some(Text(std::borrow::Cow::Owned(ref s))) if s == "e&"));
    }

    #[test]
    fn addresses() {
        assert_eq!(ip("192.0.2.1"), "192.0.2.1".parse().ok());
        assert_eq!(ip("192.0.2.1:8443"), "192.0.2.1".parse().ok());
        assert_eq!(ip("[2001:db8::1]:22"), "2001:db8::1".parse().ok());
        assert_eq!(ip("2001:db8::1"), "2001:db8::1".parse().ok());
        assert_eq!(ip("example.com"), None);
    }

    #[test]
    fn every_builtin_parser_is_built_in() {
        for (name, kind) in ParserKind::BUILTIN {
            assert!(Parser::builtin(kind).is_some(), "{name}");
            assert_eq!(ParserKind::builtin(name), Some(kind));
            let config: crate::config::Config = toml::from_str(&format!(
                "[[source]]\nname = \"a\"\nparser = \"{name}\"\nfile = {{ path = \"/dev/null\" }}"
            ))
            .unwrap();
            assert_eq!(config.sources[0].parser, kind);
        }
        assert_eq!(ParserKind::builtin("regex"), None);
    }

    #[test]
    fn mapped_addresses_become_ipv4() {
        let mut parser = Parser::builtin(ParserKind::Sshd).unwrap();
        let (ip, _) = parser
            .parse("Invalid user admin from ::ffff:192.0.2.9 port 4242")
            .unwrap();
        assert_eq!(ip, "192.0.2.9".parse::<IpAddr>().unwrap());
    }
}
