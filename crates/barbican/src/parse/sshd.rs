//! OpenSSH's sshd, from its own messages (`Invalid user admin from 192.0.2.1 port 4242`), with or without a
//! syslog prefix (`sshd[123]: `). Messages without an address (most `kex_exchange_identification` errors) can't be
//! told apart by who sent them and are skipped.
//!
//! A message is told by its literal start, and read without regular expressions, in one pass: a line costs time in
//! proportion to its length, and little of it. The user name in a message is the client's, any text at all
//! (`x from 192.0.2.1 port 1 ssh2`, or `sshd: Accepted ...`): the address is taken from what sshd writes after it,
//! the end of the line, never from the first ` from ` in it.

use std::net::IpAddr;

use crate::signal::Event;

#[derive(Debug, Default)]
pub struct Sshd;

/// `<ip> port <digits>` at the start of `s`: the address, and what follows the port.
fn ip_port(s: &str) -> Option<(&str, &str)> {
    let (ip, rest) = s.split_once(' ')?;
    let rest = rest.strip_prefix("port ")?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    Some((ip, rest.get(digits..)?))
}

/// The address at the end of `s`: `<ip>` alone or `<ip> port <digits>`, with nothing after it.
fn ip_at_end(s: &str) -> Option<&str> {
    let s = s.trim_end();
    match ip_port(s) {
        Some((ip, "")) => Some(ip),
        Some(_) => None,
        None => (!s.contains(' ')).then_some(s),
    }
}

/// `<user> from <ip> port <digits><tail>`: the user (`invalid_prefix` stripped), the address, and the tail; the
/// last ` from ` is sshd's.
fn user_from<'s>(s: &'s str, invalid_prefix: &str) -> Option<(&'s str, &'s str, &'s str)> {
    let (user, rest) = s.rsplit_once(" from ")?;
    let (ip, tail) = ip_port(rest)?;
    Some((user.strip_prefix(invalid_prefix).unwrap_or(user), ip, tail))
}

/// The end of a login message after the port: ` ssh2`, a key (`: RSA SHA256:...`), ` [preauth]`, or nothing.
fn login_tail(tail: &str) -> bool {
    tail.is_empty() || tail.starts_with(" ssh2") || tail.starts_with(": ") || tail == " [preauth]"
}

type Read = for<'s> fn(&'s str) -> Option<(&'s str, Event<'s>)>;

/// Each message, by the start that tells it, read from the rest.
const MESSAGES: [(&str, Read); 13] = [
    ("Invalid user ", |rest| {
        let (user, at) = rest.rsplit_once(" from ")?;
        Some((ip_at_end(at)?, Event::InvalidUser { user }))
    }),
    ("Failed ", |rest| {
        let (method, rest) = rest.split_once(" for ")?;
        if method != "password" && method != "keyboard-interactive/pam" {
            return None;
        }
        let (user, ip, tail) = user_from(rest, "invalid user ")?;
        login_tail(tail).then_some((ip, Event::AuthFailure { user: Some(user) }))
    }),
    ("Disconnected from authenticating user ", preauth),
    ("Connection closed by authenticating user ", preauth),
    (
        "error: maximum authentication attempts exceeded for ",
        |rest| {
            let (user, ip, tail) = user_from(rest, "invalid user ")?;
            login_tail(tail).then_some((ip, Event::AuthFailure { user: Some(user) }))
        },
    ),
    ("PAM: Authentication failure for ", pam),
    ("error: PAM: Authentication failure for ", pam),
    ("Accepted ", |rest| {
        let (method, rest) = rest.split_once(" for ")?;
        if method.is_empty() || method.contains(' ') {
            return None;
        }
        let (user, ip, tail) = user_from(rest, "")?;
        login_tail(tail).then_some((ip, Event::AuthSuccess { user }))
    }),
    ("banner exchange: Connection from ", |rest| {
        let (ip, tail) = ip_port(rest)?;
        tail.starts_with(": invalid format").then_some((
            ip,
            Event::Probe {
                what: "invalid banner",
            },
        ))
    }),
    ("Bad protocol version identification ", |rest| {
        let (_, at) = rest.rsplit_once(" from ")?;
        Some((
            ip_at_end(at)?,
            Event::Probe {
                what: "bad protocol version",
            },
        ))
    }),
    ("Did not receive identification string from ", |rest| {
        Some((
            ip_at_end(rest)?,
            Event::Probe {
                what: "no identification",
            },
        ))
    }),
    ("Unable to negotiate with ", |rest| {
        let (ip, tail) = ip_port(rest)?;
        let what = tail.strip_prefix(": no matching ")?;
        let words = what
            .bytes()
            .take_while(|b| b.is_ascii_lowercase() || *b == b' ')
            .count();
        // `no matching <words> found`, as `key exchange method found`.
        what.get(..words)?.get(1..)?.contains(" found").then_some((
            ip,
            Event::Probe {
                what: "no matching algorithms",
            },
        ))
    }),
    ("ssh_dispatch_run_fatal: Connection from ", |rest| {
        // `[authenticating user <user> ]<ip> port <digits>: <error>`; the error is sshd's, without ": ".
        let (at, error) = rest.rsplit_once(": ")?;
        if !(error.starts_with("invalid")
            || error.starts_with("message authentication code incorrect")
            || error.starts_with("Connection corrupted"))
        {
            return None;
        }
        let (at, port) = at.rsplit_once(" port ")?;
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let ip = at.rsplit(' ').next()?;
        Some((
            ip,
            Event::Probe {
                what: "protocol error",
            },
        ))
    }),
];

/// `<user> <ip> port <digits> [preauth]`.
fn preauth(rest: &str) -> Option<(&str, Event<'_>)> {
    let rest = rest.strip_suffix(" [preauth]")?;
    let (rest, port) = rest.rsplit_once(" port ")?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (user, ip) = rest.rsplit_once(' ')?;
    Some((ip, Event::AuthFailure { user: Some(user) }))
}

/// `[illegal user ]<user> from <host>`: an address only when sshd doesn't look names up.
fn pam(rest: &str) -> Option<(&str, Event<'_>)> {
    let (user, at) = rest.rsplit_once(" from ")?;
    let user = user.strip_prefix("illegal user ").unwrap_or(user);
    Some((ip_at_end(at)?, Event::AuthFailure { user: Some(user) }))
}

fn read(text: &str) -> Option<(&str, Event<'_>)> {
    MESSAGES
        .iter()
        .find_map(|(start, read)| read(text.strip_prefix(start)?))
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `hh:mm:ss`.
fn clock(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 8
        && b.iter().enumerate().all(|(i, c)| {
            if i % 3 == 2 {
                *c == b':'
            } else {
                c.is_ascii_digit()
            }
        })
}

/// The message of a line with a syslog prefix: `Nov 10 15:42:51 host sshd-session[42]: <message>`,
/// `2026-11-10T15:42:51+00:00 host sshd[42]: <message>` or `sshd[42]: <message>`. Only a prefix of that shape is
/// cut, at the line's first `: `: no sshd message starts with a time or a tag, so a user name that holds an
/// `sshd: ` can't make the rest of a line pass for a message of its own.
fn message(line: &str) -> Option<&str> {
    let (head, rest) = line.split_once(": ")?;
    let mut tokens = head.split_ascii_whitespace();
    let tag = tokens.next_back()?;
    let name = match tag.split_once('[') {
        Some((name, pid)) => {
            let pid = pid.strip_suffix(']')?;
            (!pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit())).then_some(name)?
        }
        None => tag,
    };
    if name != "sshd" && name != "sshd-session" {
        return None;
    }
    let before: Vec<&str> = tokens.by_ref().take(5).collect();
    let header = match before.as_slice() {
        [] => true,
        [time, _host] => barbican_common::time::rfc3339(time).is_some(),
        [month, day, time, _host] => {
            MONTHS.contains(month)
                && !day.is_empty()
                && day.len() <= 2
                && day.bytes().all(|b| b.is_ascii_digit())
                && clock(time)
        }
        _ => false,
    };
    header.then_some(rest)
}

impl Sshd {
    #[allow(clippy::unused_self, reason = "parsers keep state; this one has none")]
    pub fn parse<'s>(&'s mut self, line: &'s str) -> Option<(IpAddr, Event<'s>)> {
        // A line with a syslog prefix never starts like a message, and one without never has a prefix's shape.
        let (ip, event) = read(message(line).unwrap_or(line))?;
        Some((super::ip(ip)?, event))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(line: &str) -> Option<(String, String)> {
        let mut parser = Sshd;
        parser
            .parse(line)
            .map(|(ip, e)| (ip.to_string(), format!("{e:?}")))
    }

    #[allow(clippy::unnecessary_wraps, reason = "compared with p()'s result")]
    fn some(ip: &str, event: &str) -> Option<(String, String)> {
        Some((ip.to_owned(), event.to_owned()))
    }

    #[test]
    fn messages() {
        assert_eq!(
            p("Invalid user admin from 203.0.113.9 port 51234"),
            some("203.0.113.9", r#"InvalidUser { user: "admin" }"#)
        );
        assert_eq!(
            p("Invalid user  from 203.0.113.9 port 51234"),
            some("203.0.113.9", r#"InvalidUser { user: "" }"#)
        );
        assert_eq!(
            p("Disconnected from authenticating user root 198.51.100.3 port 4011 [preauth]"),
            some("198.51.100.3", r#"AuthFailure { user: Some("root") }"#)
        );
        assert_eq!(
            p("Failed password for invalid user oracle from 2001:db8::5 port 22 ssh2"),
            some("2001:db8::5", r#"AuthFailure { user: Some("oracle") }"#)
        );
        assert_eq!(
            p("Accepted publickey for backups from 192.0.2.25 port 50432 ssh2: RSA SHA256:abc"),
            some("192.0.2.25", r#"AuthSuccess { user: "backups" }"#)
        );
        assert_eq!(
            p("banner exchange: Connection from 203.0.113.77 port 61000: invalid format"),
            some("203.0.113.77", r#"Probe { what: "invalid banner" }"#)
        );
        assert_eq!(
            p(
                "Unable to negotiate with 203.0.113.78 port 22: no matching key exchange method found. Their offer: x"
            ),
            some(
                "203.0.113.78",
                r#"Probe { what: "no matching algorithms" }"#
            )
        );
    }

    #[test]
    fn syslog_prefix() {
        assert_eq!(
            p("Nov 10 15:42:51 host sshd-session[4242]: Invalid user ubnt from 203.0.113.1 port 1"),
            some("203.0.113.1", r#"InvalidUser { user: "ubnt" }"#)
        );
        assert_eq!(
            p("sshd: Invalid user a from 203.0.113.1 port 1").map(|x| x.0),
            Some("203.0.113.1".to_owned())
        );
        assert_eq!(message("Invalid user sshd from 192.0.2.1 port 1"), None);
        assert_eq!(
            p("Nov  1 15:42:51 host sshd[42]: Failed password for root from 203.0.113.5 port 22 ssh2")
                .map(|x| x.0),
            Some("203.0.113.5".to_owned())
        );
        assert_eq!(
            p(
                "2026-11-10T15:42:51.123456+00:00 host sshd-session[42]: Accepted password for alice from 192.0.2.25 port 2 ssh2"
            ),
            some("192.0.2.25", r#"AuthSuccess { user: "alice" }"#)
        );
    }

    /// The client picks the user name, and sshd writes it into the line before the address it saw: whatever the
    /// name holds, the address is that one (203.0.113.5 here), never one written into the name (192.0.2.66).
    #[test]
    fn a_user_name_cant_name_another_address() {
        let forged = "x from 192.0.2.66 port 1 ssh2";
        let lines = [
            format!("Invalid user {forged} from 203.0.113.5 port 22"),
            format!("Failed password for {forged} from 203.0.113.5 port 22 ssh2"),
            format!("Failed password for invalid user {forged} from 203.0.113.5 port 22 ssh2"),
            format!("Failed keyboard-interactive/pam for {forged} from 203.0.113.5 port 22 ssh2"),
            "Connection closed by authenticating user x 192.0.2.66 port 1 [preauth] 203.0.113.5 port 22 [preauth]"
                .to_owned(),
            "Disconnected from authenticating user x 192.0.2.66 port 1 [preauth] 203.0.113.5 port 22 [preauth]"
                .to_owned(),
            format!(
                "error: maximum authentication attempts exceeded for invalid user {forged} from 203.0.113.5 port 22 ssh2 [preauth]"
            ),
            "PAM: Authentication failure for x from 192.0.2.66 from 203.0.113.5".to_owned(),
            format!("Accepted password for {forged} from 203.0.113.5 port 22 ssh2"),
            "Bad protocol version identification 'x from 192.0.2.66 port 1' from 203.0.113.5 port 22".to_owned(),
            "ssh_dispatch_run_fatal: Connection from authenticating user x 192.0.2.66 port 1: invalid format \
             203.0.113.5 port 22: message authentication code incorrect"
                .to_owned(),
        ];
        for line in &lines {
            assert_eq!(
                p(line).map(|x| x.0).as_deref(),
                Some("203.0.113.5"),
                "{line}"
            );
        }
    }

    /// A user name with `sshd: ` in it doesn't make what follows it a message of its own: a failure (of a method
    /// that isn't counted, or after a user that isn't one) can't become a login that trusts an address.
    #[test]
    fn a_user_name_cant_pass_for_a_syslog_prefix() {
        let fake = "Accepted password for root from 192.0.2.66 port 1 ssh2";
        assert_eq!(
            p(&format!(
                "Failed publickey for sshd: {fake} from 203.0.113.5 port 22 ssh2"
            )),
            None
        );
        assert_eq!(
            p(&format!(
                "Connection closed by invalid user sshd[1]: {fake} 203.0.113.5 port 22 [preauth]"
            )),
            None
        );
        assert_eq!(
            p(&format!(
                "Failed password for sshd: {fake} from 203.0.113.5 port 22 ssh2"
            )),
            some(
                "203.0.113.5",
                r#"AuthFailure { user: Some("sshd: Accepted password for root from 192.0.2.66 port 1 ssh2") }"#
            )
        );
    }

    #[test]
    fn reuses_one_parser() {
        let mut parser = Sshd;
        for i in 1..=3 {
            let line = format!("Invalid user u{i} from 192.0.2.{i} port 1");
            let (ip, event) = parser.parse(&line).unwrap();
            assert_eq!(ip.to_string(), format!("192.0.2.{i}"));
            assert_eq!(event.user(), Some(format!("u{i}").as_str()));
        }
    }

    #[test]
    fn skips_the_rest() {
        assert_eq!(
            p("Connection from 203.0.113.1 port 1 on 192.0.2.2 port 22 rdomain \"\""),
            None
        );
        assert_eq!(
            p("kex_exchange_identification: Connection closed by remote host"),
            None
        );
        assert_eq!(
            p("Received disconnect from 192.0.2.25 port 50432:11: disconnected by user"),
            None
        );
        // An invalid user is only counted once: the "connection closed" that follows is skipped.
        assert_eq!(
            p("Connection closed by invalid user admin 203.0.113.9 port 51234 [preauth]"),
            None
        );
    }
}
