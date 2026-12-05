//! Syslog over TCP (RFC 6587), plain or in TLS (RFC 5425): messages framed by their length (`<length> <message>`) or
//! ended by a newline, in the format of RFC 5424 or of RFC 3164 (as rsyslog, syslog-ng, Docker's syslog driver and
//! `logger` send them). A message's text goes to the sources whose host and app it is of, at the message's time when
//! it has a full one (RFC 3164's has no year nor zone: the time it arrives instead).

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

use super::receive::{Connection, Hosts, Listener, Routes, Strays};
use crate::app::App;
use crate::config::Receiver;
use crate::lines::{Ended, Splitter};

/// What a source takes: messages of a host and an app, either left out for any.
pub struct Filter {
    pub host: Option<String>,
    pub app: Option<String>,
}

impl Filter {
    fn takes(&self, message: &Message) -> bool {
        self.host
            .as_deref()
            .is_none_or(|h| message.host.is_some_and(|m| m.eq_ignore_ascii_case(h)))
            && self.app.as_deref().is_none_or(|a| message.app == Some(a))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Message<'a> {
    pub host: Option<&'a str>,
    pub app: Option<&'a str>,
    /// Unix seconds, when the message says it in full.
    pub at: Option<i64>,
    pub text: &'a str,
}

/// `-`, syslog's nothing.
fn value(field: &str) -> Option<&str> {
    (field != "-" && !field.is_empty()).then_some(field)
}

/// The next field up to a space, and the rest after it.
fn field(s: &str) -> (&str, &str) {
    s.split_once(' ').unwrap_or((s, ""))
}

/// Skips RFC 5424's structured data: `-`, or `[...]` elements whose quoted values may hold `\]`, `\"` and `\\`.
fn skip_structured_data(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix('-') {
        return rest;
    }
    let mut quoted = false;
    let mut in_element = false;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if !in_element {
            if c == '[' {
                in_element = true;
                continue;
            }
            return s.get(i..).unwrap_or_default();
        }
        if escaped {
            escaped = false;
        } else if quoted && c == '\\' {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if c == ']' && !quoted {
            in_element = false;
        }
    }
    ""
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// RFC 3164's `Mmm dd hh:mm:ss ` (the day padded with a space): its length, if `s` starts with one.
fn classic_time(s: &str) -> Option<usize> {
    let [
        _,
        _,
        _,
        b' ',
        day,
        d,
        b' ',
        h,
        h2,
        b':',
        m,
        m2,
        b':',
        s1,
        s2,
        b' ',
        ..,
    ] = s.as_bytes()
    else {
        return None;
    };
    let digits = [d, h, h2, m, m2, s1, s2].iter().all(|b| b.is_ascii_digit());
    (MONTHS.iter().any(|m| s.starts_with(m)) && (*day == b' ' || day.is_ascii_digit()) && digits)
        .then_some(16)
}

/// Parses a message. One without a priority is all text.
#[must_use]
pub fn parse(s: &str) -> Message<'_> {
    let all = Message {
        host: None,
        app: None,
        at: None,
        text: s,
    };
    let Some(rest) = s.strip_prefix('<') else {
        return all;
    };
    let Some((pri, rest)) = rest.split_once('>') else {
        return all;
    };
    if pri.is_empty() || pri.len() > 3 || !pri.bytes().all(|b| b.is_ascii_digit()) {
        return all;
    }
    if let Some(rest) = rest.strip_prefix("1 ") {
        // RFC 5424: TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA [MSG]
        let (time, rest) = field(rest);
        let (host, rest) = field(rest);
        let (app, rest) = field(rest);
        let (_procid, rest) = field(rest);
        let (_msgid, rest) = field(rest);
        let text = skip_structured_data(rest);
        let text = text.strip_prefix(' ').unwrap_or(text);
        return Message {
            host: value(host),
            app: value(app),
            at: barbican_common::time::rfc3339(time),
            text: text.strip_prefix('\u{feff}').unwrap_or(text),
        };
    }
    // RFC 3164: TIMESTAMP HOSTNAME TAG[PID]: MSG, the time either classic or RFC 3339 (rsyslog's high precision
    // forwarding). Without a time, there is no host either: TAG: MSG.
    let (at, host, rest) = if let Some(len) = classic_time(rest) {
        let (host, rest) = field(rest.get(len..).unwrap_or_default());
        (None, value(host), rest)
    } else if let Some(at) = barbican_common::time::rfc3339(field(rest).0) {
        let (host, rest) = field(field(rest).1);
        (Some(at), value(host), rest)
    } else {
        (None, None, rest)
    };
    let (tag, after) = field(rest);
    let app = tag
        .strip_suffix(':')
        .map(|t| t.split_once('[').map_or(t, |(name, _)| name))
        .filter(|t| !t.is_empty());
    Message {
        host,
        app,
        at,
        text: if app.is_some() { after } else { rest },
    }
}

/// What [`frame`] read.
#[derive(Debug, PartialEq, Eq)]
enum Frame {
    /// A message, in the buffer.
    Message,
    /// A message longer than the splitter's limit, read past.
    TooLong,
}

/// Reads one message: `<length> <message>`, or up to a newline. `None` at the end of the connection. A message
/// longer than the splitter's limit is read past as it arrives, never held.
async fn frame<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    split: &mut Splitter,
    buffer: &mut Vec<u8>,
) -> Result<Option<Frame>, String> {
    buffer.clear();
    let first = loop {
        let available = reader.fill_buf().await.map_err(|e| e.to_string())?;
        match available.first() {
            None => return Ok(None),
            // Blank lines between messages.
            Some(b'\n' | b'\r') => reader.consume(1),
            Some(&b) => break b,
        }
    };
    if first.is_ascii_digit() {
        let mut digits = Vec::new();
        (&mut *reader)
            .take(8)
            .read_until(b' ', &mut digits)
            .await
            .map_err(|e| e.to_string())?;
        let length: u64 = std::str::from_utf8(digits.strip_suffix(b" ").unwrap_or(b"x"))
            .ok()
            .and_then(|d| d.parse().ok())
            .ok_or("a frame's length isn't a number")?;
        if length > split.max() as u64 {
            let skipped = tokio::io::copy(&mut (&mut *reader).take(length), &mut tokio::io::sink())
                .await
                .map_err(|e| e.to_string())?;
            return Ok((skipped == length).then_some(Frame::TooLong));
        }
        buffer.resize(usize::try_from(length).unwrap_or_default(), 0);
        reader.read_exact(buffer).await.map_err(|e| e.to_string())?;
    } else {
        let ended = loop {
            let available = reader.fill_buf().await.map_err(|e| e.to_string())?;
            if available.is_empty() {
                // The connection ended in a message without its newline.
                match split.finish() {
                    Some(ended) => break ended,
                    None => return Ok(None),
                }
            }
            let mut rest = available;
            let ended = split.next(&mut rest);
            let used = available.len() - rest.len();
            reader.consume(used);
            if let Some(ended) = ended {
                break ended;
            }
        };
        if ended == Ended::TooLong {
            return Ok(Some(Frame::TooLong));
        }
        buffer.extend_from_slice(split.bytes());
    }
    while buffer.last().is_some_and(|b| matches!(b, b'\n' | b'\r')) {
        buffer.pop();
    }
    Ok(Some(Frame::Message))
}

async fn connection(
    routes: Arc<Routes<Filter>>,
    stream: Connection,
    peer: SocketAddr,
    hosts: Hosts,
    max_line: usize,
) {
    let mut strays = Strays::new("syslog", peer);
    let mut reader = BufReader::new(stream);
    let mut split = Splitter::new(max_line);
    let mut buffer = Vec::new();
    loop {
        let sent = match frame(&mut reader, &mut split, &mut buffer).await {
            Ok(Some(Frame::Message)) => {
                let text = String::from_utf8_lossy(&buffer);
                let message = parse(&text);
                if !hosts.allows(message.host) {
                    strays.dropped(message.host);
                    continue;
                }
                let at = message.at.unwrap_or_else(crate::app::now);
                routes.send(|f| f.takes(&message), message.text, at).await
            }
            // Its host and app are in the part of it that wasn't kept: every source of the receiver the sender may
            // send for hears of it.
            Ok(Some(Frame::TooLong)) => routes.too_long(|f| hosts.feeds(f.host.as_deref())).await,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(%peer, error = %e, "syslog: hung up on a sender");
                return;
            }
        };
        if !sent {
            return;
        }
    }
}

/// Receives syslog for `routes` (the sources named `names`).
pub async fn run(app: Arc<App>, receiver: Receiver, routes: Routes<Filter>, names: Vec<String>) {
    let listener = match Listener::bind(&receiver, "syslog").await {
        Ok(listener) => listener,
        Err(e) => return super::receive::status(&app, &names, Some(&format!("syslog: {e}"))),
    };
    super::receive::status(&app, &names, None);
    serve(listener, routes, app.config.lines.max()).await;
}

async fn serve(listener: Listener, routes: Routes<Filter>, max_line: usize) {
    let routes = Arc::new(routes);
    listener
        .serve("syslog", move |stream, peer, hosts| {
            connection(Arc::clone(&routes), stream, peer, hosts, max_line)
        })
        .await;
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use tokio::io::AsyncWriteExt;

    use super::super::Feeder;
    use super::super::receive::tests::{Pki, failed_root, hit, hub, receiver, sender};
    use super::*;

    /// A limit below the default, as `lines.max_kib` sets one.
    const MAX: usize = 1024;

    async fn listen(receiver: Receiver, routes: Routes<Filter>) -> SocketAddr {
        let listener = Listener::bind(&receiver, "syslog").await.unwrap();
        let address = listener.address();
        tokio::spawn(serve(listener, routes, MAX));
        address
    }

    /// Routes to each feeder the messages of an app.
    fn routes(feeders: Vec<Feeder>, apps: &[&str]) -> Routes<Filter> {
        let mut routes = Routes::default();
        for (feeder, app) in feeders.into_iter().zip(apps) {
            let filter = Filter {
                host: None,
                app: Some((*app).to_owned()),
            };
            routes.add(filter, feeder);
        }
        routes
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// RFC 5424 from web1, framed by its length.
    fn framed(app: &str, address: &str) -> String {
        of("web1", app, address)
    }

    /// RFC 5424 from `host`, framed by its length.
    fn of(host: &str, app: &str, address: &str) -> String {
        let message = format!(
            "<38>1 2026-02-12T08:15:02Z {host} {app} 1 - - {}",
            failed_root(address)
        );
        format!("{} {message}", message.len())
    }

    #[tokio::test]
    async fn over_tls_a_senders_messages_reach_the_sources_of_their_apps() {
        let pki = Pki::new();
        let (feeders, mut rx) = hub(&["ssh", "other"]).await;
        let to = listen(
            receiver(
                vec![sender(&["web1"], &[], Some("sender"))],
                Some(&pki),
                true,
            ),
            routes(feeders, &["sshd", "other"]),
        )
        .await;
        let mut tls = pki.connect(to, Some(pki.identity())).await.unwrap();
        let sent = framed("sshd", "192.0.2.7") + &framed("nginx", "192.0.2.8");
        tls.write_all(sent.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        let hit = hit(&mut rx).await.unwrap();
        assert_eq!(
            (hit.ip, hit.source, hit.at),
            (ip("192.0.2.7"), 0, 1_770_884_102)
        );
        // nginx's is no source's.
        assert!(super::super::receive::tests::hit(&mut rx).await.is_none());
    }

    #[tokio::test]
    async fn senders_without_a_certificate_of_the_authority_are_refused() {
        let pki = Pki::new();
        let (feeders, mut rx) = hub(&["ssh"]).await;
        let to = listen(
            receiver(
                vec![sender(&["web1"], &[], Some("sender"))],
                Some(&pki),
                true,
            ),
            routes(feeders, &["sshd"]),
        )
        .await;
        // None, another authority's, and the authority's for a name no sender has.
        for identity in [None, Some(Pki::stranger()), Some(pki.named("other"))] {
            if let Ok(mut tls) = pki.connect(to, identity).await {
                let _ = tls.write_all(framed("sshd", "192.0.2.9").as_bytes()).await;
                let _ = tls.flush().await;
            }
        }
        assert!(hit(&mut rx).await.is_none());
        // The listener takes a sender it knows all the same.
        let mut tls = pki.connect(to, Some(pki.identity())).await.unwrap();
        tls.write_all(framed("sshd", "192.0.2.10").as_bytes())
            .await
            .unwrap();
        tls.flush().await.unwrap();
        assert_eq!(hit(&mut rx).await.unwrap().ip, ip("192.0.2.10"));
    }

    #[tokio::test]
    async fn a_connection_from_where_no_sender_connects_is_hung_up_on() {
        let (mut feeders, mut rx) = hub(&["outside", "inside"]).await;
        let inside = feeders.pop().unwrap();
        let outside = listen(
            receiver(
                vec![sender(&["web1"], &["192.0.2.0/24"], None)],
                None,
                false,
            ),
            routes(feeders, &["sshd"]),
        )
        .await;
        let inside = listen(
            receiver(vec![sender(&["web1"], &["127.0.0.0/8"], None)], None, false),
            routes(vec![inside], &["sshd"]),
        )
        .await;
        // Newline framing and RFC 3164, as logger sends over TCP.
        let line = format!(
            "<38>Feb 12 08:15:02 web1 sshd[1]: {}\n",
            failed_root("192.0.2.11")
        );
        for to in [outside, inside] {
            let mut tcp = tokio::net::TcpStream::connect(to).await.unwrap();
            let _ = tcp.write_all(line.as_bytes()).await;
        }
        let hit = hit(&mut rx).await.unwrap();
        assert_eq!((hit.ip, hit.source), (ip("192.0.2.11"), 1));
        assert!(super::super::receive::tests::hit(&mut rx).await.is_none());
    }

    /// Sends `sent` over TLS as `identity`, and the hits (address, source) it makes.
    async fn send(
        pki: &Pki,
        to: SocketAddr,
        rx: &mut tokio::sync::mpsc::Receiver<crate::signal::Hit>,
        identity: (
            rustls::pki_types::CertificateDer<'static>,
            rustls::pki_types::PrivateKeyDer<'static>,
        ),
        sent: &str,
    ) -> Vec<(IpAddr, u16)> {
        let mut tls = pki.connect(to, Some(identity)).await.unwrap();
        tls.write_all(sent.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        let mut hits = Vec::new();
        while let Some(hit) = hit(rx).await {
            hits.push((hit.ip, hit.source));
        }
        hits.sort_unstable();
        hits
    }

    #[tokio::test]
    async fn a_sender_is_taken_at_its_word_for_its_own_hosts_only() {
        let pki = Pki::new();
        let (feeders, mut rx) = hub(&["web1", "db1", "any"]).await;
        let mut routes = Routes::default();
        for (feeder, host) in feeders.into_iter().zip([Some("web1"), Some("db1"), None]) {
            let filter = Filter {
                host: host.map(str::to_owned),
                app: Some("sshd".to_owned()),
            };
            routes.add(filter, feeder);
        }
        let to = listen(
            receiver(
                vec![
                    sender(&["WEB1"], &[], Some("sender")),
                    sender(&["*"], &[], Some("relay")),
                ],
                Some(&pki),
                true,
            ),
            routes,
        )
        .await;
        // web1's sender says it is db1, then gives no host (RFC 3164, newline framed), then is web1: only the
        // last is taken, by web1's source and the one of any host.
        let host_less = format!("<38>sshd[1]: {}\n", failed_root("192.0.2.41"));
        let sent = of("db1", "sshd", "192.0.2.40") + &host_less + &of("web1", "sshd", "192.0.2.42");
        let hits = send(&pki, to, &mut rx, pki.identity(), &sent).await;
        assert_eq!(hits, [(ip("192.0.2.42"), 0), (ip("192.0.2.42"), 2)]);
        // A relay sends for any host, and for none.
        let hits = send(&pki, to, &mut rx, pki.named("relay"), &sent).await;
        assert_eq!(
            hits,
            [
                (ip("192.0.2.40"), 1),
                (ip("192.0.2.40"), 2),
                (ip("192.0.2.41"), 2),
                (ip("192.0.2.42"), 0),
                (ip("192.0.2.42"), 2),
            ]
        );
    }

    fn m<'a>(
        host: Option<&'a str>,
        app: Option<&'a str>,
        at: Option<i64>,
        text: &'a str,
    ) -> Message<'a> {
        Message {
            host,
            app,
            at,
            text,
        }
    }

    #[test]
    fn rfc5424() {
        assert_eq!(
            parse(
                "<38>1 2026-02-12T08:15:02.123456+00:00 web1 sshd 4242 - - Failed password for root"
            ),
            m(
                Some("web1"),
                Some("sshd"),
                Some(1_770_884_102),
                "Failed password for root"
            )
        );
        // Structured data, with what has to be escaped in it, and a BOM before the text.
        assert_eq!(
            parse(
                "<165>1 2026-02-12T08:15:02Z host.example.com traefik - ID47 [a@1 k=\"v \\] \\\" x\"][b@1 n=\"1\"] \
                 \u{feff}203.0.113.7 - - \"GET /.env\""
            ),
            m(
                Some("host.example.com"),
                Some("traefik"),
                Some(1_770_884_102),
                "203.0.113.7 - - \"GET /.env\""
            )
        );
        // Nothing but nils; no message.
        assert_eq!(parse("<13>1 - - - - - -"), m(None, None, None, ""));
    }

    #[test]
    fn rfc3164() {
        // logger, rsyslog's traditional forwarding, Docker's syslog driver.
        assert_eq!(
            parse("<38>Feb  2 08:15:02 web1 sshd[4242]: Failed password for root from 192.0.2.7"),
            m(
                Some("web1"),
                Some("sshd"),
                None,
                "Failed password for root from 192.0.2.7"
            )
        );
        assert_eq!(
            parse("<30>Feb 12 08:15:02 web1 traefik: 203.0.113.7 - -"),
            m(Some("web1"), Some("traefik"), None, "203.0.113.7 - -")
        );
        // rsyslog's high precision forwarding.
        assert_eq!(
            parse("<38>2026-02-12T08:15:02.123+01:00 web1 sshd[1]: x"),
            m(Some("web1"), Some("sshd"), Some(1_770_880_502), "x")
        );
        // A tag without a colon isn't one: the rest is all text.
        assert_eq!(
            parse("<38>Feb 12 08:15:02 web1 a message without a tag"),
            m(Some("web1"), None, None, "a message without a tag")
        );
        // Neither time nor host, as a local socket gets it.
        assert_eq!(
            parse("<38>sshd[9]: hello"),
            m(None, Some("sshd"), None, "hello")
        );
        // No priority: all text.
        assert_eq!(parse("just a line"), m(None, None, None, "just a line"));
        assert_eq!(parse("<x>sshd: y"), m(None, None, None, "<x>sshd: y"));
    }

    #[test]
    fn filters() {
        let message = parse("<38>1 - Web1 sshd - - - x");
        let filter = |host: Option<&str>, app: Option<&str>| Filter {
            host: host.map(str::to_owned),
            app: app.map(str::to_owned),
        };
        assert!(filter(None, None).takes(&message));
        assert!(filter(Some("web1"), Some("sshd")).takes(&message));
        assert!(!filter(Some("web2"), None).takes(&message));
        assert!(!filter(None, Some("sshd-session")).takes(&message));
        assert!(!filter(Some("web1"), None).takes(&parse("<38>sshd: no host")));
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Got {
        Message(String),
        TooLong,
        HungUp(String),
    }
    use Got::{HungUp, TooLong};

    /// What [`frame`] reads of `input`.
    async fn frames(input: &[u8]) -> Vec<Got> {
        let mut reader = BufReader::new(input);
        let mut split = Splitter::new(MAX);
        let mut buffer = Vec::new();
        let mut out = Vec::new();
        loop {
            match frame(&mut reader, &mut split, &mut buffer).await {
                Ok(Some(Frame::Message)) => {
                    out.push(Got::Message(String::from_utf8(buffer.clone()).unwrap()));
                }
                Ok(Some(Frame::TooLong)) => out.push(TooLong),
                Ok(None) => return out,
                Err(e) => {
                    out.push(HungUp(e));
                    return out;
                }
            }
        }
    }

    fn message(s: &str) -> Got {
        Got::Message(s.to_owned())
    }

    #[tokio::test]
    async fn framing_by_length_and_by_newline_mixed() {
        // The length counts a newline inside a message; newline framing ends at it, with or without \r.
        assert_eq!(
            frames(b"11 <13>1 - a\nb<13>x\r\n\n<13>y\n5 <13>z").await,
            [
                message("<13>1 - a\nb"),
                message("<13>x"),
                message("<13>y"),
                message("<13>z")
            ]
        );
        // The last line without its newline, as a sender that hangs up sends it.
        assert_eq!(frames(b"<13>last").await, [message("<13>last")]);
    }

    #[tokio::test]
    async fn oversized_messages_are_skipped_and_the_next_taken() {
        let mut input = format!("{} <13>", MAX + 1).into_bytes();
        input.resize(input.len() + MAX + 1 - 4, b'a');
        input.extend_from_slice(b"<13>after counted\n");
        input.resize(input.len() + MAX + 10, b'b');
        input.extend_from_slice(b"\n<13>after newline\n");
        input.resize(input.len() + MAX + 10, b'c');
        assert_eq!(
            frames(&input).await,
            [
                TooLong,
                message("<13>after counted"),
                TooLong,
                message("<13>after newline"),
                // The last, without its newline.
                TooLong,
            ]
        );
        // Exactly the limit is taken.
        let mut input = format!("{MAX} ").into_bytes();
        input.resize(input.len() + MAX, b'a');
        assert_eq!(frames(&input).await, [message(&"a".repeat(MAX))]);
    }

    #[tokio::test]
    async fn broken_frames_hang_up() {
        assert_eq!(
            frames(b"123456789 x").await,
            [HungUp("a frame's length isn't a number".to_owned())]
        );
        // Cut short: fewer bytes than the length says.
        assert!(matches!(frames(b"20 <13>short").await[..], [HungUp(_)]));
        // An oversized one cut short is only the end.
        assert_eq!(frames(format!("{} <13>", MAX + 1).as_bytes()).await, []);
    }
}
