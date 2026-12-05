//! The configuration file (`/etc/barbican/config.toml` by default): where logs come from, where the UI and the edge
//! API listen. Rules and the ban policy are not here: they live in the database and are edited in
//! the UI.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use barbican_common::net::Net;
use serde::Deserialize;

pub const DEFAULT_PATH: &str = "/etc/barbican/config.toml";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("reading {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path}: {source}")]
    Parse {
        path: PathBuf,
        source: Box<toml::de::Error>,
    },
    #[error("{0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub database: Database,
    /// The web UI and its WebSocket API. Without it there is no UI.
    pub ui: Option<Ui>,
    /// The API edges follow. Without it no edge can follow this hub.
    pub edge: Option<Edge>,
    /// Gone: the hub applied its blocks to nftables itself. Only kept to say so when a configuration still has it.
    #[serde(default)]
    firewall: Option<toml::Value>,
    #[serde(default)]
    pub geoip: GeoIp,
    #[serde(default)]
    pub docker: Docker,
    #[serde(default)]
    pub exempt: Exempt,
    #[serde(default)]
    pub lines: Lines,
    /// Syslog over TCP (and TLS), for sources with `syslog`.
    pub syslog: Option<Receiver>,
    /// What systemd-journal-upload sends, for sources with `journal_remote`.
    pub journal_remote: Option<Receiver>,
    #[serde(default, rename = "source")]
    pub sources: Vec<Source>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    pub path: PathBuf,
}

impl Default for Database {
    fn default() -> Self {
        Self {
            path: PathBuf::from("/var/lib/barbican/barbican.db"),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ui {
    /// The TCP address the UI and its API are served on.
    #[serde(default = "Ui::default_listen")]
    pub listen: SocketAddr,
    /// The addresses of the reverse proxy that authenticates users: only requests from them are answered.
    #[serde(default)]
    pub trusted_proxies: Vec<Net>,
    /// The header the proxy names the authenticated user in (`Remote-User`): requests without it are refused.
    pub user_header: Option<String>,
    /// Gone: the UI was served on a unix socket for `barbican ui-proxy`. Only kept to say so when a configuration
    /// still has them.
    #[serde(default)]
    socket: Option<toml::Value>,
    #[serde(default)]
    socket_group: Option<toml::Value>,
}

impl Ui {
    fn default_listen() -> SocketAddr {
        SocketAddr::from(([0, 0, 0, 0], 8080))
    }

    /// Which requests the UI answers.
    pub fn access(&self) -> Result<crate::access::Access, String> {
        crate::access::Access::new(self.trusted_proxies.clone(), self.user_header.as_deref())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edge {
    /// The TLS address of the edge API, for edges on other machines.
    pub listen: Option<SocketAddr>,
    /// A unix socket the edge API is served on too, without TLS: for an edge on the same host (applying the
    /// hub's bans to this host's firewall), which checks that the socket belongs to the hub's user.
    pub socket: Option<PathBuf>,
    /// The TLS certificate (PEM) the edge API serves; edges pin it by its fingerprint. Without it (and `key`), a
    /// self-signed one is made on the first start, next to the database.
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    /// Milliseconds: a change after a quiet moment goes to the edges at once; the changes that follow it within this
    /// time go together when it has passed. 0: each at once.
    #[serde(default = "Edge::default_batch_interval_ms")]
    pub batch_interval_ms: u64,
    /// Edges allowed to follow, each with its own token.
    #[serde(default, rename = "client")]
    pub clients: Vec<EdgeClient>,
}

impl Edge {
    const fn default_batch_interval_ms() -> u64 {
        200
    }

    /// How long changes are gathered before they go to the edges, without `[edge]` too.
    #[must_use]
    pub fn batch_interval(edge: Option<&Self>) -> std::time::Duration {
        std::time::Duration::from_millis(
            edge.map_or(Self::default_batch_interval_ms(), |e| e.batch_interval_ms),
        )
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeClient {
    pub name: String,
    pub token: Option<String>,
    pub token_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoIp {
    /// A country database in the MaxMind DB format (DB-IP's IP to Country Lite, or MaxMind's GeoLite2 Country).
    pub country: Option<PathBuf>,
    /// An ASN database in the MaxMind DB format (DB-IP's IP to ASN Lite, or GeoLite2 ASN).
    pub asn: Option<PathBuf>,
    /// Download DB-IP's free databases to these paths when missing, and once a month.
    pub download: bool,
}

impl Default for GeoIp {
    fn default() -> Self {
        Self {
            country: Some(PathBuf::from("/var/lib/barbican/dbip-country-lite.mmdb")),
            asn: Some(PathBuf::from("/var/lib/barbican/dbip-asn-lite.mmdb")),
            download: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Docker {
    /// The Docker API's socket (or a read-only proxy of it).
    pub socket: PathBuf,
}

impl Default for Docker {
    fn default() -> Self {
        Self {
            socket: PathBuf::from("/run/docker.sock"),
        }
    }
}

/// How lines are read.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lines {
    /// The longest line parsed, in KiB: longer ones are skipped. At most [`crate::lines::MAX`].
    #[serde(default = "max_kib")]
    pub max_kib: usize,
}

fn max_kib() -> usize {
    crate::lines::MAX / 1024
}

impl Default for Lines {
    fn default() -> Self {
        Self { max_kib: max_kib() }
    }
}

impl Lines {
    /// The longest line parsed, in bytes.
    #[must_use]
    pub fn max(&self) -> usize {
        self.max_kib.saturating_mul(1024)
    }
}

/// A listener log senders push to: `[syslog]`, `[journal_remote]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receiver {
    pub listen: SocketAddr,
    /// The TLS certificate (PEM, with its chain) and key; without them the listener is plain TCP.
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    /// Senders must present a certificate signed by one of these (PEM).
    pub client_ca: Option<PathBuf>,
    /// Who may send, and the hosts each sends for.
    #[serde(default, rename = "sender")]
    pub senders: Vec<Sender>,
    /// Gone: each sender is named in `[[<receiver>.sender]]`, with the hosts it sends for.
    #[serde(default)]
    allow: Option<toml::Value>,
}

/// A sender a receiver takes messages from: known by the address it connects from, the name in its certificate,
/// or both, and taken at its word only for its own hosts.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sender {
    /// The host names its messages may give, in any case; `*` for any (a relay forwarding other machines' logs).
    pub hosts: Vec<String>,
    /// The addresses it connects from.
    #[serde(default)]
    pub addresses: Vec<Net>,
    /// A DNS name its certificate (signed by `client_ca`) is for.
    pub certificate: Option<String>,
}

impl Receiver {
    fn validate(&self, name: &str) -> Result<(), String> {
        if self.allow.is_some() {
            return Err(format!(
                "{name}.allow is gone: name each sender in [[{name}.sender]], by its `addresses`, its \
                 `certificate` or both, with the `hosts` it sends for: \
                 https://barbican.arhipov.net/reference/configuration/#syslog-journal_remote"
            ));
        }
        if self.cert.is_some() != self.key.is_some() {
            return Err(format!("{name}: set both `cert` and `key`, or neither"));
        }
        if self.client_ca.is_some() && self.cert.is_none() {
            return Err(format!(
                "{name}: `client_ca` needs TLS: set `cert` and `key` too"
            ));
        }
        if self.senders.is_empty() {
            return Err(format!(
                "{name}: name who may send in [[{name}.sender]], by `addresses`, `certificate` or both, with the \
                 `hosts` each sends for. Whoever can send lines can have addresses banned"
            ));
        }
        for (i, sender) in self.senders.iter().enumerate() {
            let at = format!("{name}.sender[{i}]");
            if sender.hosts.is_empty() || sender.hosts.iter().any(String::is_empty) {
                return Err(format!(
                    "{at}: `hosts`, the host names its messages may give (`*` for any), can't be empty"
                ));
            }
            if sender.addresses.is_empty() && sender.certificate.is_none() {
                return Err(format!(
                    "{at}: say how it is known: `addresses`, `certificate` or both"
                ));
            }
            if let Some(certificate) = &sender.certificate {
                if self.client_ca.is_none() {
                    return Err(format!(
                        "{at}: `certificate` needs `client_ca`, the authority that signs it"
                    ));
                }
                rustls::pki_types::ServerName::try_from(certificate.as_str())
                    .map_err(|_| format!("{at}: `certificate` {certificate:?} isn't a DNS name"))?;
            }
        }
        Ok(())
    }
}

/// Addresses no rule acts on, and that are never blocked. The UI's allow list adds to these.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exempt {
    pub nets: Vec<Net>,
}

impl Default for Exempt {
    fn default() -> Self {
        let nets = [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "fc00::/7",
        ];
        Self {
            nets: nets.iter().filter_map(|n| n.parse().ok()).collect(),
        }
    }
}

/// A log to read, and how to read its lines.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// Shown in the UI and used by rules to limit themselves to some sources.
    pub name: String,
    pub parser: ParserKind,
    /// For `parser = "regex"`: the pattern, with named groups (see
    /// <https://barbican.arhipov.net/guides/sources/#a-log-without-a-parser>).
    pub pattern: Option<String>,
    /// For `parser = "regex"`: what a matching line is.
    pub kind: Option<RegexKind>,
    #[serde(flatten)]
    pub input: Input,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParserKind {
    /// Traefik's access log, in the common log format or as JSON.
    Traefik,
    /// nginx's access log, in the `combined` format or one that adds fields after it.
    Nginx,
    /// Caddy's access log, as JSON.
    Caddy,
    /// HAProxy's HTTP log (`option httplog` or `httpslog`).
    Haproxy,
    /// OpenSSH's sshd.
    Sshd,
    /// Authelia.
    Authelia,
    /// Keycloak's login events.
    Keycloak,
    /// authentik's login events.
    Authentik,
    /// `SuperTokens` sign-ins, as the app logs them.
    Supertokens,
    Regex,
}

impl ParserKind {
    /// The built-in parsers, by name.
    pub const BUILTIN: [(&str, Self); 9] = [
        ("traefik", Self::Traefik),
        ("nginx", Self::Nginx),
        ("caddy", Self::Caddy),
        ("haproxy", Self::Haproxy),
        ("sshd", Self::Sshd),
        ("authelia", Self::Authelia),
        ("keycloak", Self::Keycloak),
        ("authentik", Self::Authentik),
        ("supertokens", Self::Supertokens),
    ];

    /// A built-in parser by name.
    #[must_use]
    pub fn builtin(name: &str) -> Option<Self> {
        Self::BUILTIN
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, kind)| *kind)
    }

    /// The names of the built-in parsers: `traefik, sshd, ...`.
    #[must_use]
    pub fn builtin_names() -> String {
        Self::BUILTIN.map(|(name, _)| name).join(", ")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegexKind {
    Http,
    AuthFailure,
    AuthSuccess,
    InvalidUser,
    Probe,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Input {
    /// A container's log, through the Docker API.
    Docker { container: String },
    /// A file, followed across rotation.
    File { path: PathBuf },
    /// The systemd journal, through `journalctl`.
    Journald {
        #[serde(default)]
        unit: Option<String>,
        #[serde(default)]
        identifier: Option<String>,
    },
    /// A VictoriaLogs query, followed live.
    #[serde(rename = "victorialogs")]
    VictoriaLogs {
        url: String,
        query: String,
        #[serde(default)]
        headers: Headers,
    },
    /// A Loki query, read a window of time at a time, `delay_secs` behind now.
    Loki {
        url: String,
        query: String,
        #[serde(default)]
        headers: Headers,
        #[serde(default = "loki_delay")]
        delay_secs: u64,
    },
    /// A Quickwit index, searched a window of time at a time, `delay_secs` behind now.
    Quickwit {
        url: String,
        index: String,
        query: String,
        /// The index's timestamp field: what the windows are of, and what lines are sorted by.
        #[serde(default = "quickwit_timestamp")]
        timestamp: String,
        /// The field holding the line (`body.message`: a field of an object); empty for the whole document, as JSON.
        #[serde(default = "quickwit_message")]
        message: String,
        #[serde(default)]
        headers: Headers,
        #[serde(default = "quickwit_delay")]
        delay_secs: u64,
    },
    /// Syslog messages received on `[syslog]`, of a host and an app (a message's `APP-NAME` or tag), or of all.
    Syslog {
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        app: Option<String>,
    },
    /// Journal entries received on `[journal_remote]`, of a host, and a unit or a syslog identifier, or of all.
    #[serde(rename = "journal_remote")]
    JournalRemote {
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        unit: Option<String>,
        #[serde(default)]
        identifier: Option<String>,
    },
}

/// HTTP headers sent with every request of a source: `Authorization`, a tenant's (`X-Scope-OrgID`, `AccountID`).
pub type Headers = std::collections::BTreeMap<String, String>;

/// Loki has a line as soon as its shipper sends it; shippers send every second or so.
const fn loki_delay() -> u64 {
    5
}

/// Quickwit makes lines searchable when it commits them: by default a minute after they arrive.
const fn quickwit_delay() -> u64 {
    65
}

fn quickwit_timestamp() -> String {
    "timestamp".to_owned()
}

fn quickwit_message() -> String {
    "message".to_owned()
}

impl Input {
    /// The headers sent with the source's requests, checked.
    pub fn headers(&self) -> Result<reqwest::header::HeaderMap, String> {
        let headers = match self {
            Self::VictoriaLogs { headers, .. }
            | Self::Loki { headers, .. }
            | Self::Quickwit { headers, .. } => headers,
            Self::Docker { .. }
            | Self::File { .. }
            | Self::Journald { .. }
            | Self::Syslog { .. }
            | Self::JournalRemote { .. } => {
                return Ok(reqwest::header::HeaderMap::new());
            }
        };
        let mut map = reqwest::header::HeaderMap::new();
        for (name, value) in headers {
            let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| format!("{name:?} isn't a header name"))?;
            let mut value = reqwest::header::HeaderValue::from_str(value)
                .map_err(|_| format!("the value of {name} isn't a header value"))?;
            value.set_sensitive(true);
            map.insert(name, value);
        }
        Ok(map)
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path).map_err(|source| Error::Read {
            path: path.to_owned(),
            source,
        })?;
        let config: Self = toml::from_str(&text).map_err(|source| Error::Parse {
            path: path.to_owned(),
            source: Box::new(source),
        })?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), Error> {
        if !(1..=max_kib()).contains(&self.lines.max_kib) {
            return Err(Error::Invalid(format!(
                "lines.max_kib: from 1 to {}",
                max_kib()
            )));
        }
        let mut names = std::collections::HashSet::new();
        for source in &self.sources {
            if !names.insert(source.name.as_str()) {
                return Err(Error::Invalid(format!(
                    "two sources are named {:?}",
                    source.name
                )));
            }
            source
                .input
                .headers()
                .map_err(|e| Error::Invalid(format!("source {:?}: {e}", source.name)))?;
            let receiver = match source.input {
                Input::Syslog { .. } => self.syslog.is_none().then_some("[syslog]"),
                Input::JournalRemote { .. } => {
                    self.journal_remote.is_none().then_some("[journal_remote]")
                }
                _ => None,
            };
            if let Some(receiver) = receiver {
                return Err(Error::Invalid(format!(
                    "source {:?} reads what {receiver} receives: configure {receiver}",
                    source.name
                )));
            }
            let regex = source.parser == ParserKind::Regex;
            if regex != source.pattern.is_some() || regex != source.kind.is_some() {
                return Err(Error::Invalid(format!(
                    "source {:?}: `pattern` and `kind` go with parser = \"regex\", and only with it",
                    source.name
                )));
            }
        }
        if let Some(ui) = &self.ui {
            if ui.socket.is_some() || ui.socket_group.is_some() {
                return Err(Error::Invalid(
                    "ui.socket and ui.socket_group are gone, with `barbican ui-proxy`: the hub serves the UI itself \
                     on ui.listen, to the reverse proxy in ui.trusted_proxies only: \
                     https://barbican.arhipov.net/guides/reverse-proxy/"
                        .to_owned(),
                ));
            }
            ui.access().map_err(Error::Invalid)?;
        }
        if let Some(edge) = &self.edge {
            if edge.listen.is_none() && edge.socket.is_none() {
                return Err(Error::Invalid(
                    "edge: set `listen` (TLS, for edges on other machines), `socket` (for an edge on this host), \
                     or both"
                        .to_owned(),
                ));
            }
            if edge.cert.is_some() != edge.key.is_some() {
                return Err(Error::Invalid(
                    "edge: set both `cert` and `key`, or neither".to_owned(),
                ));
            }
            for client in &edge.clients {
                if client.token.is_some() == client.token_file.is_some() {
                    return Err(Error::Invalid(format!(
                        "edge client {:?}: set either `token` or `token_file`",
                        client.name
                    )));
                }
            }
        }
        for (name, receiver) in [
            ("syslog", &self.syslog),
            ("journal_remote", &self.journal_remote),
        ] {
            if let Some(receiver) = receiver {
                receiver.validate(name).map_err(Error::Invalid)?;
            }
        }
        if self.firewall.is_some() {
            return Err(Error::Invalid(
                "[firewall] is gone: the hub no longer changes the firewall, barbican-edge applies its blocks, on \
                 this host too. Remove [firewall] (its batch_interval_ms is [edge] batch_interval_ms now) and see \
                 https://barbican.arhipov.net/install/upgrading/"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

impl EdgeClient {
    /// The token, read from `token_file` when that is set (trimmed).
    pub fn token(&self) -> Result<String, Error> {
        match (&self.token, &self.token_file) {
            (Some(token), _) => Ok(token.clone()),
            (None, Some(path)) => std::fs::read_to_string(path)
                .map(|t| t.trim().to_owned())
                .map_err(|source| Error::Read {
                    path: path.clone(),
                    source,
                }),
            (None, None) => Err(Error::Invalid(format!(
                "edge client {:?} has no token",
                self.name
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config, Error> {
        let config: Config = toml::from_str(text).map_err(|source| Error::Parse {
            path: PathBuf::new(),
            source: Box::new(source),
        })?;
        config.validate()?;
        Ok(config)
    }

    #[test]
    fn example_config_parses() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../dist/config.toml"
        ))
        .unwrap();
        let config = parse(&text).unwrap();
        assert!(!config.sources.is_empty());
    }

    #[test]
    fn sources() {
        let config = parse(
            r#"
            [[source]]
            name = "proxy"
            parser = "traefik"
            docker = { container = "traefik" }

            [[source]]
            name = "ssh"
            parser = "sshd"
            journald = { unit = "sshd.service" }

            [[source]]
            name = "app"
            parser = "regex"
            pattern = 'login failed from (?P<ip>\S+)'
            kind = "auth_failure"
            file = { path = "/var/log/app.log" }

            [[source]]
            name = "vl"
            parser = "authelia"
            victorialogs = { url = "http://127.0.0.1:9428", query = "container_name:authelia" }

            [[source]]
            name = "loki"
            parser = "sshd"
            loki = { url = "http://loki:3100", query = '{unit="ssh.service"}', headers = { X-Scope-OrgID = "home" } }

            [[source]]
            name = "qw"
            parser = "sshd"
            quickwit = { url = "http://quickwit:7280", index = "otel-logs-v0_7", query = "service_name:sshd", timestamp = "timestamp_nanos", message = "body.message", delay_secs = 15 }
            "#,
        )
        .unwrap();
        assert!(
            matches!(&config.sources[0].input, Input::Docker { container } if container == "traefik")
        );
        assert!(
            matches!(&config.sources[1].input, Input::Journald { unit: Some(u), .. } if u == "sshd.service")
        );
        assert_eq!(config.sources[2].kind, Some(RegexKind::AuthFailure));
        assert!(matches!(
            &config.sources[3].input,
            Input::VictoriaLogs { headers, .. } if headers.is_empty()
        ));
        let Input::Loki {
            delay_secs,
            headers,
            ..
        } = &config.sources[4].input
        else {
            panic!("not loki: {:?}", config.sources[4].input);
        };
        assert_eq!(*delay_secs, 5);
        assert_eq!(
            config.sources[4].input.headers().unwrap()["x-scope-orgid"],
            "home"
        );
        assert_eq!(headers.len(), 1);
        assert!(matches!(
            &config.sources[5].input,
            Input::Quickwit { timestamp, message, delay_secs: 15, .. }
                if timestamp == "timestamp_nanos" && message == "body.message"
        ));
        assert_eq!(config.exempt.nets.len(), 5);
    }

    #[test]
    fn a_header_that_cant_be_sent_is_refused_at_start() {
        let source = |headers: &str| {
            parse(&format!(
                "[[source]]\nname = \"l\"\nparser = \"sshd\"\n\
                 loki = {{ url = \"http://loki:3100\", query = \"{{}}\", headers = {headers} }}\n"
            ))
        };
        assert!(source(r#"{ Authorization = "Basic dTpw" }"#).is_ok());
        for bad in [r#"{ "two words" = "x" }"#, r#"{ X-Token = "a\nb" }"#] {
            let Err(Error::Invalid(message)) = source(bad) else {
                panic!("{bad} must be refused");
            };
            assert!(message.starts_with("source \"l\": "), "{message}");
        }
    }

    #[test]
    fn the_longest_line_can_be_lowered_only() {
        assert_eq!(parse("").unwrap().lines.max(), 64 * 1024);
        assert_eq!(
            parse("[lines]\nmax_kib = 16").unwrap().lines.max(),
            16 * 1024
        );
        for kib in [0, 65] {
            let Err(Error::Invalid(e)) = parse(&format!("[lines]\nmax_kib = {kib}")) else {
                panic!("{kib} KiB taken");
            };
            assert_eq!(e, "lines.max_kib: from 1 to 64");
        }
    }

    #[test]
    fn receivers_and_their_sources() {
        let config = parse(
            r#"
            [syslog]
            listen = "0.0.0.0:6514"
            cert = "/etc/barbican/syslog.pem"
            key = "/etc/barbican/syslog.key"
            client_ca = "/etc/barbican/senders.pem"

            [[syslog.sender]]
            hosts = ["web1", "web2"]
            certificate = "web.example.com"

            [journal_remote]
            listen = "[::]:19532"

            [[journal_remote.sender]]
            hosts = ["*"]
            addresses = ["192.0.2.0/24", "2001:db8::/32"]

            [[source]]
            name = "ssh"
            parser = "sshd"
            syslog = { host = "web1", app = "sshd" }

            [[source]]
            name = "remote ssh"
            parser = "sshd"
            journal_remote = { unit = "ssh" }
            "#,
        )
        .unwrap();
        assert!(matches!(
            &config.sources[0].input,
            Input::Syslog { host: Some(h), app: Some(a) } if h == "web1" && a == "sshd"
        ));
        assert!(matches!(
            &config.sources[1].input,
            Input::JournalRemote { host: None, unit: Some(u), identifier: None } if u == "ssh"
        ));
        let syslog = &config.syslog.unwrap().senders[0];
        assert_eq!(
            (syslog.hosts.len(), syslog.certificate.as_deref()),
            (2, Some("web.example.com"))
        );
        assert_eq!(config.journal_remote.unwrap().senders[0].addresses.len(), 2);

        let refused = |text: &str| match parse(text) {
            Err(Error::Invalid(message)) => message,
            other => panic!("{text} must be refused: {other:?}"),
        };
        let tls = "listen = \"0.0.0.0:6514\"\ncert = \"/c.pem\"\nkey = \"/k.pem\"\n";
        // Whoever can send lines can have addresses banned: senders have to be named, each with its hosts.
        assert!(
            refused("[syslog]\nlisten = \"0.0.0.0:6514\"\n")
                .starts_with("syslog: name who may send in [[syslog.sender]]"),
        );
        assert!(
            refused("[syslog]\nlisten = \"0.0.0.0:6514\"\nallow = [\"192.0.2.1\"]\n")
                .starts_with("syslog.allow is gone: name each sender in [[syslog.sender]]"),
        );
        assert_eq!(
            refused(&format!(
                "[syslog]\n{tls}[[syslog.sender]]\nhosts = []\naddresses = [\"192.0.2.1\"]\n"
            )),
            "syslog.sender[0]: `hosts`, the host names its messages may give (`*` for any), can't be empty"
        );
        assert_eq!(
            refused(&format!(
                "[syslog]\n{tls}[[syslog.sender]]\nhosts = [\"web1\"]\n"
            )),
            "syslog.sender[0]: say how it is known: `addresses`, `certificate` or both"
        );
        assert_eq!(
            refused(&format!(
                "[syslog]\n{tls}[[syslog.sender]]\nhosts = [\"web1\"]\ncertificate = \"web1.example.com\"\n"
            )),
            "syslog.sender[0]: `certificate` needs `client_ca`, the authority that signs it"
        );
        assert_eq!(
            refused(&format!(
                "[syslog]\n{tls}client_ca = \"/ca.pem\"\n[[syslog.sender]]\nhosts = [\"web1\"]\ncertificate = \"not a name\"\n"
            )),
            "syslog.sender[0]: `certificate` \"not a name\" isn't a DNS name"
        );
        assert_eq!(
            refused("[journal_remote]\nlisten = \"0.0.0.0:19532\"\nclient_ca = \"/ca.pem\"\n"),
            "journal_remote: `client_ca` needs TLS: set `cert` and `key` too"
        );
        assert_eq!(
            refused("[syslog]\nlisten = \"0.0.0.0:6514\"\ncert = \"/c.pem\"\n"),
            "syslog: set both `cert` and `key`, or neither"
        );
        assert_eq!(
            refused("[[source]]\nname = \"s\"\nparser = \"sshd\"\nsyslog = {}\n"),
            "source \"s\" reads what [syslog] receives: configure [syslog]"
        );
    }

    #[test]
    fn the_ui_behind_a_trusted_proxy() {
        let ui =
            parse("[ui]\ntrusted_proxies = [\"172.16.0.0/12\"]\nuser_header = \"Remote-User\"\n")
                .unwrap()
                .ui
                .unwrap();
        assert_eq!(ui.listen, "0.0.0.0:8080".parse().unwrap());
        assert_eq!(
            ui.trusted_proxies,
            vec!["172.16.0.0/12".parse::<Net>().unwrap()]
        );
        assert_eq!(ui.user_header.as_deref(), Some("Remote-User"));
        let listen =
            parse("[ui]\nlisten = \"127.0.0.1:7381\"\ntrusted_proxies = [\"127.0.0.1\"]\n")
                .unwrap();
        assert_eq!(listen.ui.unwrap().listen, "127.0.0.1:7381".parse().unwrap());
        // Without a trusted proxy anyone reaching the port would control the hub.
        let Err(Error::Invalid(message)) = parse("[ui]\n") else {
            panic!("a UI without trusted proxies must be refused");
        };
        assert!(message.contains("trusted_proxies"), "{message}");
        assert!(
            parse("[ui]\ntrusted_proxies = [\"10.0.0.0/8\"]\nuser_header = \"two words\"\n")
                .is_err()
        );
    }

    #[test]
    fn the_ui_socket_is_refused_with_where_to_go() {
        for old in [
            "socket = \"/run/barbican-ui/ui.sock\"",
            "socket_group = \"barbican-ui\"",
        ] {
            let Err(Error::Invalid(message)) = parse(&format!(
                "[ui]\ntrusted_proxies = [\"10.0.0.0/8\"]\n{old}\n"
            )) else {
                panic!("{old} must be refused");
            };
            assert!(
                message.contains("ui.listen") && message.contains("trusted_proxies"),
                "{message}"
            );
        }
    }

    #[test]
    fn rejects_mistakes() {
        let regex_without_pattern = r#"
            [[source]]
            name = "a"
            parser = "regex"
            file = { path = "/x" }
        "#;
        assert!(parse(regex_without_pattern).is_err());
        let twice = r#"
            [[source]]
            name = "a"
            parser = "sshd"
            file = { path = "/x" }
            [[source]]
            name = "a"
            parser = "sshd"
            file = { path = "/y" }
        "#;
        assert!(parse(twice).is_err());
        let both_tokens = r#"
            [edge]
            listen = "0.0.0.0:7380"
            [[edge.client]]
            name = "r"
            token = "a"
            token_file = "/b"
        "#;
        assert!(parse(both_tokens).is_err());
        // The edge API on a unix socket only, for an edge on this host; but on something.
        let local = parse("[edge]\nsocket = \"/run/barbican/edge.sock\"").unwrap();
        let edge = local.edge.unwrap();
        assert_eq!(
            (edge.listen, edge.socket.as_deref()),
            (None, Some(Path::new("/run/barbican/edge.sock")))
        );
        assert!(parse("[edge]\n[[edge.client]]\nname = \"r\"\ntoken = \"a\"").is_err());
        assert!(parse("unknown = 1").is_err());
    }

    #[test]
    fn the_firewall_section_is_refused_with_where_to_go() {
        let err = parse("[firewall]\nenabled = false")
            .unwrap_err()
            .to_string();
        assert!(err.contains("barbican-edge"), "{err}");
        assert!(err.contains("/install/upgrading/"), "{err}");
        assert_eq!(Edge::batch_interval(None).as_millis(), 200);
        let edge = parse("[edge]\nsocket = \"/run/barbican/edge.sock\"\nbatch_interval_ms = 0")
            .unwrap()
            .edge;
        assert_eq!(Edge::batch_interval(edge.as_ref()).as_millis(), 0);
    }
}
