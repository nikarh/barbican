//! What the receivers (`[syslog]`, `[journal_remote]`) share: a TCP listener, TLS on it when configured (with client
//! certificates when `client_ca` is set), the senders it answers and the hosts each may send for, and handing what
//! arrives to the sources it is for.

use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

use super::Feeder;
use crate::app::App;
use crate::config::{Receiver, Sender};

/// A sender has this long to finish its TLS handshake.
const HANDSHAKE: Duration = Duration::from_secs(10);

/// A connection, over TLS or not.
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
pub type Connection = Pin<Box<dyn Stream>>;

/// The TLS configuration of a receiver: its certificate, and the authority its senders' certificates are checked
/// against, if any.
fn tls(receiver: &Receiver, name: &str) -> Result<Option<tokio_rustls::TlsAcceptor>, String> {
    let (Some(cert), Some(key)) = (&receiver.cert, &receiver.key) else {
        return Ok(None);
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    let builder = match &receiver.client_ca {
        Some(ca) => {
            let mut roots = rustls::RootCertStore::empty();
            for cert in certs(ca)? {
                roots
                    .add(cert)
                    .map_err(|e| format!("{}: {e}", ca.display()))?;
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .build()
            .map_err(|e| format!("{}: {e}", ca.display()))?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
    let config = builder
        .with_single_cert(certs(cert)?, key)
        .map_err(|e| format!("{name}'s certificate: {e}"))?;
    Ok(Some(tokio_rustls::TlsAcceptor::from(Arc::new(config))))
}

fn certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs = CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("{}: no certificate", path.display()));
    }
    Ok(certs)
}

/// The hosts a connection's messages may be of: those of the senders it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hosts {
    /// A relay's: any, and messages that give none.
    Any,
    These(Arc<[String]>),
}

impl Hosts {
    /// Whether a message giving `host` (or none) is taken.
    pub fn allows(&self, host: Option<&str>) -> bool {
        match self {
            Self::Any => true,
            Self::These(hosts) => {
                host.is_some_and(|h| hosts.iter().any(|m| m.eq_ignore_ascii_case(h)))
            }
        }
    }

    /// Whether a source of `host` (or of any, `None`) may be told of what this connection sends.
    pub fn feeds(&self, host: Option<&str>) -> bool {
        host.is_none() || self.allows(host)
    }
}

/// Whether `sender` connects from `peer`, if it says where it connects from.
fn from(sender: &Sender, peer: SocketAddr) -> bool {
    sender.addresses.is_empty() || sender.addresses.iter().any(|n| n.contains_ip(peer.ip()))
}

/// Whether `certificate` (already checked against `client_ca`) is for the name `sender` says, if it says one.
fn holds(sender: &Sender, certificate: Option<&CertificateDer<'_>>) -> bool {
    let Some(name) = &sender.certificate else {
        return true;
    };
    let (Some(certificate), Ok(name)) = (certificate, ServerName::try_from(name.as_str())) else {
        return false;
    };
    rustls::server::ParsedCertificate::try_from(certificate)
        .and_then(|parsed| rustls::client::verify_server_name(&parsed, &name))
        .is_ok()
}

/// The hosts of the senders a connection from `peer`, with `certificate`, is; `None` if it is none of them.
fn hosts(
    senders: &[Sender],
    peer: SocketAddr,
    certificate: Option<&CertificateDer<'_>>,
) -> Option<Hosts> {
    let mut hosts = Vec::new();
    let mut known = false;
    for sender in senders
        .iter()
        .filter(|s| from(s, peer) && holds(s, certificate))
    {
        known = true;
        if sender.hosts.iter().any(|h| h == "*") {
            return Some(Hosts::Any);
        }
        hosts.extend(sender.hosts.iter().cloned());
    }
    known.then(|| Hosts::These(hosts.into()))
}

/// A receiver's listener: what it accepts are the senders it knows, through TLS if configured.
pub struct Listener {
    tcp: tokio::net::TcpListener,
    tls: Option<tokio_rustls::TlsAcceptor>,
    senders: Arc<[Sender]>,
}

impl Listener {
    /// Binds (waiting for the address to be free) after reading the certificates; an error is about those.
    pub async fn bind(receiver: &Receiver, name: &str) -> Result<Self, String> {
        let tls = tls(receiver, name)?;
        let tcp = crate::run::bind(receiver.listen, name).await;
        Ok(Self {
            tcp,
            tls,
            senders: receiver.senders.clone().into(),
        })
    }

    #[cfg(test)]
    pub fn address(&self) -> SocketAddr {
        self.tcp.local_addr().unwrap()
    }

    /// Whether a sender may connect from `peer`: one that connects from anywhere is known by its certificate.
    fn allows(&self, peer: SocketAddr) -> bool {
        self.senders.iter().any(|s| from(s, peer))
    }

    /// Hands each connection of a known sender, its handshake done, to `handle` with the hosts it may send for, in
    /// a task of its own.
    pub async fn serve<F, Fut>(self, name: &'static str, handle: F)
    where
        F: Fn(Connection, SocketAddr, Hosts) -> Fut + Clone + Send + 'static,
        Fut: Future<Output = ()> + Send,
    {
        loop {
            let (tcp, peer) = match self.tcp.accept().await {
                Ok(accepted) => accepted,
                Err(e) => {
                    tracing::warn!(error = %e, "{name}: accepting a connection failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            // Before anything is read: the address is known already.
            if !self.allows(peer) {
                tracing::warn!(%peer, "{name}: refused a connection from an address no sender connects from");
                continue;
            }
            let tls = self.tls.clone();
            let senders = Arc::clone(&self.senders);
            let handle = handle.clone();
            tokio::spawn(async move {
                let (connection, hosts): (Connection, _) = match tls {
                    None => (Box::pin(tcp), hosts(&senders, peer, None)),
                    Some(tls) => match tokio::time::timeout(HANDSHAKE, tls.accept(tcp)).await {
                        Ok(Ok(stream)) => {
                            let certificate = stream
                                .get_ref()
                                .1
                                .peer_certificates()
                                .and_then(<[_]>::first);
                            let hosts = hosts(&senders, peer, certificate);
                            (Box::pin(stream), hosts)
                        }
                        Ok(Err(e)) => {
                            tracing::warn!(%peer, error = %e, "{name}: a TLS handshake failed");
                            return;
                        }
                        Err(_) => return,
                    },
                };
                let Some(hosts) = hosts else {
                    tracing::warn!(%peer, "{name}: refused a sender whose certificate is for none of the senders");
                    return;
                };
                handle(connection, peer, hosts).await;
            });
        }
    }
}

/// Warns, once per connection, of messages of hosts its sender doesn't send for.
pub struct Strays {
    peer: SocketAddr,
    name: &'static str,
    warned: bool,
}

impl Strays {
    pub fn new(name: &'static str, peer: SocketAddr) -> Self {
        Self {
            peer,
            name,
            warned: false,
        }
    }

    /// Notes a message of `host` that was dropped.
    pub fn dropped(&mut self, host: Option<&str>) {
        if !self.warned {
            self.warned = true;
            tracing::warn!(
                peer = %self.peer,
                host = host.unwrap_or("(none)"),
                "{}: dropped a message of a host its sender doesn't send for (warned once per connection)",
                self.name
            );
        }
    }
}

/// What a receiver hands a source.
enum Item {
    /// A line, and its time (unix seconds).
    Line(String, i64),
    /// A line longer than [`crate::lines::MAX`], skipped.
    TooLong,
}

/// The sources a receiver hands lines to, each with what it takes.
pub struct Routes<F> {
    routes: Vec<(F, mpsc::Sender<Item>)>,
}

impl<F> Default for Routes<F> {
    fn default() -> Self {
        Self { routes: Vec::new() }
    }
}

impl<F> Routes<F> {
    /// Adds a source: its lines go to a task of its own, so that a source slow to take them holds back only its
    /// senders.
    pub fn add(&mut self, filter: F, mut feeder: Feeder) {
        let (tx, mut rx) = mpsc::channel::<Item>(1024);
        self.routes.push((filter, tx));
        tokio::spawn(async move {
            while let Some(item) = rx.recv().await {
                match item {
                    Item::Line(line, at) => {
                        if !feeder.line(&line, at).await {
                            return;
                        }
                    }
                    Item::TooLong => feeder.too_long(),
                }
            }
        });
    }

    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// Hands a line to every source `takes` says takes it. `false` when no source can take lines any more.
    pub async fn send(&self, takes: impl Fn(&F) -> bool, line: &str, at: i64) -> bool {
        self.hand(takes, || Item::Line(line.to_owned(), at)).await
    }

    /// Tells every source `takes` says takes it that a line longer than [`crate::lines::MAX`] was skipped.
    pub async fn too_long(&self, takes: impl Fn(&F) -> bool) -> bool {
        self.hand(takes, || Item::TooLong).await
    }

    async fn hand(&self, takes: impl Fn(&F) -> bool, item: impl Fn() -> Item) -> bool {
        let mut open = false;
        for (filter, tx) in &self.routes {
            if takes(filter) {
                open |= tx.send(item()).await.is_ok();
            } else {
                open |= !tx.is_closed();
            }
        }
        open
    }
}

/// Marks a receiver's sources connected once it listens, or failed if it can't.
pub fn status(app: &App, names: &[String], error: Option<&str>) {
    if let Some(error) = error {
        tracing::error!(error, "A receiver can't start");
    }
    if let Ok(mut sources) = app.sources.lock() {
        for name in names {
            if let Some(status) = sources.get_mut(name) {
                status.connected = error.is_none();
                status.error = error.map(str::to_owned);
            }
        }
    }
}

#[cfg(test)]
pub mod tests {
    use std::fmt::Write as _;
    use std::path::PathBuf;

    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
        KeyPair,
    };

    use super::*;
    use crate::signal::Hit;

    /// A failed root login, which the default rules ban for.
    pub fn failed_root(ip: &str) -> String {
        format!("Failed password for root from {ip} port 4242 ssh2")
    }

    /// A hub whose sources are `sources`, a feeder for each (by name) and where their hits go.
    pub async fn hub(sources: &[&str]) -> (Vec<Feeder>, mpsc::Receiver<Hit>) {
        let mut toml = String::new();
        for name in sources {
            let _ = writeln!(
                toml,
                "[[source]]\nname = \"{name}\"\nparser = \"sshd\"\nfile = {{ path = \"/dev/null\" }}"
            );
        }
        let config: crate::config::Config =
            toml::from_str(&format!("[geoip]\ndownload = false\n{toml}")).unwrap();
        let db = crate::db::Db::memory().await;
        crate::run::seed(&db).await.unwrap();
        let app = App::new(config, db, crate::app::http_client());
        crate::run::load(&app).await.unwrap();
        crate::publish::rebuild_rules(&app);
        let (tx, rx) = mpsc::channel(16);
        let feeders = app
            .config
            .sources
            .iter()
            .enumerate()
            .map(|(i, source)| {
                let parser = crate::parse::Parser::for_source(source).unwrap();
                Feeder::new(
                    Arc::clone(&app),
                    u16::try_from(i).unwrap(),
                    source,
                    parser,
                    tx.clone(),
                )
            })
            .collect();
        (feeders, rx)
    }

    /// The next hit, if one comes soon.
    pub async fn hit(rx: &mut mpsc::Receiver<Hit>) -> Option<Hit> {
        tokio::time::timeout(Duration::from_millis(500), rx.recv())
            .await
            .ok()
            .flatten()
    }

    /// A certificate authority, the receiver's certificate signed by it (for `localhost`), and a sender's.
    pub struct Pki {
        dir: PathBuf,
        pub ca: PathBuf,
        pub cert: PathBuf,
        pub key: PathBuf,
        authority: CertifiedIssuer<'static, KeyPair>,
        /// The sender's certificate and key, signed by `ca`.
        pub sender: (CertificateDer<'static>, PrivateKeyDer<'static>),
    }

    impl Drop for Pki {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn authority() -> CertifiedIssuer<'static, KeyPair> {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        CertifiedIssuer::self_signed(params, KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap())
            .unwrap()
    }

    /// A sender's certificate for `name`, signed by `by`.
    fn signed(
        by: &CertifiedIssuer<'static, KeyPair>,
        name: &str,
    ) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = params.signed_by(&key, by).unwrap();
        (
            cert.der().clone(),
            PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
        )
    }

    impl Pki {
        pub fn new() -> Self {
            static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let dir = std::env::temp_dir().join(format!(
                "barbican-pki-{}-{}",
                std::process::id(),
                N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let authority = authority();
            let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
            let cert = CertificateParams::new(vec!["localhost".to_owned()])
                .unwrap()
                .signed_by(&key, &authority)
                .unwrap();
            let paths = (
                dir.join("ca.pem"),
                dir.join("cert.pem"),
                dir.join("key.pem"),
            );
            std::fs::write(&paths.0, authority.pem()).unwrap();
            std::fs::write(&paths.1, cert.pem()).unwrap();
            std::fs::write(&paths.2, key.serialize_pem()).unwrap();
            let sender = signed(&authority, "sender");
            Self {
                dir,
                ca: paths.0,
                cert: paths.1,
                key: paths.2,
                authority,
                sender,
            }
        }

        /// The sender's certificate and key.
        pub fn identity(&self) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
            (self.sender.0.clone(), self.sender.1.clone_key())
        }

        /// A sender's certificate of another authority.
        pub fn stranger() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
            signed(&authority(), "sender")
        }

        /// A certificate of the authority, for another name than the sender's.
        pub fn named(&self, name: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
            signed(&self.authority, name)
        }

        /// Connects over TLS, trusting the authority, with a certificate if given.
        pub async fn connect(
            &self,
            to: SocketAddr,
            identity: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
        ) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(self.authority.der().clone()).unwrap();
            let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
            let config = match identity {
                Some((cert, key)) => builder.with_client_auth_cert(vec![cert], key).unwrap(),
                None => builder.with_no_client_auth(),
            };
            let tcp = tokio::net::TcpStream::connect(to).await?;
            tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect("localhost".try_into().unwrap(), tcp)
                .await
        }
    }

    /// A sender of `hosts`, connecting from `addresses`, its certificate for `certificate`.
    pub fn sender(hosts: &[&str], addresses: &[&str], certificate: Option<&str>) -> Sender {
        Sender {
            hosts: hosts.iter().map(|h| (*h).to_owned()).collect(),
            addresses: addresses.iter().map(|n| n.parse().unwrap()).collect(),
            certificate: certificate.map(str::to_owned),
        }
    }

    pub fn receiver(senders: Vec<Sender>, pki: Option<&Pki>, client_ca: bool) -> Receiver {
        let mut receiver: Receiver = toml::from_str("listen = \"127.0.0.1:0\"").unwrap();
        receiver.cert = pki.map(|p| p.cert.clone());
        receiver.key = pki.map(|p| p.key.clone());
        receiver.client_ca = pki.filter(|_| client_ca).map(|p| p.ca.clone());
        receiver.senders = senders;
        receiver
    }

    #[test]
    fn the_hosts_of_the_senders_a_connection_is() {
        let pki = Pki::new();
        let senders = [
            sender(&["web1"], &["192.0.2.0/24"], None),
            sender(&["Web2"], &[], Some("sender")),
            sender(&["db1"], &["198.51.100.1"], Some("sender")),
            sender(&["*"], &["203.0.113.0/24"], None),
        ];
        let peer = |ip: &str| SocketAddr::new(ip.parse().unwrap(), 4242);
        let these = |hosts: &[&str]| {
            Some(Hosts::These(
                hosts.iter().map(|h| (*h).to_owned()).collect(),
            ))
        };
        let (certificate, _) = pki.identity();
        let (stranger, _) = pki.named("other");
        // By address alone, with no certificate or one of another name.
        assert_eq!(hosts(&senders, peer("192.0.2.7"), None), these(&["web1"]));
        assert_eq!(
            hosts(&senders, peer("192.0.2.7"), Some(&stranger)),
            these(&["web1"])
        );
        // By certificate, from anywhere; with both, by both.
        assert_eq!(
            hosts(&senders, peer("192.0.2.7"), Some(&certificate)),
            these(&["web1", "Web2"])
        );
        assert_eq!(
            hosts(&senders, peer("198.51.100.1"), Some(&certificate)),
            these(&["Web2", "db1"])
        );
        assert_eq!(hosts(&senders, peer("198.51.100.1"), Some(&stranger)), None);
        assert_eq!(hosts(&senders, peer("198.51.100.2"), None), None);
        // A relay's.
        assert_eq!(hosts(&senders, peer("203.0.113.5"), None), Some(Hosts::Any));

        let web = these(&["web1", "Web2"]).unwrap();
        assert!(web.allows(Some("WEB1")) && web.allows(Some("web2")));
        assert!(!web.allows(Some("db1")) && !web.allows(None));
        assert!(web.feeds(None) && web.feeds(Some("web2")) && !web.feeds(Some("db1")));
        assert!(Hosts::Any.allows(None) && Hosts::Any.allows(Some("db1")));
    }
}
