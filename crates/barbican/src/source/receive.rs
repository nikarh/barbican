//! What the receivers (`[syslog]`, `[journal_remote]`) share: a TCP listener, TLS on it when configured (with client
//! certificates when `client_ca` is set), the senders it answers, and handing what arrives to the sources it is for.

use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use barbican_common::net::Net;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

use super::Feeder;
use crate::app::App;
use crate::config::Receiver;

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

/// A receiver's listener: what it accepts are senders it allows, through TLS if configured.
pub struct Listener {
    tcp: tokio::net::TcpListener,
    tls: Option<tokio_rustls::TlsAcceptor>,
    allow: Vec<Net>,
}

impl Listener {
    /// Binds (waiting for the address to be free) after reading the certificates; an error is about those.
    pub async fn bind(receiver: &Receiver, name: &str) -> Result<Self, String> {
        let tls = tls(receiver, name)?;
        let tcp = crate::run::bind(receiver.listen, name).await;
        Ok(Self {
            tcp,
            tls,
            allow: receiver.allow.clone(),
        })
    }

    #[cfg(test)]
    pub fn address(&self) -> SocketAddr {
        self.tcp.local_addr().unwrap()
    }

    /// With `allow` empty, a sender is known by its certificate alone (checked as TLS was configured).
    fn allows(&self, peer: SocketAddr) -> bool {
        self.allow.is_empty() || self.allow.iter().any(|n| n.contains_ip(peer.ip()))
    }

    /// Hands each allowed connection, its handshake done, to `handle`, in a task of its own.
    pub async fn serve<F, Fut>(self, name: &'static str, handle: F)
    where
        F: Fn(Connection, SocketAddr) -> Fut + Clone + Send + 'static,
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
            if !self.allows(peer) {
                tracing::warn!(%peer, "{name}: a sender outside `allow` was refused");
                continue;
            }
            let tls = self.tls.clone();
            let handle = handle.clone();
            tokio::spawn(async move {
                let connection: Connection = match tls {
                    None => Box::pin(tcp),
                    Some(tls) => match tokio::time::timeout(HANDSHAKE, tls.accept(tcp)).await {
                        Ok(Ok(stream)) => Box::pin(stream),
                        Ok(Err(e)) => {
                            tracing::warn!(%peer, error = %e, "{name}: a TLS handshake failed");
                            return;
                        }
                        Err(_) => return,
                    },
                };
                handle(connection, peer).await;
            });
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
        CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
    }

    /// A sender's certificate, signed by `by`.
    fn sender(
        by: &CertifiedIssuer<'static, KeyPair>,
    ) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let mut params = CertificateParams::new(vec!["sender".to_owned()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let key = KeyPair::generate().unwrap();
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
            let key = KeyPair::generate().unwrap();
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
            let sender = sender(&authority);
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
            sender(&authority())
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

    pub fn receiver(allow: &[&str], pki: Option<&Pki>, client_ca: bool) -> Receiver {
        Receiver {
            listen: "127.0.0.1:0".parse().unwrap(),
            cert: pki.map(|p| p.cert.clone()),
            key: pki.map(|p| p.key.clone()),
            client_ca: pki.filter(|_| client_ca).map(|p| p.ca.clone()),
            allow: allow.iter().map(|n| n.parse().unwrap()).collect(),
        }
    }
}
