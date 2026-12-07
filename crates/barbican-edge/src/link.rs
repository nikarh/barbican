//! The edge's connection to a hub, carrying the frames of `barbican_common::edge::wire`:
//!
//! - `https://`: TLS with the hub's certificate pinned by its SHA-256 fingerprint. Hubs' certificates are their
//!   own (self-signed, made on their first start): no CA, no host names, just the fingerprint, which
//!   `barbican edge-fingerprint` prints on the hub.
//! - `unix:`: the hub's unix socket on the same host (`edge.socket`), without TLS. The kernel says which user made
//!   the socket (`SO_PEERCRED`); only one made by the configured user is spoken to, so a socket some other program
//!   put in its place (a link to another service's socket, say) never gets the token.
//!
//! Blocking, without a thread of its own for reading: [`Link::wait`] sleeps in `poll` until the hub sends
//! something, the daemon has something to send (its wake socket), or a deadline.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use barbican_common::edge::wire;
use rustix::event::{PollFd, PollFlags, poll};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};

/// The SHA-256 of a certificate (DER), as `barbican edge-fingerprint` writes it: hex pairs joined by colons.
#[must_use]
pub fn fingerprint(der: &[u8]) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, der);
    digest
        .as_ref()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Reads a fingerprint as written, with or without colons, in either case.
pub fn parse_fingerprint(text: &str) -> Result<[u8; 32], String> {
    let hex: String = text
        .trim()
        .trim_start_matches("SHA256:")
        .chars()
        .filter(|c| *c != ':')
        .collect();
    if hex.len() != 64 {
        return Err(format!("not a SHA-256 fingerprint: {text:?}"));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        let pair = hex.get(i * 2..i * 2 + 2).ok_or("bad fingerprint")?;
        *byte = u8::from_str_radix(pair, 16)
            .map_err(|_| format!("not a SHA-256 fingerprint: {text:?}"))?;
    }
    Ok(out)
}

/// Accepts exactly the certificate with this fingerprint; its signatures are checked as usual.
#[derive(Debug)]
struct Pinned {
    fingerprint: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, end_entity.as_ref());
        // Public data: no need for a constant-time comparison.
        if digest.as_ref() == self.fingerprint {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "the hub's certificate is {}, not the configured fingerprint",
                fingerprint(end_entity.as_ref())
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Where a hub is, and how it is recognised.
pub enum Client {
    Tls {
        host: String,
        port: u16,
        tls: Arc<ClientConfig>,
    },
    Unix {
        path: PathBuf,
        /// The user the hub runs as: only a socket made by it is trusted.
        uid: u32,
    },
}

enum Transport {
    Tls {
        tls: Box<ClientConnection>,
        tcp: TcpStream,
    },
    Unix(UnixStream),
}

/// Appends what arrived to `incoming`, of which `taken` bytes were taken.
fn push(incoming: &mut Vec<u8>, taken: &mut usize, bytes: &[u8]) -> Result<(), String> {
    if incoming.len() - *taken > wire::MAX_FRAME * 4 {
        return Err("the hub sends faster than this edge takes it in".to_owned());
    }
    // What was taken goes, before the buffer would grow for it.
    if *taken > 0 && incoming.len() + bytes.len() > incoming.capacity() {
        incoming.drain(..*taken);
        *taken = 0;
    }
    incoming.extend_from_slice(bytes);
    Ok(())
}

/// What one read takes at most.
const CHUNK: usize = 64 * 1024;
/// What `incoming` keeps of its capacity once it is empty.
const KEPT: usize = 256 * 1024;

/// One connection to a hub.
pub struct Link {
    transport: Transport,
    /// What arrived and isn't a whole frame yet, or wasn't taken yet: from `taken` on.
    incoming: Vec<u8>,
    /// How much of `incoming` was taken: frames are taken from the front without moving the rest each time.
    taken: usize,
    /// What a read goes into, kept from one to the next.
    chunk: Vec<u8>,
    /// The hub closed the connection: once the frames before are taken, there is nothing more.
    closed: bool,
}

/// The path of a `unix:` URL: `unix:/run/x.sock` or `unix:///run/x.sock`.
#[must_use]
pub fn unix_path(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("unix:")?;
    Some(rest.strip_prefix("//").unwrap_or(rest))
}

impl Client {
    /// For `unix:<path>`, with the user the hub runs as.
    pub fn unix(url: &str, uid: u32) -> Result<Self, String> {
        let path = unix_path(url).ok_or_else(|| format!("{url}: not a unix: URL"))?;
        if !path.starts_with('/') {
            return Err(format!("{url}: the socket's path must be absolute"));
        }
        Ok(Self::Unix {
            path: PathBuf::from(path),
            uid,
        })
    }

    /// For `https://<host>[:<port>]`, with the hub's certificate fingerprint.
    pub fn new(url: &str, fingerprint: &str) -> Result<Self, String> {
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| format!("{url}: only https:// (the edge API is TLS only)"))?;
        let authority = rest.trim_end_matches('/');
        if authority.contains('/') {
            return Err(format!("{url}: no path (the edge API has none)"));
        }
        let (host, port) = match authority.rsplit_once(':') {
            // [2001:db8::1]:7380, or host:7380
            Some((h, p)) if !h.ends_with(':') && p.chars().all(|c| c.is_ascii_digit()) => (
                h.trim_start_matches('[').trim_end_matches(']'),
                p.parse().map_err(|_| format!("{url}: bad port"))?,
            ),
            _ => (authority.trim_start_matches('[').trim_end_matches(']'), 443),
        };
        if host.is_empty() {
            return Err(format!("{url}: no host"));
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = Pinned {
            fingerprint: parse_fingerprint(fingerprint)?,
            provider: Arc::clone(&provider),
        };
        let tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        Ok(Self::Tls {
            host: host.to_owned(),
            port,
            tls: Arc::new(tls),
        })
    }

    /// Connects: completes the TLS handshake, or checks who made the unix socket.
    pub fn connect(&self) -> Result<Link, String> {
        match self {
            Self::Tls { host, port, tls } => connect_tls(host, *port, tls),
            Self::Unix { path, uid } => connect_unix(path, *uid),
        }
    }
}

fn connect_unix(path: &Path, uid: u32) -> Result<Link, String> {
    let stream = UnixStream::connect(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let owner = rustix::net::sockopt::socket_peercred(&stream)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .uid
        .as_raw();
    if owner != uid {
        return Err(format!(
            "{}: the socket belongs to user {owner}, not the hub's ({uid}): not speaking to it",
            path.display()
        ));
    }
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .and_then(|()| stream.set_write_timeout(Some(wire::SILENCE)))
        .map_err(|e| e.to_string())?;
    Ok(Link {
        transport: Transport::Unix(stream),
        incoming: Vec::new(),
        taken: 0,
        chunk: Vec::new(),
        closed: false,
    })
}

fn connect_tls(host: &str, port: u16, config: &Arc<ClientConfig>) -> Result<Link, String> {
    {
        let address = (host, port)
            .to_socket_addrs()
            .map_err(|e| format!("{host}: {e}"))?
            .next()
            .ok_or_else(|| format!("{host}: no address"))?;
        let tcp = TcpStream::connect_timeout(&address, Duration::from_secs(10))
            .map_err(|e| format!("{address}: {e}"))?;
        // Reads only happen once poll said there is something; writes may wait for the hub to read.
        tcp.set_read_timeout(Some(Duration::from_secs(10)))
            .and_then(|()| tcp.set_write_timeout(Some(wire::SILENCE)))
            .and_then(|()| tcp.set_nodelay(true))
            .map_err(|e| e.to_string())?;
        // The name only matters for SNI: the certificate is checked by its fingerprint.
        let name = ServerName::try_from(host.to_owned())
            .or_else(|_| ServerName::try_from("barbican".to_owned()))
            .map_err(|e| e.to_string())?;
        let mut tls = ClientConnection::new(Arc::clone(config), name).map_err(|e| e.to_string())?;
        let mut tcp = tcp;
        while tls.is_handshaking() {
            tls.complete_io(&mut tcp).map_err(|e| e.to_string())?;
        }
        let mut link = Link {
            transport: Transport::Tls {
                tls: Box::new(tls),
                tcp,
            },
            incoming: Vec::new(),
            taken: 0,
            chunk: Vec::new(),
            closed: false,
        };
        // Anything that came with the handshake's last records.
        link.take_plaintext()?;
        Ok(link)
    }
}

impl Link {
    /// Sends frames (whole ones).
    pub fn send(&mut self, frames: &[u8]) -> Result<(), String> {
        match &mut self.transport {
            Transport::Tls { tls, .. } => {
                tls.writer().write_all(frames).map_err(|e| e.to_string())?;
                self.flush()
            }
            Transport::Unix(stream) => stream.write_all(frames).map_err(|e| e.to_string()),
        }
    }

    fn flush(&mut self) -> Result<(), String> {
        if let Transport::Tls { tls, tcp } = &mut self.transport {
            while tls.wants_write() {
                tls.write_tls(tcp).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    /// The next whole frame that arrived (its type and payload), if any.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, String> {
        let rest = self.incoming.get(self.taken..).unwrap_or_default();
        let Some(n) = wire::complete(rest).map_err(|e| e.to_string())? else {
            if self.closed {
                return Err("the hub closed the connection".to_owned());
            }
            return Ok(None);
        };
        let frame = rest.get(4..n).unwrap_or_default().to_vec();
        self.taken += n;
        if self.taken == self.incoming.len() {
            self.incoming.clear();
            self.taken = 0;
            // A list's frames come in a burst of megabytes: not kept for the bans that come after.
            if self.incoming.capacity() > KEPT {
                self.incoming.shrink_to(KEPT);
            }
        }
        Ok(Some(frame))
    }

    /// Sleeps until the hub sent something (then reads it, see [`Link::next_frame`]), `wake` is readable (then
    /// drains it), or `timeout` passed.
    pub fn wait(&mut self, wake: &UnixStream, timeout: Duration) -> Result<(), String> {
        let timeout = rustix::event::Timespec::try_from(timeout).map_err(|e| e.to_string())?;
        let (hub, woken) = {
            let socket = match &self.transport {
                Transport::Tls { tcp, .. } => tcp.as_fd(),
                Transport::Unix(stream) => stream.as_fd(),
            };
            let mut fds = [
                PollFd::new(&socket, PollFlags::IN),
                PollFd::new(wake, PollFlags::IN),
            ];
            match poll(&mut fds, Some(&timeout)) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.to_string()),
            }
            let [hub, woken] = fds;
            (!hub.revents().is_empty(), !woken.revents().is_empty())
        };
        if woken {
            let mut sink = [0u8; 64];
            let _ = (&*wake).read(&mut sink);
        }
        if hub {
            self.receive()?;
        }
        Ok(())
    }

    /// Reads what the socket has (it said it has something): over TLS, what TLS makes of it.
    fn receive(&mut self) -> Result<(), String> {
        let (tls, tcp) = match &mut self.transport {
            Transport::Tls { tls, tcp } => (tls, tcp),
            Transport::Unix(stream) => {
                // Once: poll said there is something, a second read could wait.
                let mut chunk = std::mem::take(&mut self.chunk);
                chunk.resize(CHUNK, 0);
                let read = stream.read(&mut chunk);
                let result = match read {
                    Ok(0) => {
                        self.closed = true;
                        Ok(())
                    }
                    Ok(n) => push(
                        &mut self.incoming,
                        &mut self.taken,
                        chunk.get(..n).unwrap_or_default(),
                    ),
                    Err(e)
                        if e.kind() == ErrorKind::WouldBlock
                            || e.kind() == ErrorKind::Interrupted =>
                    {
                        Ok(())
                    }
                    Err(e) => Err(e.to_string()),
                };
                self.chunk = chunk;
                return result;
            }
        };
        match tls.read_tls(tcp) {
            Ok(0) => {
                self.closed = true;
                return Ok(());
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {
                return Ok(());
            }
            Err(e) => return Err(e.to_string()),
        }
        let state = tls.process_new_packets().map_err(|e| e.to_string())?;
        self.closed |= state.peer_has_closed();
        self.flush()?;
        self.take_plaintext()
    }

    /// Moves what TLS decrypted to `incoming`.
    fn take_plaintext(&mut self) -> Result<(), String> {
        let Self {
            transport,
            incoming,
            taken,
            chunk,
            ..
        } = self;
        let Transport::Tls { tls, .. } = transport else {
            return Ok(());
        };
        chunk.resize(CHUNK, 0);
        loop {
            match tls.reader().read(chunk) {
                Ok(0) => return Ok(()),
                Ok(n) => push(incoming, taken, chunk.get(..n).unwrap_or_default())?,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(e) => return Err(e.to_string()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints() {
        let f = fingerprint(b"x");
        assert_eq!(f.len(), 95);
        assert_eq!(
            parse_fingerprint(&f).unwrap(),
            parse_fingerprint(&f.replace(':', "").to_lowercase()).unwrap()
        );
        assert!(parse_fingerprint("AB:CD").is_err());
        assert!(parse_fingerprint(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn urls() {
        let fp = "00".repeat(32);
        let at = |c: Client| match c {
            Client::Tls { host, port, .. } => (host, port),
            Client::Unix { .. } => panic!("not TLS"),
        };
        let c = Client::new("https://192.0.2.10:7380", &fp).unwrap();
        assert_eq!(at(c), ("192.0.2.10".to_owned(), 7380));
        let c = Client::new("https://[2001:db8::1]:7380/", &fp).unwrap();
        assert_eq!(at(c), ("2001:db8::1".to_owned(), 7380));
        let c = Client::new("https://hub.example", &fp).unwrap();
        assert_eq!(at(c).1, 443);
        assert!(Client::new("https://192.0.2.10:7380/x", &fp).is_err());
        assert!(Client::new("http://192.0.2.10:7380", &fp).is_err());
        assert!(Client::new("https://192.0.2.10", "nope").is_err());

        assert_eq!(unix_path("unix:/run/b/edge.sock"), Some("/run/b/edge.sock"));
        assert_eq!(
            unix_path("unix:///run/b/edge.sock"),
            Some("/run/b/edge.sock")
        );
        assert_eq!(unix_path("https://x"), None);
        assert!(Client::unix("unix:relative.sock", 0).is_err());
        assert!(matches!(
            Client::unix("unix:///run/b/edge.sock", 65_534).unwrap(),
            Client::Unix { uid: 65_534, .. }
        ));
    }

    /// Frames come out whole and in order however the bytes arrive: many at once, or split across reads.
    #[test]
    fn frames_however_they_arrive() {
        let (ours, mut hub) = UnixStream::pair().unwrap();
        let (wake, _waker) = UnixStream::pair().unwrap();
        let mut link = Link {
            transport: Transport::Unix(ours),
            incoming: Vec::new(),
            taken: 0,
            chunk: Vec::new(),
            closed: false,
        };
        let mut bytes = Vec::new();
        for i in 0..60u32 {
            let nets: Vec<_> = (0..i * 97)
                .map(|n| format!("10.{}.{}.0/24", n / 256, n % 256).parse().unwrap())
                .collect();
            wire::encode_list(&mut bytes, &format!("v{i}"), &nets);
            wire::encode_ping(&mut bytes);
        }
        // The frames, as the hub sent them.
        let mut sent = Vec::new();
        let mut rest = bytes.as_slice();
        while let Some(n) = wire::complete(rest).unwrap() {
            sent.push(rest.get(4..n).unwrap().to_vec());
            rest = rest.get(n..).unwrap();
        }
        // Written in odd pieces from another thread, while this one reads.
        let writer = std::thread::spawn(move || {
            for piece in bytes.chunks(70_001) {
                hub.write_all(piece).unwrap();
            }
            hub
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let mut got = Vec::new();
        while got.len() < sent.len() && std::time::Instant::now() < deadline {
            link.wait(&wake, Duration::from_millis(50)).unwrap();
            while let Some(frame) = link.next_frame().unwrap() {
                got.push(frame);
            }
        }
        drop(writer.join().unwrap());
        assert_eq!(got.len(), sent.len());
        assert_eq!(got, sent);
        // Nothing kept of the burst but a little room.
        assert_eq!(link.incoming.len(), 0);
        assert!(link.incoming.capacity() <= KEPT);
    }

    /// Only a socket made by the hub's user is spoken to; the frames pass both ways otherwise.
    #[test]
    fn unix_sockets_of_the_hubs_user_only() {
        let dir = std::env::temp_dir().join(format!("barbican-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("edge.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let me = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&path).unwrap());
        let url = format!("unix:{}", path.display());

        let err = Client::unix(&url, me.wrapping_add(1))
            .unwrap()
            .connect()
            .err()
            .unwrap();
        assert!(err.contains("not the hub's"));
        drop(listener.accept().unwrap());

        let mut link = Client::unix(&url, me).unwrap().connect().unwrap();
        let (mut hub, _) = listener.accept().unwrap();
        let mut ping = Vec::new();
        wire::encode_ping(&mut ping);
        link.send(&ping).unwrap();
        let mut got = vec![0; ping.len()];
        hub.read_exact(&mut got).unwrap();
        assert_eq!(got, ping);
        hub.write_all(&ping).unwrap();
        let (_wake, wake) = UnixStream::pair().unwrap();
        while link.incoming.len() < ping.len() {
            link.wait(&wake, Duration::from_secs(5)).unwrap();
        }
        assert_eq!(link.next_frame().unwrap(), Some(vec![wire::kind::PING]));
        drop(hub);
        link.wait(&wake, Duration::from_secs(5)).unwrap();
        assert!(link.next_frame().is_err(), "closed");
        let _ = std::fs::remove_dir_all(dir);
    }
}
