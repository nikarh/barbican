//! Which requests reach the UI and its API: only those an authenticating reverse proxy forwarded. The UI is full
//! control over the hub (what it bans, allows and blocks), so a request must come from one of the proxy's addresses
//! (`ui.trusted_proxies`) and, with `ui.user_header`, name the user the proxy authenticated (Authelia's forward auth
//! sets `Remote-User`). `/healthz` is always answered: a container's healthcheck asks it.

use std::net::{IpAddr, SocketAddr};

use axum::Router;
use axum::extract::{ConnectInfo, Request};
use axum::http::{HeaderMap, HeaderName, StatusCode};
use axum::middleware::Next;
use axum::response::IntoResponse;

use barbican_common::net::Net;

#[derive(Debug, Clone)]
pub struct Access {
    trusted: Vec<Net>,
    header: Option<HeaderName>,
}

impl Access {
    /// Only requests from `trusted` addresses (at least one), carrying a non-empty `header` when one is given.
    pub fn new(trusted: Vec<Net>, header: Option<&str>) -> Result<Self, String> {
        if trusted.is_empty() {
            return Err(
                "ui.trusted_proxies is required: the addresses of the reverse proxy that authenticates users \
                 (whoever else reached the UI would control the hub)"
                    .to_owned(),
            );
        }
        let header = header
            .map(|h| {
                HeaderName::try_from(h.trim()).map_err(|e| format!("ui.user_header {h:?}: {e}"))
            })
            .transpose()?;
        Ok(Self { trusted, header })
    }

    /// Whether a request for `path` from `peer` with `headers` may pass.
    fn admits(&self, path: &str, peer: IpAddr, headers: &HeaderMap) -> bool {
        if path == "/healthz" {
            return true;
        }
        // An IPv4 peer of a dual-stack socket arrives as ::ffff:a.b.c.d.
        let peer = match peer {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(peer, IpAddr::V4),
            v4 @ IpAddr::V4(_) => v4,
        };
        self.trusted.iter().any(|n| n.contains_ip(peer))
            && self.header.as_ref().is_none_or(|header| {
                headers
                    .get(header)
                    .is_some_and(|v| !v.as_bytes().trim_ascii().is_empty())
            })
    }

    /// What to warn about when the UI starts.
    fn warnings(&self) -> Vec<&'static str> {
        let mut warnings = Vec::new();
        if self.header.is_none() {
            warnings.push(
                "No ui.user_header: any request from the trusted proxies' addresses passes, authenticated or not",
            );
        }
        if self.trusted.iter().any(|n| {
            n.contains_ip(IpAddr::from([127, 0, 0, 1]))
                || n.contains_ip(IpAddr::from([0u16, 0, 0, 0, 0, 0, 0, 1]))
        }) {
            warnings.push(
                "ui.trusted_proxies has a loopback address: any program on this host can reach the UI as the proxy. \
                 Run the hub in a container, on a network only the reverse proxy reaches",
            );
        }
        warnings
    }

    /// `router`, behind this access check: what it doesn't admit is refused before anything else sees it.
    pub fn guard<S: Clone + Send + Sync + 'static>(self, router: Router<S>) -> Router<S> {
        tracing::info!(trusted = ?self.trusted, header = ?self.header, "The UI answers only requests a trusted proxy forwarded");
        for warning in self.warnings() {
            tracing::warn!("{warning}");
        }
        let access = std::sync::Arc::new(self);
        router.layer(axum::middleware::from_fn(
            move |ConnectInfo(peer): ConnectInfo<SocketAddr>, request: Request, next: Next| {
                let access = std::sync::Arc::clone(&access);
                async move {
                    if access.admits(request.uri().path(), peer.ip(), request.headers()) {
                        next.run(request).await
                    } else {
                        tracing::warn!(peer = %peer, path = request.uri().path(), "Refused a request not forwarded by a trusted proxy with a user");
                        (StatusCode::FORBIDDEN, "forbidden\n").into_response()
                    }
                }
            },
        ))
    }
}

/// `barbican healthcheck`: a plain HTTP GET of `path` at `address`, healthy on a 200 (an image `FROM scratch` has no
/// curl).
pub fn healthcheck(address: SocketAddr, path: &str) -> bool {
    use std::io::{Read, Write};
    let Ok(mut stream) =
        std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_secs(3))
    else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let request = format!("GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n");
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut head = [0u8; 12];
    stream.read_exact(&mut head).is_ok() && head.starts_with(b"HTTP/1.1 200")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;

    fn net(s: &str) -> Net {
        s.parse().unwrap()
    }

    #[test]
    fn needs_a_trusted_proxy_and_a_valid_header() {
        assert!(Access::new(Vec::new(), Some("Remote-User")).is_err());
        assert!(Access::new(Vec::new(), None).is_err());
        assert!(Access::new(vec![net("10.0.0.0/8")], Some("bad header")).is_err());
    }

    #[test]
    fn warns_of_a_missing_header_and_of_loopback() {
        let quiet = Access::new(vec![net("198.51.100.0/24")], Some("Remote-User")).unwrap();
        assert_eq!(quiet.warnings(), Vec::<&str>::new());
        let open = Access::new(vec![net("0.0.0.0/0")], None).unwrap();
        assert_eq!(open.warnings().len(), 2, "{:?}", open.warnings());
        assert_eq!(
            Access::new(vec![net("::1")], Some("Remote-User"))
                .unwrap()
                .warnings()
                .len(),
            1
        );
    }

    /// Requests over a real connection to a router behind the access check: the peer address is the connection's.
    async fn serve(access: Access) -> SocketAddr {
        let router: Router = access.guard(
            Router::new()
                .route("/api/ws", get(|| async { "api" }))
                .route("/healthz", get(|| async { "ok" }))
                .fallback(|| async { "page" }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
        });
        address
    }

    async fn status(address: SocketAddr, path: &str, user: Option<&str>) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let user = user.map_or(String::new(), |u| format!("Remote-User: {u}\r\n"));
        let request = format!("GET {path} HTTP/1.1\r\nHost: x\r\n{user}Connection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        response[9..12].parse().unwrap()
    }

    #[tokio::test]
    async fn admits_only_a_trusted_proxy_naming_a_user() {
        // This test's connections come from 127.0.0.1, the trusted proxy.
        let trusted =
            serve(Access::new(vec![net("127.0.0.0/8")], Some("Remote-User")).unwrap()).await;
        assert_eq!(status(trusted, "/api/ws", Some("alice")).await, 200);
        assert_eq!(status(trusted, "/", Some("alice")).await, 200);
        assert_eq!(status(trusted, "/api/ws", None).await, 403);
        assert_eq!(status(trusted, "/", Some("  ")).await, 403);

        // From an address that isn't the proxy's: refused, user or not, but the healthcheck answers.
        let elsewhere =
            serve(Access::new(vec![net("198.51.100.0/24")], Some("Remote-User")).unwrap()).await;
        assert_eq!(status(elsewhere, "/api/ws", Some("alice")).await, 403);
        assert_eq!(status(elsewhere, "/", Some("alice")).await, 403);
        assert_eq!(status(elsewhere, "/healthz", None).await, 200);
        // Blocking, as the command is: off the runtime that serves.
        let check =
            |path: &'static str| tokio::task::spawn_blocking(move || healthcheck(elsewhere, path));
        assert!(check("/healthz").await.unwrap());
        assert!(!check("/api/ws").await.unwrap());

        // Without a user header, the proxy's address is enough.
        let addresses = serve(Access::new(vec![net("127.0.0.1")], None).unwrap()).await;
        assert_eq!(status(addresses, "/api/ws", None).await, 200);
    }

    #[test]
    fn a_dual_stack_socket_maps_ipv4() {
        let access = Access::new(vec![net("198.51.100.248/29")], None).unwrap();
        assert!(access.admits(
            "/api/ws",
            "::ffff:198.51.100.249".parse().unwrap(),
            &HeaderMap::new()
        ));
        assert!(!access.admits(
            "/api/ws",
            "::ffff:198.51.100.1".parse().unwrap(),
            &HeaderMap::new()
        ));
    }
}
