//! A container's log, through the Docker API on its unix socket (or a read-only proxy of it), with timestamps. The
//! cursor is the time of the last line read; a stopped, restarted or recreated container is found again by name.
//!
//! The log is a raw stream for a container with a TTY, and multiplexed (each piece with a header naming its stream)
//! for one without. Docker 23 (API 1.42) and later say which in the response's `Content-Type`; only for an older
//! daemon, which doesn't, is the container inspected for its TTY setting. So with a current Docker the hub needs
//! nothing but `GET /containers/<name>/logs`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use tokio::net::UnixStream;

use super::{Backoff, Feeder};

#[derive(Debug)]
struct Error(String);

impl<E: std::fmt::Display> From<E> for Error {
    fn from(e: E) -> Self {
        Self(e.to_string())
    }
}

type Body = hyper::body::Incoming;

async fn get(socket: &Path, path: &str) -> Result<hyper::Response<Body>, Error> {
    let stream = UnixStream::connect(socket).await?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = hyper::Request::get(path)
        .header(hyper::header::HOST, "docker")
        .body(Empty::<Bytes>::new())?;
    Ok(sender.send_request(request).await?)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Inspect {
    config: InspectConfig,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct InspectConfig {
    #[serde(default)]
    tty: bool,
}

/// Whether a container has a TTY, for a Docker too old to say how its log is framed.
async fn inspect(socket: &Path, container: &str) -> Result<Framing, Error> {
    let response = get(socket, &format!("/containers/{container}/json")).await?;
    if !response.status().is_success() {
        return Err(refused(container, "", response).await);
    }
    let body = response.into_body().collect().await?.to_bytes();
    let inspect: Inspect = serde_json::from_slice(&body)?;
    Ok(if inspect.config.tty {
        Framing::Raw
    } else {
        Framing::Multiplexed
    })
}

/// How a container's log stream is framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    /// As the container wrote it: a container with a TTY.
    Raw,
    /// In frames with a header naming the stream (stdout, stderr) and the payload's length.
    Multiplexed,
}

/// The framing a logs response says it has (Docker 23, API 1.42, and later); `None` when it doesn't say.
fn framing<B>(response: &hyper::Response<B>) -> Option<Framing> {
    let content_type = response
        .headers()
        .get(hyper::header::CONTENT_TYPE)?
        .to_str()
        .ok()?;
    match content_type.split(';').next()?.trim() {
        "application/vnd.docker.raw-stream" => Some(Framing::Raw),
        "application/vnd.docker.multiplexed-stream" => Some(Framing::Multiplexed),
        _ => None,
    }
}

/// An error response's status and message.
async fn refused(container: &str, what: &str, response: hyper::Response<Body>) -> Error {
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .map(http_body_util::Collected::to_bytes)
        .unwrap_or_default();
    Error(format!(
        "{container}: {what}HTTP {status} {}",
        String::from_utf8_lossy(&body).trim()
    ))
}

/// Splits Docker's multiplexed stream (8-byte headers: stream, 3 zero bytes, big-endian length) into payloads.
#[derive(Default)]
struct Demux {
    /// The header being read (8 bytes: the stream, and the payload's length).
    header: Vec<u8>,
    /// What is left of the payload being read.
    remaining: usize,
}

impl Demux {
    /// Hands the payloads in `data` to `each` as they come, a frame's payload in as many pieces as it arrives in:
    /// nothing is held but a header.
    fn push<'a>(&mut self, mut data: &'a [u8], mut each: impl FnMut(&'a [u8])) {
        while !data.is_empty() {
            if self.remaining == 0 {
                let (part, rest) = data.split_at((8 - self.header.len()).min(data.len()));
                self.header.extend_from_slice(part);
                data = rest;
                if let Ok([_, _, _, _, size @ ..]) = <[u8; 8]>::try_from(self.header.as_slice()) {
                    self.remaining = u32::from_be_bytes(size) as usize;
                    self.header.clear();
                }
                continue;
            }
            let (payload, rest) = data.split_at(self.remaining.min(data.len()));
            each(payload);
            self.remaining -= payload.len();
            data = rest;
        }
    }
}

/// `since` for the logs request: the saved cursor, or the last hour on the first start.
fn since(cursor: Option<&str>) -> String {
    match cursor {
        Some(c) => c.to_owned(),
        None => (crate::app::now() - 3_600).to_string(),
    }
}

/// The cursor of a line's RFC 3339 time: seconds and nanoseconds, as Docker's `since` takes it.
fn cursor_of(time: &str) -> Option<String> {
    let secs = crate::time::rfc3339(time)?;
    let nanos = time
        .split_once('.')
        .map(|(_, rest)| {
            rest.chars()
                .take_while(char::is_ascii_digit)
                .take(9)
                .collect::<String>()
        })
        .unwrap_or_default();
    Some(format!("{secs}.{nanos:0<9}"))
}

pub async fn run(mut feeder: Feeder, socket: PathBuf, container: String) {
    let mut backoff = Backoff::default();
    let mut cursor = feeder.saved_cursor().await;
    loop {
        match follow(&mut feeder, &socket, &container, &mut cursor, &mut backoff).await {
            Ok(true) => return,
            Ok(false) => {}
            Err(e) => feeder.failed(&e.0),
        }
        feeder.flush_cursor().await;
        backoff.wait().await;
    }
}

/// Follows the container's log until it ends. `Ok(true)` when the engine is gone.
async fn follow(
    feeder: &mut Feeder,
    socket: &Path,
    container: &str,
    cursor: &mut Option<String>,
    backoff: &mut Backoff,
) -> Result<bool, Error> {
    let path = format!(
        "/containers/{container}/logs?follow=1&stdout=1&stderr=1&timestamps=1&since={}",
        since(cursor.as_deref())
    );
    let response = get(socket, &path).await?;
    if !response.status().is_success() {
        return Err(refused(container, "logs: ", response).await);
    }
    let framing = match framing(&response) {
        Some(framing) => framing,
        None => inspect(socket, container).await?,
    };
    feeder.connected();
    let mut body = response.into_body();
    let mut demux = Demux::default();
    let mut split = crate::lines::Splitter::new(feeder.max_line());
    // The lines of what was received, `None` for one too long: no more than one frame's worth.
    let mut lines: Vec<Option<String>> = Vec::new();
    loop {
        let frame = match tokio::time::timeout(Duration::from_secs(3_600), body.frame()).await {
            // Nothing logged for an hour: reconnect, in case the container was replaced quietly.
            Err(_) => return Ok(false),
            Ok(None) => {
                feeder.failed("the container's log ended (stopped?)");
                return Ok(false);
            }
            Ok(Some(frame)) => frame?,
        };
        let Some(data) = frame.data_ref() else {
            continue;
        };
        backoff.reset();
        let mut take = |mut piece: &[u8]| {
            while let Some(ended) = split.next(&mut piece) {
                lines.push((ended == crate::lines::Ended::Line).then(|| split.line().into_owned()));
            }
        };
        match framing {
            Framing::Raw => take(data),
            Framing::Multiplexed => demux.push(data, take),
        }
        for line in lines.drain(..) {
            let Some(line) = line else {
                feeder.too_long();
                continue;
            };
            let Some((time, message)) = line.split_once(' ') else {
                continue;
            };
            let Some(new_cursor) = cursor_of(time) else {
                continue;
            };
            // `since` is inclusive: the line the cursor points at comes again.
            if cursor
                .as_deref()
                .is_some_and(|c| c.len() == new_cursor.len() && c >= new_cursor.as_str())
            {
                continue;
            }
            let at = crate::time::rfc3339(time).unwrap_or_else(crate::app::now);
            if !feeder.line(message, at).await {
                return Ok(true);
            }
            *cursor = Some(new_cursor.clone());
            feeder.cursor(new_cursor).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::super::receive::tests::{failed_root, hit, hub};
    use super::*;

    /// A Docker daemon on a unix socket that answers `GET /containers/<name>/logs` with `log`, with `content_type` if
    /// any, and `GET /containers/<name>/json` with the TTY setting `tty`. The paths asked for are kept.
    struct Daemon {
        dir: PathBuf,
        socket: PathBuf,
        asked: Arc<Mutex<Vec<String>>>,
    }

    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl Daemon {
        fn new(content_type: Option<&'static str>, tty: bool, log: Vec<u8>) -> Self {
            static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let dir = std::env::temp_dir().join(format!(
                "barbican-docker-{}-{}",
                std::process::id(),
                N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let socket = dir.join("docker.sock");
            let listener = tokio::net::UnixListener::bind(&socket).unwrap();
            let asked = Arc::new(Mutex::new(Vec::new()));
            let seen = Arc::clone(&asked);
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let mut request = Vec::new();
                    let mut buf = [0; 1024];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        let n = stream.read(&mut buf).await.unwrap();
                        assert!(n > 0, "the request ended early");
                        request.extend_from_slice(&buf[..n]);
                    }
                    let request = String::from_utf8(request).unwrap();
                    let path = request.split(' ').nth(1).unwrap().to_owned();
                    seen.lock()
                        .unwrap()
                        .push(path.split('?').next().unwrap().to_owned());
                    let (head, body) = if path.ends_with("/json") {
                        (
                            "Content-Type: application/json\r\n".to_owned(),
                            format!(r#"{{"Id":"abc","Config":{{"Tty":{tty}}}}}"#).into_bytes(),
                        )
                    } else {
                        (
                            content_type
                                .map_or_else(String::new, |t| format!("Content-Type: {t}\r\n")),
                            log.clone(),
                        )
                    };
                    let response = format!("HTTP/1.1 200 OK\r\n{head}Connection: close\r\n\r\n");
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.shutdown().await;
                }
            });
            Self { dir, socket, asked }
        }

        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }
    }

    /// A log line as Docker writes it with `timestamps=1`: a failed root login from `ip`.
    fn line(second: u32, ip: &str) -> String {
        format!("2026-11-10T15:42:{second:02}.5Z {}\n", failed_root(ip))
    }

    /// Follows the daemon's log of `web` to its end: the addresses the hits are for, and the paths asked for.
    async fn read(daemon: &Daemon) -> (Vec<String>, Vec<String>) {
        let (mut feeders, mut rx) = hub(&["web"]).await;
        let mut feeder = feeders.pop().unwrap();
        let mut cursor = None;
        let ended = follow(
            &mut feeder,
            &daemon.socket,
            "web",
            &mut cursor,
            &mut Backoff::default(),
        )
        .await;
        assert!(matches!(ended, Ok(false)), "the log ends with the stream");
        let mut ips = Vec::new();
        while let Some(hit) = hit(&mut rx).await {
            ips.push(hit.ip.to_string());
        }
        (ips, daemon.asked())
    }

    #[tokio::test]
    async fn the_framing_is_taken_from_the_content_type_without_inspecting() {
        let multiplexed = [
            frame(1, line(1, "192.0.2.1").as_bytes()),
            frame(2, line(2, "192.0.2.2").as_bytes()),
        ]
        .concat();
        let daemon = Daemon::new(
            Some("application/vnd.docker.multiplexed-stream"),
            true,
            multiplexed,
        );
        assert_eq!(
            read(&daemon).await,
            (
                vec!["192.0.2.1".to_owned(), "192.0.2.2".to_owned()],
                vec!["/containers/web/logs".to_owned()]
            )
        );

        let raw = (line(1, "192.0.2.3") + &line(2, "192.0.2.4")).into_bytes();
        let daemon = Daemon::new(Some("application/vnd.docker.raw-stream"), false, raw);
        assert_eq!(
            read(&daemon).await,
            (
                vec!["192.0.2.3".to_owned(), "192.0.2.4".to_owned()],
                vec!["/containers/web/logs".to_owned()]
            )
        );
    }

    #[tokio::test]
    async fn an_older_docker_that_doesnt_say_is_asked_whether_the_container_has_a_tty() {
        let asked = vec![
            "/containers/web/logs".to_owned(),
            "/containers/web/json".to_owned(),
        ];
        let multiplexed = frame(1, line(1, "192.0.2.5").as_bytes());
        let daemon = Daemon::new(None, false, multiplexed);
        assert_eq!(
            read(&daemon).await,
            (vec!["192.0.2.5".to_owned()], asked.clone())
        );

        let daemon = Daemon::new(None, true, line(1, "192.0.2.6").into_bytes());
        assert_eq!(read(&daemon).await, (vec!["192.0.2.6".to_owned()], asked));
    }

    fn frame(stream: u8, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![stream, 0, 0, 0];
        f.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    #[test]
    fn demultiplexes_split_frames() {
        let mut data = frame(1, b"first\nsec");
        data.extend(frame(2, b"ond\n"));
        let mut demux = Demux::default();
        let mut out = Vec::new();
        // Delivered in awkward pieces.
        for piece in data.chunks(5) {
            demux.push(piece, |p| out.extend_from_slice(p));
        }
        assert_eq!(out, b"first\nsecond\n");
        assert_eq!((demux.header.len(), demux.remaining), (0, 0));
    }

    #[test]
    fn a_huge_frame_is_passed_on_as_it_comes_not_held() {
        // A header announcing 4 GiB - 1: its payload is handed on piece by piece.
        let mut data = vec![1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff];
        data.extend_from_slice(b"abc");
        let mut demux = Demux::default();
        let mut pieces = Vec::new();
        demux.push(&data, |p| pieces.push(p.to_vec()));
        demux.push(b"def", |p| pieces.push(p.to_vec()));
        assert_eq!(pieces, [b"abc".to_vec(), b"def".to_vec()]);
        assert_eq!(demux.remaining, 0xffff_ffff - 6);
    }

    #[test]
    fn cursors() {
        assert_eq!(
            cursor_of("2026-11-10T15:42:51.995856621Z").as_deref(),
            Some("1794325371.995856621")
        );
        assert_eq!(
            cursor_of("2026-11-10T15:42:51.5Z").as_deref(),
            Some("1794325371.500000000")
        );
        assert_eq!(cursor_of("nope"), None);
        assert_eq!(since(Some("1794325371.5")), "1794325371.5");
    }
}
