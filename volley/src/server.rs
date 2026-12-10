//! `volley serve`: a small, fast HTTP/1.1 target for trying volley and for
//! its tests, built the same way as the generator: a thread per core, each
//! pinned with its own SO_REUSEPORT listener and current-thread loop.
//!
//!   /login          200, {"token": "t-<n>"}
//!   /json           200, {"message": "Hello, World!"}
//!   /status/<code>  that status
//!   /delay/<ms>     200 after <ms> milliseconds
//!   /ws             a WebSocket that echoes each message
//!   anything else   200, "Hello, World!"
//!
//! HTTP/1.1 is served by hand, fast; HTTP/2 (h2c by prior knowledge, or
//! ALPN h2 with --tls) by hyper. With --tls, a self-signed certificate,
//! and HTTP/3 (quinn + h3) on the same port number over UDP.

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
#[cfg(feature = "tls")]
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

#[cfg(feature = "tls")]
fn tls_configs() -> io::Result<(Arc<rustls::ServerConfig>, quinn::ServerConfig)> {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
        .map_err(|e| io::Error::other(e.to_string()))?;
    let cert = rustls::pki_types::CertificateDer::from(ck.cert.der().to_vec());
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let make = |alpn: &[&[u8]], tls13_only: bool| -> io::Result<rustls::ServerConfig> {
        let b = rustls::ServerConfig::builder_with_provider(provider.clone());
        let b = if tls13_only { b.with_protocol_versions(&[&rustls::version::TLS13]) } else { b.with_safe_default_protocol_versions() }
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut c = b
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key.clone_key())
            .map_err(|e| io::Error::other(e.to_string()))?;
        c.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Ok(c)
    };
    let tcp = Arc::new(make(&[b"h2", b"http/1.1"], false)?);
    let q = quinn::crypto::rustls::QuicServerConfig::try_from(make(&[b"h3"], true)?).map_err(|e| io::Error::other(e.to_string()))?;
    Ok((tcp, quinn::ServerConfig::with_crypto(Arc::new(q))))
}

pub fn serve(addr: SocketAddr, cpus: Vec<Option<usize>>, tls: bool) -> io::Result<()> {
    let mut threads = Vec::new();
    #[cfg(feature = "tls")]
    let acceptor = {
        let tls = if tls { Some(tls_configs()?) } else { None };
        if let Some((_, qcfg)) = &tls {
            let qcfg = qcfg.clone();
            threads.push(std::thread::spawn(move || h3_serve(addr, qcfg)));
        }
        tls.map(|(t, _)| tokio_rustls::TlsAcceptor::from(t))
    };
    #[cfg(not(feature = "tls"))]
    let acceptor: Option<NoTls> = if tls {
        return Err(io::Error::other("this build of volley has no TLS (built without the `tls` feature)"));
    } else {
        None
    };
    for cpu in cpus {
        let l = listener(addr)?;
        let acceptor = acceptor.clone();
        threads.push(std::thread::spawn(move || {
            if let Some(c) = cpu {
                crate::pin_to(c);
            }
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            let local = tokio::task::LocalSet::new();
            local.block_on(&rt, async move {
                let l = TcpListener::from_std(l).unwrap();
                loop {
                    if let Ok((s, _)) = l.accept().await {
                        let _ = s.set_nodelay(true);
                        let acceptor = acceptor.clone();
                        tokio::task::spawn_local(async move {
                            match acceptor {
                                None => {
                                    let _ = conn(s, false).await;
                                }
                                #[cfg(not(feature = "tls"))]
                                Some(n) => match n {},
                                #[cfg(feature = "tls")]
                                Some(a) => {
                                    if let Ok(t) = a.accept(s).await {
                                        let h2 = t.get_ref().1.alpn_protocol() == Some(b"h2");
                                        if h2 {
                                            serve_h2(t).await;
                                        } else {
                                            let _ = conn(t, true).await;
                                        }
                                    }
                                }
                            }
                        });
                    }
                }
            });
        }));
    }
    eprintln!(
        "volley serve: listening on {addr}{} with {} threads",
        if acceptor.is_some() { " (TLS: HTTP/1.1 and HTTP/2; HTTP/3 on UDP)" } else { " (HTTP/1.1, and HTTP/2 by prior knowledge)" },
        threads.len()
    );
    for t in threads {
        let _ = t.join();
    }
    Ok(())
}

/// Stands in for the TLS acceptor in a build without TLS: there is none.
#[cfg(not(feature = "tls"))]
#[derive(Clone)]
enum NoTls {}

fn listener(addr: SocketAddr) -> io::Result<std::net::TcpListener> {
    use socket2::{Domain, Socket, Type};
    let s = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
    s.set_reuse_address(true)?;
    s.set_reuse_port(true)?;
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    s.listen(4096)?;
    Ok(s.into())
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

fn respond(out: &mut Vec<u8>, r: &Routed, close: bool) {
    out.extend_from_slice(
        format!(
            "HTTP/1.1 {} {}\r\nServer: volley\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}\r\n",
            r.status,
            reason(r.status),
            r.ctype,
            r.body.len(),
            if close { "Connection: close\r\n" } else { "" }
        )
        .as_bytes(),
    );
    out.extend_from_slice(&r.body);
}

thread_local! {
    static TOKENS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

struct Routed {
    status: u16,
    ctype: &'static str,
    body: Bytes,
    delay_ms: u64,
}

fn route(path: &str) -> Routed {
    let path = path.split('?').next().unwrap_or(path);
    let ok = |ctype, body: Bytes| Routed { status: 200, ctype, body, delay_ms: 0 };
    if path == "/login" {
        let t = TOKENS.with(|c| {
            c.set(c.get() + 1);
            c.get()
        });
        ok("application/json", Bytes::from(format!("{{\"token\": \"t-{t}\"}}")))
    } else if path == "/json" {
        ok("application/json", Bytes::from_static(br#"{"message": "Hello, World!"}"#))
    } else if let Some(code) = path.strip_prefix("/status/") {
        Routed { status: code.parse().unwrap_or(400), ctype: "text/plain", body: Bytes::new(), delay_ms: 0 }
    } else if let Some(ms) = path.strip_prefix("/delay/") {
        Routed { delay_ms: ms.parse().unwrap_or(0), ..ok("text/plain", Bytes::from_static(b"Hello, World!")) }
    } else {
        ok("text/plain", Bytes::from_static(b"Hello, World!"))
    }
}

/// A stream with some bytes already read from it put back in front.
struct Rewind<S> {
    pre: Vec<u8>,
    off: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for Rewind<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.off < me.pre.len() {
            let n = (me.pre.len() - me.off).min(buf.remaining());
            buf.put_slice(&me.pre[me.off..me.off + n]);
            me.off += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut me.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Rewind<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, b)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

async fn h2_handle(req: http::Request<hyper::body::Incoming>) -> Result<http::Response<Full<Bytes>>, std::convert::Infallible> {
    let path = req.uri().path().to_string();
    let _ = req.into_body().collect().await;
    let r = route(&path);
    if r.delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(r.delay_ms)).await;
    }
    Ok(http::Response::builder()
        .status(r.status)
        .header("content-type", r.ctype)
        .header("server", "volley")
        .body(Full::new(r.body))
        .unwrap())
}

async fn serve_h2<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(io: S) {
    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .serve_connection(TokioIo::new(io), hyper::service::service_fn(h2_handle))
        .await;
}

async fn ws_echo<S: AsyncRead + AsyncWrite + Unpin>(io: S) {
    let Ok(mut ws) = tokio_tungstenite::accept_async(io).await else { return };
    while let Some(Ok(m)) = ws.next().await {
        if m.is_text() || m.is_binary() {
            if ws.send(m).await.is_err() {
                return;
            }
        } else if m.is_close() {
            return;
        }
    }
}

#[cfg(feature = "tls")]
fn h3_serve(addr: SocketAddr, cfg: quinn::ServerConfig) {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let local = tokio::task::LocalSet::new();
    local.block_on(&rt, async move {
        let ep = match quinn::Endpoint::server(cfg, addr) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("volley serve: no HTTP/3 on {addr}: {e}");
                return;
            }
        };
        while let Some(inc) = ep.accept().await {
            tokio::task::spawn_local(async move {
                let Ok(c) = inc.await else { return };
                let Ok(mut h) = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(c)).await else { return };
                while let Ok(Some(res)) = h.accept().await {
                    tokio::task::spawn_local(async move {
                        let Ok((req, mut st)) = res.resolve_request().await else { return };
                        while let Ok(Some(_)) = st.recv_data().await {}
                        let r = route(req.uri().path());
                        if r.delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(r.delay_ms)).await;
                        }
                        let resp = http::Response::builder().status(r.status).header("content-type", r.ctype).body(()).unwrap();
                        if st.send_response(resp).await.is_ok() {
                            if !r.body.is_empty() {
                                let _ = st.send_data(r.body).await;
                            }
                            let _ = st.finish().await;
                        }
                    });
                }
            });
        }
    });
}

async fn conn<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(mut s: S, tls: bool) -> io::Result<()> {
    let mut buf = vec![0u8; 16 * 1024];
    let mut len = 0;
    let mut out = Vec::with_capacity(4096);
    let mut first = true;
    loop {
        let n = s.read(&mut buf[len..]).await?;
        if n == 0 {
            return Ok(());
        }
        len += n;
        if first && !tls {
            // h2c by prior knowledge: hand the connection to hyper.
            let m = len.min(H2_PREFACE.len());
            if buf[..m] == H2_PREFACE[..m] {
                if len < H2_PREFACE.len() {
                    continue;
                }
                serve_h2(Rewind { pre: buf[..len].to_vec(), off: 0, inner: s }).await;
                return Ok(());
            }
        }
        first = false;
        let mut pos = 0;
        let mut close = false;
        let mut delay = 0u64;
        // Every complete request in the buffer (pipelining).
        loop {
            let mut hs = [httparse::EMPTY_HEADER; 64];
            let mut req = httparse::Request::new(&mut hs);
            let n = match req.parse(&buf[pos..len]) {
                Ok(httparse::Status::Complete(n)) => n,
                Ok(httparse::Status::Partial) => break,
                Err(_) => {
                    respond(&mut out, &Routed { status: 400, ctype: "text/plain", body: Bytes::from_static(b"bad request"), delay_ms: 0 }, true);
                    s.write_all(&out).await?;
                    return Ok(());
                }
            };
            let mut clen = 0usize;
            let mut upgrade = false;
            for h in req.headers.iter() {
                if h.name.eq_ignore_ascii_case("upgrade") && h.value.eq_ignore_ascii_case(b"websocket") {
                    upgrade = true;
                }
                if h.name.eq_ignore_ascii_case("content-length") {
                    clen = std::str::from_utf8(h.value).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(0);
                } else if h.name.eq_ignore_ascii_case("connection") && h.value.eq_ignore_ascii_case(b"close") {
                    close = true;
                }
            }
            if req.version == Some(0) {
                close = true;
            }
            if len - pos < n + clen {
                if n + clen > buf.len() {
                    buf.resize(n + clen, 0);
                }
                break;
            }
            if upgrade {
                // A WebSocket: answer what came before it, then hand over
                // the connection with this request put back in front.
                if !out.is_empty() {
                    s.write_all(&out).await?;
                }
                ws_echo(Rewind { pre: buf[pos..len].to_vec(), off: 0, inner: s }).await;
                return Ok(());
            }
            let r = route(req.path.unwrap_or("/"));
            delay = delay.max(r.delay_ms);
            respond(&mut out, &r, close);
            pos += n + clen;
            if close {
                break;
            }
        }
        if pos > 0 {
            buf.copy_within(pos..len, 0);
            len -= pos;
        } else if len == buf.len() {
            let n = buf.len() * 2;
            buf.resize(n, 0);
        }
        if !out.is_empty() {
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            s.write_all(&out).await?;
            out.clear();
        }
        if close {
            return Ok(());
        }
    }
}
