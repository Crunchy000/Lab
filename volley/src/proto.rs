//! Protocols. A VU's connection is a `Link`:
//!
//!   HTTP/1.1  volley's own client (http.rs) over TCP or rustls: one write
//!             and one read per request, the fastest path; or hyper's
//!             client with `--h1 hyper`, for comparison
//!   HTTP/2    hyper's client, over rustls with ALPN h2, or h2c on http://
//!   HTTP/3    the h3 crate over quinn, one QUIC endpoint (one UDP socket)
//!             per worker
//!   WebSocket tokio-tungstenite, over TCP or rustls (ws.rs)
//!
//! Every link reports into the same per-worker stats.

use crate::http::{Conn, Resp};
#[cfg(feature = "tls")]
use bytes::Buf;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
#[cfg(feature = "tls")]
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize, clap::ValueEnum)]
pub enum Proto {
    #[value(name = "1")]
    H1,
    #[value(name = "2")]
    H2,
    #[value(name = "3")]
    H3,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize, clap::ValueEnum)]
pub enum H1Client {
    /// volley's own HTTP/1.1 client.
    Volley,
    /// hyper's HTTP/1.1 client.
    Hyper,
}

// ---------------------------------------------------------------- TCP or TLS

pub enum Io {
    Plain(TcpStream),
    #[cfg(feature = "tls")]
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for Io {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Io::Plain(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "tls")]
            Io::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Io {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Io::Plain(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "tls")]
            Io::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Io::Plain(s) => Pin::new(s).poll_flush(cx),
            #[cfg(feature = "tls")]
            Io::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Io::Plain(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "tls")]
            Io::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Io::Plain(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            #[cfg(feature = "tls")]
            Io::Tls(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
        }
    }
    fn is_write_vectored(&self) -> bool {
        match self {
            Io::Plain(s) => s.is_write_vectored(),
            #[cfg(feature = "tls")]
            Io::Tls(s) => s.is_write_vectored(),
        }
    }
}

// ---------------------------------------------------------------- TLS config

#[cfg(feature = "tls")]
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

#[cfg(feature = "tls")]
impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(feature = "tls")]
pub fn client_tls(alpn: &[&[u8]], insecure: bool) -> Arc<rustls::ClientConfig> {
    // ring: no cmake or C toolchain beyond cc (the post-quantum key exchange
    // needs aws-lc-rs).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let b = rustls::ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().unwrap();
    let mut c = if insecure {
        b.dangerous().with_custom_certificate_verifier(Arc::new(NoVerify(provider))).with_no_client_auth()
    } else {
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        b.with_root_certificates(roots).with_no_client_auth()
    };
    c.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(c)
}

// ---------------------------------------------------------------- per-worker setup

/// What a worker needs to open links: made once per worker.
pub struct Dialer {
    pub addr: SocketAddr,
    /// host[:port], for Host, :authority and SNI.
    pub authority: String,
    #[cfg(feature = "tls")]
    pub server_name: rustls::pki_types::ServerName<'static>,
    pub https: bool,
    pub proto: Proto,
    pub h1: H1Client,
    #[cfg(feature = "tls")]
    pub tls: Option<Arc<rustls::ClientConfig>>,
    /// TLS for WebSocket links (ALPN http/1.1 whatever the HTTP version).
    #[cfg(feature = "tls")]
    pub ws_tls: Option<Arc<rustls::ClientConfig>>,
    #[cfg(feature = "tls")]
    pub quic: Option<quinn::Endpoint>,
}

impl Dialer {
    #[cfg(not(feature = "tls"))]
    pub fn new(addr: SocketAddr, authority: String, _host: &str, https: bool, proto: Proto, h1: H1Client, _insecure: bool) -> Result<Dialer, String> {
        if https || proto == Proto::H3 {
            return Err("this build of volley has no TLS or HTTP/3 (built without the `tls` feature)".into());
        }
        Ok(Dialer { addr, authority, https, proto, h1 })
    }

    #[cfg(feature = "tls")]
    pub fn new(addr: SocketAddr, authority: String, host: &str, https: bool, proto: Proto, h1: H1Client, insecure: bool) -> Result<Dialer, String> {
        let server_name = rustls::pki_types::ServerName::try_from(host.trim_matches(|c| c == '[' || c == ']').to_string())
            .map_err(|e| format!("bad server name {host}: {e}"))?;
        if proto == Proto::H3 && !https {
            return Err("HTTP/3 needs an https:// URL".into());
        }
        let tls = https.then(|| match proto {
            Proto::H1 => client_tls(&[b"http/1.1"], insecure),
            Proto::H2 => client_tls(&[b"h2"], insecure),
            Proto::H3 => client_tls(&[b"h3"], insecure),
        });
        let ws_tls = https.then(|| client_tls(&[b"http/1.1"], insecure));
        let quic = if proto == Proto::H3 {
            let tls = (*tls.clone().unwrap()).clone();
            let qc = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| format!("quic tls: {e}"))?;
            let bind: SocketAddr = if addr.is_ipv6() { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() };
            let mut ep = quinn::Endpoint::client(bind).map_err(|e| format!("quic endpoint: {e}"))?;
            ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(qc)));
            Some(ep)
        } else {
            None
        };
        Ok(Dialer { addr, authority, server_name, https, proto, h1, tls, ws_tls, quic })
    }

    /// TCP, then TLS if https. `ws`: for a WebSocket (ALPN http/1.1).
    pub async fn stream(&self, ws: bool) -> io::Result<Io> {
        let s = TcpStream::connect(self.addr).await?;
        s.set_nodelay(true)?;
        #[cfg(not(feature = "tls"))]
        let _ = ws;
        #[cfg(not(feature = "tls"))]
        return Ok(Io::Plain(s));
        #[cfg(feature = "tls")]
        let tls = if ws { &self.ws_tls } else { &self.tls };
        #[cfg(feature = "tls")]
        match tls {
            None => Ok(Io::Plain(s)),
            Some(cfg) => {
                let c = tokio_rustls::TlsConnector::from(cfg.clone());
                Ok(Io::Tls(Box::new(c.connect(self.server_name.clone(), s).await?)))
            }
        }
    }

    pub async fn link(&self) -> Result<Link, String> {
        match (self.proto, self.h1) {
            (Proto::H1, H1Client::Volley) => Ok(Link::H1(Conn::new(self.stream(false).await.map_err(|e| e.to_string())?))),
            (Proto::H1, H1Client::Hyper) => {
                let io = TokioIo::new(self.stream(false).await.map_err(|e| e.to_string())?);
                let (send, conn) = hyper::client::conn::http1::handshake(io).await.map_err(|e| e.to_string())?;
                tokio::task::spawn_local(async move {
                    let _ = conn.await;
                });
                Ok(Link::Hyper1(send))
            }
            (Proto::H2, _) => {
                let io = TokioIo::new(self.stream(false).await.map_err(|e| e.to_string())?);
                let (send, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io).await.map_err(|e| e.to_string())?;
                tokio::task::spawn_local(async move {
                    let _ = conn.await;
                });
                Ok(Link::H2(send))
            }
            #[cfg(not(feature = "tls"))]
            (Proto::H3, _) => Err("no HTTP/3 in this build".into()),
            #[cfg(feature = "tls")]
            (Proto::H3, _) => {
                let ep = self.quic.as_ref().unwrap();
                let name = match &self.server_name {
                    rustls::pki_types::ServerName::DnsName(d) => d.as_ref().to_string(),
                    rustls::pki_types::ServerName::IpAddress(ip) => std::net::IpAddr::from(*ip).to_string(),
                    _ => self.authority.clone(),
                };
                let c = ep.connect(self.addr, &name).map_err(|e| e.to_string())?.await.map_err(|e| e.to_string())?;
                let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(c)).await.map_err(|e| e.to_string())?;
                tokio::task::spawn_local(async move {
                    let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
                });
                Ok(Link::H3(send))
            }
        }
    }
}

// ---------------------------------------------------------------- links

/// One request in both forms: serialized for volley's HTTP/1.1 client, and
/// in parts for the others.
pub struct Prepared {
    pub method: http::Method,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Bytes>,
    pub wire: Vec<u8>,
}

impl Prepared {
    pub fn new(method: &str, path: &str, authority: &str, headers: Vec<(String, String)>, body: Option<Vec<u8>>) -> Result<Prepared, String> {
        let m = http::Method::from_bytes(method.as_bytes()).map_err(|_| format!("bad method {method}"))?;
        let path = if path.is_empty() { "/".to_string() } else { path.to_string() };
        let wire = crate::http::build_request(method, &path, authority, &headers, body.as_deref());
        Ok(Prepared { method: m, path, headers, body: body.map(Bytes::from), wire })
    }

    fn request(&self, d: &Dialer, absolute: bool) -> Result<http::Request<()>, String> {
        let uri = if absolute {
            format!("{}://{}{}", if d.https { "https" } else { "http" }, d.authority, self.path)
        } else {
            self.path.clone()
        };
        let mut b = http::Request::builder().method(self.method.clone()).uri(uri);
        let mut has_host = false;
        for (k, v) in &self.headers {
            has_host |= k.eq_ignore_ascii_case("host");
            b = b.header(k.as_str(), v.as_str());
        }
        if !absolute && !has_host {
            b = b.header("host", d.authority.as_str());
        }
        if !self.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("user-agent")) {
            b = b.header("user-agent", "volley");
        }
        b.body(()).map_err(|e| e.to_string())
    }
}

pub enum Link {
    H1(Conn<Io>),
    Hyper1(hyper::client::conn::http1::SendRequest<Full<Bytes>>),
    H2(hyper::client::conn::http2::SendRequest<Full<Bytes>>),
    #[cfg(feature = "tls")]
    H3(h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>),
}

fn keep_headers(h: &http::HeaderMap) -> Vec<(String, Vec<u8>)> {
    h.iter().map(|(k, v)| (k.as_str().to_string(), v.as_bytes().to_vec())).collect()
}

async fn hyper_body(resp: http::Response<hyper::body::Incoming>, keep: bool, reusable: bool) -> Result<Resp, String> {
    let status = resp.status().as_u16();
    let headers = if keep { keep_headers(resp.headers()) } else { vec![] };
    let mut body = resp.into_body();
    let mut out = Vec::new();
    let mut n = 0u64;
    while let Some(f) = body.frame().await {
        let f = f.map_err(|e| e.to_string())?;
        if let Ok(d) = f.into_data() {
            n += d.len() as u64;
            if keep {
                out.extend_from_slice(&d);
            }
        }
    }
    Ok(Resp { status, keep_alive: reusable, wire_bytes: n, headers, body: out })
}

impl Link {
    /// Can this link take another request?
    pub fn usable(&self) -> bool {
        match self {
            Link::H1(_) => true,
            #[cfg(feature = "tls")]
            Link::H3(_) => true,
            Link::Hyper1(s) => !s.is_closed(),
            Link::H2(s) => !s.is_closed(),
        }
    }

    pub async fn send(&mut self, d: &Dialer, p: &Prepared, keep: bool) -> Result<Resp, String> {
        let head = p.method == http::Method::HEAD;
        match self {
            Link::H1(c) => c.roundtrip(&p.wire, head, keep).await.map_err(|e| e.kind().to_string()),
            Link::Hyper1(s) => {
                s.ready().await.map_err(|e| e.to_string())?;
                let (parts, ()) = p.request(d, false)?.into_parts();
                let req = http::Request::from_parts(parts, Full::new(p.body.clone().unwrap_or_default()));
                let r = s.send_request(req).await.map_err(|e| e.to_string())?;
                hyper_body(r, keep, true).await
            }
            Link::H2(s) => {
                s.ready().await.map_err(|e| e.to_string())?;
                let (parts, ()) = p.request(d, true)?.into_parts();
                let req = http::Request::from_parts(parts, Full::new(p.body.clone().unwrap_or_default()));
                let r = s.send_request(req).await.map_err(|e| e.to_string())?;
                hyper_body(r, keep, true).await
            }
            #[cfg(feature = "tls")]
            Link::H3(s) => {
                let mut st = s.send_request(p.request(d, true)?).await.map_err(|e| e.to_string())?;
                if let Some(b) = &p.body {
                    st.send_data(b.clone()).await.map_err(|e| e.to_string())?;
                }
                st.finish().await.map_err(|e| e.to_string())?;
                let r = st.recv_response().await.map_err(|e| e.to_string())?;
                let status = r.status().as_u16();
                let headers = if keep { keep_headers(r.headers()) } else { vec![] };
                let mut out = Vec::new();
                let mut n = 0u64;
                while let Some(mut chunk) = st.recv_data().await.map_err(|e| e.to_string())? {
                    let len = chunk.remaining();
                    n += len as u64;
                    if keep {
                        while chunk.has_remaining() {
                            let c = chunk.chunk();
                            out.extend_from_slice(c);
                            let l = c.len();
                            chunk.advance(l);
                        }
                    } else {
                        chunk.advance(len);
                    }
                }
                Ok(Resp { status, keep_alive: true, wire_bytes: n, headers, body: out })
            }
        }
    }
}
