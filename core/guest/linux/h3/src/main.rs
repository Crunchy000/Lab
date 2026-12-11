//! HTTP/3 at EL0: quinn (QUIC) and h3, with rustls on the `ring` provider,
//! inside the isolated process. The core knows nothing about QUIC: the
//! process runs its own UDP (`tcp=own`, `linux/apptcp` linked in), and the
//! core hands it the datagrams for its port and checks every one it sends.
//! quinn's socket (`Plain`) is a tokio UDP socket, one datagram per call.
//!
//! Routes: `/` a greeting, `/big` 256 KiB of a known pattern, `/stats` the
//! counters, `/quit` ends the program after answering.

use apptcp as _;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::ReadBuf;

static DATAGRAMS_IN: AtomicU64 = AtomicU64::new(0);
static DATAGRAMS_OUT: AtomicU64 = AtomicU64::new(0);

/// quinn's socket: one datagram per `sendto`/`recvfrom`, no control
/// messages, no segmentation offload.
struct Plain {
    sock: tokio::net::UdpSocket,
}

impl fmt::Debug for Plain {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Plain({:?})", self.sock.local_addr())
    }
}

impl Plain {
    fn bind(port: u16) -> io::Result<Plain> {
        let s = std::net::UdpSocket::bind(("0.0.0.0", port))?;
        s.set_nonblocking(true)?;
        Ok(Plain { sock: tokio::net::UdpSocket::from_std(s)? })
    }
}

struct Writable(Arc<Plain>);

impl fmt::Debug for Writable {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("Writable")
    }
}

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.0.sock.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for Plain {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable(self))
    }

    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        match self.sock.try_send_to(t.contents, t.destination) {
            Ok(_) => {
                DATAGRAMS_OUT.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
            // As good as lost on the way: QUIC sends it again.
            Err(_) => Ok(()),
        }
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let (Some(buf), Some(m)) = (bufs.first_mut(), meta.first_mut()) else { return Poll::Ready(Ok(0)) };
        let mut rb = ReadBuf::new(buf);
        match self.sock.poll_recv_from(cx, &mut rb) {
            Poll::Ready(Ok(from)) => {
                let len = rb.filled().len();
                *m = RecvMeta { addr: from, len, stride: len, ecn: None, dst_ip: None };
                DATAGRAMS_IN.fetch_add(1, Ordering::Relaxed);
                Poll::Ready(Ok(1))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

fn big() -> Bytes {
    Bytes::from((0..256 * 1024u32).map(|i| (i * 7 + i / 251) as u8).collect::<Vec<u8>>())
}

fn server_config() -> Result<quinn::ServerConfig, String> {
    let cert = std::fs::read("/etc/tls/cert.der").map_err(|e| format!("cert: {e}"))?;
    let key = std::fs::read("/etc/tls/key.der").map_err(|e| format!("key: {e}"))?;
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key.into());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(vec![rustls::pki_types::CertificateDer::from(cert)], key)
        .map_err(|e| e.to_string())?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let q = quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(|e| e.to_string())?;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(q)))
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let port: u16 = std::env::args().nth(1).and_then(|p| p.parse().ok()).unwrap_or(4433);
    let cfg = server_config().expect("TLS configuration");
    let sock = Plain::bind(port).expect("bind");
    let ep = quinn::Endpoint::new_with_abstract_socket(quinn::EndpointConfig::default(), Some(cfg), Arc::new(sock),
                                                       Arc::new(quinn::TokioRuntime)).expect("endpoint");
    println!("h3: HTTP/3 (QUIC over its own UDP) listening on udp/{port}");
    let big = big();
    let requests = Arc::new(AtomicU64::new(0));
    while let Some(inc) = ep.accept().await {
        let (big, requests, ep) = (big.clone(), requests.clone(), ep.clone());
        tokio::spawn(async move {
            let Ok(conn) = inc.await else { return };
            let peer = conn.remote_address();
            let Ok(mut h3c) = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn)).await else { return };
            loop {
                match h3c.accept().await {
                    Ok(Some(res)) => {
                        let (big, requests, ep) = (big.clone(), requests.clone(), ep.clone());
                        tokio::spawn(async move {
                            let Ok((req, mut st)) = res.resolve_request().await else { return };
                            let n = requests.fetch_add(1, Ordering::Relaxed) + 1;
                            let path = req.uri().path().to_string();
                            let body = match path.as_str() {
                                "/" => Bytes::from(format!("hello over HTTP/3 from EL0, request {n}, peer {peer}\n")),
                                "/big" => big,
                                "/stats" => Bytes::from(format!(
                                    "requests: {n}, datagrams in: {}, out: {}\n",
                                    DATAGRAMS_IN.load(Ordering::Relaxed), DATAGRAMS_OUT.load(Ordering::Relaxed))),
                                "/quit" => Bytes::from_static(b"bye\n"),
                                _ => Bytes::from_static(b"not found\n"),
                            };
                            let status = if path == "/" || path == "/big" || path == "/stats" || path == "/quit" { 200 } else { 404 };
                            let resp = http::Response::builder().status(status).header("content-length", body.len()).body(()).unwrap();
                            if st.send_response(resp).await.is_ok() && st.send_data(body).await.is_ok() {
                                let _ = st.finish().await;
                            }
                            if path == "/quit" {
                                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                                println!("h3: quit requested after {n} requests");
                                ep.close(0u32.into(), b"bye");
                                std::process::exit(0);
                            }
                        });
                    }
                    Ok(None) => break,
                    Err(_) => break,
                }
            }
        });
    }
}
