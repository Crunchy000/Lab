//! HTTP/3 at EL0: quinn (QUIC) and h3, with rustls on the `ring` provider,
//! inside the isolated process. The core knows nothing about QUIC: the
//! process moves its UDP datagrams through the core's rings (`ring.rs`,
//! verified ring arithmetic in the core's `src/uring.rs`), from a thread of
//! its own (`RingSocket`), so one syscall carries a batch of datagrams.
//!
//! Routes: `/` a greeting, `/big` 256 KiB of a known pattern, `/stats` the
//! counters, `/quit` ends the program after answering.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

#[path = "../../udp/src/ring.rs"]
#[allow(dead_code)]
mod ring;

const ENTRIES: u32 = 256;
const RX: usize = 128;
const TX: usize = 128;
const BUF: usize = 2048;
const SEND: u64 = 1 << 32;

static DATAGRAMS_IN: AtomicU64 = AtomicU64::new(0);
static DATAGRAMS_OUT: AtomicU64 = AtomicU64::new(0);
static RING_CALLS: AtomicU64 = AtomicU64::new(0);

struct Io {
    ring: ring::Ring,
    rx: Vec<Vec<u8>>,
    tx: Vec<Vec<u8>>,
    tx_free: Vec<usize>,
}

struct Shared {
    fd: i32,
    io: Mutex<Io>,
    inbox: Mutex<VecDeque<(SocketAddr, Vec<u8>)>>,
    rx_waker: Mutex<Option<Waker>>,
    tx_waker: Mutex<Option<Waker>>,
    local: SocketAddr,
}

/// quinn's socket, over the core's UDP rings.
struct RingSocket {
    s: Arc<Shared>,
    _sock: UdpSocket,
}

impl fmt::Debug for RingSocket {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "RingSocket({})", self.s.local)
    }
}

impl RingSocket {
    fn bind(port: u16) -> io::Result<RingSocket> {
        let sock = UdpSocket::bind(("0.0.0.0", port))?;
        let fd = sock.as_raw_fd();
        let ring = ring::Ring::new(fd, ENTRIES).map_err(|e| io::Error::from_raw_os_error(-e as i32))?;
        let mut io = Io { ring, rx: (0..RX).map(|_| vec![0u8; BUF]).collect(), tx: (0..TX).map(|_| vec![0u8; BUF]).collect(), tx_free: (0..TX).collect() };
        for i in 0..RX {
            let p = io.rx[i].as_ptr();
            io.ring.push_raw(ring::OP_RECV, p as u64, BUF, i as u64, [0; 4], 0);
        }
        let s = Arc::new(Shared {
            fd,
            io: Mutex::new(io),
            inbox: Mutex::new(VecDeque::new()),
            rx_waker: Mutex::new(None),
            tx_waker: Mutex::new(None),
            local: sock.local_addr()?,
        });
        let t = s.clone();
        std::thread::Builder::new().name("ring".into()).stack_size(256 * 1024).spawn(move || ring_thread(t))?;
        Ok(RingSocket { s, _sock: sock })
    }
}

/// The ring thread: hand the core what is queued and wait for completions
/// (one syscall), then sort them: datagrams to the inbox, send buffers back
/// to the free list, receive buffers posted again.
fn ring_thread(s: Arc<Shared>) {
    loop {
        let r = ring::enter(s.fd, true);
        RING_CALLS.fetch_add(1, Ordering::Relaxed);
        assert!(r >= 0, "ring_enter: {r}");
        let (mut got, mut freed) = (false, false);
        {
            let mut io = s.io.lock().unwrap();
            let mut inbox = s.inbox.lock().unwrap();
            while let Some(c) = io.ring.pop() {
                if c.user_data & SEND != 0 {
                    io.tx_free.push((c.user_data & 0xffff) as usize);
                    freed = true;
                    continue;
                }
                let i = c.user_data as usize;
                if c.res > 0 && c.flags == 0 {
                    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(c.ip)), c.port);
                    inbox.push_back((from, io.rx[i][..c.res as usize].to_vec()));
                    DATAGRAMS_IN.fetch_add(1, Ordering::Relaxed);
                    got = true;
                }
                let p = io.rx[i].as_ptr();
                io.ring.push_raw(ring::OP_RECV, p as u64, BUF, i as u64, [0; 4], 0);
            }
        }
        if got {
            if let Some(w) = s.rx_waker.lock().unwrap().take() {
                w.wake();
            }
        }
        if freed {
            if let Some(w) = s.tx_waker.lock().unwrap().take() {
                w.wake();
            }
        }
    }
}

impl AsyncUdpSocket for RingSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable(self.s.clone()))
    }

    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        let SocketAddr::V4(to) = t.destination else {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "IPv4 only"));
        };
        if t.contents.len() > BUF {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "datagram too large"));
        }
        let mut io = self.s.io.lock().unwrap();
        if io.ring.sq_room() == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let Some(j) = io.tx_free.pop() else { return Err(io::ErrorKind::WouldBlock.into()) };
        io.tx[j][..t.contents.len()].copy_from_slice(t.contents);
        let p = io.tx[j].as_ptr();
        io.ring.push_raw(ring::OP_SEND, p as u64, t.contents.len(), SEND | j as u64, to.ip().octets(), to.port());
        DATAGRAMS_OUT.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let mut inbox = self.s.inbox.lock().unwrap();
        let mut n = 0;
        while n < bufs.len().min(meta.len()) {
            let Some((from, d)) = inbox.pop_front() else { break };
            let k = d.len().min(bufs[n].len());
            bufs[n][..k].copy_from_slice(&d[..k]);
            meta[n] = RecvMeta { addr: from, len: k, stride: k, ecn: None, dst_ip: None };
            n += 1;
        }
        if n > 0 {
            return Poll::Ready(Ok(n));
        }
        *self.s.rx_waker.lock().unwrap() = Some(cx.waker().clone());
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.s.local)
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

#[derive(Debug)]
struct Writable(Arc<Shared>);

impl fmt::Debug for Shared {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Shared({})", self.local)
    }
}

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let io = self.0.io.lock().unwrap();
        if !io.tx_free.is_empty() && io.ring.sq_room() > 0 {
            return Poll::Ready(Ok(()));
        }
        *self.0.tx_waker.lock().unwrap() = Some(cx.waker().clone());
        Poll::Pending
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
    let sock = RingSocket::bind(port).expect("bind and register the UDP rings");
    let ep = quinn::Endpoint::new_with_abstract_socket(quinn::EndpointConfig::default(), Some(cfg), Arc::new(sock),
                                                       Arc::new(quinn::TokioRuntime)).expect("endpoint");
    println!("h3: HTTP/3 (QUIC over the core's UDP rings) listening on udp/{port}");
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
                                    "requests: {n}, datagrams in: {}, out: {}, ring calls: {}\n",
                                    DATAGRAMS_IN.load(Ordering::Relaxed), DATAGRAMS_OUT.load(Ordering::Relaxed),
                                    RING_CALLS.load(Ordering::Relaxed))),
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
