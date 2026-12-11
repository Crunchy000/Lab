//! quinn's UDP socket: one datagram per `sendto`/`recvfrom`, no control
//! messages, no segmentation offload. That is all the app's own UDP
//! (`apptcp`) offers, and it works the same on Linux, so a program behaves alike on both.
//!
//! [`Lossy`] wraps a socket and drops some of what it sends: the tests use
//! it to show that calls still complete over a network that loses packets.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::ReadBuf;

/// A plain UDP socket for quinn.
pub struct Plain {
    sock: tokio::net::UdpSocket,
}

impl fmt::Debug for Plain {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Plain({:?})", self.sock.local_addr())
    }
}

impl Plain {
    /// Bind `addr` (port 0: any free port; on the core, an ephemeral one).
    /// Must be called inside a tokio runtime.
    pub fn bind(addr: SocketAddr) -> io::Result<Plain> {
        let s = std::net::UdpSocket::bind(addr)?;
        Plain::from_std(s)
    }

    /// Use a socket the program already has.
    pub fn from_std(s: std::net::UdpSocket) -> io::Result<Plain> {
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
        // max_transmit_segments is 1, so a transmit is one datagram.
        match self.sock.try_send_to(t.contents, t.destination) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
            // A datagram that cannot go (no route, refused by the peer's
            // last ICMP) is as good as lost on the way: QUIC sends it again
            // or gives up on the connection by its own timers.
            Err(_) => Ok(()),
        }
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let Some(buf) = bufs.first_mut() else { return Poll::Ready(Ok(0)) };
        loop {
            let mut rb = ReadBuf::new(buf);
            match self.sock.poll_recv_from(cx, &mut rb) {
                Poll::Ready(Ok(from)) => {
                    let len = rb.filled().len();
                    let mut m = RecvMeta::default();
                    m.addr = from;
                    m.len = len;
                    m.stride = len;
                    m.ecn = None;
                    m.dst_ip = None;
                    meta[0] = m;
                    return Poll::Ready(Ok(1));
                }
                // An ICMP error for an earlier send (port unreachable)
                // surfaces on the next receive on Linux: not a reason to
                // stop the endpoint.
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => continue,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }
}

/// Drops `per_mille` of every thousand datagrams it sends, chosen by a
/// fixed pseudo-random sequence (the same run drops the same ones).
pub struct Lossy<S> {
    inner: S,
    per_mille: u64,
    state: AtomicU64,
    /// Datagrams sent and dropped so far.
    pub sent: AtomicU64,
    pub dropped: AtomicU64,
}

impl<S: fmt::Debug> fmt::Debug for Lossy<S> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Lossy({:?}, {}/1000)", self.inner, self.per_mille)
    }
}

impl<S> Lossy<S> {
    pub fn new(inner: S, per_mille: u64, seed: u64) -> Self {
        Lossy { inner, per_mille, state: AtomicU64::new(seed | 1), sent: AtomicU64::new(0), dropped: AtomicU64::new(0) }
    }

    fn drop_next(&self) -> bool {
        // xorshift64*, advanced atomically.
        let mut x = self.state.load(Ordering::Relaxed);
        loop {
            let mut y = x;
            y ^= y >> 12;
            y ^= y << 25;
            y ^= y >> 27;
            match self.state.compare_exchange_weak(x, y, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return (y.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) % 1000 < self.per_mille,
                Err(now) => x = now,
            }
        }
    }
}

struct LossyPoller(Pin<Box<dyn UdpPoller>>);

impl fmt::Debug for LossyPoller {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("LossyPoller")
    }
}

impl UdpPoller for LossyPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.0.as_mut().poll_writable(cx)
    }
}

/// The inner socket behind an `Arc` (quinn's pollers need one).
pub struct Shared<S>(pub Arc<S>);

impl<S: fmt::Debug> fmt::Debug for Shared<S> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<S: AsyncUdpSocket> AsyncUdpSocket for Lossy<Shared<S>> {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(LossyPoller(self.inner.0.clone().create_io_poller()))
    }

    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        if self.drop_next() {
            self.sent.fetch_add(1, Ordering::Relaxed);
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let r = self.inner.0.try_send(t);
        if r.is_ok() {
            self.sent.fetch_add(1, Ordering::Relaxed);
        }
        r
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        self.inner.0.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.0.local_addr()
    }
}
