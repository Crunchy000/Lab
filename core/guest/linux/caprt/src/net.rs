//! A task's own TCP: smoltcp on the frames of its network descriptor
//! (`net_open`, granted by `tcp=own`). The core hands it the frames for
//! its ports and checks every frame it sends (verified:
//! `netown::own_may_send`, the port table and the `out=` list), as it did
//! for a Linux task's `apptcp`; the stack is the same, without the libc
//! socket layer in between. It listens on one port (`Stack::start`), and
//! connects out from a block of local ports the core gives it
//! (`net_block`, on the first `connect`).

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use core::task::{Context, Poll};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::{self, State};
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, Ipv4Address};

use crate::rt::{now_us, Global};

/// The frames one take may bring in (the core gives at most what fits).
const RXBUF: usize = 256 * 1024;
/// Frames waiting to go out are sent once they pass this (the core reads
/// at most 256 KiB a call).
const TX_FLUSH: usize = 128 * 1024;
/// Each connection's buffers, each way.
const SOCK_BUF: usize = 32 * 1024;
/// The most connections waiting to be taken (set up, or being set up).
const BACKLOG: usize = 1024;
/// The local ports in a block (`net_block`; the core's `policy::BLOCK_PORTS`).
const BLOCK_PORTS: u16 = 1024;

pub struct Dev {
    fd: u32,
    rxbuf: Vec<u8>,
    /// Frames taken in and not yet given to smoltcp: (offset, length) in `rxbuf`.
    rxq: VecDeque<(usize, usize)>,
    /// Frames to send: each a two-byte length and a kind-1 message.
    tx: Vec<u8>,
}

pub struct RxTok<'a>(&'a [u8]);
pub struct TxTok<'a>(&'a mut Vec<u8>);

impl phy::RxToken for RxTok<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}

impl phy::TxToken for TxTok<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let at = self.0.len();
        let k = (len + 1) as u16;
        self.0.extend_from_slice(&k.to_le_bytes());
        self.0.push(1);
        self.0.resize(at + 3 + len, 0);
        f(&mut self.0[at + 3..])
    }
}

impl Device for Dev {
    type RxToken<'a> = RxTok<'a>;
    type TxToken<'a> = TxTok<'a>;
    fn receive(&mut self, _t: Instant) -> Option<(RxTok<'_>, TxTok<'_>)> {
        let (off, len) = self.rxq.pop_front()?;
        if self.tx.len() > TX_FLUSH {
            flush(self.fd, &mut self.tx);
        }
        Some((RxTok(&self.rxbuf[off..off + len]), TxTok(&mut self.tx)))
    }
    fn transmit(&mut self, _t: Instant) -> Option<TxTok<'_>> {
        if self.tx.len() > TX_FLUSH {
            flush(self.fd, &mut self.tx);
        }
        Some(TxTok(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ethernet;
        c.max_transmission_unit = 1514;
        c
    }
}

fn flush(fd: u32, tx: &mut Vec<u8>) {
    if !tx.is_empty() {
        let _ = capabi::net_send(fd, tx);
        tx.clear();
    }
}

/// A TCP connection attempt (SYN without ACK) in an Ethernet frame:
/// (source address, source port, destination port).
fn syn_of(f: &[u8]) -> Option<([u8; 4], u16, u16)> {
    if f.get(12..14)? != [8, 0] || f.get(14)? >> 4 != 4 || *f.get(23)? != 6 {
        return None;
    }
    let ihl = (f.get(14)? & 15) as usize * 4;
    let frag = u16::from_be_bytes([*f.get(20)?, *f.get(21)?]) & 0x1fff;
    let t = f.get(14 + ihl..)?;
    if ihl < 20 || frag != 0 || t.len() < 20 || t[13] & 0x12 != 0x02 {
        return None;
    }
    let src: [u8; 4] = f.get(26..30)?.try_into().ok()?;
    Some((src, u16::from_be_bytes([t[0], t[1]]), u16::from_be_bytes([t[2], t[3]])))
}

pub struct Stack {
    iface: Interface,
    dev: Dev,
    sockets: SocketSet<'static>,
    /// The port it listens on (0: none).
    port: u16,
    /// Its block of local ports for outgoing connections, once it has one,
    /// and the next to try in it.
    block: Option<u16>,
    next_local: u16,
    /// Sockets listening on `port`, or holding a connection not yet taken.
    pool: Vec<SocketHandle>,
    /// Connections whose task is done, kept until they are finished.
    closing: Vec<SocketHandle>,
}

pub static STACK: Global<Option<Stack>> = Global::new(None);

/// The stack, for `f` (set up by `Stack::start`).
pub fn with<R>(f: impl FnOnce(&mut Stack) -> R) -> R {
    STACK.with(|s| f(s.as_mut().expect("the network stack is set up first")))
}

fn now() -> Instant {
    Instant::from_micros(now_us() as i64)
}

impl Stack {
    /// The stack on network descriptor `fd`, listening on `port` (claimed
    /// in the core already; 0: it listens on none).
    pub fn start(fd: u32, port: u16) -> Result<(), u64> {
        let (ip, prefix, gw, mac) = capabi::net_info(fd)?;
        let mut dev = Dev { fd, rxbuf: vec![0; RXBUF], rxq: VecDeque::new(), tx: Vec::with_capacity(64 * 1024) };
        let mut cfg = Config::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
        let mut seed = [0u8; 8];
        let _ = capabi::random_get(&mut seed);
        cfg.random_seed = u64::from_le_bytes(seed) ^ now_us();
        let mut iface = Interface::new(cfg, &mut dev, now());
        let our_ip = Ipv4Address::new(ip[0], ip[1], ip[2], ip[3]);
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(our_ip), prefix));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(gw[0], gw[1], gw[2], gw[3]));
        let st = Stack { iface, dev, sockets: SocketSet::new(vec![]), port, block: None, next_local: 0, pool: Vec::new(), closing: Vec::new() };
        STACK.with(|s| *s = Some(st));
        Ok(())
    }

    fn new_tcp(&mut self) -> SocketHandle {
        let mut s = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; SOCK_BUF]), tcp::SocketBuffer::new(vec![0; SOCK_BUF]));
        s.set_nagle_enabled(false);
        self.sockets.add(s)
    }

    fn tcp(&mut self, h: SocketHandle) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket>(h)
    }

    /// Frames in (if `take`: those the core holds), the stack run, frames
    /// out; then the connections that are set up, to be served.
    pub fn drive(&mut self, take: bool) -> Vec<SocketHandle> {
        if take && self.dev.rxq.is_empty() {
            self.take_in();
        }
        let _ = self.iface.poll(now(), &mut self.dev, &mut self.sockets);
        flush(self.dev.fd, &mut self.dev.tx);
        self.reap();
        // Set up (or already closed by the client after its request: it is
        // served all the same).
        let mut ready = Vec::new();
        let sockets = &mut self.sockets;
        self.pool.retain(|&h| match sockets.get::<tcp::Socket>(h).state() {
            State::Listen | State::SynReceived => true,
            State::Closed => {
                sockets.remove(h);
                false
            }
            _ => {
                ready.push(h);
                false
            }
        });
        ready
    }

    /// When the stack must run again (its timers), in µs on the monotonic
    /// clock; at most a second from now (a frame ends any wait sooner).
    pub fn next_us(&mut self) -> u64 {
        let t = now();
        let later = match self.iface.poll_delay(t, &self.sockets) {
            Some(d) => d.total_micros().min(1_000_000),
            None => 1_000_000,
        };
        (t.total_micros() as u64).saturating_add(later)
    }

    /// Take the frames waiting in the core, as many batches as fit.
    fn take_in(&mut self) {
        let mut used = 0usize;
        // A batch holds a few SYNs at most.
        let mut batch_syns: Vec<([u8; 4], u16, u16)> = Vec::new();
        loop {
            if RXBUF - used < 16 * 1024 {
                break;
            }
            let n = match capabi::net_take(self.dev.fd, &mut self.dev.rxbuf[used..]) {
                Ok(n) if n > 0 => n,
                _ => break,
            };
            let end = used + n;
            let mut at = used;
            while at + 2 <= end {
                let k = u16::from_le_bytes([self.dev.rxbuf[at], self.dev.rxbuf[at + 1]]) as usize;
                let m = at + 2;
                if m + k > end {
                    break;
                }
                // Kind 2: a frame (the hello after a start says only the
                // MAC, which `net_info` gave).
                if k > 1 && self.dev.rxbuf[m] == 2 {
                    let (off, len) = (m + 1, k - 1);
                    if !self.syn_waits(off, len, &mut batch_syns) {
                        self.dev.rxq.push_back((off, len));
                    }
                }
                at = m + k;
            }
            used = end;
        }
    }

    /// A connection attempt to our port: make a listening socket for it if
    /// the backlog has room (so a socket exists only for connections that
    /// come), or drop it (the client asks again) when the backlog is full,
    /// or when it repeats one under way (its socket sends its SYN-ACK again
    /// by itself; given to smoltcp, it could take a second listening socket
    /// and make a second connection). True: dropped.
    fn syn_waits(&mut self, off: usize, len: usize, batch: &mut Vec<([u8; 4], u16, u16)>) -> bool {
        let Some((ip, sport, port)) = syn_of(&self.dev.rxbuf[off..off + len]) else { return false };
        if port != self.port || port == 0 {
            return false;
        }
        if batch.contains(&(ip, sport, port)) {
            return true;
        }
        batch.push((ip, sport, port));
        // Connections reset before they were taken leave closed sockets.
        let sockets = &mut self.sockets;
        self.pool.retain(|&h| {
            let gone = sockets.get::<tcp::Socket>(h).state() == State::Closed;
            if gone {
                sockets.remove(h);
            }
            !gone
        });
        let mut free = 0;
        for &h in &self.pool {
            let t = self.sockets.get::<tcp::Socket>(h);
            match t.state() {
                State::Listen => free += 1,
                State::SynReceived | State::Established => {
                    if t.remote_endpoint().is_some_and(|e| e.port == sport && e.addr == IpAddress::Ipv4(Ipv4Address::from(ip))) {
                        return true;
                    }
                }
                _ => {}
            }
        }
        // Each SYN of this batch that found a free socket used it up.
        let taken_here = batch.len() - 1;
        if free > taken_here {
            return false;
        }
        if self.pool.len() >= BACKLOG {
            return true;
        }
        let h = self.new_tcp();
        let port = self.port;
        if self.tcp(h).listen(port).is_err() {
            self.sockets.remove(h);
            return true;
        }
        self.pool.push(h);
        false
    }

    /// A connection to `ip:port` (which the task's `out=` list must name:
    /// the core drops any other frame), from a local port of its block.
    /// It is set up once `Tcp::connected` says so.
    pub fn connect(&mut self, ip: [u8; 4], port: u16) -> Result<Tcp, u64> {
        let base = match self.block {
            Some(b) => b,
            None => {
                let b = capabi::net_block(self.dev.fd)?;
                self.block = Some(b);
                b
            }
        };
        // The next local port of the block that no socket holds (a port
        // just let go is used again only after the other 1023).
        let mut local = None;
        for _ in 0..BLOCK_PORTS {
            let p = base.wrapping_add(self.next_local % BLOCK_PORTS);
            self.next_local = (self.next_local + 1) % BLOCK_PORTS;
            let held = self.sockets.iter().any(|(_, s)| match s {
                smoltcp::socket::Socket::Tcp(t) => t.local_endpoint().is_some_and(|e| e.port == p),
                #[allow(unreachable_patterns)]
                _ => false,
            });
            if !held {
                local = Some(p);
                break;
            }
        }
        let Some(local) = local else { return Err(capabi::nr::EADDRNOTAVAIL) };
        let h = self.new_tcp();
        let remote = (IpAddress::Ipv4(Ipv4Address::from(ip)), port);
        if self.sockets.get_mut::<tcp::Socket>(h).connect(self.iface.context(), remote, local).is_err() {
            self.sockets.remove(h);
            return Err(capabi::nr::EINVAL);
        }
        Ok(Tcp(h))
    }

    fn reap(&mut self) {
        if self.closing.is_empty() {
            return;
        }
        let sockets = &mut self.sockets;
        self.closing.retain(|&h| {
            let done = matches!(sockets.get::<tcp::Socket>(h).state(), State::Closed | State::TimeWait);
            if done {
                sockets.remove(h);
            }
            !done
        });
    }
}

/// A TCP connection, served (or made) by one task. Closed (a FIN once what
/// was written has gone) when dropped.
pub struct Tcp(SocketHandle);

/// Why a connection failed.
pub const RESET: &str = "the connection was reset";
pub const REFUSED: &str = "the connection was refused";
pub const SHORT: &str = "the other end stopped sending early";

impl Tcp {
    pub fn new(h: SocketHandle) -> Tcp {
        Tcp(h)
    }

    /// Read into `b`: how many bytes (0: the client is done sending).
    pub fn poll_read(&self, cx: &mut Context<'_>, b: &mut [u8]) -> Poll<Result<usize, &'static str>> {
        with(|st| {
            let s = st.tcp(self.0);
            if s.can_recv() {
                return Poll::Ready(s.recv_slice(b).map_err(|_| RESET));
            }
            if !s.may_recv() {
                // A reset closes it; a FIN leaves it closing.
                return Poll::Ready(if s.state() == State::Closed { Err(RESET) } else { Ok(0) });
            }
            s.register_recv_waker(cx.waker());
            Poll::Pending
        })
    }

    /// Write some of `b`: how many bytes (never 0 for a non-empty `b`).
    pub fn poll_write(&self, cx: &mut Context<'_>, b: &[u8]) -> Poll<Result<usize, &'static str>> {
        if b.is_empty() {
            return Poll::Ready(Ok(0));
        }
        with(|st| {
            let s = st.tcp(self.0);
            if !s.may_send() {
                return Poll::Ready(Err(RESET));
            }
            if s.can_send() {
                return Poll::Ready(match s.send_slice(b) {
                    Ok(0) => Err(RESET),
                    Ok(n) => Ok(n),
                    Err(_) => Err(RESET),
                });
            }
            s.register_send_waker(cx.waker());
            Poll::Pending
        })
    }

    /// Ready once a connection this task made (`Stack::connect`) is set
    /// up; an error if the other end refused it or it was reset.
    pub fn poll_connected(&self, cx: &mut Context<'_>) -> Poll<Result<(), &'static str>> {
        with(|st| {
            let s = st.tcp(self.0);
            match s.state() {
                State::SynSent | State::SynReceived => {
                    s.register_send_waker(cx.waker());
                    Poll::Pending
                }
                State::Closed | State::Closing | State::TimeWait | State::LastAck => Poll::Ready(Err(REFUSED)),
                _ => Poll::Ready(Ok(())),
            }
        })
    }

    /// Read some bytes into `b`: how many (0: the other end is done
    /// sending).
    pub async fn read(&self, b: &mut [u8]) -> Result<usize, &'static str> {
        core::future::poll_fn(|cx| self.poll_read(cx, b)).await
    }

    /// Fill `b` whole; an error if the other end stops sending first.
    pub async fn read_exact(&self, b: &mut [u8]) -> Result<(), &'static str> {
        let mut at = 0;
        while at < b.len() {
            match self.read(&mut b[at..]).await? {
                0 => return Err(SHORT),
                n => at += n,
            }
        }
        Ok(())
    }

    /// Write all of `b`.
    pub async fn write_all(&self, mut b: &[u8]) -> Result<(), &'static str> {
        while !b.is_empty() {
            let n = core::future::poll_fn(|cx| self.poll_write(cx, b)).await?;
            b = &b[n..];
        }
        Ok(())
    }

    /// Whether a connection this task made can carry another request: still
    /// open both ways, and nothing unread waiting on it.
    pub fn reusable(&self) -> bool {
        with(|st| {
            let s = st.tcp(self.0);
            s.state() == State::Established && s.may_send() && s.may_recv() && !s.can_recv()
        })
    }

    /// Whether the connection is still open both ways (what is unread
    /// aside).
    pub fn open(&self) -> bool {
        with(|st| {
            let s = st.tcp(self.0);
            s.state() == State::Established && s.may_send() && s.may_recv()
        })
    }

    /// Send no more (a FIN once what was written has gone).
    pub fn shutdown(&self) {
        with(|st| st.tcp(self.0).close());
    }

    /// Reset the connection (RST): nothing more is sent, and what was
    /// written and not yet sent is dropped.
    pub fn abort(&self) {
        with(|st| st.tcp(self.0).abort());
    }
}

impl Drop for Tcp {
    fn drop(&mut self) {
        with(|st| {
            st.tcp(self.0).close();
            st.closing.push(self.0);
        });
    }
}
