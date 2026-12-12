//! The TCP and UDP stack inside the app: smoltcp on the frames the core
//! hands this process for its ports, and the socket table behind the libc
//! calls (`api.rs`).
//!
//! One `Stack` per process, behind one lock. A call that has to wait (a
//! blocking read, an epoll wait with nothing ready) lets the lock go and
//! waits in the core on the process's own descriptor (`Kind::Own` in
//! `guest/sock.rs`: readable while frames wait for it) beside a wake-up
//! eventfd of its own thread, which another thread pokes when the frames it
//! took in may have made this one's socket ready.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::time::Instant as StdInstant;

use smoltcp::iface::{Config, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::{self, State};
use smoltcp::socket::udp;
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};

use crate::sys;

pub const EPOLLIN: u32 = 0x1;
pub const EPOLLOUT: u32 = 0x4;
pub const EPOLLERR: u32 = 0x8;
pub const EPOLLHUP: u32 = 0x10;
pub const EPOLLRDHUP: u32 = 0x2000;
pub const EPOLLONESHOT: u32 = 1 << 30;
pub const EPOLLET: u32 = 1 << 31;

/// Our own entries in an app's epoll set (never handed to the app).
pub const MAGIC_OWN: u64 = 0x6170_7074_6370_0001;
pub const MAGIC_KICK: u64 = 0x6170_7074_6370_0002;

/// The frames one take may bring in (the core gives at most what fits).
const RXBUF: usize = 256 * 1024;
/// Frames waiting to go out are sent once they pass this (the core reads
/// at most 256 KiB a call).
const TX_FLUSH: usize = 128 * 1024;

/// Socket buffers (each way), and the most connections a listener keeps
/// waiting to be accepted.
pub fn rx_buf() -> usize {
    env_usize("APPTCP_RX", 32 * 1024).clamp(2048, 4 << 20)
}
pub fn tx_buf() -> usize {
    env_usize("APPTCP_TX", 32 * 1024).clamp(2048, 4 << 20)
}
pub const MAX_BACKLOG: usize = 1024;

/// The largest UDP payload: what the core reassembles and fragments (8 KiB
/// of IP payload, less the UDP header).
pub const MAX_DGRAM: usize = 8184;

/// A UDP socket's buffers: datagrams and bytes each way.
pub fn udp_rx() -> usize {
    env_usize("APPTCP_UDP_RX", 256 * 1024).clamp(16 * 1024, 16 << 20)
}
pub fn udp_tx() -> usize {
    env_usize("APPTCP_UDP_TX", 128 * 1024).clamp(16 * 1024, 16 << 20)
}

fn env_usize(name: &str, dflt: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(dflt)
}

// ------------------------------------------------------------- device --

pub struct Dev {
    rxbuf: Vec<u8>,
    /// Frames taken in and not yet given to smoltcp: (offset, length) in `rxbuf`.
    rxq: std::collections::VecDeque<(usize, usize)>,
    /// Frames to send: each a two-byte length and a kind-1 message.
    tx: Vec<u8>,
    pub sent: u64,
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
            flush(&mut self.tx, &mut self.sent);
        }
        Some((RxTok(&self.rxbuf[off..off + len]), TxTok(&mut self.tx)))
    }
    fn transmit(&mut self, _t: Instant) -> Option<TxTok<'_>> {
        if self.tx.len() > TX_FLUSH {
            flush(&mut self.tx, &mut self.sent);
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

fn flush(tx: &mut Vec<u8>, sent: &mut u64) {
    if !tx.is_empty() {
        let n = sys::send(tx);
        if n > 0 {
            *sent += n as u64;
        }
        tx.clear();
    }
}

// ------------------------------------------------------------ sockets --

pub enum Sock {
    /// Made by `socket`, maybe bound (`port`, held in the core).
    Unbound { port: u16 },
    /// Listening on `port`: `pool` are its smoltcp sockets, each listening
    /// or holding a connection not accepted yet.
    Listener { port: u16, backlog: usize, pool: Vec<SocketHandle> },
    Stream(Stream),
    /// A UDP socket: its smoltcp socket once it has a port (held in the
    /// core), and the peer `connect` set, if any.
    Dgram(Dgram),
}

pub struct Dgram {
    pub h: Option<SocketHandle>,
    pub port: u16,
    pub peer: Option<([u8; 4], u16)>,
}

pub struct Stream {
    pub h: SocketHandle,
    pub lport: u16,
    /// Its local port is one of our block's (an outgoing connection).
    pub eph: bool,
    pub rd_shut: bool,
    pub wr_shut: bool,
    /// An outgoing connection still being set up.
    pub connecting: bool,
    /// It was refused (or failed) while being set up; `SO_ERROR` says so once.
    pub failed: Option<i32>,
}

pub struct Obj {
    pub sock: Sock,
    pub nonblock: bool,
    pub refs: u32,
    pub nodelay: bool,
    pub keepalive: bool,
    pub reuse: bool,
    /// `SO_RCVTIMEO`, `SO_SNDTIMEO`: how long a blocking read or write waits
    /// before it fails with EAGAIN (None: for ever).
    pub rcvtimeo: Option<std::time::Duration>,
    pub sndtimeo: Option<std::time::Duration>,
}

#[derive(Clone, Copy)]
pub struct Interest {
    pub events: u32,
    pub data: u64,
    seen_rq: usize,
    out_armed: bool,
    hup_seen: bool,
    seen_acc: usize,
    /// A one-shot registration that has reported: off until modified.
    off: bool,
}

impl Interest {
    pub fn new(events: u32, data: u64) -> Interest {
        Interest { events, data, seen_rq: 0, out_armed: true, hup_seen: false, seen_acc: 0, off: false }
    }
}

/// What an app's epoll set (a real one in the core) also watches of ours.
#[derive(Default)]
pub struct EpSet {
    pub ints: HashMap<i32, Interest>,
    /// Our descriptor is in the core's set (`MAGIC_OWN`).
    pub own_added: bool,
    /// The wake-up eventfds of the threads that have waited on it (`MAGIC_KICK`).
    pub kicks: HashSet<i32>,
}

/// Local ports for outgoing connections: the blocks the core gave us.
#[derive(Default)]
struct Eph {
    blocks: Vec<u16>,
    used: HashSet<u16>,
    next: usize,
    /// Where in each new block the search starts (random, per process).
    start: usize,
}

pub struct Stack {
    pub iface: Interface,
    pub dev: Dev,
    pub sockets: SocketSet<'static>,
    /// Descriptor to object, and the objects (a `dup` shares one).
    pub fds: HashMap<i32, u32>,
    pub objs: HashMap<u32, Obj>,
    next_obj: u32,
    /// Listening ports: the object listening on each.
    listen: HashMap<u16, u32>,
    /// Connections closed by the app, kept until finished: (socket, local port, from our block).
    closing: Vec<(SocketHandle, u16, bool)>,
    eph: Eph,
    pub own_fd: i32,
    pub eps: HashMap<i32, EpSet>,
    /// The wake-up eventfds of the threads waiting now (each pokes its own off).
    pub waiters: Vec<i32>,
    t0: StdInstant,
    pub our_ip: Ipv4Address,
    pub rx: usize,
    pub tx: usize,
}

/// A thread's wake-up eventfd and wait set, closed when the thread ends.
/// (They were not: a program with a thread per connection, the lambda,
/// leaked two descriptors for each connection whose thread had to wait,
/// until it had none left and every read failed with `ENOMEM`.)
struct Wait(Cell<Option<(i32, i32)>>);

impl Drop for Wait {
    fn drop(&mut self) {
        if let Some((k, ep)) = self.0.take() {
            sys::close(ep);
            sys::close(k);
        }
    }
}

thread_local! {
    /// This thread's wake-up eventfd and its own wait set (the process's
    /// descriptor and that eventfd): made on its first wait.
    static WAIT: Wait = const { Wait(Cell::new(None)) };
}

/// This thread's (wake-up eventfd, wait set). `None` if they cannot be
/// made, or the thread is ending.
pub fn my_wait(own_fd: i32) -> Option<(i32, i32)> {
    let have = WAIT.try_with(|w| w.0.get()).ok()?;
    if let Some(w) = have {
        return Some(w);
    }
    let k = sys::eventfd(libc::EFD_NONBLOCK | libc::EFD_CLOEXEC);
    if k < 0 {
        return None;
    }
    let ep = sys::epoll_create(libc::EPOLL_CLOEXEC);
    if ep < 0 {
        sys::close(k as i32);
        return None;
    }
    let mut e = libc::epoll_event { events: EPOLLIN, u64: MAGIC_OWN };
    sys::epoll_ctl(ep as i32, libc::EPOLL_CTL_ADD, own_fd, &mut e);
    let mut e = libc::epoll_event { events: EPOLLIN, u64: MAGIC_KICK };
    sys::epoll_ctl(ep as i32, libc::EPOLL_CTL_ADD, k as i32, &mut e);
    let w = (k as i32, ep as i32);
    if WAIT.try_with(|c| c.0.set(Some(w))).is_err() {
        sys::close(ep as i32);
        sys::close(k as i32);
        return None;
    }
    Some(w)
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

/// 8 random bytes if the core has them at once (`getrandom`, not waiting
/// for its entropy device), else 0.
fn boot_random() -> u64 {
    let mut b = [0u8; 8];
    let n = unsafe { libc::getrandom(b.as_mut_ptr() as *mut libc::c_void, 8, libc::GRND_NONBLOCK) };
    if n == 8 { u64::from_le_bytes(b) } else { 0 }
}

fn ep_of(e: IpEndpoint) -> ([u8; 4], u16) {
    match e.addr {
        IpAddress::Ipv4(a) => (a.octets(), e.port),
    }
}

impl Stack {
    pub fn new(own_fd: i32) -> Option<Stack> {
        let (ip, prefix, gw, mac) = sys::info()?;
        let mut dev = Dev { rxbuf: vec![0; RXBUF], rxq: Default::default(), tx: Vec::with_capacity(64 * 1024), sent: 0 };
        let t0 = StdInstant::now();
        let mut cfg = Config::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
        let seed = boot_random();
        cfg.random_seed = seed ^ t0.elapsed().as_nanos() as u64 ^ 0x9e37_79b9_7f4a_7c15 ^ (std::process::id() as u64) << 32;
        let mut iface = Interface::new(cfg, &mut dev, Instant::from_micros(0));
        let our_ip = Ipv4Address::new(ip[0], ip[1], ip[2], ip[3]);
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(our_ip), prefix));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(gw[0], gw[1], gw[2], gw[3]));
        Some(Stack {
            iface,
            dev,
            sockets: SocketSet::new(vec![]),
            fds: HashMap::new(),
            objs: HashMap::new(),
            next_obj: 1,
            listen: HashMap::new(),
            closing: Vec::new(),
            // Outgoing ports start at a random place in the first block: a
            // node booted again must not reuse its last life's ports in the
            // same order, which a peer may still hold connections on (a
            // machine gone without a word leaves them open there).
            eph: Eph { start: (seed >> 32) as usize % 1024, ..Eph::default() },
            own_fd,
            eps: HashMap::new(),
            waiters: Vec::new(),
            t0,
            our_ip,
            rx: rx_buf(),
            tx: tx_buf(),
        })
    }

    pub fn now(&self) -> Instant {
        Instant::from_micros(self.t0.elapsed().as_micros() as i64)
    }

    pub fn new_tcp(&mut self) -> SocketHandle {
        let mut s = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; self.rx]), tcp::SocketBuffer::new(vec![0; self.tx]));
        s.set_nagle_enabled(false);
        self.sockets.add(s)
    }

    pub fn tcp(&mut self, h: SocketHandle) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket>(h)
    }

    pub fn udp(&mut self, h: SocketHandle) -> &mut udp::Socket<'static> {
        self.sockets.get_mut::<udp::Socket>(h)
    }

    /// Give UDP socket `id` a port: `port`, or an ephemeral one (0), held
    /// in the core (`net=` applies to a port by number). The port.
    pub fn dgram_bind(&mut self, id: u32, port: u16) -> Result<u16, i32> {
        match self.objs.get(&id).map(|o| &o.sock) {
            Some(Sock::Dgram(d)) if d.h.is_none() => {}
            Some(Sock::Dgram(_)) => return Err(libc::EINVAL),
            _ => return Err(libc::EBADF),
        }
        let r = sys::claim_udp(port);
        if r < 0 {
            return Err(-r as i32);
        }
        let port = r as u16;
        let (rx, tx) = (udp_rx(), udp_tx());
        let mut s = udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; (rx / 512).max(16)], vec![0; rx]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; (tx / 512).max(16)], vec![0; tx]),
        );
        if s.bind(port).is_err() {
            sys::release_udp(port);
            return Err(libc::EINVAL);
        }
        let h = self.sockets.add(s);
        if let Some(Obj { sock: Sock::Dgram(d), .. }) = self.objs.get_mut(&id) {
            d.h = Some(h);
            d.port = port;
        }
        Ok(port)
    }

    /// UDP socket `id`'s smoltcp socket, giving it an ephemeral port first
    /// if it has none (a send, or a `connect`, on an unbound socket).
    pub fn dgram_sock(&mut self, id: u32) -> Result<SocketHandle, i32> {
        match self.objs.get(&id).map(|o| &o.sock) {
            Some(Sock::Dgram(Dgram { h: Some(h), .. })) => return Ok(*h),
            Some(Sock::Dgram(_)) => {}
            _ => return Err(libc::EBADF),
        }
        self.dgram_bind(id, 0)?;
        match self.objs.get(&id).map(|o| &o.sock) {
            Some(Sock::Dgram(Dgram { h: Some(h), .. })) => Ok(*h),
            _ => Err(libc::EBADF),
        }
    }

    /// The bytes waiting in UDP socket `id` (at least 1 while a datagram
    /// waits, an empty one included).
    pub fn dgram_queued(&self, d: &Dgram) -> usize {
        match d.h {
            Some(h) => {
                let u = self.sockets.get::<udp::Socket>(h);
                u.recv_queue().max(u.can_recv() as usize)
            }
            None => 0,
        }
    }

    pub fn add_obj(&mut self, fd: i32, sock: Sock, nonblock: bool) {
        let id = self.next_obj;
        self.next_obj = self.next_obj.wrapping_add(1).max(1);
        self.objs.insert(id, Obj { sock, nonblock, refs: 1, nodelay: true, keepalive: false, reuse: false, rcvtimeo: None, sndtimeo: None });
        self.fds.insert(fd, id);
        crate::api::mark(fd, true);
    }

    pub fn obj_id(&self, fd: i32) -> Option<u32> {
        self.fds.get(&fd).copied()
    }

    /// Take in what waits (when `take`), let smoltcp run, send what it
    /// made, and drop the connections that finished closing. True if
    /// anything came in or changed.
    pub fn drive(&mut self, take: bool) -> bool {
        let mut moved = false;
        if take {
            moved |= self.take_in();
        }
        let now = self.now();
        let r = self.iface.poll(now, &mut self.dev, &mut self.sockets);
        moved |= r == PollResult::SocketStateChanged;
        flush(&mut self.dev.tx, &mut self.dev.sent);
        self.reap();
        if moved && !self.waiters.is_empty() {
            for &k in &self.waiters {
                sys::kick(k);
            }
        }
        moved
    }

    /// Take the frames waiting in the core, as many batches as fit.
    fn take_in(&mut self) -> bool {
        let mut used = 0usize;
        let mut any = false;
        // A plain list, not a `HashSet`: a set's `RandomState` costs each new
        // thread a `getrandom`, which waits for the core's entropy device
        // under its lock (a lambda's thread per connection paid it on every
        // request). A batch holds a few SYNs at most.
        let mut batch_syns: Vec<([u8; 4], u16, u16)> = Vec::new();
        loop {
            if RXBUF - used < 16 * 1024 {
                break;
            }
            let n = sys::take(&mut self.dev.rxbuf[used..]);
            if n <= 0 {
                break;
            }
            any = true;
            let end = used + n as usize;
            let mut at = used;
            while at + 2 <= end {
                let k = u16::from_le_bytes([self.dev.rxbuf[at], self.dev.rxbuf[at + 1]]) as usize;
                let m = at + 2;
                if m + k > end {
                    break;
                }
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
        any
    }

    /// A connection attempt to one of our listening ports: make a listening
    /// socket for it if the listener has room (so a socket exists only for
    /// connections that come), or drop it (the client asks again) when its
    /// backlog is full, or when it repeats one under way (its socket sends
    /// its SYN-ACK again by itself; given to smoltcp, it could take a second
    /// listening socket and make a second connection).
    fn syn_waits(&mut self, off: usize, len: usize, batch: &mut Vec<([u8; 4], u16, u16)>) -> bool {
        let Some((ip, sport, port)) = syn_of(&self.dev.rxbuf[off..off + len]) else { return false };
        let Some(&id) = self.listen.get(&port) else { return false };
        if batch.contains(&(ip, sport, port)) {
            return true;
        }
        batch.push((ip, sport, port));
        let Some(Obj { sock: Sock::Listener { pool, backlog, .. }, .. }) = self.objs.get_mut(&id) else { return false };
        let backlog = *backlog;
        // Connections reset before they were accepted leave closed sockets.
        let sockets = &mut self.sockets;
        pool.retain(|&h| {
            let gone = sockets.get::<tcp::Socket>(h).state() == State::Closed;
            if gone {
                sockets.remove(h);
            }
            !gone
        });
        let pool = pool.clone();
        let mut free = 0;
        for &h in &pool {
            let t = self.sockets.get::<tcp::Socket>(h);
            match t.state() {
                State::Listen => free += 1,
                State::SynReceived | State::Established => {
                    if t.remote_endpoint().is_some_and(|e| ep_of(e) == (ip, sport)) {
                        return true;
                    }
                }
                _ => {}
            }
        }
        // Each SYN of this batch that found a free socket used it up.
        let taken_here = batch.iter().filter(|b| b.2 == port).count() - 1;
        if free > taken_here {
            return false;
        }
        if pool.len() >= backlog {
            return true;
        }
        let h = self.new_tcp();
        if self.tcp(h).listen(port).is_err() {
            self.sockets.remove(h);
            return true;
        }
        if let Some(Obj { sock: Sock::Listener { pool, .. }, .. }) = self.objs.get_mut(&id) {
            pool.push(h);
        }
        false
    }

    fn reap(&mut self) {
        if self.closing.is_empty() {
            return;
        }
        let mut keep = Vec::with_capacity(self.closing.len());
        for (h, lport, eph) in std::mem::take(&mut self.closing) {
            if matches!(self.sockets.get::<tcp::Socket>(h).state(), State::Closed | State::TimeWait) {
                self.sockets.remove(h);
                if eph {
                    self.eph.used.remove(&lport);
                }
            } else {
                keep.push((h, lport, eph));
            }
        }
        self.closing = keep;
    }

    /// How long until smoltcp needs to run again (its timers), in ms; at
    /// most a second (a frame ends any wait sooner).
    pub fn delay_ms(&mut self) -> i32 {
        let now = self.now();
        match self.iface.poll_delay(now, &self.sockets) {
            Some(d) => (d.total_micros().div_ceil(1000)).min(1000) as i32,
            None => 1000,
        }
    }

    // -------------------------------------------------------- ports --

    /// A local port for an outgoing connection, from our blocks (a new block
    /// when they are all in use).
    pub fn eph_port(&mut self) -> Option<u16> {
        for round in 0..2 {
            let total = self.eph.blocks.len() * 1024;
            for _ in 0..total {
                let i = self.eph.next % total.max(1);
                self.eph.next = self.eph.next.wrapping_add(1);
                let p = self.eph.blocks[i / 1024] + (i % 1024) as u16;
                if !self.eph.used.contains(&p) {
                    self.eph.used.insert(p);
                    return Some(p);
                }
            }
            if round == 0 {
                let b = sys::block();
                if b <= 0 {
                    return None;
                }
                self.eph.next = self.eph.blocks.len() * 1024 + self.eph.start;
                self.eph.blocks.push(b as u16);
            }
        }
        None
    }

    // -------------------------------------------------------- close --

    /// The last descriptor of object `id` is closed.
    pub fn release_obj(&mut self, id: u32) {
        let Some(o) = self.objs.remove(&id) else { return };
        match o.sock {
            Sock::Unbound { port } => {
                if port != 0 {
                    sys::release(port);
                }
            }
            Sock::Listener { port, pool, .. } => {
                for h in pool {
                    self.tcp(h).abort();
                    self.closing.push((h, port, false));
                }
                self.listen.remove(&port);
                sys::release(port);
            }
            Sock::Dgram(d) => {
                if let Some(h) = d.h {
                    // What it queued to send goes first.
                    self.drive(false);
                    self.sockets.remove(h);
                    sys::release_udp(d.port);
                }
                return;
            }
            Sock::Stream(s) => {
                if s.failed.is_some() || matches!(self.tcp(s.h).state(), State::Closed | State::TimeWait) {
                    self.tcp(s.h).abort();
                } else {
                    self.tcp(s.h).close();
                }
                self.closing.push((s.h, s.lport, s.eph));
            }
        }
        self.drive(false);
    }

    // ---------------------------------------------------------- listen --

    pub fn listen_on(&mut self, id: u32, port: u16, backlog: usize) {
        if let Some(o) = self.objs.get_mut(&id) {
            o.sock = Sock::Listener { port, backlog, pool: Vec::new() };
        }
        self.listen.insert(port, id);
    }

    /// A connection of listener `id` that is ready to be accepted: its
    /// socket, taken out of the pool.
    pub fn take_ready(&mut self, id: u32) -> Option<(SocketHandle, u16)> {
        let Some(Obj { sock: Sock::Listener { pool, port, .. }, .. }) = self.objs.get_mut(&id) else { return None };
        let port = *port;
        let i = pool.iter().position(|&h| matches!(self.sockets.get::<tcp::Socket>(h).state(), State::Established | State::CloseWait))?;
        let h = pool.swap_remove(i);
        Some((h, port))
    }

    pub fn ready_count(&self, id: u32) -> usize {
        match self.objs.get(&id) {
            Some(Obj { sock: Sock::Listener { pool, .. }, .. }) => {
                pool.iter().filter(|&&h| matches!(self.sockets.get::<tcp::Socket>(h).state(), State::Established | State::CloseWait)).count()
            }
            _ => 0,
        }
    }

    // -------------------------------------------------------- readiness --

    /// Readiness of descriptor `fd` for registration `it` (and its
    /// edge-triggered bookkeeping); 0 if it is not one of ours.
    pub fn report(&mut self, fd: i32, it: &mut Interest) -> u32 {
        if it.off {
            return 0;
        }
        let et = it.events & EPOLLET != 0;
        let Some(id) = self.obj_id(fd) else { return 0 };
        let mut m = 0u32;
        let sock = match self.objs.get(&id) {
            Some(o) => &o.sock,
            None => return 0,
        };
        match sock {
            Sock::Stream(s) => {
                let (h, rd_shut, failed, connecting) = (s.h, s.rd_shut, s.failed, s.connecting);
                let t = self.sockets.get::<tcp::Socket>(h);
                let st = t.state();
                let rq = t.recv_queue();
                let opening = matches!(st, State::SynSent | State::SynReceived);
                let eof = (!t.may_recv() && !opening) || rd_shut;
                let dead = matches!(st, State::Closed | State::TimeWait) && !opening;
                let can_out = (t.may_send() && t.can_send()) || failed.is_some();
                if (rq > 0 || eof) && (!et || rq > it.seen_rq || (eof && !it.hup_seen)) {
                    m |= EPOLLIN;
                }
                if can_out && !(connecting && failed.is_none() && opening) && (!et || it.out_armed) {
                    m |= EPOLLOUT;
                }
                if eof && (!et || !it.hup_seen) {
                    m |= EPOLLRDHUP;
                }
                if dead && (!et || !it.hup_seen) {
                    m |= EPOLLHUP;
                }
                if failed.is_some() {
                    m |= EPOLLERR;
                }
                if et {
                    it.seen_rq = rq;
                    if m & EPOLLOUT != 0 {
                        it.out_armed = false;
                    }
                    if eof && m & (EPOLLIN | EPOLLRDHUP) != 0 {
                        it.hup_seen = true;
                    }
                }
            }
            Sock::Listener { .. } => {
                let ready = self.ready_count(id);
                if ready > 0 && (!et || ready > it.seen_acc) {
                    m |= EPOLLIN;
                }
                it.seen_acc = ready;
            }
            Sock::Unbound { .. } => {
                m |= EPOLLOUT | EPOLLHUP;
            }
            Sock::Dgram(d) => {
                let rq = self.dgram_queued(d);
                let can_out = d.h.is_none_or(|h| self.sockets.get::<udp::Socket>(h).can_send());
                if rq > 0 && (!et || rq > it.seen_rq) {
                    m |= EPOLLIN;
                }
                if can_out && (!et || it.out_armed) {
                    m |= EPOLLOUT;
                }
                if et {
                    it.seen_rq = rq;
                    if m & EPOLLOUT != 0 {
                        it.out_armed = false;
                    }
                }
            }
        }
        let m = m & (it.events | EPOLLHUP | EPOLLERR);
        if m != 0 && it.events & EPOLLONESHOT != 0 {
            it.off = true;
        }
        m
    }

    /// The app read from `fd` (or accepted on it): what is left is what it
    /// has seen, so what comes next is a new edge for edge-triggered sets
    /// (as a socket's readiness drops when it is read dry, in Linux).
    pub fn consumed(&mut self, fd: i32) {
        let Some(id) = self.obj_id(fd) else { return };
        let (rq, acc) = match self.objs.get(&id).map(|o| &o.sock) {
            Some(Sock::Stream(s)) => (self.sockets.get::<tcp::Socket>(s.h).recv_queue(), 0),
            Some(Sock::Dgram(d)) => (self.dgram_queued(d), 0),
            Some(Sock::Listener { .. }) => (0, self.ready_count(id)),
            _ => (0, 0),
        };
        for s in self.eps.values_mut() {
            if let Some(it) = s.ints.get_mut(&fd) {
                it.seen_rq = it.seen_rq.min(rq);
                it.seen_acc = it.seen_acc.min(acc);
            }
        }
    }

    /// Re-arm writability reports for `fd` in every epoll set (a write found
    /// the buffer full: report it once it drains).
    pub fn arm_out(&mut self, fd: i32) {
        for s in self.eps.values_mut() {
            if let Some(it) = s.ints.get_mut(&fd) {
                it.out_armed = true;
            }
        }
    }
}
