//! netd: the TCP server. An ordinary process at EL0 under the isolation core:
//! it runs smoltcp, and talks to the core only through two calls (0x1000:
//! next message, 0x1001: send a message). The core hands it the frames it does
//! not handle itself and the socket commands of the other processes, and keeps
//! policy (which process may bind which port) for itself. A bug here can
//! disturb connections; it cannot reach the core or any process's memory.
//!
//! Messages, little-endian. From the core: 1 Hello{mac}, 2 Frame{bytes},
//! 3 New{id}, 4 Listen{id,port}, 5 Close{id}, 6 Abort{id}, 7 TxData{id,bytes},
//! 8 RxCredit{id,n}, 9 Connect{id,lport,rip,rport}. To the core: 1 Frame{bytes}, 2 State{id,state,lport,rip,
//! rport}, 3 RxData{id,bytes}, 4 TxAck{id,n}.

use std::collections::{HashMap, VecDeque};
use std::time::Instant as StdInstant;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::{self, State};
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, Ipv4Address};

const BUF: usize = 16 * 1024;
const NETD_RECV: libc::c_long = 0x1000;
const NETD_SEND: libc::c_long = 0x1001;

fn recv(buf: &mut [u8], timeout_us: u64) -> isize {
    unsafe { libc::syscall(NETD_RECV, buf.as_mut_ptr(), buf.len(), timeout_us) as isize }
}

fn send(msg: &[u8]) {
    unsafe {
        libc::syscall(NETD_SEND, msg.as_ptr(), msg.len());
    }
}

struct Dev {
    rx: VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
}

struct RxTok(Vec<u8>);
struct TxTok<'a>(&'a mut Vec<Vec<u8>>);

impl phy::RxToken for RxTok {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl phy::TxToken for TxTok<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = vec![0u8; len];
        let r = f(&mut b);
        self.0.push(b);
        r
    }
}
impl Device for Dev {
    type RxToken<'a> = RxTok;
    type TxToken<'a> = TxTok<'a>;
    fn receive(&mut self, _t: Instant) -> Option<(RxTok, TxTok<'_>)> {
        let f = self.rx.pop_front()?;
        Some((RxTok(f), TxTok(&mut self.tx)))
    }
    fn transmit(&mut self, _t: Instant) -> Option<TxTok<'_>> {
        (self.tx.len() < 64).then(|| TxTok(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ethernet;
        c.max_transmission_unit = 1514;
        c.max_burst_size = Some(16);
        c
    }
}

struct Sock {
    h: SocketHandle,
    /// How much more the core can take into its receive queue.
    credit: usize,
    lport: u16,
    last: (u8, u16, [u8; 4], u16),
    reported: bool,
    sendq: usize,
    closing: bool,
    /// Put in Listen by the core: one of a listener's sockets.
    listener: bool,
    /// The app has read from it or written to it, so it is no longer
    /// waiting in its listener's backlog.
    used: bool,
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

/// The connection attempts already queued for smoltcp in one batch of
/// messages from the core. smoltcp sees them after the whole batch, so a
/// listening socket the batch adds is there for every one of them.
#[derive(Default)]
struct Batch {
    /// Per port: listening sockets the attempts queued so far have not taken.
    free: HashMap<u16, usize>,
    /// The attempts queued so far: (source address, source port, port).
    syns: std::collections::HashSet<([u8; 4], u16, u16)>,
}

/// Should this connection attempt wait? When every listening socket of a
/// port that is being listened on is taken, a SYN is dropped, as Linux
/// drops it when a listener's accept queue is full: the client sends it
/// again a moment later, when the app has accepted and the core has put
/// listening sockets back. Given to smoltcp, it would be answered with a
/// reset, which a client takes as the connection refused (so 300
/// connections at once on a backlog of 128 lost 172). A port nobody
/// listens on is still answered at once.
///
/// A SYN sent again for a connection already under way is dropped too: its
/// socket sends its SYN-ACK again by itself. Given to smoltcp, the SYN
/// could be taken by a free listening socket instead (smoltcp gives a SYN
/// to the first socket that accepts it), making a second connection with
/// the same addresses.
fn must_wait(f: &[u8], socks: &HashMap<u32, Sock>, sockets: &SocketSet, batch: &mut Batch) -> bool {
    let Some((ip, sport, port)) = syn_of(f) else { return false };
    if !batch.syns.insert((ip, sport, port)) {
        return true;
    }
    let mine = || socks.values().filter(move |s| s.listener && !s.closing && s.lport == port);
    if mine().any(|s| {
        let t = sockets.get::<tcp::Socket>(s.h);
        matches!(t.state(), State::SynReceived | State::Established)
            && t.remote_endpoint().is_some_and(|e| e.port == sport && matches!(e.addr, IpAddress::Ipv4(a) if a.octets() == ip))
    }) {
        return true;
    }
    let n = batch.free.entry(port).or_insert_with(|| mine().filter(|s| sockets.get::<tcp::Socket>(s.h).state() == State::Listen).count());
    if *n > 0 {
        *n -= 1;
        return false;
    }
    // None free: wait if the port has a listener, all of whose sockets are
    // taken (by this batch, or on their way to being accepted).
    mine().any(|s| !s.used && matches!(sockets.get::<tcp::Socket>(s.h).state(), State::Listen | State::SynReceived | State::Established))
}

fn state_num(s: State) -> u8 {
    match s {
        State::Closed => 0,
        State::Listen => 1,
        State::SynSent => 2,
        State::SynReceived => 3,
        State::Established => 4,
        State::FinWait1 => 5,
        State::FinWait2 => 6,
        State::CloseWait => 7,
        State::Closing => 8,
        State::LastAck => 9,
        State::TimeWait => 10,
    }
}

fn id_of(m: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(m.get(0..4)?.try_into().ok()?))
}

/// The longest netd waits for a message when smoltcp has no timer running.
const IDLE_WAIT_US: u64 = 1_000_000;

fn main() {
    println!("netd: TCP server up (smoltcp), serving the core's sockets");
    // For the containment test: `netd crash-every=MS` makes it panic that often.
    let crash_every: Option<u64> = std::env::args().find_map(|a| a.strip_prefix("crash-every=").and_then(|v| v.parse().ok()));
    let t0 = StdInstant::now();
    let now = || Instant::from_micros(t0.elapsed().as_micros() as i64);
    let mut dev = Dev { rx: VecDeque::new(), tx: Vec::new() };
    let mut iface: Option<Interface> = None;
    let mut sockets = SocketSet::new(vec![]);
    let mut socks: HashMap<u32, Sock> = HashMap::new();
    let mut buf = vec![0u8; 24 * 1024];
    let mut timeout: u64 = 10_000;
    loop {
        if crash_every.is_some_and(|ms| t0.elapsed().as_millis() as u64 > ms) {
            panic!("netd: planned crash");
        }
        // Take the messages that are waiting, up to 256 before smoltcp runs;
        // the first call may sleep until `timeout`.
        let mut n = recv(&mut buf, timeout);
        let mut got = 0;
        let mut batch = Batch::default();
        while n > 0 {
            got += 1;
            let m = &buf[..n as usize];
            let (kind, body) = (m[0], &m[1..]);
            match kind {
                1 if body.len() >= 6 => {
                    let mac = EthernetAddress([body[0], body[1], body[2], body[3], body[4], body[5]]);
                    let mut cfg = Config::new(HardwareAddress::Ethernet(mac));
                    cfg.random_seed = t0.elapsed().as_nanos() as u64 ^ 0x9e37_79b9_7f4a_7c15;
                    let mut i = Interface::new(cfg, &mut dev, now());
                    i.update_ip_addrs(|a| {
                        a.push(IpCidr::new(IpAddress::v4(10, 0, 2, 15), 24)).unwrap();
                    });
                    i.routes_mut().add_default_ipv4_route(Ipv4Address::new(10, 0, 2, 2)).unwrap();
                    iface = Some(i);
                }
                2 if must_wait(body, &socks, &sockets, &mut batch) => {} // dropped: the client asks again
                2 => dev.rx.push_back(body.to_vec()),
                3 => {
                    if let Some(id) = id_of(body) {
                        let s = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; BUF]), tcp::SocketBuffer::new(vec![0; BUF]));
                        let h = sockets.add(s);
                        socks.insert(id, Sock { h, credit: BUF, lport: 0, last: (255, 0, [0; 4], 0), reported: false, sendq: 0, closing: false, listener: false, used: false });
                    }
                }
                4 if body.len() >= 6 => {
                    if let (Some(id), Some(s)) = (id_of(body), id_of(body).and_then(|i| socks.get_mut(&i))) {
                        let _ = id;
                        let port = u16::from_le_bytes([body[4], body[5]]);
                        s.lport = port;
                        s.listener = true;
                        if sockets.get_mut::<tcp::Socket>(s.h).listen(port).is_ok() {
                            if let Some(n) = batch.free.get_mut(&port) {
                                *n += 1;
                            }
                        }
                    }
                }
                9 if body.len() >= 12 => {
                    // An outgoing connection, from the local port the core claimed for it.
                    if let (Some(s), Some(i)) = (id_of(body).and_then(|i| socks.get_mut(&i)), iface.as_mut()) {
                        let lport = u16::from_le_bytes([body[4], body[5]]);
                        let rip = Ipv4Address::new(body[6], body[7], body[8], body[9]);
                        let rport = u16::from_le_bytes([body[10], body[11]]);
                        s.lport = lport;
                        let _ = sockets.get_mut::<tcp::Socket>(s.h).connect(i.context(), (IpAddress::Ipv4(rip), rport), lport);
                    }
                }
                5 => {
                    if let Some(s) = id_of(body).and_then(|i| socks.get_mut(&i)) {
                        sockets.get_mut::<tcp::Socket>(s.h).close();
                        s.closing = true;
                    }
                }
                6 => {
                    if let Some(s) = id_of(body).and_then(|i| socks.remove(&i)) {
                        sockets.get_mut::<tcp::Socket>(s.h).abort();
                        sockets.remove(s.h);
                    }
                }
                7 if body.len() > 4 => {
                    if let Some(s) = id_of(body).and_then(|i| socks.get_mut(&i)) {
                        let t = sockets.get_mut::<tcp::Socket>(s.h);
                        let _ = t.send_slice(&body[4..]);
                        s.sendq = t.send_queue();
                        s.used = true;
                    }
                }
                8 if body.len() >= 8 => {
                    if let Some(s) = id_of(body).and_then(|i| socks.get_mut(&i)) {
                        let k = u32::from_le_bytes(body[4..8].try_into().unwrap()) as usize;
                        s.credit = (s.credit + k).min(BUF);
                        s.used = true;
                    }
                }
                _ => {}
            }
            // The next message is taken only if this round handles it: one
            // taken and left in `buf` would be lost. (Until December 2026 one
            // was lost each time 256 were waiting: a piece of a stream, a
            // receive credit, a new socket, a close.)
            if got == 256 {
                break;
            }
            n = recv(&mut buf, 0);
        }

        let Some(iface) = iface.as_mut() else {
            timeout = 10_000;
            continue;
        };
        iface.poll(now(), &mut dev, &mut sockets);
        for f in dev.tx.drain(..) {
            let mut m = Vec::with_capacity(f.len() + 1);
            m.push(1);
            m.extend_from_slice(&f);
            send(&m);
        }

        // Tell the core what changed: state, received bytes, bytes the peer has acknowledged.
        let mut gone = Vec::new();
        for (&id, s) in socks.iter_mut() {
            let t = sockets.get_mut::<tcp::Socket>(s.h);
            // A listening socket still listening, as last reported, has
            // nothing to say: most sockets are these (each listener keeps
            // up to 128 waiting), so look no further at them.
            if s.reported && s.last.0 == 1 && !s.closing && t.state() == State::Listen {
                continue;
            }
            let (rip, rport) = match t.remote_endpoint() {
                Some(e) => match e.addr {
                    IpAddress::Ipv4(a) => (a.octets(), e.port),
                },
                None => ([0; 4], 0),
            };
            while s.credit > 0 && t.recv_queue() > 0 {
                let want = s.credit.min(t.recv_queue()).min(8192);
                let mut v = vec![0u8; want];
                let Ok(k) = t.recv_slice(&mut v) else { break };
                if k == 0 {
                    break;
                }
                let mut m = vec![3u8];
                m.extend_from_slice(&id.to_le_bytes());
                m.extend_from_slice(&v[..k]);
                send(&m);
                s.credit -= k;
            }
            let cur = (state_num(t.state()), s.lport, rip, rport);
            // Received bytes go to the core before a state that says the peer
            // has finished sending, so the core never reports the end of the
            // stream ahead of data still on its way.
            let held = t.recv_queue() > 0 && matches!(t.state(), State::CloseWait | State::LastAck | State::Closing | State::TimeWait | State::Closed);
            if (!s.reported || cur != s.last) && !held {
                let mut m = vec![2u8];
                m.extend_from_slice(&id.to_le_bytes());
                m.push(cur.0);
                m.extend_from_slice(&cur.1.to_le_bytes());
                m.extend_from_slice(&cur.2);
                m.extend_from_slice(&cur.3.to_le_bytes());
                send(&m);
                s.last = cur;
                s.reported = true;
            }
            let q = t.send_queue();
            if q < s.sendq {
                let mut m = vec![4u8];
                m.extend_from_slice(&id.to_le_bytes());
                m.extend_from_slice(&((s.sendq - q) as u32).to_le_bytes());
                send(&m);
                s.sendq = q;
            }
            if s.closing && matches!(t.state(), State::Closed | State::TimeWait) {
                gone.push(id);
            }
        }
        for id in gone {
            if let Some(s) = socks.remove(&id) {
                sockets.remove(s.h);
            }
        }
        // Sleep until smoltcp's next timer, or a second when it has none: a
        // message (a frame, a socket's command) ends the wait at once. A
        // planned crash is a timer too.
        timeout = iface.poll_delay(now(), &sockets).map_or(IDLE_WAIT_US, |d| d.total_micros()).min(IDLE_WAIT_US);
        if let Some(ms) = crash_every {
            // The crash comes once more than `ms` whole milliseconds have passed.
            let due = ms.saturating_add(1).saturating_mul(1000);
            timeout = timeout.min(due.saturating_sub(t0.elapsed().as_micros() as u64).max(1));
        }
    }
}
