//! The core's network: the verified UDP/IP layer, and a thin TCP *proxy*.
//!
//! The core owns the device and handles what it can afford to verify (UDP,
//! ICMP echo, IP fragments: `../src/udp.rs`, `../src/ip.rs`). It contains no
//! TCP code. TCP runs in `netd`, an ordinary process at EL0 with its own
//! address space (smoltcp lives there, see `linux/netd`). The core hands
//! `netd` the frames it does not handle itself and keeps, for every TCP
//! socket, only a small record: its state, its receive queue and its send
//! credit, updated from `netd`'s messages. Policy stays in the core: which
//! process may bind which port is decided by the verified `PortTable` before
//! `netd` hears of it. A bug in `netd` can harm the connections and traffic,
//! not the core or any process's memory.
//!
//! Messages are little-endian. Core to netd: 1 Hello{mac}, 2 Frame{bytes},
//! 3 New{id}, 4 Listen{id,port}, 5 Close{id}, 6 Abort{id}, 7 TxData{id,bytes},
//! 8 RxCredit{id,n}. Netd to core: 1 Frame{bytes}, 2 State{id,state,lport,
//! rip,rport}, 3 RxData{id,bytes}, 4 TxAck{id,n}.

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

use crate::arch;
use crate::phy::VirtioNet;
use crate::policy::{Budget, Grant, PortTable};
use crate::ip;
use crate::udp;

/// Hard cap on sockets (including ones still closing): an app cannot use up
/// the core's memory by opening sockets.
pub const MAX_SOCKETS: usize = 32;
/// Per-direction TCP buffer.
pub const BUF: usize = 16 * 1024;
/// Frames waiting for netd.
const INBOX_FRAMES: usize = 64;
/// QEMU user networking: this guest is 10.0.2.15, the gateway 10.0.2.2.
pub const OUR_IP: [u8; 4] = [10, 0, 2, 15];

/// Most UDP sockets on the machine, and what one may have queued.
pub const MAX_UDP: usize = 16;
const UDP_QUEUE_BYTES: u64 = 64 * 1024;
const UDP_QUEUE_LEN: usize = 64;
/// QEMU user networking's gateway, used when we have not heard from a peer.
const GATEWAY_MAC: [u8; 6] = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02];
const EMSGSIZE: i64 = 90;
const EAGAIN: i64 = 11;

pub struct UdpSock {
    pub port: u16,
    pub owner: u8,
    pub q: VecDeque<([u8; 4], u16, Vec<u8>)>,
    bytes: Budget,
    pub dropped: u64,
}

/// A datagram being reassembled from IP fragments.
struct FragSlot {
    src: [u8; 4],
    id: u16,
    mac: [u8; 6],
    r: ip::Reasm,
    born: u64,
}

const FRAG_SLOTS: usize = 4;
const FRAG_TIMEOUT_US: u64 = 30_000_000;

/// One TCP server process: which processes it serves, and its message queue.
struct Netd {
    proc: u8,
    /// Process indices whose sockets it handles (empty: all that nobody else claims).
    serves: Vec<u8>,
    inbox: VecDeque<Vec<u8>>,
    frames: usize,
    wait: Option<u64>,
}

pub struct NetStack {
    pub dev: VirtioNet,
    /// TCP sockets (records only; the protocol runs in netd). Slot = handle.
    socks: Vec<Option<TcpSock>>,
    /// What a bad handle resolves to (see `tcp`).
    dead: TcpSock,
    next_id: u32,
    /// Sockets in use against `MAX_SOCKETS` (verified arithmetic).
    count: Budget,
    /// The TCP servers (netd processes), each with its own message queue.
    netds: Vec<Netd>,
    /// TCP ports some process has bound: one owner per port, machine-wide.
    ports: PortTable,
    /// UDP: its own port table (a UDP port is separate from a TCP port), the
    /// sockets, and the link-layer addresses we have heard.
    udp_ports: PortTable,
    pub udp: Vec<Option<UdpSock>>,
    next_udp_port: u16,
    neighbors: Vec<([u8; 4], [u8; 6])>,
    frags: Vec<FragSlot>,
    next_ip_id: u16,
    last_icmp_us: u64,
}

impl NetStack {
    pub fn new(dev: VirtioNet) -> NetStack {
        NetStack {
            dev,
            socks: Vec::new(),
            dead: TcpSock::new(0, 0, 0),
            next_id: 1,
            count: Budget::new(MAX_SOCKETS as u64),
            netds: Vec::new(),
            ports: PortTable::new(),
            udp_ports: PortTable::new(),
            udp: Vec::new(),
            next_udp_port: 49152,
            neighbors: Vec::new(),
            frags: Vec::new(),
            next_ip_id: 1,
            last_icmp_us: 0,
        }
    }

    /// Take what the device has: ARP, UDP, fragments and echo requests are
    /// handled here by the verified code; a TCP frame goes to the TCP server of
    /// the process that owns its destination port (found by the verified
    /// header parse and the verified port table); the rest is dropped. Then
    /// give the TCP servers the commands the sockets have queued, and drop
    /// finished sockets.
    pub fn poll(&mut self) {
        for _ in 0..64 {
            let Some(frame) = self.dev.recv_frame() else { break };
            if let Some(a) = ip::parse_arp(&frame, OUR_IP) {
                // Who has our address? We do (verified parse and reply). Replies go to the TCP servers.
                self.learn(a.sender_ip, a.sender_mac);
                if a.op == 1 {
                    let r = ip::arp_reply(a, self.dev.mac(), OUR_IP);
                    self.dev.send_frame(&r);
                } else {
                    for i in 0..self.netds.len() {
                        self.to_netd(i, frame.clone());
                    }
                }
            } else if let Some(d) = udp::parse(&frame, OUR_IP) {
                self.udp_deliver(d, &frame);
            } else if let Some(info) = ip::parse_ip(&frame, OUR_IP) {
                if info.proto == 17 && info.flags_off & 0x3fff != 0 {
                    self.reassemble(info, &frame);
                } else if let Some(r) = (info.proto == 1).then(|| ip::echo_reply(&frame, OUR_IP, self.dev.mac())).flatten() {
                    self.dev.send_frame(&r);
                } else if let Some(t) = ip::parse_tcp_route(&frame, OUR_IP) {
                    // Only the process that owns the port ever sees this connection's frames.
                    let target = self.ports.owner_of(t.dst_port).and_then(|o| self.netd_for(o));
                    if let Some(i) = target {
                        self.to_netd(i, frame);
                    }
                }
            }
        }
        for i in 0..self.socks.len() {
            let Some(s) = self.socks[i].as_mut() else { continue };
            let cmds = core::mem::take(&mut s.out);
            let link = s.netd;
            if let Some(nd) = self.netds.get_mut(link) {
                nd.inbox.extend(cmds);
            }
        }
        for i in 0..self.socks.len() {
            let drop_it = self.socks[i].as_ref().is_some_and(|s| s.closing && matches!(s.state, State::Closed | State::TimeWait));
            if drop_it {
                self.socks[i] = None;
                self.count.give(1);
            }
        }
    }

    fn to_netd(&mut self, i: usize, frame: Vec<u8>) {
        let nd = &mut self.netds[i];
        if nd.frames >= INBOX_FRAMES {
            return; // a flood: dropped
        }
        let mut m = Vec::with_capacity(frame.len() + 1);
        m.push(2);
        m.extend_from_slice(&frame);
        nd.inbox.push_back(m);
        nd.frames += 1;
    }

    // --------------------------------------------------------------- netd --

    /// Which TCP server handles process `owner`'s sockets.
    pub fn netd_for(&self, owner: u8) -> Option<usize> {
        self.netds.iter().position(|n| n.serves.contains(&owner)).or_else(|| self.netds.iter().position(|n| n.serves.is_empty()))
    }

    pub fn has_netd_for(&self, owner: u8) -> bool {
        self.netd_for(owner).is_some()
    }

    fn netd_link(&self, proc: u8) -> Option<usize> {
        self.netds.iter().position(|n| n.proc == proc)
    }

    /// The TCP server running as process `proc` (re)started: forget its
    /// messages, tell it who we are, and replay what it lost: its listeners are
    /// recreated, its connections are gone.
    pub fn netd_start(&mut self, proc: u8, serves: Vec<u8>) {
        let i = match self.netd_link(proc) {
            Some(i) => i,
            None => {
                self.netds.push(Netd { proc, serves, inbox: VecDeque::new(), frames: 0, wait: None });
                self.netds.len() - 1
            }
        };
        let mac = self.dev.mac();
        let nd = &mut self.netds[i];
        nd.inbox.clear();
        nd.frames = 0;
        nd.wait = None;
        let mut hello = vec![1u8];
        hello.extend_from_slice(&mac);
        nd.inbox.push_back(hello);
        for s in self.socks.iter_mut().flatten().filter(|s| s.netd == i) {
            s.out.clear();
            nd.inbox.push_back(msg_id(3, s.id));
            if s.state == State::Listen {
                let mut m = msg_id(4, s.id);
                m.extend_from_slice(&s.local_port.to_le_bytes());
                nd.inbox.push_back(m);
            } else {
                s.state = State::Closed;
                s.rx.clear();
                s.remote = None;
            }
        }
    }

    /// The TCP server `proc` asks for its next message. `Some(Some(msg))`:
    /// here it is; `Some(None)`: the timeout passed with nothing to do;
    /// `None`: nothing yet, ask again later.
    pub fn netd_recv(&mut self, proc: u8, timeout_us: u64) -> Option<Option<Vec<u8>>> {
        self.poll();
        let i = self.netd_link(proc)?;
        let nd = &mut self.netds[i];
        if let Some(m) = nd.inbox.pop_front() {
            if m.first() == Some(&2) {
                nd.frames -= 1;
            }
            nd.wait = None;
            return Some(Some(m));
        }
        let deadline = *nd.wait.get_or_insert_with(|| arch::now_us().saturating_add(timeout_us));
        if arch::now_us() >= deadline {
            nd.wait = None;
            return Some(None);
        }
        None
    }

    /// A message from the TCP server `proc`. It is untrusted: every id and
    /// length is checked, and it can only touch sockets that are its own.
    pub fn netd_send(&mut self, proc: u8, m: &[u8]) {
        use crate::netd_msg::{parse_netd, NetdMsg};
        let Some(link) = self.netd_link(proc) else { return };
        match parse_netd(m, OUR_IP, self.dev.mac()) {
            NetdMsg::Frame => {
                self.dev.send_frame(&m[1..]);
            }
            NetdMsg::State { id, st, lport, rip, rport } => {
                let Some(s) = self.sock_by_id(id, link) else { return };
                if let Some(st) = State::from_u8(st) {
                    s.state = st;
                }
                s.local_port = lport;
                s.remote = (rport != 0).then_some((rip, rport));
            }
            NetdMsg::Data { id } => {
                let Some(s) = self.sock_by_id(id, link) else { return };
                let room = BUF - s.rx.len();
                s.rx.extend(&m[5..5 + (m.len() - 5).min(room)]);
            }
            NetdMsg::Ack { id, n } => {
                if let Some(s) = self.sock_by_id(id, link) {
                    s.tx_free = (s.tx_free + n as usize).min(BUF);
                }
            }
            NetdMsg::Ignore => {}
        }
    }

    fn sock_by_id(&mut self, id: u32, link: usize) -> Option<&mut TcpSock> {
        self.socks.iter_mut().flatten().find(|s| s.id == id && s.netd == link)
    }

    /// Claim a TCP port for process `owner` (see `policy::PortTable::claim`).
    pub fn claim_port(&mut self, port: u16, owner: u8, allowed: Option<&[u16]>) -> Grant {
        self.ports.claim(port, owner, allowed.is_some(), allowed.unwrap_or(&[]))
    }

    pub fn release_port(&mut self, port: u16, owner: u8) {
        self.ports.release(port, owner);
    }

    /// A process ended: it holds no port any more.
    pub fn release_owner(&mut self, owner: u8) {
        self.ports.release_owner(owner);
        // Every TCP socket the process still holds is dropped (the peer sees a reset).
        for i in 0..self.socks.len() {
            if self.socks[i].as_ref().is_some_and(|s| s.owner == owner) {
                self.discard(i);
            }
        }
        self.udp_ports.release_owner(owner);
        for s in self.udp.iter_mut() {
            if s.as_ref().is_some_and(|u| u.owner == owner) {
                *s = None;
            }
        }
    }

    // ------------------------------------------------------------- UDP ----

    pub fn udp_open(&mut self, owner: u8) -> Option<usize> {
        let sock = UdpSock { port: 0, owner, q: VecDeque::new(), bytes: Budget::new(UDP_QUEUE_BYTES), dropped: 0 };
        if let Some(i) = self.udp.iter().position(|s| s.is_none()) {
            self.udp[i] = Some(sock);
            return Some(i);
        }
        if !(Budget { cap: MAX_UDP as u64, used: self.udp.len() as u64 }).take(1) {
            return None;
        }
        self.udp.push(Some(sock));
        Some(self.udp.len() - 1)
    }

    /// Bind socket `h` of process `owner` to `port` (0: any free port).
    pub fn udp_bind(&mut self, h: usize, port: u16, owner: u8, allowed: Option<&[u16]>) -> Grant {
        let restricted = allowed.is_some();
        let allowed = allowed.unwrap_or(&[]);
        let Some(Some(s)) = self.udp.get(h) else { return Grant::NotAllowed };
        if s.owner != owner || s.port != 0 {
            return Grant::InUse;
        }
        let mut port = port;
        let mut tries = 0;
        let g = loop {
            let p = if port == 0 {
                let p = self.next_udp_port;
                self.next_udp_port = self.next_udp_port.wrapping_add(1).max(49152);
                p
            } else {
                port
            };
            let g = self.udp_ports.claim(p, owner, restricted, allowed);
            if g == Grant::Granted {
                port = p;
                break g;
            }
            tries += 1;
            if port != 0 || g == Grant::Full || tries >= 4096 {
                break g;
            }
        };
        if g == Grant::Granted {
            self.udp[h].as_mut().unwrap().port = port;
        }
        g
    }

    pub fn udp_port(&self, h: usize, owner: u8) -> u16 {
        self.udp.get(h).and_then(|s| s.as_ref()).filter(|s| s.owner == owner).map_or(0, |s| s.port)
    }

    pub fn udp_close(&mut self, h: usize, owner: u8) {
        if let Some(s) = self.udp.get_mut(h) {
            if let Some(u) = s.as_ref() {
                if u.owner == owner {
                    if u.port != 0 {
                        self.udp_ports.release(u.port, owner);
                    }
                    *s = None;
                }
            }
        }
    }

    fn learn(&mut self, ip: [u8; 4], mac: [u8; 6]) {
        if let Some(e) = self.neighbors.iter_mut().find(|e| e.0 == ip) {
            e.1 = mac;
        } else if self.neighbors.len() < 16 {
            self.neighbors.push((ip, mac));
        }
    }

    /// A datagram the verified parser accepted: hand it only to the process
    /// that owns the destination port.
    fn udp_deliver(&mut self, d: udp::Datagram, frame: &[u8]) {
        self.learn(d.src_ip, d.src_mac);
        let owner = self.udp_ports.owner_of(d.dst_port);
        let sock = owner.and_then(|o| self.udp.iter_mut().flatten().find(|u| u.port == d.dst_port && u.owner == o));
        let Some(s) = sock else {
            // Nobody listens there: say so (ICMP port unreachable), at most once a millisecond.
            let now = arch::now_us();
            if now.wrapping_sub(self.last_icmp_us) >= 1000 {
                self.last_icmp_us = now;
                if let Some(r) = ip::port_unreachable(frame, OUR_IP, self.dev.mac()) {
                    self.dev.send_frame(&r);
                }
            }
            return;
        };
        if s.q.len() >= UDP_QUEUE_LEN || !s.bytes.take(d.len as u64) {
            s.dropped += 1;
            return;
        }
        s.q.push_back((d.src_ip, d.src_port, frame[d.off..d.off + d.len].to_vec()));
    }

    /// One more fragment of a UDP datagram: keep it in a bounded slot, and when the
    /// datagram is whole, deliver it like any other.
    fn reassemble(&mut self, info: ip::IpInfo, frame: &[u8]) {
        let now = arch::now_us();
        self.frags.retain(|s| now.wrapping_sub(s.born) < FRAG_TIMEOUT_US);
        let i = match self.frags.iter().position(|s| s.src == info.src_ip && s.id == info.id) {
            Some(i) => i,
            None => {
                if self.frags.len() >= FRAG_SLOTS {
                    self.frags.remove(0); // the oldest
                }
                self.frags.push(FragSlot { src: info.src_ip, id: info.id, mac: info.src_mac, r: ip::Reasm::new(), born: now });
                self.frags.len() - 1
            }
        };
        let off = ((info.flags_off & 0x1fff) as usize) * 8;
        let more = info.flags_off & 0x2000 != 0;
        let payload = &frame[info.payload_off..info.payload_off + info.payload_len];
        match self.frags[i].r.add(off, more, payload) {
            ip::Add::Pending => {}
            ip::Add::Rejected => {
                self.frags.remove(i);
            }
            ip::Add::Complete => {
                let s = self.frags.remove(i);
                let full = ip::build_ip(self.dev.mac(), s.mac, s.src, OUR_IP, 17, s.id, 0, &s.r.data[..s.r.total]);
                if let Some(d) = udp::parse(&full, OUR_IP) {
                    self.udp_deliver(d, &full);
                }
            }
        }
    }

    pub fn udp_recv(&mut self, h: usize, owner: u8) -> Option<([u8; 4], u16, Vec<u8>)> {
        let s = self.udp.get_mut(h)?.as_mut().filter(|s| s.owner == owner)?;
        let (ip, port, data) = s.q.pop_front()?;
        s.bytes.give(data.len() as u64);
        Some((ip, port, data))
    }

    pub fn udp_queued(&self, h: usize, owner: u8) -> usize {
        self.udp.get(h).and_then(|s| s.as_ref()).filter(|s| s.owner == owner).map_or(0, |s| s.q.len())
    }

    /// Send `payload` from socket `h` (which must be bound).
    pub fn udp_send(&mut self, h: usize, owner: u8, dst_ip: [u8; 4], dst_port: u16, payload: &[u8]) -> Result<usize, i64> {
        let port = self.udp_port(h, owner);
        if port == 0 {
            return Err(9); // EBADF: not this process's bound socket
        }
        if payload.len() > udp::MAX_UDP_PAYLOAD || dst_port == 0 {
            return Err(EMSGSIZE);
        }
        let dst_mac = self.neighbors.iter().find(|e| e.0 == dst_ip).map_or(GATEWAY_MAC, |e| e.1);
        let mac = self.dev.mac();
        let frame = udp::build(dst_mac, mac, OUR_IP, dst_ip, port, dst_port, payload);
        if payload.len() <= udp::MAX_PAYLOAD {
            return if self.dev.send_frame(&frame) { Ok(payload.len()) } else { Err(EAGAIN) };
        }
        // Too big for one frame: send the IP payload as fragments (all or none).
        let body = &frame[udp::ETH_HDR + udp::IP_MIN..];
        let n = ip::frag_count(body.len());
        if self.dev.tx_room() < n {
            return Err(EAGAIN);
        }
        let id = self.next_ip_id;
        self.next_ip_id = self.next_ip_id.wrapping_add(1);
        for idx in 0..n {
            let (off, len, more) = ip::frag_at(body.len(), idx);
            let flags_off = (off / 8) as u16 | if more { 0x2000 } else { 0 };
            let fr = ip::build_ip(dst_mac, mac, OUR_IP, dst_ip, 17, id, flags_off, &body[off..off + len]);
            self.dev.send_frame(&fr);
        }
        Ok(payload.len())
    }

    /// Boot self-test of handle ownership: a socket handle works only for the
    /// process that opened it, and a bad TCP handle is a dead socket, not a panic.
    pub fn handle_selftest(&mut self) -> bool {
        let Some(h) = self.udp_open(0) else { return false };
        let granted = self.udp_bind(h, 40000, 0, None) == Grant::Granted;
        let mine = self.udp_port(h, 0) == 40000;
        let theirs = self.udp_port(h, 1) == 0
            && self.udp_queued(h, 1) == 0
            && self.udp_recv(h, 1).is_none()
            && self.udp_send(h, 1, [10, 0, 2, 2], 9, b"x").is_err();
        self.udp_close(h, 1); // another process cannot close it
        let still = self.udp_port(h, 0) == 40000;
        self.udp_close(h, 0);
        let gone = self.udp_port(h, 0) == 0;
        let dead = self.tcp(9999, 1).state() == State::Closed && self.tcp(0, 1).state() == State::Closed;
        self.release_owner(0);
        granted && mine && theirs && still && gone && dead
    }

    /// Boot self-test of the checksums and framing: a frame we build must
    /// parse back to what we put in, and one flipped bit anywhere that is
    /// covered by a checksum must make it be refused.
    pub fn udp_selftest() -> bool {
        let payload = b"verified udp self-test, odd length!";
        let f = udp::build(GATEWAY_MAC, [2; 6], [10, 0, 2, 2], OUR_IP, 1234, 4433, payload);
        let Some(d) = udp::parse(&f, OUR_IP) else { return false };
        if d.src_port != 1234 || d.dst_port != 4433 || d.src_ip != [10, 0, 2, 2] || &f[d.off..d.off + d.len] != payload {
            return false;
        }
        for i in 14..f.len() {
            let mut g = f.clone();
            g[i] ^= 0x10;
            if udp::parse(&g, OUR_IP).is_some() {
                return false;
            }
        }
        if !(udp::parse(&f, [10, 0, 2, 16]).is_none() && udp::parse(&f[..40], OUR_IP).is_none()) {
            return false;
        }
        Self::ip_selftest()
    }

    /// ICMP and fragmentation, checked end to end on the verified code.
    fn ip_selftest() -> bool {
        let me = [2u8; 6];
        // An echo request for us gets an echo reply with the same data, and a corrupted one gets nothing.
        let mut msg = vec![8u8, 0, 0, 0, 0x12, 0x34, 0, 1];
        msg.extend_from_slice(b"ping data 0123456789");
        let c = !fold(&msg);
        msg[2..4].copy_from_slice(&c.to_be_bytes());
        let req = ip::build_ip(me, GATEWAY_MAC, [10, 0, 2, 2], OUR_IP, 1, 7, 0, &msg);
        let Some(rep) = ip::echo_reply(&req, OUR_IP, me) else { return false };
        if rep[34] != 0 || fold(&rep[34..]) != 0xffff || rep[34 + 8..] != msg[8..] || rep[0..6] != GATEWAY_MAC || rep[30..34] != [10, 0, 2, 2] {
            return false;
        }
        let mut bad = req.clone();
        bad[40] ^= 1;
        if ip::echo_reply(&bad, OUR_IP, me).is_some() {
            return false;
        }
        // A UDP datagram for a closed port is answered with port unreachable quoting its header and 8 bytes.
        let u = udp::build(me, GATEWAY_MAC, [10, 0, 2, 2], OUR_IP, 5, 6, b"closed port");
        let Some(pu) = ip::port_unreachable(&u, OUR_IP, me) else { return false };
        if pu[34] != 3 || pu[35] != 3 || fold(&pu[34..]) != 0xffff || pu[34 + 8..] != u[14..14 + 20 + 8] {
            return false;
        }
        // Fragments arrive out of order, with a duplicate and a conflicting overlap: first wins.
        let data: Vec<u8> = (0..4000u32).map(|i| (i * 7 % 251) as u8).collect();
        let big = udp::build(me, GATEWAY_MAC, [10, 0, 2, 2], OUR_IP, 1, 2, &data);
        let body = &big[34..];
        let n = ip::frag_count(body.len());
        let mut r = ip::Reasm::new();
        let mut done = false;
        let mut feed = |r: &mut ip::Reasm, idx: usize, poison: bool| -> bool {
            let (off, len, more) = ip::frag_at(body.len(), idx);
            let mut piece = body[off..off + len].to_vec();
            if poison {
                piece.iter_mut().for_each(|b| *b ^= 0xff); // an attacker's overlapping copy
            }
            match r.add(off, more, &piece) {
                ip::Add::Complete => {
                    done = true;
                    true
                }
                ip::Add::Rejected => false,
                ip::Add::Pending => true,
            }
        };
        for idx in (1..n).rev() {
            if !feed(&mut r, idx, false) {
                return false;
            }
        }
        if !feed(&mut r, 1, true) || !feed(&mut r, 0, false) {
            return false;
        }
        done && r.data[..r.total] == *body
    }

    // ---------------------------------------------------------------- TCP --

    pub fn tcp_new(&mut self, owner: u8) -> Option<usize> {
        let link = self.netd_for(owner)?;
        if !self.count.take(1) {
            return None;
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let sock = TcpSock::new(id, owner, link);
        self.netds[link].inbox.push_back(msg_id(3, id));
        if let Some(i) = self.socks.iter().position(|s| s.is_none()) {
            self.socks[i] = Some(sock);
            return Some(i);
        }
        self.socks.push(Some(sock));
        Some(self.socks.len() - 1)
    }

    /// The TCP socket `h` of process `owner`. A handle that is stale or
    /// belongs to another process gets a dead socket (closed, nothing queued
    /// reaches anyone), never someone else's connection and never a panic.
    pub fn tcp(&mut self, h: usize, owner: u8) -> &mut TcpSock {
        let live = self.socks.get(h).and_then(|s| s.as_ref()).is_some_and(|s| s.owner == owner);
        if live {
            return self.socks[h].as_mut().unwrap();
        }
        self.dead = TcpSock::new(0, owner, 0);
        &mut self.dead
    }

    /// Drop process `owner`'s socket `h` at once; a handle it does not own is ignored.
    pub fn discard_for(&mut self, h: usize, owner: u8) {
        if self.socks.get(h).and_then(|s| s.as_ref()).is_some_and(|s| s.owner == owner) {
            self.discard(h);
        }
    }

    /// Drop a socket at once (the peer sees a reset).
    fn discard(&mut self, h: usize) {
        if let Some(mut s) = self.socks[h].take() {
            let nd = &mut self.netds[s.netd];
            nd.inbox.extend(core::mem::take(&mut s.out));
            nd.inbox.push_back(msg_id(6, s.id));
            self.count.give(1);
        }
    }

    /// Send FIN and drop the record once the connection is finished.
    pub fn close_graceful(&mut self, h: usize, owner: u8) {
        let s = self.tcp(h, owner);
        s.close();
        s.closing = true;
    }
}

/// How a TCP connection stands (the numbering netd uses).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

impl State {
    fn from_u8(v: u8) -> Option<State> {
        use State::*;
        Some(match v {
            0 => Closed,
            1 => Listen,
            2 => SynSent,
            3 => SynReceived,
            4 => Established,
            5 => FinWait1,
            6 => FinWait2,
            7 => CloseWait,
            8 => Closing,
            9 => LastAck,
            10 => TimeWait,
            _ => return None,
        })
    }
}

fn msg_id(kind: u8, id: u32) -> Vec<u8> {
    let mut m = vec![kind];
    m.extend_from_slice(&id.to_le_bytes());
    m
}

/// The core's record of one TCP socket. Its methods mirror what `sock.rs`
/// needs; anything that must reach netd is queued in `out`.
pub struct TcpSock {
    pub id: u32,
    pub owner: u8,
    /// The TCP server (index in `NetStack::netds`) that runs this socket.
    netd: usize,
    state: State,
    local_port: u16,
    remote: Option<([u8; 4], u16)>,
    rx: VecDeque<u8>,
    /// Room left in netd's send buffer for us.
    tx_free: usize,
    closing: bool,
    out: Vec<Vec<u8>>,
}

impl TcpSock {
    fn new(id: u32, owner: u8, netd: usize) -> TcpSock {
        TcpSock { id, owner, netd, state: State::Closed, local_port: 0, remote: None, rx: VecDeque::new(), tx_free: BUF, closing: false, out: Vec::new() }
    }

    pub fn state(&self) -> State {
        self.state
    }
    pub fn recv_queue(&self) -> usize {
        self.rx.len()
    }
    pub fn may_recv(&self) -> bool {
        matches!(self.state, State::Established | State::FinWait1 | State::FinWait2)
    }
    pub fn may_send(&self) -> bool {
        matches!(self.state, State::Established | State::CloseWait)
    }
    pub fn can_send(&self) -> bool {
        self.may_send() && self.tx_free > 0
    }
    pub fn send_capacity(&self) -> usize {
        BUF
    }
    pub fn send_queue(&self) -> usize {
        BUF - self.tx_free
    }
    pub fn remote_endpoint(&self) -> Option<([u8; 4], u16)> {
        self.remote
    }
    pub fn local_endpoint(&self) -> Option<([u8; 4], u16)> {
        (self.local_port != 0).then_some((OUR_IP, self.local_port))
    }

    /// Move up to `buf.len()` received bytes out; the sender may send that much more.
    pub fn recv_slice(&mut self, buf: &mut [u8]) -> usize {
        let n = buf.len().min(self.rx.len());
        for (i, b) in self.rx.drain(..n).enumerate() {
            buf[i] = b;
        }
        if n > 0 {
            let mut m = msg_id(8, self.id);
            m.extend_from_slice(&(n as u32).to_le_bytes());
            self.out.push(m);
        }
        n
    }

    /// Queue up to `data.len()` bytes for sending; how many fit.
    pub fn send_slice(&mut self, data: &[u8]) -> usize {
        let n = data.len().min(self.tx_free);
        if n > 0 {
            self.tx_free -= n;
            let mut m = msg_id(7, self.id);
            m.extend_from_slice(&data[..n]);
            self.out.push(m);
        }
        n
    }

    pub fn listen(&mut self, port: u16) -> Result<(), ()> {
        if port == 0 || self.state != State::Closed {
            return Err(());
        }
        self.state = State::Listen;
        self.local_port = port;
        let mut m = msg_id(4, self.id);
        m.extend_from_slice(&port.to_le_bytes());
        self.out.push(m);
        Ok(())
    }

    pub fn close(&mut self) {
        if self.state == State::Listen {
            self.state = State::Closed;
        }
        self.out.push(msg_id(5, self.id));
    }
}

/// Ones-complement sum of 16-bit words, folded (checksum helper for the self-test).
fn fold(b: &[u8]) -> u16 {
    let mut s: u32 = 0;
    for c in b.chunks(2) {
        s += ((c[0] as u32) << 8) | *c.get(1).unwrap_or(&0) as u32;
    }
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}
