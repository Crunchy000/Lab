//! The core's TCP/IP stack (smoltcp) over the verified virtio-net driver.
//!
//! The core owns the device and the stack; the app only ever holds file
//! descriptors (see `sock.rs`), never frames. Unverified, like smoltcp, but
//! the app can reach it only through syscalls whose pointers are checked.
//!
//! The stack runs only when the app calls into it (`poll` at the start of
//! every socket call and inside blocking calls). A native app that drives
//! the device itself (`svc #1` RECV/SEND) never calls it, so the two never
//! compete for frames.

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, IpAddress, IpCidr, Ipv4Address};

use crate::arch;
use crate::phy::VirtioNet;
use crate::policy::{Budget, Grant, PortTable};
use crate::udp;

/// Hard cap on sockets (including ones still closing): an app cannot use up
/// the core's memory by opening sockets.
pub const MAX_SOCKETS: usize = 32;
/// Per-direction TCP buffer.
pub const BUF: usize = 16 * 1024;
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

pub struct NetStack {
    pub dev: VirtioNet,
    iface: Interface,
    sockets: SocketSet<'static>,
    /// Sockets in use against `MAX_SOCKETS` (verified arithmetic).
    count: Budget,
    closing: Vec<SocketHandle>,
    /// TCP ports some process has bound: one owner per port, machine-wide.
    ports: PortTable,
    /// UDP: its own port table (a UDP port is separate from a TCP port), the
    /// sockets, and the link-layer addresses we have heard.
    udp_ports: PortTable,
    pub udp: Vec<Option<UdpSock>>,
    next_udp_port: u16,
    neighbors: Vec<([u8; 4], [u8; 6])>,
}

impl NetStack {
    pub fn new(mut dev: VirtioNet) -> NetStack {
        let mac = EthernetAddress(dev.mac());
        let mut config = Config::new(mac.into());
        config.random_seed = arch::now_us();
        dev.udp_ip = Some(OUR_IP);
        let mut iface = Interface::new(config, &mut dev, Self::now());
        iface.update_ip_addrs(|a| {
            a.push(IpCidr::new(IpAddress::v4(OUR_IP[0], OUR_IP[1], OUR_IP[2], OUR_IP[3]), 24)).unwrap();
        });
        iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(10, 0, 2, 2)).unwrap();
        NetStack { dev, iface, sockets: SocketSet::new(vec![]), count: Budget::new(MAX_SOCKETS as u64), closing: Vec::new(), ports: PortTable::new(), udp_ports: PortTable::new(), udp: Vec::new(), next_udp_port: 49152, neighbors: Vec::new() }
    }

    fn now() -> Instant {
        Instant::from_micros(arch::now_us() as i64)
    }

    /// Move frames in and out, run timers, drop sockets that finished closing.
    pub fn poll(&mut self) {
        self.iface.poll(Self::now(), &mut self.dev, &mut self.sockets);
        while let Some((d, frame)) = self.dev.udp_in.pop_front() {
            self.udp_deliver(d, &frame);
        }
        let mut i = 0;
        while i < self.closing.len() {
            let h = self.closing[i];
            if matches!(self.sockets.get::<tcp::Socket>(h).state(), tcp::State::Closed | tcp::State::TimeWait) {
                self.sockets.remove(h);
                self.count.give(1);
                self.closing.swap_remove(i);
            } else {
                i += 1;
            }
        }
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

    pub fn udp_port(&self, h: usize) -> u16 {
        self.udp.get(h).and_then(|s| s.as_ref()).map_or(0, |s| s.port)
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
        let Some(owner) = self.udp_ports.owner_of(d.dst_port) else { return };
        let Some(Some(s)) = self.udp.iter_mut().find(|s| s.as_ref().is_some_and(|u| u.port == d.dst_port && u.owner == owner)) else {
            return;
        };
        if s.q.len() >= UDP_QUEUE_LEN || !s.bytes.take(d.len as u64) {
            s.dropped += 1;
            return;
        }
        s.q.push_back((d.src_ip, d.src_port, frame[d.off..d.off + d.len].to_vec()));
    }

    pub fn udp_recv(&mut self, h: usize) -> Option<([u8; 4], u16, Vec<u8>)> {
        let s = self.udp.get_mut(h)?.as_mut()?;
        let (ip, port, data) = s.q.pop_front()?;
        s.bytes.give(data.len() as u64);
        Some((ip, port, data))
    }

    pub fn udp_queued(&self, h: usize) -> usize {
        self.udp.get(h).and_then(|s| s.as_ref()).map_or(0, |s| s.q.len())
    }

    /// Send `payload` from socket `h` (which must be bound).
    pub fn udp_send(&mut self, h: usize, dst_ip: [u8; 4], dst_port: u16, payload: &[u8]) -> Result<usize, i64> {
        let port = self.udp_port(h);
        if payload.len() > udp::MAX_PAYLOAD || dst_port == 0 {
            return Err(EMSGSIZE);
        }
        let dst_mac = self.neighbors.iter().find(|e| e.0 == dst_ip).map_or(GATEWAY_MAC, |e| e.1);
        let frame = udp::build(dst_mac, self.dev.mac(), OUR_IP, dst_ip, port, dst_port, payload);
        if self.dev.send_frame(&frame) { Ok(payload.len()) } else { Err(EAGAIN) }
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
        udp::parse(&f, [10, 0, 2, 16]).is_none() && udp::parse(&f[..40], OUR_IP).is_none()
    }

    pub fn tcp_new(&mut self) -> Option<SocketHandle> {
        if !self.count.take(1) {
            return None;
        }
        let rx = tcp::SocketBuffer::new(vec![0; BUF]);
        let tx = tcp::SocketBuffer::new(vec![0; BUF]);
        Some(self.sockets.add(tcp::Socket::new(rx, tx)))
    }

    pub fn tcp(&mut self, h: SocketHandle) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket>(h)
    }

    /// Drop a socket at once (the peer sees a reset).
    pub fn discard(&mut self, h: SocketHandle) {
        self.tcp(h).abort();
        self.sockets.remove(h);
        self.count.give(1);
    }

    /// Send FIN and drop the socket once the stack is done with it.
    pub fn close_graceful(&mut self, h: SocketHandle) {
        self.tcp(h).close();
        self.closing.push(h);
    }
}
