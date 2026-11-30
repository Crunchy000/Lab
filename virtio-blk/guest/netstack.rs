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

use alloc::vec;
use alloc::vec::Vec;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, IpAddress, IpCidr, Ipv4Address};

use crate::arch;
use crate::phy::VirtioNet;
use crate::policy::{Budget, Grant, PortTable};

/// Hard cap on sockets (including ones still closing): an app cannot use up
/// the core's memory by opening sockets.
pub const MAX_SOCKETS: usize = 32;
/// Per-direction TCP buffer.
pub const BUF: usize = 16 * 1024;
/// QEMU user networking: this guest is 10.0.2.15, the gateway 10.0.2.2.
pub const OUR_IP: [u8; 4] = [10, 0, 2, 15];

pub struct NetStack {
    pub dev: VirtioNet,
    iface: Interface,
    sockets: SocketSet<'static>,
    /// Sockets in use against `MAX_SOCKETS` (verified arithmetic).
    count: Budget,
    closing: Vec<SocketHandle>,
    /// TCP ports some process has bound: one owner per port, machine-wide.
    ports: PortTable,
}

impl NetStack {
    pub fn new(mut dev: VirtioNet) -> NetStack {
        let mac = EthernetAddress(dev.mac());
        let mut config = Config::new(mac.into());
        config.random_seed = arch::now_us();
        let mut iface = Interface::new(config, &mut dev, Self::now());
        iface.update_ip_addrs(|a| {
            a.push(IpCidr::new(IpAddress::v4(OUR_IP[0], OUR_IP[1], OUR_IP[2], OUR_IP[3]), 24)).unwrap();
        });
        iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(10, 0, 2, 2)).unwrap();
        NetStack { dev, iface, sockets: SocketSet::new(vec![]), count: Budget::new(MAX_SOCKETS as u64), closing: Vec::new(), ports: PortTable::new() }
    }

    fn now() -> Instant {
        Instant::from_micros(arch::now_us() as i64)
    }

    /// Move frames in and out, run timers, drop sockets that finished closing.
    pub fn poll(&mut self) {
        self.iface.poll(Self::now(), &mut self.dev, &mut self.sockets);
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
