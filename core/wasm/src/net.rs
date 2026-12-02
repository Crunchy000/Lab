//! In-core sockets: TCP-like byte streams between containers (and inside
//! one), entirely in memory. Trusted, unverified glue, panic-free by lint.
//!
//! One machine, many network identities: every container has an IP (the node's
//! by default, a pod's when a kubelet starts it with one), a listener is keyed
//! by (IP, port), `127.0.0.1` means "my own IP", and a connect to a service's
//! virtual IP goes to one of its endpoints, round-robin (what kube-proxy
//! programs into iptables on a real node; here it programs `services`). Names
//! come from `names`, filled by a DNS controller. A connection is two `Conn`
//! sockets, each holding the bytes its peer has sent. There is no real
//! network here; a container cannot reach anything but the other containers
//! of the same page.
//!
//! Everything is non-blocking: a read with nothing to read, an accept with no
//! pending connection and a write into a full buffer return EAGAIN, and the
//! caller waits in `poll_oneoff` (`wasi.rs`), which asks `readable` and
//! `writable` here.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

/// An IPv4 address, most significant byte first (`10.0.0.1` is `0x0a000001`).
pub type Ip = u32;
pub const LOOPBACK: Ip = 0x7f00_0001;
/// Where containers live unless told otherwise: the node.
pub const NODE_IP: Ip = 0x0a00_0001;

// WASI errno values.
pub const EAGAIN: i32 = 6;
pub const EADDRINUSE: i32 = 3;
pub const EADDRNOTAVAIL: i32 = 4;
pub const ECONNREFUSED: i32 = 14;
pub const EINVAL: i32 = 28;
pub const EPIPE: i32 = 64;
pub const ENOTCONN: i32 = 53;

/// Bytes a connection buffers for its reader before the writer must wait.
const RX_CAP: usize = 1 << 20;
/// Pending connections a listener keeps.
const BACKLOG: usize = 128;
/// Live sockets in all.
const MAX_SOCKS: usize = 4096;
/// First port handed out when a bind asks for port 0.
const EPHEMERAL: u16 = 49152;

enum Kind {
    Listener { ip: Ip, port: u16, backlog: VecDeque<usize> },
    Conn { peer: Option<usize>, rx: VecDeque<u8>, eof: bool, wr_shut: bool, local: (Ip, u16), remote: (Ip, u16) },
}

/// A virtual IP and port that forwards to endpoints, round-robin.
struct Service {
    vip: Ip,
    port: u16,
    eps: Vec<(Ip, u16)>,
    next: usize,
}

struct Net {
    socks: Vec<Option<Kind>>,
    next_port: u16,
    services: Vec<Service>,
    names: Vec<(String, Ip)>,
}

static mut NET: Option<Net> = None;

#[allow(static_mut_refs)]
fn net() -> &'static mut Net {
    unsafe { NET.get_or_insert_with(|| Net { socks: Vec::new(), next_port: EPHEMERAL, services: Vec::new(), names: Vec::new() }) }
}

#[link(wasm_import_module = "host")]
extern "C" {
    /// Something a waiting container may care about changed.
    fn net_wake();
}

fn wake() {
    unsafe { net_wake() }
}

impl Net {
    fn put(&mut self, k: Kind) -> Option<usize> {
        if let Some(i) = self.socks.iter().position(|s| s.is_none()) {
            if let Some(s) = self.socks.get_mut(i) {
                *s = Some(k);
            }
            return Some(i);
        }
        if self.socks.len() >= MAX_SOCKS {
            return None;
        }
        self.socks.push(Some(k));
        Some(self.socks.len().saturating_sub(1))
    }

    fn listener_for(&self, ip: Ip, port: u16) -> Option<usize> {
        self.socks.iter().position(|s| matches!(s, Some(Kind::Listener { ip: i, port: p, .. }) if *i == ip && *p == port))
    }

    fn port_taken(&self, ip: Ip, port: u16) -> bool {
        self.listener_for(ip, port).is_some()
    }

    fn ephemeral(&mut self) -> u16 {
        let p = self.next_port;
        self.next_port = if p == u16::MAX { EPHEMERAL } else { p.saturating_add(1) };
        p
    }
}

/// Listen on `port` (0: pick a free one) at the caller's own IP `me`. `bind`
/// is what the program asked for: any address, loopback or its own IP.
/// The socket id and the port.
pub fn listen(me: Ip, bind: Ip, port: u16) -> Result<(usize, u16), i32> {
    if bind != 0 && bind != LOOPBACK && bind != me {
        return Err(EADDRNOTAVAIL);
    }
    let n = net();
    let port = if port == 0 {
        let mut tries = 0u32;
        let mut p = n.ephemeral();
        while n.port_taken(me, p) {
            p = n.ephemeral();
            tries = tries.saturating_add(1);
            if tries > 20_000 {
                return Err(EADDRINUSE);
            }
        }
        p
    } else if n.port_taken(me, port) {
        return Err(EADDRINUSE);
    } else {
        port
    };
    match n.put(Kind::Listener { ip: me, port, backlog: VecDeque::new() }) {
        Some(id) => Ok((id, port)),
        None => Err(EINVAL),
    }
}

/// Connect from `me` to `dst:port`: loopback is the caller's own IP, and a
/// service address goes to its next endpoint. The client's socket id; the
/// server's end waits in the listener's backlog until `accept`.
pub fn connect(me: Ip, dst: Ip, port: u16) -> Result<usize, i32> {
    let n = net();
    let (dst, port) = if dst == LOOPBACK { (me, port) } else { (dst, port) };
    let (dst, port) = match n.services.iter_mut().find(|s| s.vip == dst && s.port == port) {
        Some(svc) => {
            if svc.eps.is_empty() {
                return Err(ECONNREFUSED);
            }
            let i = svc.next.checked_rem(svc.eps.len()).unwrap_or(0);
            svc.next = svc.next.wrapping_add(1);
            *svc.eps.get(i).ok_or(ECONNREFUSED)?
        }
        None => (dst, port),
    };
    let lid = n.listener_for(dst, port).ok_or(ECONNREFUSED)?;
    let full = match n.socks.get(lid) {
        Some(Some(Kind::Listener { backlog, .. })) => backlog.len() >= BACKLOG,
        _ => true,
    };
    if full {
        return Err(ECONNREFUSED);
    }
    let local = (me, n.ephemeral());
    let remote = (dst, port);
    let client = n
        .put(Kind::Conn { peer: None, rx: VecDeque::new(), eof: false, wr_shut: false, local, remote })
        .ok_or(EINVAL)?;
    let Some(server) = n.put(Kind::Conn {
        peer: Some(client),
        rx: VecDeque::new(),
        eof: false,
        wr_shut: false,
        local: remote,
        remote: local,
    }) else {
        if let Some(s) = n.socks.get_mut(client) {
            *s = None;
        }
        return Err(EINVAL);
    };
    if let Some(Some(Kind::Conn { peer, .. })) = n.socks.get_mut(client) {
        *peer = Some(server);
    }
    if let Some(Some(Kind::Listener { backlog, .. })) = n.socks.get_mut(lid) {
        backlog.push_back(server);
    }
    wake();
    Ok(client)
}

pub fn accept(lid: usize) -> Result<usize, i32> {
    match net().socks.get_mut(lid) {
        Some(Some(Kind::Listener { backlog, .. })) => backlog.pop_front().ok_or(EAGAIN),
        _ => Err(EINVAL),
    }
}

/// Up to `max` bytes. An empty result is the end of the stream.
pub fn read(id: usize, max: usize) -> Result<Vec<u8>, i32> {
    let n = net();
    let peer_gone = match n.socks.get(id) {
        Some(Some(Kind::Conn { peer, .. })) => peer.is_none(),
        _ => return Err(ENOTCONN),
    };
    let Some(Some(Kind::Conn { rx, eof, .. })) = n.socks.get_mut(id) else { return Err(ENOTCONN) };
    if rx.is_empty() {
        return if *eof || peer_gone { Ok(Vec::new()) } else { Err(EAGAIN) };
    }
    let k = max.min(rx.len());
    let out: Vec<u8> = rx.drain(..k).collect();
    // The writer may have been waiting for room.
    wake();
    Ok(out)
}

/// Write as much of `data` as the peer's buffer has room for.
pub fn write(id: usize, data: &[u8]) -> Result<usize, i32> {
    let n = net();
    let peer = match n.socks.get(id) {
        Some(Some(Kind::Conn { peer, wr_shut, .. })) => {
            if *wr_shut {
                return Err(EPIPE);
            }
            (*peer).ok_or(EPIPE)?
        }
        _ => return Err(ENOTCONN),
    };
    let Some(Some(Kind::Conn { rx, .. })) = n.socks.get_mut(peer) else { return Err(EPIPE) };
    let room = RX_CAP.saturating_sub(rx.len());
    if room == 0 && !data.is_empty() {
        return Err(EAGAIN);
    }
    let k = room.min(data.len());
    rx.extend(data.get(..k).unwrap_or(&[]));
    wake();
    Ok(k)
}

/// `how`: 1 stops reading, 2 stops writing (the peer then sees the end).
pub fn shutdown(id: usize, how: u32) -> Result<(), i32> {
    let n = net();
    let peer = match n.socks.get_mut(id) {
        Some(Some(Kind::Conn { peer, wr_shut, .. })) => {
            if how & 2 != 0 {
                *wr_shut = true;
            }
            *peer
        }
        _ => return Err(ENOTCONN),
    };
    if how & 2 != 0 {
        if let Some(Some(Kind::Conn { eof, .. })) = peer.and_then(|p| n.socks.get_mut(p)) {
            *eof = true;
        }
        wake();
    }
    Ok(())
}

pub fn close(id: usize) {
    let n = net();
    let Some(slot) = n.socks.get_mut(id) else { return };
    let Some(kind) = slot.take() else { return };
    match kind {
        Kind::Conn { peer: Some(p), .. } => {
            if let Some(Some(Kind::Conn { peer, eof, .. })) = n.socks.get_mut(p) {
                *peer = None;
                *eof = true;
            }
        }
        Kind::Conn { .. } => {}
        Kind::Listener { backlog, .. } => {
            // Connections nobody accepted are reset.
            for c in backlog {
                close(c);
            }
        }
    }
    wake();
}

pub fn readable(id: usize) -> bool {
    match net().socks.get(id) {
        Some(Some(Kind::Listener { backlog, .. })) => !backlog.is_empty(),
        Some(Some(Kind::Conn { rx, eof, peer, .. })) => !rx.is_empty() || *eof || peer.is_none(),
        _ => true, // closed: a read reports the error at once
    }
}

pub fn writable(id: usize) -> bool {
    let n = net();
    match n.socks.get(id) {
        Some(Some(Kind::Conn { peer: Some(p), .. })) => match n.socks.get(*p) {
            Some(Some(Kind::Conn { rx, .. })) => rx.len() < RX_CAP,
            _ => true,
        },
        _ => true, // a write reports the error at once
    }
}

pub fn is_listener(id: usize) -> bool {
    matches!(net().socks.get(id), Some(Some(Kind::Listener { .. })))
}

/// `(local, remote)` addresses of a connection; a listener's own address and
/// `(0, 0)`.
pub fn addrs(id: usize) -> Option<((Ip, u16), (Ip, u16))> {
    match net().socks.get(id) {
        Some(Some(Kind::Listener { ip, port, .. })) => Some(((*ip, *port), (0, 0))),
        Some(Some(Kind::Conn { local, remote, .. })) => Some((*local, *remote)),
        _ => None,
    }
}

// ------------------------------------------------- services and names ----

/// Make `vip:port` forward to `eps` (replacing what was there).
pub fn service_set(vip: Ip, port: u16, eps: Vec<(Ip, u16)>) {
    let n = net();
    match n.services.iter_mut().find(|s| s.vip == vip && s.port == port) {
        Some(s) => s.eps = eps,
        None => n.services.push(Service { vip, port, eps, next: 0 }),
    }
}

pub fn service_del(vip: Ip, port: u16) {
    net().services.retain(|s| !(s.vip == vip && s.port == port));
}

pub fn dns_set(name: &str, ip: Ip) {
    let n = net();
    let name = name.to_ascii_lowercase();
    match n.names.iter_mut().find(|(k, _)| *k == name) {
        Some(e) => e.1 = ip,
        None => n.names.push((name, ip)),
    }
}

pub fn dns_del(name: &str) {
    let name = name.to_ascii_lowercase();
    net().names.retain(|(k, _)| *k != name);
}

/// A name's address as a pod in namespace `ns` at `me` sees it: the name as
/// written, then with the pod's search domains (`ns.svc.cluster.local`,
/// `svc.cluster.local`, `cluster.local`), as a pod's resolv.conf has them.
pub fn resolve(name: &str, ns: &str, me: Ip) -> Option<Ip> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if name == "localhost" {
        return Some(me);
    }
    let n = net();
    let find = |k: &str| n.names.iter().find(|(x, _)| x == k).map(|(_, ip)| *ip);
    find(&name)
        .or_else(|| find(&alloc::format!("{name}.{ns}.svc.cluster.local")))
        .or_else(|| find(&alloc::format!("{name}.svc.cluster.local")))
        .or_else(|| find(&alloc::format!("{name}.cluster.local")))
}
