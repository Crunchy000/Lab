//! In-core sockets: TCP-like byte streams between containers (and inside
//! one), entirely in memory. Trusted, unverified glue, panic-free by lint.
//!
//! One address space, like one machine: the IP address is ignored and the
//! port names the listener (`127.0.0.1:port`). A connection is two `Conn`
//! sockets, each holding the bytes its peer has sent. There is no real
//! network here; a container cannot reach anything but the other containers
//! of the same page.
//!
//! Everything is non-blocking: a read with nothing to read, an accept with no
//! pending connection and a write into a full buffer return EAGAIN, and the
//! caller waits in `poll_oneoff` (`wasi.rs`), which asks `readable` and
//! `writable` here.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

// WASI errno values.
pub const EAGAIN: i32 = 6;
pub const EADDRINUSE: i32 = 3;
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
    Listener { port: u16, backlog: VecDeque<usize> },
    Conn { peer: Option<usize>, rx: VecDeque<u8>, eof: bool, wr_shut: bool, local: u16, remote: u16 },
}

struct Net {
    socks: Vec<Option<Kind>>,
    next_port: u16,
}

static mut NET: Option<Net> = None;

#[allow(static_mut_refs)]
fn net() -> &'static mut Net {
    unsafe { NET.get_or_insert_with(|| Net { socks: Vec::new(), next_port: EPHEMERAL }) }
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

    fn listener_for(&self, port: u16) -> Option<usize> {
        self.socks.iter().position(|s| matches!(s, Some(Kind::Listener { port: p, .. }) if *p == port))
    }

    fn port_taken(&self, port: u16) -> bool {
        self.listener_for(port).is_some()
    }
}

/// Listen on `port` (0: pick a free one). The socket id and the port.
pub fn listen(port: u16) -> Result<(usize, u16), i32> {
    let n = net();
    let port = if port == 0 {
        let mut p = n.next_port;
        let mut tries = 0u32;
        while n.port_taken(p) {
            p = if p == u16::MAX { EPHEMERAL } else { p.saturating_add(1) };
            tries = tries.saturating_add(1);
            if tries > 20_000 {
                return Err(EADDRINUSE);
            }
        }
        n.next_port = if p == u16::MAX { EPHEMERAL } else { p.saturating_add(1) };
        p
    } else if n.port_taken(port) {
        return Err(EADDRINUSE);
    } else {
        port
    };
    match n.put(Kind::Listener { port, backlog: VecDeque::new() }) {
        Some(id) => Ok((id, port)),
        None => Err(EINVAL),
    }
}

/// Connect to the listener on `port`. The client's socket id; the server's
/// end waits in the listener's backlog until `accept`.
pub fn connect(port: u16) -> Result<usize, i32> {
    let n = net();
    let lid = n.listener_for(port).ok_or(ECONNREFUSED)?;
    let full = match n.socks.get(lid) {
        Some(Some(Kind::Listener { backlog, .. })) => backlog.len() >= BACKLOG,
        _ => true,
    };
    if full {
        return Err(ECONNREFUSED);
    }
    let local = n.next_port;
    n.next_port = if local == u16::MAX { EPHEMERAL } else { local.saturating_add(1) };
    let client = n
        .put(Kind::Conn { peer: None, rx: VecDeque::new(), eof: false, wr_shut: false, local, remote: port })
        .ok_or(EINVAL)?;
    let Some(server) =
        n.put(Kind::Conn { peer: Some(client), rx: VecDeque::new(), eof: false, wr_shut: false, local: port, remote: local })
    else {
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

/// `(local port, remote port)` of a connection, or the listener's port.
pub fn ports(id: usize) -> Option<(u16, u16)> {
    match net().socks.get(id) {
        Some(Some(Kind::Listener { port, .. })) => Some((*port, 0)),
        Some(Some(Kind::Conn { local, remote, .. })) => Some((*local, *remote)),
        _ => None,
    }
}
