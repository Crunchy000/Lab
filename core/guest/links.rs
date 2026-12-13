//! Byte streams between two tasks ("links"), and the named listeners a
//! capability task accepts them on.
//!
//! This is how a task with no network gets connections. The operator names
//! a listener on the accepting task's command line (`listen=NAME`, a
//! capability task: the listener is one of its preopened descriptors, which
//! it takes connections from with WASI's `sock_accept`), and grants one other
//! task the right to connect to it (`link=NAME`, a Linux task: the HTTP
//! relay, which runs TCP and hands each connection over). A link is two
//! bounded queues of bytes, one each way; it carries bytes only, never
//! descriptors or memory.
//!
//! Every operation names the calling task, and a link answers only the two
//! tasks it was made for (`owner`), so a link number from another task's
//! table is no use. A link is gone only once neither end holds it, so a
//! number in a live table never names a newer link. When a task ends, every
//! end it held is closed and the connections waiting on its listeners are
//! refused (`drop_owner`): the other side reads the end of the stream.
//!
//! The table has its own lock, a leaf: nothing else is taken while it is
//! held. Unverified (tested by `guest/dispatch.sh`); a proof of the table is
//! on the roadmap with the channels of `CAPABI.md`.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use crate::rt::Locked;
use crate::slots::Slots;

/// The most bytes one direction of a link holds unread.
pub const BUF: usize = 64 * 1024;
/// The most links on the machine at once.
pub const MAX_LINKS: usize = 1024;
/// The most connections waiting on one listener.
pub const MAX_PENDING: usize = 64;

/// The connecting end (the relay's) and the accepting end.
pub const CONNECTOR: usize = 0;
pub const ACCEPTOR: usize = 1;

struct Link {
    /// `q[s]`: the bytes end `s` wrote and the other end has not read.
    q: [VecDeque<u8>; 2],
    /// End `s` may still write (no shutdown, no close).
    open: [bool; 2],
    /// End `s` is still in its task's table.
    held: [bool; 2],
    /// The task at each end.
    owner: [u8; 2],
    /// Counts each change an end could be waiting for (the other end wrote,
    /// read, or closed): what an edge-triggered epoll reports on.
    gen: [u64; 2],
}

pub struct Listener {
    pub name: String,
    /// The capability task that accepts.
    pub owner: u8,
    /// The tasks that may connect (`link=NAME`): one gateway, or the copies
    /// of one gateway (a port group, one per core).
    pub relays: Vec<u8>,
    pending: VecDeque<usize>,
}

impl Listener {
    pub fn new(name: String, owner: u8) -> Listener {
        Listener { name, owner, relays: Vec::new(), pending: VecDeque::new() }
    }
}

struct Table {
    links: Slots<Link>,
    listeners: Vec<Listener>,
}

static LINKS: Locked<Table> = Locked::new();

/// The listeners, from the command lines, at boot (before any task runs).
pub fn setup(listeners: Vec<Listener>) {
    LINKS.set(Table { links: Slots::new(MAX_LINKS), listeners });
}

/// The listeners task `k` accepts on, in order: its preopened descriptors.
pub fn listeners_of(k: u8) -> Vec<usize> {
    // An index range, not enumerate (whose counter has an overflow check).
    LINKS.lock().map_or(Vec::new(), |t| (0..t.listeners.len()).filter(|&i| t.listeners.get(i).is_some_and(|l| l.owner == k)).collect())
}

/// Clone slot `k`'s copy of listener `li` (the one of the same name it
/// owns, made at boot for each clone slot of a template that listens):
/// where a run of `k` takes the connection it was started for.
pub fn copy_of(li: usize, k: u8) -> Option<usize> {
    let t = LINKS.lock()?;
    let name = &t.listeners.get(li)?.name;
    (0..t.listeners.len()).find(|&j| t.listeners.get(j).is_some_and(|l| l.owner == k && l.name == *name))
}

pub enum Connect {
    Made(usize),
    /// No listener of that name lets this task connect.
    NotAllowed,
    /// Its queue, or the machine's links, are full.
    Full,
}

/// Task `caller` opens a link to listener `name`: the connecting end's
/// number. The accepting task takes it with `accept`.
///
/// A template's listener (`template=`, frozen) is never accepted on: each
/// connection starts a run of one of its parked clone slots
/// (`crate::clone_take`, on the caller's core if one is parked there) and
/// waits on that slot's copy of the listener, so every request has a
/// fresh clone of its own. No slot free (or not frozen yet) is `Full`:
/// the gateway answers 503.
pub fn connect(caller: u8, name: &[u8]) -> Connect {
    let Some(mut t) = LINKS.lock() else { return Connect::NotAllowed };
    let Some(li) = t.listeners.iter().position(|l| l.name.as_bytes() == name && l.relays.contains(&caller)) else { return Connect::NotAllowed };
    let Some(owner) = t.listeners.get(li).map(|l| l.owner) else { return Connect::NotAllowed };
    let template = crate::is_template(owner as usize);
    if !template && t.listeners.get(li).is_none_or(|l| l.pending.len() >= MAX_PENDING) {
        return Connect::Full;
    }
    let link = Link { q: [VecDeque::new(), VecDeque::new()], open: [true; 2], held: [true; 2], owner: [caller, owner], gen: [0; 2] };
    let Ok(id) = t.links.insert(link) else { return Connect::Full };
    let (into, acceptor) = if template {
        // The clone that takes it: claimed last, once nothing can fail.
        let Some(k) = crate::clone_take(owner as usize, crate::arch::core_id()).and_then(|k| u8::try_from(k).ok()) else {
            let _ = t.links.remove(id);
            return Connect::Full;
        };
        let lname = t.listeners.get(li).map(|l| l.name.clone()).unwrap_or_default();
        match (0..t.listeners.len()).find(|&j| t.listeners.get(j).is_some_and(|l| l.owner == k && l.name == lname)) {
            Some(j) => (j, k),
            // Boot made a copy for every slot (`links_setup`); a slot
            // without one gets nothing, and its run finds no connection.
            None => {
                let _ = t.links.remove(id);
                return Connect::Full;
            }
        }
    } else {
        (li, owner)
    };
    if let Some(l) = t.links.get_mut(id) {
        l.owner[ACCEPTOR] = acceptor;
    }
    if let Some(l) = t.listeners.get_mut(into) {
        l.pending.push_back(id);
    }
    Connect::Made(id)
}

/// Task `caller` takes the next connection waiting on its listener `li`:
/// the accepting end's number.
pub fn accept(caller: u8, li: usize) -> Option<usize> {
    let mut t = LINKS.lock()?;
    let l = t.listeners.get_mut(li).filter(|l| l.owner == caller)?;
    l.pending.pop_front()
}

/// A connection waits on task `caller`'s listener `li`.
pub fn pending(caller: u8, li: usize) -> bool {
    LINKS.lock().is_some_and(|t| t.listeners.get(li).is_some_and(|l| l.owner == caller && !l.pending.is_empty()))
}

fn other(side: usize) -> usize {
    if side == CONNECTOR { ACCEPTOR } else { CONNECTOR }
}

fn mine(t: &mut Table, caller: u8, id: usize, side: usize) -> Option<&mut Link> {
    t.links.get_mut(id).filter(|l| l.owner.get(side) == Some(&caller) && l.held.get(side) == Some(&true))
}

pub enum Read {
    Data(Vec<u8>),
    /// The other end will write no more, and all it wrote has been read.
    End,
    /// Nothing yet.
    Wait,
    Bad,
}

/// At most `max` bytes for end `side` of link `id`.
pub fn read(caller: u8, id: usize, side: usize, max: usize) -> Read {
    let Some(mut t) = LINKS.lock() else { return Read::Bad };
    let Some(l) = mine(&mut t, caller, id, side) else { return Read::Bad };
    let o = other(side);
    let peer_open = l.open.get(o).copied().unwrap_or(false);
    let Some(q) = l.q.get_mut(o) else { return Read::Bad };
    if q.is_empty() {
        return if peer_open { Read::Wait } else { Read::End };
    }
    let n = q.len().min(max);
    let v: Vec<u8> = q.drain(..n).collect();
    // The writer has room again.
    if let Some(g) = l.gen.get_mut(o) {
        *g = g.wrapping_add(1);
    }
    Read::Data(v)
}

/// How many bytes end `side` may write now (`None`: it may not write at
/// all, the link is not its own or one of the ends closed).
pub fn room(caller: u8, id: usize, side: usize) -> Option<usize> {
    let mut t = LINKS.lock()?;
    let l = mine(&mut t, caller, id, side)?;
    let o = other(side);
    if !l.open.get(side).copied().unwrap_or(false) || !l.held.get(o).copied().unwrap_or(false) {
        return None;
    }
    Some(BUF.saturating_sub(l.q.get(side).map_or(BUF, |q| q.len())))
}

/// Append `b` (at most `room`) to end `side`'s queue; how many went in.
pub fn write(caller: u8, id: usize, side: usize, b: &[u8]) -> Option<usize> {
    let mut t = LINKS.lock()?;
    let l = mine(&mut t, caller, id, side)?;
    let o = other(side);
    if !l.open.get(side).copied().unwrap_or(false) || !l.held.get(o).copied().unwrap_or(false) {
        return None;
    }
    let q = l.q.get_mut(side)?;
    let n = BUF.saturating_sub(q.len()).min(b.len());
    q.extend(b.iter().take(n));
    if let Some(g) = l.gen.get_mut(o) {
        *g = g.wrapping_add(1);
    }
    Some(n)
}

/// What end `side` could do now: (read without waiting, write without
/// waiting, the other end is gone), and its change count.
pub fn ready(caller: u8, id: usize, side: usize) -> Option<(bool, bool, bool, u64)> {
    let mut t = LINKS.lock()?;
    let l = mine(&mut t, caller, id, side)?;
    let o = other(side);
    let peer_open = l.open.get(o).copied().unwrap_or(false);
    let peer_held = l.held.get(o).copied().unwrap_or(false);
    let unread = l.q.get(o).is_some_and(|q| !q.is_empty());
    let room = l.q.get(side).map_or(0, |q| BUF.saturating_sub(q.len()));
    let can_write = l.open.get(side).copied().unwrap_or(false);
    Some((unread || !peer_open, can_write && (room > 0 || !peer_held), !peer_open, l.gen.get(side).copied().unwrap_or(0)))
}

/// End `side` writes no more (its reader sees the end once it has read
/// everything). With `close`, the end is also gone from its task's table.
pub fn shut(caller: u8, id: usize, side: usize, close: bool) -> bool {
    let Some(mut t) = LINKS.lock() else { return false };
    let Some(l) = mine(&mut t, caller, id, side) else { return false };
    let o = other(side);
    if let Some(w) = l.open.get_mut(side) {
        *w = false;
    }
    if close {
        if let Some(h) = l.held.get_mut(side) {
            *h = false;
        }
        // Writes from the other end now go nowhere: it may not write, and
        // what it wrote is dropped.
        if let Some(q) = l.q.get_mut(o) {
            q.clear();
        }
    }
    if let Some(g) = l.gen.get_mut(o) {
        *g = g.wrapping_add(1);
    }
    if !l.held.iter().any(|&h| h) {
        let _ = t.links.remove(id);
    }
    true
}

/// Task `k` has ended: every end it held is closed, and the connections
/// still waiting on its listeners are refused.
pub fn drop_owner(k: u8) {
    let Some(mut t) = LINKS.lock() else { return };
    let mut waiting: Vec<usize> = Vec::new();
    for l in t.listeners.iter_mut().filter(|l| l.owner == k) {
        waiting.extend(l.pending.drain(..));
    }
    let n = t.links.len();
    for id in 0..n {
        let Some(l) = t.links.get_mut(id) else { continue };
        let mut changed = false;
        for side in [CONNECTOR, ACCEPTOR] {
            let ours = l.owner.get(side) == Some(&k) && l.held.get(side) == Some(&true);
            let refused = side == ACCEPTOR && waiting.contains(&id);
            if ours || refused {
                if let Some(w) = l.open.get_mut(side) {
                    *w = false;
                }
                if let Some(h) = l.held.get_mut(side) {
                    *h = false;
                }
                if let Some(q) = l.q.get_mut(other(side)) {
                    q.clear();
                }
                changed = true;
            }
        }
        if changed {
            for g in l.gen.iter_mut() {
                *g = g.wrapping_add(1);
            }
            if !l.held.iter().any(|&h| h) {
                let _ = t.links.remove(id);
            }
        }
    }
}
