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
    /// Refused before any run took it (`Table::refuse`): its tenant is not
    /// taking requests. The connecting end's read says so
    /// (`Read::Refused`), not just the end of the stream, so its gateway
    /// answers 503 rather than 502.
    refused: bool,
}

pub struct Listener {
    pub name: String,
    /// The capability task that accepts.
    pub owner: u8,
    /// The tasks that may connect (`link=NAME`): one gateway, or the copies
    /// of one gateway (a port group, one per core).
    pub relays: Vec<u8>,
    pending: VecDeque<usize>,
    /// A template's listener (never accepted on): the connections that came
    /// while no run could take them, oldest first, at most `MAX_PENDING`.
    /// Each goes to the next run that can (`Table::drain`), so a free slot
    /// is used at once and no gateway polls for one. Never seen by
    /// `accept` or `pending`: a template, before it freezes, never takes a
    /// connection meant for its clones (it would freeze a request into
    /// every clone).
    backlog: VecDeque<usize>,
    /// A clone slot's copy of its template's listener: how many more
    /// connections its current run may be given (`connect`), 0 between
    /// runs. `None` for any other listener.
    pub left: Option<u32>,
    /// A registry runner's copy (`registry.rs`): named for the layer its
    /// run is bound to (`Table::route`), not for one template.
    pub runner: bool,
}

impl Listener {
    pub fn new(name: String, owner: u8) -> Listener {
        Listener { name, owner, relays: Vec::new(), pending: VecDeque::new(), backlog: VecDeque::new(), left: None, runner: false }
    }
}

impl Table {
    /// Where a connection for template `tpl`'s listener `name` goes: a
    /// warm clone first (a run of one of its slots that may take more, with
    /// none waiting, on core `prefer` if there is one), else a parked slot
    /// started for it (`crate::clone_take`). The copy listener's index and
    /// its slot; its count of connections left is taken from here. `None`
    /// when every slot is busy. Never `avoid`'s copy (a run that is ending).
    fn route(&mut self, tpl: u8, name: &str, prefer: usize, avoid: u8) -> Option<(usize, u8)> {
        let n = self.listeners.len();
        let warm = |t: &Table, j: usize| {
            t.listeners.get(j).is_some_and(|l| l.owner != avoid && l.name == name && l.left.is_some_and(|x| x > 0) && l.pending.is_empty() && crate::template_of_slot(l.owner) == Some(tpl))
        };
        let j = (0..n).find(|&j| warm(self, j) && self.listeners.get(j).is_some_and(|l| crate::home_of(l.owner) == prefer)).or_else(|| (0..n).find(|&j| warm(self, j)));
        if let Some(j) = j {
            let l = self.listeners.get_mut(j)?;
            l.left = l.left.map(|x| x.saturating_sub(1));
            return Some((j, l.owner));
        }
        // A new run: claimed last, once nothing else can fail.
        let k = crate::clone_take(tpl as usize, prefer).and_then(|k| u8::try_from(k).ok())?;
        // A runner's one copy takes the name of the layer it now runs.
        if !(0..n).any(|j| self.listeners.get(j).is_some_and(|l| l.owner == k && l.name == name)) {
            if let Some(l) = self.listeners.iter_mut().find(|l| l.owner == k && l.runner && l.pending.is_empty()) {
                l.name = String::from(name);
            }
        }
        match (0..n).find(|&j| self.listeners.get(j).is_some_and(|l| l.owner == k && l.name == name)) {
            Some(j) => {
                let l = self.listeners.get_mut(j)?;
                l.left = Some(crate::reuse_of(tpl as usize).saturating_sub(1));
                Some((j, k))
            }
            // Boot made a copy for every slot (`links_setup`); a slot
            // without one gets nothing, and its run finds no connection.
            None => None,
        }
    }

    /// Link `id`, waiting on no run yet, goes to the run `route` picks for
    /// template `tpl`'s listener `name`. False, and nothing changed, if no
    /// run can take it now.
    fn hand(&mut self, tpl: u8, name: &str, id: usize, prefer: usize, avoid: u8) -> bool {
        let Some((j, to)) = self.route(tpl, name, prefer, avoid) else { return false };
        if let Some(l) = self.links.get_mut(id) {
            l.owner[ACCEPTOR] = to;
        }
        if let Some(l) = self.listeners.get_mut(j) {
            l.pending.push_back(id);
        }
        true
    }

    /// The connections in the templates' backlogs go to the runs that can
    /// take them now: one from each backlog in turn, starting after the
    /// last one served (`turn`), so a tenant with many waiting does not
    /// keep another's one waiting behind them all (the registry's runners
    /// are shared). A connection whose gateway has closed it goes. Called
    /// whenever a run may have become free: a slot parks, a template or a
    /// layer freezes, a run that takes more than one accepts.
    fn drain(&mut self) {
        let n = self.listeners.len();
        if n == 0 {
            return;
        }
        // Each round hands at most one from each backlog; one with nothing
        // handed ends it. At most MAX_PENDING rounds: each takes from a
        // backlog of at most MAX_PENDING.
        for _ in 0..MAX_PENDING {
            let mut handed = false;
            let from = self.turn % n;
            for i in 0..n {
                // from < n and i < n: no overflow.
                let j = from.wrapping_add(1).wrapping_add(i) % n;
                if self.serve_one(j) {
                    handed = true;
                    self.turn = j;
                }
            }
            if !handed {
                return;
            }
        }
    }

    /// Hand the oldest live connection in listener `j`'s backlog to a run.
    /// True if one went.
    fn serve_one(&mut self, j: usize) -> bool {
        let Some((tpl, name)) = self.listeners.get(j).filter(|l| !l.backlog.is_empty()).map(|l| (l.owner, l.name.clone())) else { return false };
        loop {
            let Some(&id) = self.listeners.get(j).and_then(|l| l.backlog.front()) else { return false };
            // Its gateway gave up on it: gone, unread.
            if self.links.get(id).is_none_or(|l| l.held.get(CONNECTOR) != Some(&true)) {
                if let Some(l) = self.listeners.get_mut(j) {
                    l.backlog.pop_front();
                }
                let _ = self.links.remove(id);
                continue;
            }
            if !self.hand(tpl, &name, id, crate::arch::core_id(), u8::MAX) {
                return false;
            }
            if let Some(l) = self.listeners.get_mut(j) {
                l.backlog.pop_front();
            }
            return true;
        }
    }

    /// Refuse link `id`, which no run took, at its accepting end: its
    /// gateway's read says so (`Read::Refused`), and it answers 503.
    fn refuse(&mut self, id: usize) {
        let Some(l) = self.links.get_mut(id) else { return };
        l.open[ACCEPTOR] = false;
        l.held[ACCEPTOR] = false;
        l.refused = true;
        l.q[CONNECTOR].clear();
        for g in l.gen.iter_mut() {
            *g = g.wrapping_add(1);
        }
        if !l.held.iter().any(|&h| h) {
            let _ = self.links.remove(id);
        }
    }
}

struct Table {
    links: Slots<Link>,
    listeners: Vec<Listener>,
    /// The gateways that may connect to the registry's tenants
    /// (`link=@RUNTIME`): each listener a tenant's first connection makes
    /// (`connect`) lets them, and only them, connect.
    registry_relays: Vec<u8>,
    /// The listener whose backlog `drain` served last.
    turn: usize,
}

static LINKS: Locked<Table> = Locked::new();

/// The listeners, from the command lines, at boot (before any task runs).
pub fn setup(listeners: Vec<Listener>, registry_relays: Vec<u8>) {
    LINKS.set(Table { links: Slots::new(MAX_LINKS), listeners, registry_relays, turn: 0 });
}

/// Layer `s`'s listener goes (its layer is dropped, `force`: or its build
/// failed): no connection reaches it any more, and runner copies named for
/// it are unnamed. Its index stays (a tombstone, reused by `connect`), as
/// descriptors name listeners by index. False, and nothing changed, unless
/// `force` or no run of the layer is under way
/// (`registry::REFS`, read here under the lock `clone_take` counts under)
/// and no connection waits.
pub fn retire(s: u8, force: bool) -> bool {
    let Some(mut t) = LINKS.lock() else { return false };
    let busy = crate::registry::REFS.get(s as usize).is_some_and(|r| r.load(core::sync::atomic::Ordering::Acquire) != 0);
    let Some(li) = t.listeners.iter().position(|l| l.owner == s && l.left.is_none() && !l.name.is_empty()) else { return true };
    let name = t.listeners.get(li).map(|l| l.name.clone()).unwrap_or_default();
    let waiting = t.listeners.iter().any(|l| l.name == name && !(l.pending.is_empty() && l.backlog.is_empty()));
    if !force && (busy || waiting) {
        return false;
    }
    // Forced (its build failed): the connections waiting for it are refused.
    let queued: Vec<usize> = t.listeners.get_mut(li).map_or(Vec::new(), |l| l.backlog.drain(..).collect());
    for id in queued {
        t.refuse(id);
    }
    for l in t.listeners.iter_mut().filter(|l| l.name == name && (l.runner || (l.owner == s && l.left.is_none()))) {
        l.name = String::new();
        if !l.runner {
            l.relays.clear();
            l.owner = u8::MAX;
        }
    }
    true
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
/// connection waits on a clone slot's copy of it (`Table::route`). With
/// `reuse=1` on the template (the default) that is always a new run, so
/// every request has a fresh clone of its own; with `reuse=N` a run takes
/// up to N connections, one at a time, and a new run starts only when
/// every run is busy or spent. No slot free (or not frozen yet): the link
/// waits in the template's backlog for the next run that can take it
/// (`Table::drain`); only with the backlog full is it `Full`, and the
/// gateway retries, then answers 503.
pub fn connect(caller: u8, name: &[u8]) -> Connect {
    let Some(mut t) = LINKS.lock() else { return Connect::NotAllowed };
    // A clone slot's copy is never connected to by name (`route` picks it).
    let found = t.listeners.iter().position(|l| !name.is_empty() && l.name.as_bytes() == name && l.relays.contains(&caller) && l.left.is_none());
    let found = match found {
        Some(li) => Some(li),
        // A registry tenant with no layer loaded: its first connection
        // loads it (`crate::registry_load`, which asks a builder) under a
        // listener of its own, and is told to come back (`Full`: the
        // gateway retries) until the layer has frozen.
        None if t.registry_relays.contains(&caller) => {
            let Some(text) = core::str::from_utf8(name).ok().filter(|n| !n.is_empty()) else { return Connect::NotAllowed };
            // A tenant it cannot load now (no id free, or a build that
            // failed lately): come back later; a name it has not: refused.
            let Some(s) = crate::registry_load(text).and_then(|s| u8::try_from(s).ok()) else {
                return if crate::registry::known(text) { Connect::Full } else { Connect::NotAllowed };
            };
            let mut l = Listener::new(String::from(text), s);
            l.relays = t.registry_relays.clone();
            match t.listeners.iter().position(|l| l.name.is_empty() && !l.runner && l.left.is_none() && l.pending.is_empty()) {
                Some(j) => {
                    if let Some(slot) = t.listeners.get_mut(j) {
                        *slot = l;
                    }
                    Some(j)
                }
                None => {
                    t.listeners.push(l);
                    Some(t.listeners.len().saturating_sub(1))
                }
            }
        }
        None => None,
    };
    let Some(li) = found else { return Connect::NotAllowed };
    let Some(owner) = t.listeners.get(li).map(|l| l.owner) else { return Connect::NotAllowed };
    let template = crate::is_template(owner as usize);
    if t.listeners.get(li).is_none_or(|l| l.pending.len() >= MAX_PENDING || l.backlog.len() >= MAX_PENDING) {
        return Connect::Full;
    }
    let link = Link { q: [VecDeque::new(), VecDeque::new()], open: [true; 2], held: [true; 2], owner: [caller, owner], gen: [0; 2], refused: false };
    let Ok(id) = t.links.insert(link) else { return Connect::Full };
    let (into, acceptor) = if template {
        // A run that can take it now, unless others wait before it; else it
        // waits its turn in the backlog (`Table::drain`), its request
        // written meanwhile.
        let lname = t.listeners.get(li).map(|l| l.name.clone()).unwrap_or_default();
        let queued = t.listeners.get(li).is_some_and(|l| !l.backlog.is_empty());
        if queued || !t.hand(owner, &lname, id, crate::arch::core_id(), u8::MAX) {
            if let Some(l) = t.listeners.get_mut(li) {
                l.backlog.push_back(id);
            }
        }
        return Connect::Made(id);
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
    let id = l.pending.pop_front();
    // A run that takes more than one (`reuse=`) may take the next waiting.
    if id.is_some() && l.left.is_some_and(|x| x > 0) {
        t.drain();
    }
    id
}

/// A run may have become free (a clone slot parked, a template or a layer
/// froze): the connections waiting in the backlogs go to the runs that can
/// take them now (`Table::drain`).
pub fn drain() {
    if let Some(mut t) = LINKS.lock() {
        t.drain();
    }
}

/// A connection waits on task `caller`'s listener `li`.
pub fn pending(caller: u8, li: usize) -> bool {
    LINKS.lock().is_some_and(|t| t.listeners.get(li).is_some_and(|l| l.owner == caller && !l.pending.is_empty()))
}

/// Task `caller`'s listener `li` will be given nothing more in this run:
/// a clone's copy whose run has taken all it may (`reuse=`), with none
/// waiting. Its poll says hang-up, and the clone may end.
pub fn spent(caller: u8, li: usize) -> bool {
    LINKS.lock().is_some_and(|t| t.listeners.get(li).is_some_and(|l| l.owner == caller && l.left == Some(0) && l.pending.is_empty()))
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
    /// The other end never took the link: refused (`Table::refuse`).
    Refused,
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
        return if peer_open {
            Read::Wait
        } else if l.refused && side == CONNECTOR {
            Read::Refused
        } else {
            Read::End
        };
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
/// still waiting on its listeners are refused. A clone's run takes no
/// more, and a connection waiting on its copy (none of it read yet) goes
/// to another run of the template (`Table::route`) if one can take it.
pub fn drop_owner(k: u8) {
    let Some(mut t) = LINKS.lock() else { return };
    let mut waiting: Vec<usize> = Vec::new();
    let mut moving: Vec<(String, usize)> = Vec::new();
    for l in t.listeners.iter_mut().filter(|l| l.owner == k) {
        if l.left.is_some() {
            l.left = Some(0);
            moving.extend(l.pending.drain(..).map(|id| (l.name.clone(), id)));
        } else {
            waiting.extend(l.pending.drain(..));
            waiting.extend(l.backlog.drain(..));
        }
    }
    let tpl = crate::template_of_slot(k);
    // Back to the front of its template's backlog (they came first), in
    // order, if no run can take them now.
    let mut back: Vec<(usize, usize)> = Vec::new();
    for (name, id) in moving {
        let Some(tpl) = tpl else {
            waiting.push(id);
            continue;
        };
        if t.hand(tpl, &name, id, crate::home_of(k), k) {
            continue;
        }
        match t.listeners.iter().position(|l| l.owner == tpl && l.left.is_none() && l.name == name) {
            Some(j) => back.push((j, id)),
            None => waiting.push(id),
        }
    }
    for &(j, id) in back.iter().rev() {
        let owner = t.listeners.get(j).map_or(u8::MAX, |l| l.owner);
        if let Some(l) = t.links.get_mut(id) {
            l.owner[ACCEPTOR] = owner;
        }
        if let Some(l) = t.listeners.get_mut(j) {
            l.backlog.push_front(id);
        }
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
