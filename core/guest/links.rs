//! Byte streams between two tasks ("links"), and the named listeners a
//! capability task accepts them on.
//!
//! This is how a task with no network gets connections. The operator names
//! a listener on the accepting task's command line (`listen=NAME`, a
//! capability task: the listener is one of its preopened descriptors, which
//! it takes connections from with WASI's `sock_accept`), and grants one other
//! task the right to connect to it (`link=NAME`, a capability task too:
//! the HTTP gateway, which runs its own TCP and opens a link for each
//! request with `link_connect`). A link is two
//! bounded queues of bytes, one each way; it carries bytes only, never
//! descriptors or memory.
//!
//! The table is verified (`src/linktab.rs`): an end answers only the task
//! that holds it; a link is made only by a task granted its listener; a
//! request for a template (a tenant's handler, or a registry layer) is
//! accepted only by a run of that template, on the copy bound to the
//! listener it was made for, never by the template itself; a link number
//! names one link while it is held; a task that ends holds no end. This is
//! the glue: the lock (its own, a leaf: nothing else is taken while it is
//! held but the lock-free calls that start a run), the calls into the core
//! (`clone_take`, `registry_load`), what each task runs now (`tpl_of`, read
//! from the core when a link is placed), and the order links are placed in
//! (oldest first, tenants' backlogs in turn), which decide who waits, not
//! who may read what.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::linktab::{self, Table, NOBODY};
use crate::rt::Locked;

pub use crate::linktab::{Read, ACCEPTOR, BUF, CONNECTOR, MAX_LINKS, MAX_PENDING};

/// A listener as the command lines give it, at boot (`setup` turns these
/// into the table's).
pub struct Listener {
    pub name: String,
    /// The capability task that accepts.
    pub owner: u8,
    /// The tasks that may connect (`link=NAME`): one gateway, or the copies
    /// of one gateway (a port group, one per core).
    pub relays: Vec<u8>,
    /// A clone slot's copy of its template's listener (`Some`), for its runs.
    pub left: Option<u32>,
    /// A registry runner's copy (`registry.rs`), bound for each run to the
    /// layer it runs.
    pub runner: bool,
    /// A machine service's (`linktab::SVC_EGRESS`, the egress task's,
    /// reached by a run's `fetch_open`; `SVC_OBJECTS`, the objects
    /// task's, by `obj_open`; `SVC_DB`, the db task's, by `db_open`), never
    /// by name; `SVC_NONE` for any other.
    pub svc: u8,
}

impl Listener {
    pub fn new(name: String, owner: u8) -> Listener {
        Listener { name, owner, relays: Vec::new(), left: None, runner: false, svc: linktab::SVC_NONE }
    }
}

static LINKS: Locked<Table> = Locked::new();

/// The backlog `drain` served last, so the next drain starts after it.
static TURN: AtomicUsize = AtomicUsize::new(0);

/// The listeners, from the command lines, at boot (before any task runs).
/// A copy is bound to the listener of its name that is not a copy.
pub fn setup(listeners: Vec<Listener>, registry_relays: Vec<u8>) {
    let mut t = Table::new(registry_relays);
    let mut plain: Vec<(String, usize)> = Vec::new();
    for l in listeners {
        let name = l.name.clone();
        let x = if l.svc != linktab::SVC_NONE {
            linktab::Listener::service(name.clone().into_bytes(), l.owner, l.svc)
        } else if l.runner {
            linktab::Listener::runner(l.owner, l.relays)
        } else if l.left.is_some() {
            let bound = plain.iter().find(|(n, _)| *n == name).map_or(linktab::UNBOUND, |&(_, j)| j);
            linktab::Listener::copy(name.clone().into_bytes(), l.owner, l.relays, bound)
        } else {
            linktab::Listener::new(name.clone().into_bytes(), l.owner, l.relays)
        };
        let j = t.add(x);
        if l.left.is_none() && !l.runner && l.svc == linktab::SVC_NONE {
            plain.push((name, j));
        }
    }
    LINKS.set(t);
}

/// What each task runs now: its template (`NOBODY`: none), and its core.
fn snapshot() -> (Vec<u8>, Vec<u8>) {
    let n = crate::mmu::MAX_PROCS as usize;
    let tpl_of = (0..n).map(|k| crate::template_of_slot(k as u8).unwrap_or(NOBODY)).collect();
    let home = (0..n).map(|k| u8::try_from(crate::home_of(k as u8)).unwrap_or(u8::MAX)).collect();
    (tpl_of, home)
}

/// Link `id`, made for a template and waiting on no run, goes to a run of
/// it: a warm one (a run that may take more), else a parked slot started
/// for it (`crate::clone_take`). Never `avoid`'s. False if no run can take
/// it now.
fn place(t: &mut Table, id: usize, avoid: u8) -> bool {
    let Some((_, tpl)) = t.target(id) else { return false };
    let core = u8::try_from(crate::arch::core_id()).unwrap_or(u8::MAX);
    let (tpl_of, home) = snapshot();
    if t.warm(id, core, avoid, &tpl_of, &home) {
        return true;
    }
    let Some(k) = crate::clone_take(tpl as usize, crate::arch::core_id()).and_then(|k| u8::try_from(k).ok()) else { return false };
    // What `k` runs now: the table checks it is `tpl`.
    let (tpl_of, _) = snapshot();
    t.bind(id, k, &tpl_of, crate::reuse_of(tpl as usize))
}

/// The links in the templates' backlogs go to the runs that can take them
/// now: one from each backlog in turn, starting after the last one served,
/// so a tenant with many waiting does not keep another's one waiting
/// behind them all (the registry's runners are shared).
fn drain_locked(t: &mut Table) {
    for _ in 0..MAX_PENDING {
        let at = t.queued_at();
        if at.is_empty() {
            return;
        }
        let turn = TURN.load(Ordering::Relaxed);
        let mut handed = false;
        // Those after the last served first, then the rest.
        for after in [true, false] {
            for &j in at.iter().filter(|&&j| (j > turn) == after) {
                if let Some(id) = t.oldest_queued(j) {
                    if place(t, id, NOBODY) {
                        handed = true;
                        TURN.store(j, Ordering::Relaxed);
                    }
                }
            }
        }
        if !handed {
            return;
        }
    }
}

/// A run may have become free (a clone slot parked, a template or a layer
/// froze): the links waiting in the backlogs go to the runs that can take
/// them now.
pub fn drain() {
    if let Some(mut t) = LINKS.lock() {
        drain_locked(&mut t);
    }
}

/// Layer `s`'s listener goes (its layer is dropped, `force`: or its build
/// failed): no connection reaches it any more, and runner copies bound to
/// it are unbound. Its index stays free for another tenant, as descriptors
/// name listeners by index. False, and nothing changed, unless `force` or
/// no run of the layer is under way (`registry::refs`, read here under the
/// lock `clone_take` counts under) and nothing waits for it. Forced, what
/// waits is refused.
pub fn retire(s: u8, force: bool) -> bool {
    let Some(mut t) = LINKS.lock() else { return false };
    let busy = crate::registry::refs(s as usize) != 0;
    t.retire(s, force, busy)
}

/// The listeners task `k` accepts on, in order: its preopened descriptors.
pub fn listeners_of(k: u8) -> Vec<usize> {
    LINKS.lock().map_or(Vec::new(), |t| t.listeners_of(k))
}

/// Clone slot `k`'s copy of listener `li`: where a run of `k` takes the
/// connection it was started for.
pub fn copy_of(li: usize, k: u8) -> Option<usize> {
    LINKS.lock()?.copy_of(li, k)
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
/// connection goes to a run of the template (`place`). With `reuse=1` on
/// the template (the default) that is always a new run, so every request
/// has a fresh clone of its own; with `reuse=N` a run takes up to N
/// connections, one at a time, and a new run starts only when every run is
/// busy or spent. No run free (or not frozen yet): the link waits in the
/// template's backlog for the next run that can take it (`drain`); only
/// with the backlog full is it `Full`, and the gateway retries, then
/// answers 503.
pub fn connect(caller: u8, name: &[u8]) -> Connect {
    let Some(mut t) = LINKS.lock() else { return Connect::NotAllowed };
    let li = match t.find(caller, name) {
        Some(li) => li,
        // A registry tenant with no layer loaded: its first connection
        // loads it (`crate::registry_load`, which asks a builder) under a
        // listener of its own, and waits in its backlog until it freezes.
        None if t.is_registry_relay(caller) => {
            let Some(text) = core::str::from_utf8(name).ok().filter(|n| !n.is_empty()) else { return Connect::NotAllowed };
            // A tenant it cannot load now (no id free, or a build that
            // failed lately): come back later; a name it has not: refused.
            let Some(s) = crate::registry_load(text).and_then(|s| u8::try_from(s).ok()) else {
                return if crate::registry::known(text) { Connect::Full } else { Connect::NotAllowed };
            };
            match t.registry_listener(caller, name, s) {
                Some(li) => li,
                None => return Connect::NotAllowed,
            }
        }
        None => return Connect::NotAllowed,
    };
    let Some(owner) = t.owner_of(li) else { return Connect::NotAllowed };
    let template = crate::is_template(owner as usize);
    let Some(id) = t.connect(caller, li, template) else { return Connect::Full };
    if template {
        // A run that can take it now, unless others wait before it; else it
        // waits its turn in the backlog, its request written meanwhile.
        let behind = t.has_queued(li);
        if (behind || !place(&mut t, id, NOBODY)) && !t.queue(id, false) {
            // Refused (the backlog is full): gone, never handed out.
            t.shut(caller, id, CONNECTOR, true);
            return Connect::Full;
        }
    }
    Connect::Made(id)
}

/// Task `caller`, a run its tenant lets reach service `svc` (the glue
/// has counted this one, `cap.rs`), opens a link to that service's task
/// (the egress task, the objects task, the db task), its first bytes `tag`, the core's
/// word for who asks (verified `Table::connect_tagged`).
pub fn service_connect(caller: u8, svc: u8, tag: &[u8]) -> Connect {
    let Some(mut t) = LINKS.lock() else { return Connect::NotAllowed };
    let Some(j) = t.service_listener(svc) else { return Connect::NotAllowed };
    match t.connect_tagged(caller, j, svc, tag) {
        Some(id) => Connect::Made(id),
        None => Connect::Full,
    }
}

/// How many links to service `svc` task `k` holds open.
pub fn tagged_of(k: u8, svc: u8) -> usize {
    LINKS.lock().map_or(0, |t| t.tagged_of(k, svc))
}

/// Task `caller` takes the next connection waiting on its listener `li`:
/// the accepting end's number.
pub fn accept(caller: u8, li: usize) -> Option<usize> {
    let mut t = LINKS.lock()?;
    let id = t.accept(caller, li)?;
    // A run that takes more than one (`reuse=`) may take the next waiting.
    if t.left_of(li).is_some_and(|x| x > 0) {
        drain_locked(&mut t);
    }
    Some(id)
}

/// A connection waits on task `caller`'s listener `li`.
pub fn pending(caller: u8, li: usize) -> bool {
    LINKS.lock().is_some_and(|t| t.has_pending(caller, li))
}

/// Task `caller`'s listener `li` will be given nothing more in this run:
/// a clone's copy whose run has taken all it may (`reuse=`), with none
/// waiting. Its poll says hang-up, and the clone may end.
pub fn spent(caller: u8, li: usize) -> bool {
    LINKS.lock().is_some_and(|t| t.spent(caller, li))
}

/// At most `max` bytes for end `side` of link `id`.
pub fn read(caller: u8, id: usize, side: usize, max: usize) -> Read {
    let Some(mut t) = LINKS.lock() else { return Read::Bad };
    t.read(caller, id, side, max)
}

/// How many bytes end `side` may write now (`None`: it may not write at
/// all, the link is not its own or one of the ends closed).
pub fn room(caller: u8, id: usize, side: usize) -> Option<usize> {
    LINKS.lock()?.room(caller, id, side)
}

/// Append `b` (at most `room`) to end `side`'s queue; how many went in.
pub fn write(caller: u8, id: usize, side: usize, b: &[u8]) -> Option<usize> {
    LINKS.lock()?.write(caller, id, side, b)
}

/// What end `side` could do now: (read without waiting, write without
/// waiting, the other end is gone), and its change count.
pub fn ready(caller: u8, id: usize, side: usize) -> Option<(bool, bool, bool, u64)> {
    LINKS.lock()?.ready(caller, id, side)
}

/// End `side` writes no more (its reader sees the end once it has read
/// everything). With `close`, the end is also gone from its task's table.
pub fn shut(caller: u8, id: usize, side: usize, close: bool) -> bool {
    let Some(mut t) = LINKS.lock() else { return false };
    t.shut(caller, id, side, close)
}

/// Task `k` has ended: every end it held is closed, and the connections
/// still waiting on its listeners are refused. A clone's run takes no
/// more, and a connection waiting on its copy (none of it read yet) goes
/// to another run of the template if one can take it, else back to the
/// front of its backlog.
pub fn drop_owner(k: u8) {
    let Some(mut t) = LINKS.lock() else { return };
    let moved = t.drop_owner(k);
    // The last first: each goes to the front, so they keep their order.
    for &id in moved.iter().rev() {
        if !place(&mut t, id, k) {
            t.queue(id, true);
        }
    }
}
