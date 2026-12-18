//! Verified table of links: the byte streams between a gateway and the
//! tenants' handlers, the named listeners handlers accept them on, and the
//! queue of requests waiting for a run (`guest/links.rs` is the glue: the
//! lock, and the calls into the core that start a run).
//!
//! A link is two bounded queues of bytes, one each way, between exactly two
//! tasks. A listener belongs to one task; it is a plain listener (a
//! long-lived handler accepts on it), a template's (never accepted on: each
//! connection goes to a run of the template), or a clone slot's copy of a
//! template's (a run accepts there the connection it was started for). A
//! registry runner's copy is bound, for one run, to the layer it runs.
//!
//! Proven here, for every sequence of calls with any arguments:
//!
//! * **An end answers only its own task.** Every read, write, poll and
//!   shutdown names a link, an end and a task; it acts only if that task
//!   holds that end (`may`), and the accepting end only once it was
//!   accepted, and changes no other link and no listener. What one end
//!   writes is what the other reads, in order (`Bytes`), at most `BUF` of
//!   it held.
//! * **Only a granted task connects.** A link is made only to a listener
//!   whose granted tasks (`link=NAME`, or the registry's gateways) include
//!   the caller, and its connecting end is the caller's.
//! * **A request goes only to a run of its own template.** A link made to a
//!   template's listener (a tenant's handler, or a registry layer) waits,
//!   if anywhere, only in that listener's backlog or on a copy bound to that
//!   same listener, whose task the core said (`tpl_of`, at that moment) is
//!   a run of that template; it is accepted only by the task of the copy it
//!   waits on (`at_ok`). A template's own task never accepts one, nor reads,
//!   writes, polls or shuts one that no run has taken yet (`may`), so a
//!   template cannot take, before it freezes, a request meant for its
//!   clones. A link made to a plain listener is accepted only by that
//!   listener's task.
//! * **Bounded.** At most `MAX_LINKS` links, and at most `MAX_PENDING`
//!   waiting on any one listener or in any one backlog.
//! * **A link number names one link while it is held.** A link is removed
//!   only when neither end holds it, or, never accepted, when its gateway
//!   has let it go; so a number in a task's table never names a newer link.
//! * **A task's end goes with it.** `drop_owner` leaves no end held by the
//!   task and nothing waiting on its listeners.
//!
//! Trusted (the glue): that the lock is held around every call, that
//! `tpl_of` says truly which template each task runs now, and the order
//! connections are tried in (oldest first, tenants in turn): those decide
//! who waits, not who may read what. No panic, no overflow, no index out of
//! bounds anywhere here.

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// The most bytes one direction of a link holds unread.
pub const BUF: usize = 64 * 1024;
/// The most links on the machine at once.
pub const MAX_LINKS: usize = 1024;
/// The most connections waiting on one listener, or in one backlog.
pub const MAX_PENDING: usize = 64;
/// The connecting end (the gateway's) and the accepting end.
pub const CONNECTOR: usize = 0;
pub const ACCEPTOR: usize = 1;
/// A copy bound to no listener (a registry runner between runs).
pub const UNBOUND: usize = usize::MAX;
/// No task.
pub const NOBODY: u8 = 255;
/// The most bytes of a tag (`Table::connect_tagged`).
pub const MAX_TAG: usize = 256;

/// A listener's service: none (a plain listener, a template's or a copy,
/// reached by name), or one of the machine's own services, each reached
/// only through `Table::connect_tagged`, never by name: the egress task's
/// (`fetch_open`), the objects task's (`obj_open`) and the db task's
/// (`db_open`).
pub const SVC_NONE: u8 = 0;
pub const SVC_EGRESS: u8 = 1;
pub const SVC_OBJECTS: u8 = 2;
pub const SVC_DB: u8 = 3;

pub open spec fn other(s: usize) -> usize {
    if s == CONNECTOR { ACCEPTOR } else { CONNECTOR }
}

fn other_end(s: usize) -> (r: usize)
    ensures
        r == other(s),
        r < 2,
{
    if s == CONNECTOR { ACCEPTOR } else { CONNECTOR }
}

/// The bytes one end wrote and the other has not read, oldest first.
pub struct Bytes {
    v: Vec<u8>,
    head: usize,
}

impl Bytes {
    pub closed spec fn view(&self) -> Seq<u8> {
        self.v@.subrange(self.head as int, self.v@.len() as int)
    }

    /// What is read is dropped from the front; the space is reclaimed once
    /// half of it is dead (`take`), so the vector is at most twice what it
    /// holds.
    pub closed spec fn wf(&self) -> bool {
        &&& self.head <= self.v@.len()
        &&& 2 * self.head <= self.v@.len()
        &&& self.v@.len() <= 4 * BUF
    }

    pub fn new() -> (r: Bytes)
        ensures
            r.wf(),
            r.view() =~= Seq::<u8>::empty(),
    {
        Bytes { v: Vec::new(), head: 0 }
    }

    pub fn len(&self) -> (n: usize)
        requires
            self.wf(),
        ensures
            n == self.view().len(),
    {
        self.v.len() - self.head
    }

    /// Append the first `n` bytes of `b`.
    pub fn push(&mut self, b: &[u8], n: usize)
        requires
            old(self).wf(),
            n <= b@.len(),
            old(self).view().len() + n <= BUF,
        ensures
            final(self).wf(),
            final(self).view() =~= old(self).view() + b@.subrange(0, n as int),
    {
        let ghost v0 = self.view();
        let mut i: usize = 0;
        while i < n
            invariant
                i <= n,
                n <= b@.len(),
                v0.len() + n <= BUF,
                self.head <= self.v@.len(),
                2 * self.head <= self.v@.len(),
                self.v@.len() == self.head + v0.len() + i,
                self.view() =~= v0 + b@.subrange(0, i as int),
            decreases n - i,
        {
            let ghost vv = self.v@;
            let ghost pre = b@.subrange(0, i as int);
            self.v.push(b[i]);
            assert(self.v@ =~= vv.push(b@[i as int]));
            assert(b@.subrange(0, i + 1) =~= pre.push(b@[i as int]));
            i += 1;
            assert(self.view() =~= vv.subrange(self.head as int, vv.len() as int).push(b@[(i - 1) as int]));
            assert(self.view() =~= v0 + b@.subrange(0, i as int));
        }
    }

    /// Take the first `n` bytes.
    pub fn take(&mut self, n: usize) -> (r: Vec<u8>)
        requires
            old(self).wf(),
            n <= old(self).view().len(),
        ensures
            final(self).wf(),
            r@ =~= old(self).view().subrange(0, n as int),
            final(self).view() =~= old(self).view().subrange(n as int, old(self).view().len() as int),
    {
        let ghost v0 = self.view();
        let mut r: Vec<u8> = Vec::new();
        let mut i: usize = 0;
        while i < n
            invariant
                i <= n,
                n <= v0.len(),
                v0 == self.view(),
                self.head <= self.v@.len(),
                self.head + v0.len() == self.v@.len(),
                self.v@.len() <= 4 * BUF,
                r@ =~= v0.subrange(0, i as int),
            decreases n - i,
        {
            r.push(self.v[self.head + i]);
            i += 1;
        }
        self.head = self.head + n;
        assert(self.view() =~= v0.subrange(n as int, v0.len() as int));
        if 2 * self.head > self.v.len() {
            // More than half is read: keep only the rest.
            let ghost rest = self.view();
            let mut nv: Vec<u8> = Vec::new();
            let mut j: usize = self.head;
            let len = self.v.len();
            while j < len
                invariant
                    self.head <= j <= len,
                    len == self.v@.len(),
                    rest == self.v@.subrange(self.head as int, len as int),
                    nv@ =~= self.v@.subrange(self.head as int, j as int),
                decreases len - j,
            {
                nv.push(self.v[j]);
                j += 1;
            }
            self.v = nv;
            self.head = 0;
            assert(self.view() =~= rest);
        }
        r
    }

    pub fn clear(&mut self)
        ensures
            final(self).wf(),
            final(self).view().len() == 0,
    {
        self.v = Vec::new();
        self.head = 0;
        assert(self.view() =~= Seq::<u8>::empty());
    }
}

/// Where a link that has not been accepted waits.
pub enum At {
    /// Accepted (or never to be: closed, refused).
    Taken,
    /// On listener `j`, for its task to accept.
    Pending(usize),
    /// In template listener `j`'s backlog, for a run to be free.
    Queued(usize),
}

pub struct Link {
    /// Written by the connecting end, read by the accepting end.
    up: Bytes,
    /// Written by the accepting end, read by the connecting end.
    down: Bytes,
    /// End `s` may still write (no shutdown, no close).
    open: [bool; 2],
    /// End `s` is still in its task's table.
    held: [bool; 2],
    /// The task at each end.
    owner: [u8; 2],
    /// Counts each change an end could be waiting for (the other end
    /// wrote, read, or closed): what an edge-triggered poll reports on.
    gen: [u64; 2],
    /// Refused before any run took it: its tenant is not taking requests.
    refused: bool,
    /// The listener it was made for.
    lis: usize,
    /// That listener's task when it was made (the template, if `to_tpl`).
    tpl: u8,
    /// Made for a template's listener: only a run of it may accept it.
    to_tpl: bool,
    at: At,
    /// Its place in line (smaller is older).
    seq: u64,
}

impl Link {
    pub closed spec fn wf(&self) -> bool {
        &&& self.up.wf()
        &&& self.down.wf()
        &&& self.up.view().len() <= BUF
        &&& self.down.view().len() <= BUF
    }

    /// The bytes end `s` wrote that the other end has not read.
    pub closed spec fn q(&self, s: usize) -> Seq<u8> {
        if s == CONNECTOR { self.up.view() } else { self.down.view() }
    }

    pub closed spec fn pown(&self, s: usize) -> u8 { self.owner@[s as int] }
    pub closed spec fn pheld(&self, s: usize) -> bool { self.held@[s as int] }
    pub closed spec fn powners(&self) -> Seq<u8> { self.owner@ }
    pub closed spec fn pat(&self) -> At { self.at }
    pub closed spec fn plis(&self) -> usize { self.lis }
    pub closed spec fn ptpl(&self) -> u8 { self.tpl }
    pub closed spec fn pto_tpl(&self) -> bool { self.to_tpl }

    pub closed spec fn owner_of(&self, s: usize) -> u8 {
        self.owner@[s as int]
    }

    pub closed spec fn held_by(&self, s: usize) -> bool {
        self.held@[s as int]
    }
}

pub struct Listener {
    name: Vec<u8>,
    /// The task that accepts (or the template, for a template's).
    owner: u8,
    /// The tasks that may connect.
    relays: Vec<u8>,
    /// A copy: how many more connections its current run may be given.
    /// `None` for a plain or a template's listener.
    left: Option<u32>,
    /// A registry runner's copy, bound for one run to a layer's listener.
    runner: bool,
    /// A copy's template listener (`UNBOUND`: none).
    bound: usize,
    /// A machine service's listener (`SVC_EGRESS`, `role=egress`;
    /// `SVC_OBJECTS`, `role=objects`; `SVC_DB`, `role=db`), or `SVC_NONE`: no task is granted a
    /// service's by name; a run reaches it only through `connect_tagged`.
    svc: u8,
}

impl Listener {
    pub closed spec fn powner(&self) -> u8 { self.owner }
    pub closed spec fn prelays(&self) -> Seq<u8> { self.relays@ }
    pub closed spec fn pleft(&self) -> Option<u32> { self.left }
    pub closed spec fn pbound(&self) -> usize { self.bound }
    pub closed spec fn prunner(&self) -> bool { self.runner }
    pub closed spec fn psvc(&self) -> u8 { self.svc }

    /// A plain listener, or a template's: `owner` accepts (or its runs).
    pub fn new(name: Vec<u8>, owner: u8, relays: Vec<u8>) -> (r: Listener)
        ensures
            r.prelays() == relays@,
            r.powner() == owner,
            r.pleft() is None,
            !r.prunner(),
            r.pbound() == UNBOUND,
            r.psvc() == SVC_NONE,
    {
        Listener { name, owner, relays, left: None, runner: false, bound: UNBOUND, svc: SVC_NONE }
    }

    /// Service `svc`'s listener (the egress, objects or db task's),
    /// task `owner`'s: granted to no task by name (no relays), so `find`
    /// and `connect` never reach it; only `connect_tagged` does.
    pub fn service(name: Vec<u8>, owner: u8, svc: u8) -> (r: Listener)
        ensures
            r.prelays().len() == 0,
            r.powner() == owner,
            r.pleft() is None,
            !r.prunner(),
            r.pbound() == UNBOUND,
            r.psvc() == svc,
    {
        Listener { name, owner, relays: Vec::new(), left: None, runner: false, bound: UNBOUND, svc }
    }

    /// Clone slot `owner`'s copy of template listener `bound`.
    pub fn copy(name: Vec<u8>, owner: u8, relays: Vec<u8>, bound: usize) -> (r: Listener)
        ensures
            r.powner() == owner,
            r.pleft() is Some,
            !r.prunner(),
            r.pbound() == bound,
            r.psvc() == SVC_NONE,
    {
        Listener { name, owner, relays, left: Some(0), runner: false, bound, svc: SVC_NONE }
    }

    /// Registry runner `owner`'s copy, bound to no layer yet.
    pub fn runner(owner: u8, relays: Vec<u8>) -> (r: Listener)
        ensures
            r.powner() == owner,
            r.pleft() is Some,
            r.prunner(),
            r.pbound() == UNBOUND,
            r.psvc() == SVC_NONE,
    {
        Listener { name: Vec::new(), owner, relays, left: Some(0), runner: true, bound: UNBOUND, svc: SVC_NONE }
    }
}

pub enum Read {
    Data(Vec<u8>),
    /// The other end will write no more, and all it wrote has been read.
    End,
    /// Nothing yet.
    Wait,
    /// The link was refused before any run took it.
    Refused,
    /// Not the caller's end.
    Bad,
}

pub struct Table {
    links: Vec<Option<Link>>,
    listeners: Vec<Listener>,
    /// The gateways that may connect to the registry's tenants.
    registry_relays: Vec<u8>,
    /// The next place in line at the back, and at the front.
    back: u64,
    front: u64,
}

/// Where a waiting link may be, given the listeners.
pub closed spec fn at_ok(l: Link, ls: Seq<Listener>) -> bool {
    match l.at {
        At::Taken => true,
        At::Pending(j) => {
            &&& j < ls.len()
            &&& ls[j as int].owner == l.owner@[ACCEPTOR as int]
            &&& l.held@[ACCEPTOR as int]
            &&& if ls[j as int].left is Some {
                ls[j as int].bound == l.lis && l.to_tpl
            } else {
                j == l.lis && !l.to_tpl
            }
        },
        At::Queued(j) => {
            &&& j < ls.len()
            &&& j == l.lis
            &&& l.to_tpl
            &&& ls[j as int].left is None
            &&& !ls[j as int].runner
            &&& ls[j as int].owner == l.owner@[ACCEPTOR as int]
            &&& ls[j as int].owner == l.tpl
            &&& l.held@[ACCEPTOR as int]
        },
    }
}

/// Every link is well formed and waits only where it may.
pub closed spec fn links_ok(links: Seq<Option<Link>>, ls: Seq<Listener>) -> bool {
    &&& links.len() <= MAX_LINKS
    &&& forall|i: int| 0 <= i < links.len() && #[trigger] links[i] is Some ==> links[i]->Some_0.wf() && at_ok(links[i]->Some_0, ls)
}

/// No link waits on listener `j`, or in its backlog.
pub closed spec fn none_at(links: Seq<Option<Link>>, j: usize) -> bool {
    forall|i: int| 0 <= i < links.len() && #[trigger] links[i] is Some ==> match links[i]->Some_0.pat() {
        At::Taken => true,
        At::Pending(x) => x != j,
        At::Queued(x) => x != j,
    }
}

/// `may(l, caller, side)`: the caller holds that end, and an accepting end
/// only once accepted.
pub closed spec fn may(l: Link, caller: u8, side: usize) -> bool {
    &&& side < 2
    &&& l.owner@[side as int] == caller
    &&& l.held@[side as int]
    &&& (side == ACCEPTOR ==> l.at is Taken)
    // A request for a template that no run has taken yet (made, or handed
    // back when its run ended) is held for the template, but is not its
    // task's: a template never touches a request meant for its runs.
    &&& !(side == ACCEPTOR && l.to_tpl && l.owner@[ACCEPTOR as int] == l.tpl)
}

fn bump(g: u64) -> u64 {
    if g == u64::MAX { 0 } else { g + 1 }
}

fn holds(v: &Vec<u8>, x: u8) -> (r: bool)
    ensures
        r == v@.contains(x),
{
    let mut i: usize = 0;
    while i < v.len()
        invariant
            i <= v@.len(),
            forall|j: int| 0 <= j < i ==> v@[j] != x,
        decreases v@.len() - i,
    {
        if v[i] == x {
            assert(v@[i as int] == x);
            return true;
        }
        i += 1;
    }
    false
}

fn same(a: &Vec<u8>, b: &[u8]) -> (r: bool)
    ensures
        r == (a@ == b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < a.len()
        invariant
            a@.len() == b@.len(),
            i <= a@.len(),
            forall|j: int| 0 <= j < i ==> a@[j] == b@[j],
        decreases a@.len() - i,
    {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    assert(a@ =~= b@);
    true
}

impl Table {
    pub closed spec fn wf(&self) -> bool {
        links_ok(self.links@, self.listeners@)
    }

    pub closed spec fn link(&self, id: usize) -> Option<Link> {
        if id < self.links@.len() { self.links@[id as int] } else { None }
    }

    pub closed spec fn lks(&self) -> Seq<Option<Link>> {
        self.links@
    }

    pub closed spec fn lsn(&self) -> Seq<Listener> {
        self.listeners@
    }

    /// The table at boot: no listener, no link.
    pub fn new(registry_relays: Vec<u8>) -> (t: Table)
        ensures
            t.wf(),
    {
        Table { links: Vec::new(), listeners: Vec::new(), registry_relays, back: 0x4000_0000_0000_0000u64, front: 0x3fff_ffff_ffff_ffffu64 }
    }

    /// Add a listener at boot (before any link). Its index.
    pub fn add(&mut self, l: Listener) -> (r: usize)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
    {
        if self.links.len() > 0 {
            // Only at boot; never after (a listener's index is its name).
            return usize::MAX;
        }
        self.listeners.push(l);
        self.listeners.len() - 1
    }

    pub fn n_listeners(&self) -> usize {
        self.listeners.len()
    }

    /// The task of listener `j`.
    pub fn owner_of(&self, j: usize) -> Option<u8> {
        if j < self.listeners.len() { Some(self.listeners[j].owner) } else { None }
    }

    /// Whether `caller` is one of the registry's gateways.
    pub fn is_registry_relay(&self, caller: u8) -> bool {
        holds(&self.registry_relays, caller)
    }

    /// The plain or template listener called `name` that `caller` may
    /// connect to.
    pub fn find(&self, caller: u8, name: &[u8]) -> (r: Option<usize>)
        ensures
            r matches Some(j) ==> j < self.lsn().len() && self.lsn()[j as int].prelays().contains(caller)
                && self.lsn()[j as int].pleft() is None,
    {
        if name.len() == 0 {
            return None;
        }
        let n = self.listeners.len();
        let mut j: usize = 0;
        while j < n
            invariant
                n == self.listeners@.len(),
                j <= n,
            decreases n - j,
        {
            let l = &self.listeners[j];
            if l.left.is_none() && same(&l.name, name) && holds(&l.relays, caller) {
                return Some(j);
            }
            j += 1;
        }
        None
    }

    /// Whether listener `j` is taken: something waits on it or in its
    /// backlog, or a copy is bound to it.
    fn in_use(&self, j: usize) -> (r: bool)
        ensures
            !r ==> none_at(self.links@, j),
            !r ==> forall|x: int| 0 <= x < self.listeners@.len() ==> #[trigger] self.listeners@[x].bound != j,
    {
        let n = self.links.len();
        let mut i: usize = 0;
        while i < n
            invariant
                n == self.links@.len(),
                i <= n,
                forall|x: int| 0 <= x < i && #[trigger] self.links@[x] is Some ==> match self.links@[x]->Some_0.pat() {
                    At::Taken => true,
                    At::Pending(y) => y != j,
                    At::Queued(y) => y != j,
                },
            decreases n - i,
        {
            match &self.links[i] {
                Some(l) => match l.at {
                    At::Taken => {},
                    At::Pending(y) => {
                        if y == j {
                            return true;
                        }
                    },
                    At::Queued(y) => {
                        if y == j {
                            return true;
                        }
                    },
                },
                None => {},
            }
            i += 1;
        }
        let m = self.listeners.len();
        let mut x: usize = 0;
        while x < m
            invariant
                m == self.listeners@.len(),
                x <= m,
                forall|y: int| 0 <= y < x ==> #[trigger] self.listeners@[y].bound != j,
            decreases m - x,
        {
            if self.listeners[x].bound == j {
                return true;
            }
            x += 1;
        }
        false
    }

    /// A registry tenant's first connection: a template listener called
    /// `name` for layer `owner`, which the registry's gateways may connect
    /// to. A free index is reused (one nothing waits on and no copy is
    /// bound to). `None` if `caller` is not one of them.
    pub fn registry_listener(&mut self, caller: u8, name: &[u8], owner: u8) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r matches Some(j) ==> j < final(self).lsn().len() && final(self).lsn()[j as int].prelays().contains(caller),
    {
        if name.len() == 0 || !holds(&self.registry_relays, caller) {
            return None;
        }
        let mut nm: Vec<u8> = Vec::new();
        let mut i: usize = 0;
        while i < name.len()
            invariant
                i <= name@.len(),
            decreases name@.len() - i,
        {
            nm.push(name[i]);
            i += 1;
        }
        let relays = self.registry_relays.clone();
        assert(relays@ == self.registry_relays@);
        let l = Listener::new(nm, owner, relays);
        assert(l.prelays().contains(caller));
        let n = self.listeners.len();
        let mut j: usize = 0;
        while j < n
            invariant
                n == self.listeners@.len(),
                j <= n,
                links_ok(self.links@, self.listeners@),
                self.listeners@ == old(self).lsn(),
                self.links@ == old(self).lks(),
                l.prelays().contains(caller),
                l.pleft() is None,
                !l.prunner(),
            decreases n - j,
        {
            let free = self.listeners[j].name.len() == 0 && !self.listeners[j].runner && self.listeners[j].left.is_none();
            if free && !self.in_use(j) {
                let ghost before = self.listeners@;
                self.listeners.set(j, l);
                proof {
                    assert forall|i: int| 0 <= i < self.links@.len() && #[trigger] self.links@[i] is Some implies self.links@[i]->Some_0.wf() && at_ok(self.links@[i]->Some_0, self.listeners@) by {
                        assert(at_ok(self.links@[i]->Some_0, before));
                        match self.links@[i]->Some_0.pat() {
                            At::Taken => {},
                            At::Pending(y) => { assert(y != j); },
                            At::Queued(y) => { assert(y != j); },
                        }
                    }
                }
                return Some(j);
            }
            j += 1;
        }
        let ghost before = self.listeners@;
        self.listeners.push(l);
        proof {
            assert forall|i: int| 0 <= i < self.links@.len() && #[trigger] self.links@[i] is Some implies self.links@[i]->Some_0.wf() && at_ok(self.links@[i]->Some_0, self.listeners@) by {
                assert(at_ok(self.links@[i]->Some_0, before));
                match self.links@[i]->Some_0.pat() {
                    At::Taken => {},
                    At::Pending(y) => { assert(self.listeners@[y as int] == before[y as int]); },
                    At::Queued(y) => { assert(self.listeners@[y as int] == before[y as int]); },
                }
            }
        }
        Some(n)
    }

    /// How many links wait on listener `j` (`queued`: in its backlog).
    fn count(&self, j: usize, queued: bool) -> (r: usize)
        ensures
            r == 0 ==> forall|x: int| 0 <= x < self.links@.len() && #[trigger] self.links@[x] is Some ==>
                (queued ==> self.links@[x]->Some_0.at != At::Queued(j)) && (!queued ==> self.links@[x]->Some_0.at != At::Pending(j)),
    {
        let n = self.links.len();
        let mut c: usize = 0;
        let mut i: usize = 0;
        while i < n
            invariant
                n == self.links@.len(),
                i <= n,
                c <= i,
                c == 0 ==> forall|x: int| 0 <= x < i && #[trigger] self.links@[x] is Some ==>
                    (queued ==> self.links@[x]->Some_0.at != At::Queued(j)) && (!queued ==> self.links@[x]->Some_0.at != At::Pending(j)),
            decreases n - i,
        {
            match &self.links[i] {
                Some(l) => match l.at {
                    At::Pending(y) => {
                        if y == j && !queued {
                            c += 1;
                        }
                    },
                    At::Queued(y) => {
                        if y == j && queued {
                            c += 1;
                        }
                    },
                    At::Taken => {},
                },
                None => {},
            }
            i += 1;
        }
        c
    }

    /// Whether anything waits in template listener `j`'s backlog.
    pub fn has_queued(&self, j: usize) -> bool {
        self.count(j, true) > 0
    }

    /// Insert `l` in the lowest free slot (or at the end, below the cap).
    fn put_new(&mut self, l: Link) -> (r: Option<usize>)
        requires
            old(self).wf(),
            l.wf(),
            at_ok(l, old(self).lsn()),
        ensures
            final(self).wf(),
            final(self).lsn() == old(self).lsn(),
            match r {
                Some(id) => final(self).link(id) == Some(l) && old(self).link(id) is None
                    && forall|i: usize| i != id ==> final(self).link(i) == old(self).link(i),
                None => final(self).lks() == old(self).lks(),
            },
    {
        let n = self.links.len();
        let mut i: usize = 0;
        while i < n
            invariant
                n == self.links@.len(),
                i <= n,
                self.links@ == old(self).lks(),
                self.listeners@ == old(self).lsn(),
                links_ok(self.links@, self.listeners@),
                l.wf(),
                at_ok(l, self.listeners@),
                forall|x: int| 0 <= x < i ==> self.links@[x] is Some,
            decreases n - i,
        {
            if self.links[i].is_none() {
                let ghost before = self.links@;
                self.links.set(i, Some(l));
                proof {
                    assert forall|x: int| 0 <= x < self.links@.len() && #[trigger] self.links@[x] is Some implies self.links@[x]->Some_0.wf() && at_ok(self.links@[x]->Some_0, self.listeners@) by {
                        if x != i {
                            assert(before[x] == self.links@[x]);
                            assert(before[x] is Some);
                            assert(before[x]->Some_0.wf());
                            assert(at_ok(before[x]->Some_0, self.listeners@));
                        } else {
                            assert(self.links@[x] == Some(l));
                            assert(l.wf());
                            assert(at_ok(l, self.listeners@));
                        }
                    }
                }
                return Some(i);
            }
            i += 1;
        }
        if n >= MAX_LINKS {
            return None;
        }
        let ghost before = self.links@;
        self.links.push(Some(l));
        proof {
            assert forall|x: int| 0 <= x < self.links@.len() && #[trigger] self.links@[x] is Some implies self.links@[x]->Some_0.wf() && at_ok(self.links@[x]->Some_0, self.listeners@) by {
                if x != n {
                    assert(before[x] == self.links@[x]);
                    assert(before[x] is Some);
                } else {
                    assert(self.links@[x] == Some(l));
                }
            }
        }
        Some(n)
    }

    /// Take link `id` out of the table to change it (`put` puts it back).
    fn take_link(&mut self, id: usize) -> (r: Option<Link>)
        requires
            old(self).wf(),
        ensures
            final(self).lsn() == old(self).lsn(),
            final(self).links@.len() == old(self).links@.len(),
            final(self).registry_relays@ == old(self).registry_relays@,
            r == old(self).link(id),
            r is Some ==> final(self).lks() == old(self).lks().update(id as int, None),
            r is None ==> final(self).lks() == old(self).lks(),
            links_ok(final(self).links@, final(self).lsn()),
            r matches Some(l) ==> l.wf() && at_ok(l, final(self).lsn()),
    {
        if id < self.links.len() && self.links[id].is_some() {
            let mut cur: Option<Link> = None;
            self.links.set_and_swap(id, &mut cur);
            proof {
                assert forall|x: int| 0 <= x < self.links@.len() && #[trigger] self.links@[x] is Some implies self.links@[x]->Some_0.wf() && at_ok(self.links@[x]->Some_0, self.listeners@) by {
                    assert(x != id);
                    assert(old(self).links@[x] == self.links@[x]);
                }
            }
            cur
        } else {
            None
        }
    }

    /// Put link `l` back in slot `id` (or leave the slot empty: `None`).
    fn put(&mut self, id: usize, l: Option<Link>)
        requires
            id < old(self).links@.len(),
            old(self).links@[id as int] is None,
            links_ok(old(self).links@, old(self).lsn()),
            l matches Some(x) ==> x.wf() && at_ok(x, old(self).lsn()),
        ensures
            final(self).wf(),
            final(self).lsn() == old(self).lsn(),
            final(self).registry_relays@ == old(self).registry_relays@,
            final(self).lks() == old(self).lks().update(id as int, l),
    {
        let mut cur = l;
        self.links.set_and_swap(id, &mut cur);
        proof {
            assert forall|x: int| 0 <= x < self.links@.len() && #[trigger] self.links@[x] is Some implies self.links@[x]->Some_0.wf() && at_ok(self.links@[x]->Some_0, self.listeners@) by {
                if x != id {
                    assert(old(self).links@[x] == self.links@[x]);
                }
            }
        }
    }

    /// Task `caller` connects to listener `j` (found by `find`, or made by
    /// `registry_listener`). `template`: `j`'s task is a template, so the
    /// link waits for a run (`warm`, `bind` or `queue` places it, else
    /// `refuse`). The connecting end's number; `None` if the caller may
    /// not, or the table or the listener's queue is full.
    pub fn connect(&mut self, caller: u8, j: usize, template: bool) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).lsn() == old(self).lsn(),
            r matches Some(id) ==> {
                &&& j < old(self).lsn().len()
                &&& old(self).lsn()[j as int].prelays().contains(caller)
                &&& final(self).link(id) is Some
                &&& final(self).link(id)->Some_0.pown(CONNECTOR) == caller
                &&& final(self).link(id)->Some_0.plis() == j
                &&& final(self).link(id)->Some_0.pown(ACCEPTOR) == old(self).lsn()[j as int].powner()
                &&& final(self).link(id)->Some_0.pto_tpl() == template
                &&& old(self).link(id) is None
            },
    {
        if j >= self.listeners.len() || self.listeners[j].left.is_some() || !holds(&self.listeners[j].relays, caller) {
            return None;
        }
        let owner = self.listeners[j].owner;
        let at = if template {
            At::Taken
        } else {
            if self.count(j, false) >= MAX_PENDING {
                return None;
            }
            At::Pending(j)
        };
        if self.back == u64::MAX {
            return None;
        }
        let seq = self.back;
        self.back = self.back + 1;
        let l = Link {
            up: Bytes::new(),
            down: Bytes::new(),
            open: [true, true],
            held: [true, true],
            owner: [caller, owner],
            gen: [0, 0],
            refused: false,
            lis: j,
            tpl: owner,
            to_tpl: template,
            at,
            seq,
        };
        assert(l.owner@[CONNECTOR as int] == caller);
        assert(l.owner@[ACCEPTOR as int] == owner);
        assert(l.held@[ACCEPTOR as int]);
        self.put_new(l)
    }

    /// A run's link to a machine service (`fetch_open`: the egress task;
    /// `obj_open`: the objects task; `db_open`: the db task): a link from `caller` to listener
    /// `j`, of service `svc`, its first bytes `tag`, written here before
    /// `caller` holds its end, so the service reads first the core's word
    /// for who asked, which nothing `caller` writes can come before. Any
    /// caller: who may ask, and how often, is the glue's to decide
    /// (`fetch::Fetches`, before this is called); only a listener of that
    /// service is reached this way, and no other listener is reached by it.
    pub fn connect_tagged(&mut self, caller: u8, j: usize, svc: u8, tag: &[u8]) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).lsn() == old(self).lsn(),
            forall|i: usize| r is None ==> final(self).link(i) == old(self).link(i),
            r matches Some(id) ==> {
                &&& j < old(self).lsn().len()
                &&& svc != SVC_NONE
                &&& old(self).lsn()[j as int].psvc() == svc
                &&& old(self).lsn()[j as int].powner() != NOBODY
                &&& old(self).link(id) is None
                &&& final(self).link(id) is Some
                &&& final(self).link(id)->Some_0.pown(CONNECTOR) == caller
                &&& final(self).link(id)->Some_0.pown(ACCEPTOR) == old(self).lsn()[j as int].powner()
                &&& final(self).link(id)->Some_0.plis() == j
                &&& !final(self).link(id)->Some_0.pto_tpl()
                &&& final(self).link(id)->Some_0.q(CONNECTOR) == tag@
                &&& final(self).link(id)->Some_0.q(ACCEPTOR).len() == 0
                &&& forall|i: usize| i != id ==> final(self).link(i) == old(self).link(i)
            },
    {
        if j >= self.listeners.len() || svc == SVC_NONE || self.listeners[j].svc != svc || self.listeners[j].left.is_some() || self.listeners[j].owner == NOBODY || tag.len() > MAX_TAG {
            return None;
        }
        if self.count(j, false) >= MAX_PENDING || self.back == u64::MAX {
            return None;
        }
        let owner = self.listeners[j].owner;
        let seq = self.back;
        self.back = self.back + 1;
        let mut up = Bytes::new();
        up.push(tag, tag.len());
        assert(up.view() =~= tag@);
        let l = Link {
            up,
            down: Bytes::new(),
            open: [true, true],
            held: [true, true],
            owner: [caller, owner],
            gen: [0, 0],
            refused: false,
            lis: j,
            tpl: owner,
            to_tpl: false,
            at: At::Pending(j),
            seq,
        };
        assert(l.owner@[CONNECTOR as int] == caller);
        assert(l.owner@[ACCEPTOR as int] == owner);
        assert(l.held@[ACCEPTOR as int]);
        assert(l.wf());
        self.put_new(l)
    }

    /// Service `svc`'s listener, if the machine has one.
    pub fn service_listener(&self, svc: u8) -> (r: Option<usize>)
        ensures
            r matches Some(j) ==> j < self.lsn().len() && self.lsn()[j as int].psvc() == svc,
    {
        let n = self.listeners.len();
        let mut j: usize = 0;
        while j < n
            invariant
                n == self.listeners@.len(),
                j <= n,
            decreases n - j,
        {
            if self.listeners[j].svc == svc {
                return Some(j);
            }
            j += 1;
        }
        None
    }

    /// How many links to service `svc` task `k` holds open (its outgoing
    /// requests, its object calls): connecting ends it holds of links to
    /// that service's listener.
    pub fn tagged_of(&self, k: u8, svc: u8) -> (r: usize)
        ensures
            r <= self.lks().len(),
    {
        let n = self.links.len();
        let mut c: usize = 0;
        let mut i: usize = 0;
        while i < n
            invariant
                n == self.links@.len(),
                i <= n,
                c <= i,
            decreases n - i,
        {
            match &self.links[i] {
                Some(l) => {
                    if l.owner[CONNECTOR] == k && l.held[CONNECTOR] && l.lis < self.listeners.len() && self.listeners[l.lis].svc == svc {
                        c = c + 1;
                    }
                },
                None => {},
            }
            i += 1;
        }
        c
    }

    /// The listener link `id` was made for, and its template's task.
    pub fn target(&self, id: usize) -> (r: Option<(usize, u8)>)
        ensures
            r matches Some((a, b)) ==> id < self.lks().len() && self.lks()[id as int] is Some
                && a == self.lks()[id as int]->Some_0.plis() && b == self.lks()[id as int]->Some_0.ptpl(),
            r is None ==> self.link(id) is None,
    {
        if id < self.links.len() {
            match &self.links[id] {
                Some(l) => Some((l.lis, l.tpl)),
                None => None,
            }
        } else {
            None
        }
    }

    /// Link `id`, made for a template and not yet waiting on a run (or in
    /// its template's backlog), goes to copy `j`: the link's own template
    /// listener's copy, whose task `tpl_of` says runs the link's template.
    /// `take_one`: one of the run's connections is used (`left`). False,
    /// and nothing changed, otherwise.
    fn hand(&mut self, id: usize, j: usize, tpl_of: &[u8], take_one: bool) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).registry_relays@ == old(self).registry_relays@,
            final(self).lsn().len() == old(self).lsn().len(),
            !r ==> final(self).lks() == old(self).lks() && final(self).lsn() == old(self).lsn(),
            // A link a run has accepted is never handed to another.
            r ==> old(self).link(id) is Some && forall|c: u8| !#[trigger] may(old(self).link(id)->Some_0, c, ACCEPTOR),
            r ==> {
                &&& j < final(self).lsn().len()
                &&& final(self).link(id) is Some
                &&& final(self).link(id)->Some_0.pat() == At::Pending(j)
                &&& (final(self).lsn()[j as int].powner() as int) < tpl_of@.len()
                &&& tpl_of@[final(self).lsn()[j as int].powner() as int] == final(self).link(id)->Some_0.ptpl()
                &&& final(self).lsn()[j as int].pbound() == final(self).link(id)->Some_0.plis()
                &&& final(self).link(id)->Some_0.pown(ACCEPTOR) == final(self).lsn()[j as int].powner()
                &&& forall|i: usize| i != id ==> final(self).link(i) == old(self).link(i)
            },
    {
        if j >= self.listeners.len() || id >= self.links.len() {
            return false;
        }
        let (lis, tpl, to_tpl, ok_at) = match &self.links[id] {
            // Only a request no run has taken (held for its template), or
            // one queued: never one a run has accepted.
            Some(l) => (l.lis, l.tpl, l.to_tpl, match l.at {
                At::Taken => l.held[ACCEPTOR] && l.owner[ACCEPTOR] == l.tpl,
                At::Queued(y) => true,
                At::Pending(_) => false,
            }),
            None => return false,
        };
        let o = self.listeners[j].owner;
        let left = self.listeners[j].left;
        if !to_tpl || !ok_at || self.listeners[j].bound != lis || (o as usize) >= tpl_of.len() || tpl_of[o as usize] != tpl {
            return false;
        }
        let left = match left {
            Some(x) => x,
            None => return false,
        };
        if take_one && left == 0 {
            return false;
        }
        if self.count(j, false) >= MAX_PENDING || self.back == u64::MAX {
            return false;
        }
        let seq = self.back;
        self.back = self.back + 1;
        if take_one {
            let ghost before = self.listeners@;
            let mut lj = Listener::runner(NOBODY, Vec::new());
            self.listeners.set_and_swap(j, &mut lj);
            lj.left = Some(left - 1);
            self.listeners.set_and_swap(j, &mut lj);
            proof {
                assert forall|x: int| 0 <= x < self.listeners@.len() implies #[trigger] self.listeners@[x].owner == before[x].owner
                    && self.listeners@[x].bound == before[x].bound && self.listeners@[x].runner == before[x].runner
                    && (self.listeners@[x].left is Some) == (before[x].left is Some) by {
                    if x != j {
                        assert(self.listeners@[x] == before[x]);
                    }
                }
                assert forall|i: int| 0 <= i < self.links@.len() && #[trigger] self.links@[i] is Some implies self.links@[i]->Some_0.wf() && at_ok(self.links@[i]->Some_0, self.listeners@) by {
                    assert(at_ok(self.links@[i]->Some_0, before));
                }
            }
        }
        let mut l = match self.take_link(id) {
            Some(l) => l,
            None => return false,
        };
        l.owner[ACCEPTOR] = o;
        l.held[ACCEPTOR] = true;
        l.at = At::Pending(j);
        l.seq = seq;
        self.put(id, Some(l));
        true
    }

    /// Link `id` goes to a warm run of its template: a copy whose run may
    /// take more (`left`), with nothing waiting on it, not `avoid`'s, on
    /// core `prefer` (by `home`, each task's core) first.
    pub fn warm(&mut self, id: usize, prefer: u8, avoid: u8, tpl_of: &[u8], home: &[u8]) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            // A link a run has accepted stays as it is.
            forall|c: u8| old(self).link(id) is Some && #[trigger] may(old(self).link(id)->Some_0, c, ACCEPTOR) ==> final(self).lks() == old(self).lks(),
            final(self).lsn().len() == old(self).lsn().len(),
    {
        let lis = match self.target(id) {
            Some((lis, _)) => lis,
            None => return false,
        };
        let n = self.listeners.len();
        let mut pass: usize = 0;
        while pass < 2
            invariant
                links_ok(self.links@, self.listeners@),
                n == self.listeners@.len(),
                n == old(self).lsn().len(),
                forall|c: u8| old(self).link(id) is Some && #[trigger] may(old(self).link(id)->Some_0, c, ACCEPTOR) ==> self.lks() == old(self).lks(),
            decreases 2 - pass,
        {
            let mut j: usize = 0;
            while j < n
                invariant
                    links_ok(self.links@, self.listeners@),
                    n == self.listeners@.len(),
                    n == old(self).lsn().len(),
                    forall|c: u8| old(self).link(id) is Some && #[trigger] may(old(self).link(id)->Some_0, c, ACCEPTOR) ==> self.lks() == old(self).lks(),
                    j <= n,
                decreases n - j,
            {
                let l = &self.listeners[j];
                let o = l.owner as usize;
                let here = o < home.len() && home[o] == prefer;
                let more = match l.left {
                    Some(x) => x > 0,
                    None => false,
                };
                let warm = l.bound == lis && o != avoid as usize && more;
                if warm && (pass == 1 || here) && self.count(j, false) == 0 {
                    if self.hand(id, j, tpl_of, true) {
                        return true;
                    }
                }
                j += 1;
            }
            pass += 1;
        }
        false
    }

    /// Link `id` goes to a new run on clone slot `k`, just started for it
    /// (`crate::clone_take`): `k`'s copy of the link's template listener (a
    /// registry runner's copy is bound to it first, if nothing waits on
    /// it), its run to take `reuse` connections in all.
    pub fn bind(&mut self, id: usize, k: u8, tpl_of: &[u8], reuse: u32) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            // A link a run has accepted stays as it is.
            forall|c: u8| old(self).link(id) is Some && #[trigger] may(old(self).link(id)->Some_0, c, ACCEPTOR) ==> final(self).lks() == old(self).lks(),
    {
        let lis = match self.target(id) {
            Some((lis, _)) => lis,
            None => return false,
        };
        let n = self.listeners.len();
        // A runner's copy takes the layer it now runs.
        let mut j: usize = 0;
        let mut found: usize = n;
        while j < n
            invariant
                n == self.listeners@.len(),
                j <= n,
                found <= n,
            decreases n - j,
        {
            if self.listeners[j].owner == k && self.listeners[j].bound == lis && self.listeners[j].left.is_some() {
                found = j;
                break;
            }
            j += 1;
        }
        if found == n {
            let mut j: usize = 0;
            while j < n
                invariant
                    n == self.listeners@.len(),
                    j <= n,
                    found <= n,
                decreases n - j,
            {
                if self.listeners[j].owner == k && self.listeners[j].runner {
                    found = j;
                    break;
                }
                j += 1;
            }
            if found >= n || !self.listeners[found].runner || self.listeners[found].left.is_none() || self.count(found, false) > 0 {
                return false;
            }
            let ghost before = self.listeners@;
            let mut lj = Listener::runner(NOBODY, Vec::new());
            self.listeners.set_and_swap(found, &mut lj);
            lj.bound = lis;
            self.listeners.set_and_swap(found, &mut lj);
            proof {
                assert forall|i: int| 0 <= i < self.links@.len() && #[trigger] self.links@[i] is Some implies self.links@[i]->Some_0.wf() && at_ok(self.links@[i]->Some_0, self.listeners@) by {
                    assert(at_ok(self.links@[i]->Some_0, before));
                    match self.links@[i]->Some_0.pat() {
                        At::Taken => {},
                        At::Pending(y) => {
                            assert(y != found);
                            assert(self.listeners@[y as int] == before[y as int]);
                        },
                        At::Queued(y) => {
                            assert(y != found);
                            assert(self.listeners@[y as int] == before[y as int]);
                        },
                    }
                }
            }
        }
        if found >= n || self.listeners[found].left.is_none() {
            return false;
        }
        let ghost before = self.listeners@;
        let mut lj = Listener::runner(NOBODY, Vec::new());
        self.listeners.set_and_swap(found, &mut lj);
        lj.left = Some(if reuse == 0 { 0 } else { reuse - 1 });
        let was = lj.left;
        self.listeners.set_and_swap(found, &mut lj);
        assert(self.listeners@[found as int].owner == before[found as int].owner);
        assert(self.listeners@[found as int].bound == before[found as int].bound);
        assert(self.listeners@[found as int].runner == before[found as int].runner);
        assert(self.listeners@[found as int].left is Some);
        proof {
            assert forall|i: int| 0 <= i < self.links@.len() && #[trigger] self.links@[i] is Some implies self.links@[i]->Some_0.wf() && at_ok(self.links@[i]->Some_0, self.listeners@) by {
                assert(at_ok(self.links@[i]->Some_0, before));
                match self.links@[i]->Some_0.pat() {
                    At::Taken => {},
                    At::Pending(y) => {
                        if y != found {
                            assert(self.listeners@[y as int] == before[y as int]);
                        }
                    },
                    At::Queued(y) => {
                        if y != found {
                            assert(self.listeners@[y as int] == before[y as int]);
                        }
                    },
                }
            }
        }
        self.hand(id, found, tpl_of, false)
    }

    /// Link `id`, made for a template, waits in its template listener's
    /// backlog (at the front: it came before the rest). If the backlog is
    /// full, or the listener is no longer that template's, the link is
    /// refused instead. True if it waits.
    pub fn queue(&mut self, id: usize, at_front: bool) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).lsn() == old(self).lsn(),
            // A link a run has accepted stays as it is.
            forall|c: u8| old(self).link(id) is Some && #[trigger] may(old(self).link(id)->Some_0, c, ACCEPTOR) ==> final(self).lks() == old(self).lks(),
    {
        let (lis, tpl, ok) = match self.target(id) {
            Some((lis, tpl)) => {
                // Only a request no run has taken: never one a run accepted.
                let ok = match &self.links[id] {
                    Some(l) => l.to_tpl && l.held[ACCEPTOR] && l.owner[ACCEPTOR] == l.tpl && match l.at {
                        At::Taken => true,
                        _ => false,
                    },
                    None => false,
                };
                (lis, tpl, ok)
            },
            None => return false,
        };
        if !ok {
            return false;
        }
        let fits = lis < self.listeners.len() && self.listeners[lis].left.is_none() && !self.listeners[lis].runner
            && self.listeners[lis].owner == tpl && self.count(lis, true) < MAX_PENDING
            && self.back < u64::MAX && self.front > 0;
        if !fits {
            self.refuse(id);
            return false;
        }
        let seq = if at_front {
            let s = self.front;
            self.front = self.front - 1;
            s
        } else {
            let s = self.back;
            self.back = self.back + 1;
            s
        };
        let mut l = match self.take_link(id) {
            Some(l) => l,
            None => return false,
        };
        l.owner[ACCEPTOR] = tpl;
        l.held[ACCEPTOR] = true;
        l.at = At::Queued(lis);
        l.seq = seq;
        self.put(id, Some(l));
        true
    }

    /// Link `id`, which no run took, is refused at its accepting end: its
    /// connecting end reads that (`Read::Refused`).
    pub fn refuse(&mut self, id: usize)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).lsn() == old(self).lsn(),
            final(self).lks().len() == old(self).lks().len(),
            // An accepted link is never refused: its task keeps its end.
            forall|c: u8| old(self).link(id) is Some && #[trigger] may(old(self).link(id)->Some_0, c, ACCEPTOR) ==> final(self).lks() == old(self).lks(),
    {
        let mut l = match self.take_link(id) {
            Some(l) => l,
            None => return,
        };
        // Only a request no task has accepted: one waiting (pending or
        // queued), or one for a template that no run has taken. An accepted
        // link stays its accepting task's until that task lets it go.
        let ok = match l.at {
            At::Taken => l.to_tpl && (!l.held[ACCEPTOR] || l.owner[ACCEPTOR] == l.tpl),
            _ => true,
        };
        if !ok {
            // Accepted already: not this call's to refuse.
            self.put(id, Some(l));
            return;
        }
        l.open[ACCEPTOR] = false;
        l.held[ACCEPTOR] = false;
        l.refused = true;
        l.at = At::Taken;
        l.up.clear();
        l.gen = [bump(l.gen[0]), bump(l.gen[1])];
        if l.held[CONNECTOR] {
            self.put(id, Some(l));
        } else {
            self.put(id, None);
        }
    }

    /// The oldest link in template listener `j`'s backlog whose gateway
    /// still holds it; one it let go is removed (no task can name it: the
    /// accepting end never had it).
    pub fn oldest_queued(&mut self, j: usize) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).lsn() == old(self).lsn(),
    {
        let n = self.links.len();
        let mut best: Option<(usize, u64)> = None;
        let mut i: usize = 0;
        while i < n
            invariant
                links_ok(self.links@, self.listeners@),
                self.listeners@ == old(self).lsn(),
                n == self.links@.len(),
                i <= n,
            decreases n - i,
        {
            let (queued, live, seq) = match &self.links[i] {
                Some(l) => (match l.at {
                    At::Queued(y) => y == j,
                    _ => false,
                }, l.held[CONNECTOR], l.seq),
                None => (false, false, 0),
            };
            if queued && !live {
                let _ = self.take_link(i);
                self.put(i, None);
            } else if queued {
                best = match best {
                    Some((b, s)) if s <= seq => Some((b, s)),
                    _ => Some((i, seq)),
                };
            }
            i += 1;
        }
        match best {
            Some((b, _)) => Some(b),
            None => None,
        }
    }

    /// Task `caller` takes the oldest connection waiting on its listener
    /// `j`: the accepting end's number.
    pub fn accept(&mut self, caller: u8, j: usize) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).lsn() == old(self).lsn(),
            r matches Some(id) ==> {
                &&& j < old(self).lsn().len()
                &&& old(self).lsn()[j as int].powner() == caller
                &&& old(self).link(id) is Some && final(self).link(id) is Some
                &&& old(self).link(id)->Some_0.pat() == At::Pending(j)
                &&& old(self).link(id)->Some_0.pown(ACCEPTOR) == caller
                &&& final(self).link(id)->Some_0.pat() is Taken
                &&& final(self).link(id)->Some_0.powners() == old(self).link(id)->Some_0.powners()
                &&& final(self).link(id)->Some_0.pheld(ACCEPTOR)
                &&& final(self).link(id)->Some_0.plis() == old(self).link(id)->Some_0.plis()
                &&& if old(self).link(id)->Some_0.pto_tpl() {
                    // A request for a template: taken by a run of it, on the
                    // copy bound to the listener it was made for.
                    old(self).lsn()[j as int].pleft() is Some && old(self).lsn()[j as int].pbound() == old(self).link(id)->Some_0.plis()
                } else {
                    // Any other: by the task of the listener it was made for.
                    j == old(self).link(id)->Some_0.plis()
                }
            },
    {
        if j >= self.listeners.len() || self.listeners[j].owner != caller {
            return None;
        }
        let n = self.links.len();
        let mut best: Option<(usize, u64)> = None;
        let mut i: usize = 0;
        while i < n
            invariant
                n == self.links@.len(),
                i <= n,
                best matches Some((b, s)) ==> (b < n && self.links@[b as int] is Some && self.links@[b as int]->Some_0.pat() == At::Pending(j)),
            decreases n - i,
        {
            match &self.links[i] {
                Some(l) => match l.at {
                    At::Pending(y) => {
                        if y == j {
                            best = match best {
                                Some((b, s)) if s <= l.seq => Some((b, s)),
                                _ => Some((i, l.seq)),
                            };
                        }
                    },
                    _ => {},
                },
                None => {},
            }
            i += 1;
        }
        let id = match best {
            Some((b, _)) => b,
            None => return None,
        };
        let mut l = match self.take_link(id) {
            Some(l) => l,
            None => return None,
        };
        assert(at_ok(l, self.listeners@));
        l.at = At::Taken;
        self.put(id, Some(l));
        Some(id)
    }

    /// The template listeners with something in their backlog.
    pub fn queued_at(&self) -> Vec<usize> {
        let mut r: Vec<usize> = Vec::new();
        let n = self.links.len();
        let mut i: usize = 0;
        while i < n
            invariant
                n == self.links@.len(),
                i <= n,
                r@.len() <= i,
            decreases n - i,
        {
            match &self.links[i] {
                Some(l) => match l.at {
                    At::Queued(y) => {
                        let mut seen = false;
                        let mut x: usize = 0;
                        while x < r.len()
                            invariant
                                x <= r@.len(),
                            decreases r@.len() - x,
                        {
                            if r[x] == y {
                                seen = true;
                            }
                            x += 1;
                        }
                        if !seen {
                            r.push(y);
                        }
                    },
                    _ => {},
                },
                None => {},
            }
            i += 1;
        }
        r
    }

    /// A connection waits on task `caller`'s listener `j`.
    pub fn has_pending(&self, caller: u8, j: usize) -> bool {
        j < self.listeners.len() && self.listeners[j].owner == caller && self.count(j, false) > 0
    }

    /// Task `caller`'s listener `j` will be given nothing more in this run:
    /// a copy whose run has taken all it may, with none waiting.
    pub fn spent(&self, caller: u8, j: usize) -> bool {
        j < self.listeners.len() && self.listeners[j].owner == caller && self.listeners[j].left == Some(0u32) && self.count(j, false) == 0
    }

    /// Whether a copy of listener `j` (a run of its template) may take
    /// more connections now: `left`.
    pub fn left_of(&self, j: usize) -> Option<u32> {
        if j < self.listeners.len() { self.listeners[j].left } else { None }
    }

    /// The listeners task `k` accepts on, in order: its preopened
    /// descriptors.
    pub fn listeners_of(&self, k: u8) -> Vec<usize> {
        let mut r: Vec<usize> = Vec::new();
        let n = self.listeners.len();
        let mut j: usize = 0;
        while j < n
            invariant
                n == self.listeners@.len(),
                j <= n,
            decreases n - j,
        {
            if self.listeners[j].owner == k {
                r.push(j);
            }
            j += 1;
        }
        r
    }

    /// Clone slot `k`'s copy of listener `j`: where a run of `k` takes the
    /// connection it was started for.
    pub fn copy_of(&self, j: usize, k: u8) -> (r: Option<usize>)
        ensures
            r matches Some(x) ==> x < self.lsn().len() && self.lsn()[x as int].powner() == k && self.lsn()[x as int].pbound() == j,
    {
        let n = self.listeners.len();
        let mut x: usize = 0;
        while x < n
            invariant
                n == self.listeners@.len(),
                x <= n,
            decreases n - x,
        {
            if self.listeners[x].owner == k && self.listeners[x].bound == j && self.listeners[x].left.is_some() {
                return Some(x);
            }
            x += 1;
        }
        None
    }

    /// End `side` of link `id`, if `caller` may use it (`may`).
    fn mine(&self, caller: u8, id: usize, side: usize) -> (r: bool)
        ensures
            r == (self.link(id) is Some && may(self.link(id)->Some_0, caller, side)),
    {
        if side >= 2 || id >= self.links.len() {
            return false;
        }
        match &self.links[id] {
            Some(l) => l.owner[side] == caller && l.held[side] && (side != ACCEPTOR || (match l.at {
                At::Taken => true,
                _ => false,
            } && !(l.to_tpl && l.owner[ACCEPTOR] == l.tpl))),
            None => false,
        }
    }

    /// At most `max` bytes for end `side` of link `id`.
    pub fn read(&mut self, caller: u8, id: usize, side: usize, max: usize) -> (r: Read)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).lsn() == old(self).lsn(),
            forall|i: usize| i != id ==> final(self).link(i) == old(self).link(i),
            !(old(self).link(id) is Some && may(old(self).link(id)->Some_0, caller, side)) ==> r is Bad && final(self).lks() == old(self).lks(),
            r matches Read::Data(v) ==> ({
                let l = old(self).link(id)->Some_0;
                let m = final(self).link(id)->Some_0;
                &&& old(self).link(id) is Some && final(self).link(id) is Some
                &&& v@ == l.q(other(side)).subrange(0, v@.len() as int)
                &&& m.q(other(side)) == l.q(other(side)).subrange(v@.len() as int, l.q(other(side)).len() as int)
                &&& m.q(side) == l.q(side)
            }),
    {
        if !self.mine(caller, id, side) {
            return Read::Bad;
        }
        let mut l = match self.take_link(id) {
            Some(l) => l,
            None => return Read::Bad,
        };
        let o = other_end(side);
        let unread = if o == CONNECTOR { l.up.len() } else { l.down.len() };
        if unread == 0 {
            let r = if l.open[o] {
                Read::Wait
            } else if l.refused && side == CONNECTOR {
                Read::Refused
            } else {
                Read::End
            };
            self.put(id, Some(l));
            return r;
        }
        let n = if unread < max { unread } else { max };
        let v = if o == CONNECTOR { l.up.take(n) } else { l.down.take(n) };
        l.gen[o] = bump(l.gen[o]);
        self.put(id, Some(l));
        Read::Data(v)
    }

    /// How many bytes end `side` may write now (`None`: it may not write
    /// at all: not its end, or one of the ends closed).
    pub fn room(&self, caller: u8, id: usize, side: usize) -> Option<usize>
        requires
            self.wf(),
    {
        if !self.mine(caller, id, side) {
            return None;
        }
        match &self.links[id] {
            Some(l) => {
                let o = other_end(side);
                if !l.open[side] || !l.held[o] {
                    return None;
                }
                let held = if side == CONNECTOR { l.up.len() } else { l.down.len() };
                Some(BUF - held)
            },
            None => None,
        }
    }

    /// Append `b` (at most `room`) to end `side`'s bytes; how many went in.
    pub fn write(&mut self, caller: u8, id: usize, side: usize, b: &[u8]) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).lsn() == old(self).lsn(),
            forall|i: usize| i != id ==> final(self).link(i) == old(self).link(i),
            !(old(self).link(id) is Some && may(old(self).link(id)->Some_0, caller, side)) ==> r is None && final(self).lks() == old(self).lks(),
            r matches Some(n) ==> ({
                let l = old(self).link(id)->Some_0;
                let m = final(self).link(id)->Some_0;
                &&& old(self).link(id) is Some && final(self).link(id) is Some
                &&& n <= b@.len()
                &&& m.q(side) == l.q(side) + b@.subrange(0, n as int)
                &&& m.q(other(side)) == l.q(other(side))
            }),
    {
        if !self.mine(caller, id, side) {
            return None;
        }
        let mut l = match self.take_link(id) {
            Some(l) => l,
            None => return None,
        };
        let o = other_end(side);
        if !l.open[side] || !l.held[o] {
            self.put(id, Some(l));
            return None;
        }
        let held = if side == CONNECTOR { l.up.len() } else { l.down.len() };
        let room = BUF - held;
        let n = if b.len() < room { b.len() } else { room };
        if side == CONNECTOR {
            l.up.push(b, n);
        } else {
            l.down.push(b, n);
        }
        l.gen[o] = bump(l.gen[o]);
        self.put(id, Some(l));
        Some(n)
    }

    /// What end `side` could do now: (read without waiting, write without
    /// waiting, the other end is gone), and its change count.
    pub fn ready(&self, caller: u8, id: usize, side: usize) -> Option<(bool, bool, bool, u64)>
        requires
            self.wf(),
    {
        if !self.mine(caller, id, side) {
            return None;
        }
        match &self.links[id] {
            Some(l) => {
                let o = other_end(side);
                let unread = if o == CONNECTOR { l.up.len() } else { l.down.len() };
                let mine = if side == CONNECTOR { l.up.len() } else { l.down.len() };
                let peer_open = l.open[o];
                let peer_held = l.held[o];
                Some((unread > 0 || !peer_open, l.open[side] && (mine < BUF || !peer_held), !peer_open, l.gen[side]))
            },
            None => None,
        }
    }

    /// End `side` writes no more (its reader sees the end once it has read
    /// everything). With `close`, the end is also gone from its task's
    /// table: what the other end wrote is dropped, and the link goes once
    /// neither end holds it.
    pub fn shut(&mut self, caller: u8, id: usize, side: usize, close: bool) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).lsn() == old(self).lsn(),
            forall|i: usize| i != id ==> final(self).link(i) == old(self).link(i),
            r == (old(self).link(id) is Some && may(old(self).link(id)->Some_0, caller, side)),
            !r ==> final(self).lks() == old(self).lks(),
            r && final(self).link(id) is None ==> close && !old(self).link(id)->Some_0.pheld(other(side)),
            final(self).link(id) is Some ==> final(self).link(id)->Some_0.powners() == old(self).link(id)->Some_0.powners(),
    {
        if !self.mine(caller, id, side) {
            return false;
        }
        let mut l = match self.take_link(id) {
            Some(l) => l,
            None => return false,
        };
        let o = other_end(side);
        l.open[side] = false;
        if close {
            l.held[side] = false;
            if o == CONNECTOR {
                l.up.clear();
            } else {
                l.down.clear();
            }
        }
        l.gen[o] = bump(l.gen[o]);
        if !l.held[0] && !l.held[1] {
            self.put(id, None);
        } else {
            self.put(id, Some(l));
        }
        true
    }

    /// Layer `s`'s listener goes (its layer is dropped; `force`: its build
    /// failed): registry runners' copies bound to it are unbound, and it is
    /// left free for another tenant. Unless `force`, only if nothing waits
    /// on it or a copy of it and no run of it is under way (`busy`, the
    /// registry's count). With `force`, whatever waits is refused.
    pub fn retire(&mut self, s: u8, force: bool, busy: bool) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
    {
        let n = self.listeners.len();
        let mut li: usize = n;
        let mut j: usize = 0;
        while j < n
            invariant
                n == self.listeners@.len(),
                j <= n,
                li <= n,
            decreases n - j,
        {
            if self.listeners[j].owner == s && self.listeners[j].left.is_none() && self.listeners[j].name.len() > 0 {
                li = j;
                break;
            }
            j += 1;
        }
        if li == n {
            return true;
        }
        // What waits on it, or on a copy bound to it.
        let m = self.links.len();
        let mut i: usize = 0;
        let mut waiting = false;
        while i < m
            invariant
                links_ok(self.links@, self.listeners@),
                m == self.links@.len(),
                n == self.listeners@.len(),
                li < n,
                i <= m,
            decreases m - i,
        {
            let w = match &self.links[i] {
                Some(l) => match l.at {
                    At::Queued(y) => y == li,
                    At::Pending(y) => y < n && self.listeners[y].bound == li,
                    At::Taken => false,
                },
                None => false,
            };
            if w {
                if !force {
                    return false;
                }
                waiting = true;
                self.refuse(i);
            }
            i += 1;
        }
        if !force && busy {
            return false;
        }
        // Nothing waits on it now (refused above), nor on a copy bound to
        // it: unbind the copies, then free it.
        if self.in_use_by_links(li) {
            return false;
        }
        let mut x: usize = 0;
        while x < n
            invariant
                links_ok(self.links@, self.listeners@),
                n == self.listeners@.len(),
                li < n,
                x <= n,
                forall|i: int| 0 <= i < self.links@.len() && #[trigger] self.links@[i] is Some ==> match self.links@[i]->Some_0.pat() {
                    At::Taken => true,
                    At::Pending(y) => y < n && self.listeners@[y as int].bound != li && y != li,
                    At::Queued(y) => y != li,
                },
            decreases n - x,
        {
            if self.listeners[x].runner && self.listeners[x].bound == li {
                let ghost before = self.listeners@;
                let mut lx = Listener::runner(NOBODY, Vec::new());
                self.listeners.set_and_swap(x, &mut lx);
                lx.bound = UNBOUND;
                lx.name = Vec::new();
                self.listeners.set_and_swap(x, &mut lx);
                proof {
                    assert forall|i: int| 0 <= i < self.links@.len() && #[trigger] self.links@[i] is Some implies self.links@[i]->Some_0.wf() && at_ok(self.links@[i]->Some_0, self.listeners@) by {
                        assert(at_ok(self.links@[i]->Some_0, before));
                        match self.links@[i]->Some_0.pat() {
                            At::Taken => {},
                            At::Pending(y) => {
                                assert(before[y as int].bound != li);
                                assert(y != x);
                                assert(self.listeners@[y as int] == before[y as int]);
                            },
                            At::Queued(y) => {
                                if y == x {
                                    assert(before[x as int].runner);
                                    assert(!before[y as int].runner);
                                }
                                assert(self.listeners@[y as int] == before[y as int]);
                            },
                        }
                    }
                }
            }
            x += 1;
        }
        let ghost before = self.listeners@;
        let mut ll = Listener::runner(NOBODY, Vec::new());
        self.listeners.set_and_swap(li, &mut ll);
        ll.name = Vec::new();
        ll.relays = Vec::new();
        ll.owner = NOBODY;
        self.listeners.set_and_swap(li, &mut ll);
        proof {
            assert forall|i: int| 0 <= i < self.links@.len() && #[trigger] self.links@[i] is Some implies self.links@[i]->Some_0.wf() && at_ok(self.links@[i]->Some_0, self.listeners@) by {
                assert(at_ok(self.links@[i]->Some_0, before));
                match self.links@[i]->Some_0.pat() {
                    At::Taken => {},
                    At::Pending(y) => {
                        assert(y != li);
                        assert(self.listeners@[y as int] == before[y as int]);
                    },
                    At::Queued(y) => {
                        assert(y != li);
                        assert(self.listeners@[y as int] == before[y as int]);
                    },
                }
            }
        }
        let _ = waiting;
        true
    }

    /// Whether anything waits on listener `j`, its backlog, or a copy
    /// bound to it.
    fn in_use_by_links(&self, j: usize) -> (r: bool)
        ensures
            !r ==> forall|i: int| 0 <= i < self.links@.len() && #[trigger] self.links@[i] is Some ==> match self.links@[i]->Some_0.pat() {
                At::Taken => true,
                At::Pending(y) => y < self.listeners@.len() && self.listeners@[y as int].bound != j && y != j,
                At::Queued(y) => y != j,
            },
    {
        let n = self.links.len();
        let mut i: usize = 0;
        while i < n
            invariant
                n == self.links@.len(),
                i <= n,
                forall|x: int| 0 <= x < i && #[trigger] self.links@[x] is Some ==> match self.links@[x]->Some_0.pat() {
                    At::Taken => true,
                    At::Pending(y) => y < self.listeners@.len() && self.listeners@[y as int].bound != j && y != j,
                    At::Queued(y) => y != j,
                },
            decreases n - i,
        {
            let w = match &self.links[i] {
                Some(l) => match l.at {
                    At::Queued(y) => y == j,
                    At::Pending(y) => y >= self.listeners.len() || self.listeners[y].bound == j || y == j,
                    At::Taken => false,
                },
                None => false,
            };
            if w {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Task `k` has ended. Every end it held is closed; what waited on its
    /// plain or template listeners is refused; a run of its takes no more
    /// (`left`), and what waited on its copy, none of it read, is handed
    /// back: those links' numbers, each now waiting on no task, for the
    /// glue to give another run of their template (`warm`, `bind`) or put
    /// back in its backlog (`queue`, at the front).
    pub fn drop_owner(&mut self, k: u8) -> (r: Vec<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            forall|i: int| 0 <= i < final(self).lks().len() && #[trigger] final(self).lks()[i] is Some ==>
                (final(self).lks()[i]->Some_0.pown(CONNECTOR) == k ==> !final(self).lks()[i]->Some_0.pheld(CONNECTOR))
                && (final(self).lks()[i]->Some_0.pown(ACCEPTOR) == k ==> !final(self).lks()[i]->Some_0.pheld(ACCEPTOR)),
    {
        // Its copies take no more.
        let n = self.listeners.len();
        let mut j: usize = 0;
        while j < n
            invariant
                links_ok(self.links@, self.listeners@),
                n == self.listeners@.len(),
                j <= n,
            decreases n - j,
        {
            if self.listeners[j].owner == k && self.listeners[j].left.is_some() {
                let ghost before = self.listeners@;
                let mut lj = Listener::runner(NOBODY, Vec::new());
                self.listeners.set_and_swap(j, &mut lj);
                lj.left = Some(0);
                self.listeners.set_and_swap(j, &mut lj);
                proof {
                    assert forall|i: int| 0 <= i < self.links@.len() && #[trigger] self.links@[i] is Some implies self.links@[i]->Some_0.wf() && at_ok(self.links@[i]->Some_0, self.listeners@) by {
                        assert(at_ok(self.links@[i]->Some_0, before));
                        match self.links@[i]->Some_0.pat() {
                            At::Taken => {},
                            At::Pending(y) => {
                                if y != j {
                                    assert(self.listeners@[y as int] == before[y as int]);
                                }
                            },
                            At::Queued(y) => {
                                if y != j {
                                    assert(self.listeners@[y as int] == before[y as int]);
                                }
                            },
                        }
                    }
                }
            }
            j += 1;
        }
        let mut moved: Vec<usize> = Vec::new();
        let m = self.links.len();
        let mut i: usize = 0;
        while i < m
            invariant
                links_ok(self.links@, self.listeners@),
                m == self.links@.len(),
                i <= m,
                forall|x: int| 0 <= x < i && #[trigger] self.links@[x] is Some ==>
                    (self.links@[x]->Some_0.pown(CONNECTOR) == k ==> !self.links@[x]->Some_0.pheld(CONNECTOR))
                    && (self.links@[x]->Some_0.pown(ACCEPTOR) == k ==> !self.links@[x]->Some_0.pheld(ACCEPTOR)),
            decreases m - i,
        {
            let mut l = match self.take_link(i) {
                Some(l) => l,
                None => {
                    assert(self.links@[i as int] is None);
                    i += 1;
                    continue;
                },
            };
            let copy = match l.at {
                At::Pending(y) => y < self.listeners.len() && self.listeners[y].left.is_some(),
                _ => false,
            };
            if copy && l.owner[ACCEPTOR] == k {
                // Waiting on its copy, unread: back to waiting on no task.
                l.owner[ACCEPTOR] = l.tpl;
                l.at = At::Taken;
                if l.tpl == k {
                    l.held[ACCEPTOR] = false;
                    l.open[ACCEPTOR] = false;
                    l.refused = true;
                    l.up.clear();
                } else {
                    moved.push(i);
                }
            }
            let mut changed = false;
            if l.owner[CONNECTOR] == k && l.held[CONNECTOR] {
                l.open[CONNECTOR] = false;
                l.held[CONNECTOR] = false;
                l.down.clear();
                changed = true;
            }
            if l.owner[ACCEPTOR] == k && l.held[ACCEPTOR] {
                let queued = match l.at {
                    At::Queued(_) => true,
                    _ => false,
                };
                l.open[ACCEPTOR] = false;
                l.held[ACCEPTOR] = false;
                l.up.clear();
                if queued {
                    l.refused = true;
                }
                l.at = At::Taken;
                changed = true;
            }
            if changed {
                l.gen = [bump(l.gen[0]), bump(l.gen[1])];
            }
            assert(l.owner@[CONNECTOR as int] == k ==> !l.held@[CONNECTOR as int]);
            assert(l.owner@[ACCEPTOR as int] == k ==> !l.held@[ACCEPTOR as int]);
            let ghost before = self.links@;
            let ghost lv = l;
            if !l.held[0] && !l.held[1] {
                self.put(i, None);
            } else {
                self.put(i, Some(l));
                assert(self.links@[i as int] == Some(lv));
            }
            proof {
                assert forall|x: int| 0 <= x < i + 1 && #[trigger] self.links@[x] is Some implies
                    (self.links@[x]->Some_0.pown(CONNECTOR) == k ==> !self.links@[x]->Some_0.pheld(CONNECTOR))
                    && (self.links@[x]->Some_0.pown(ACCEPTOR) == k ==> !self.links@[x]->Some_0.pheld(ACCEPTOR)) by {
                    if x != i {
                        assert(self.links@[x] == before[x]);
                        assert(before[x] is Some);
                    } else if self.links@[i as int] is Some {
                        assert(self.links@[i as int] == Some(lv));
                    }
                }
            }
            i += 1;
        }
        moved
    }
}

} // verus!
