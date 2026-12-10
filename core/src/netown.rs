//! Verified ownership of the core's network state: whose socket a handle
//! names, which socket a datagram is delivered to, which source port a
//! container may send from, which TCP server (`netd`) runs which container's
//! sockets and what it may put on the wire, and who may use the raw device.
//!
//! Everything here has private fields, so the unverified glue in
//! `guest/netstack.rs` can only go through the functions below.
//!
//! Proven, whatever the apps and the `netd` processes send:
//!
//! * `Owned`: every socket slot carries the process that opened it (and, for
//!   TCP, the `netd` that runs it and its id), fixed when the slot is filled.
//!   A lookup on behalf of a process finds only that process's sockets; a
//!   process can bind, change or close only its own; `release_owner` drops
//!   exactly the dead process's sockets.
//! * `UdpTable`: a UDP socket is bound only to a port the port table grants
//!   its owner, and stays bound only while the owner holds that port. So a
//!   datagram is delivered only to a socket of the process that holds its
//!   destination port, and a process sends only from a port it holds.
//! * `NetdMap`: a TCP frame goes only to a `netd` that serves the process
//!   that owns its destination port; a message from a `netd` changes only
//!   the sockets it runs; and a frame from a `netd` goes on the wire only if
//!   it is our own ARP, or an unfragmented TCP segment whose source port is
//!   held by a process that `netd` serves. One container's `netd` cannot
//!   send as another container.
//! * `Tenants` and `pass_within`: every process belongs to one tenant, fixed
//!   when the table is built from the operator's configuration. A socket
//!   changes hands only through `pass_within`, only from its owner, and only
//!   to another process of the same tenant (a lambda pool's copies), so a
//!   connection to a tenant's port never reaches another tenant's task.
//! * `device_call_allowed`: the native calls that hand over the raw device
//!   (`svc #1` RECV, SEND, INFO) are allowed only on a machine running a
//!   single process. With two or more processes no process gets a frame
//!   meant for another, or sends a raw frame, through them.

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

use crate::netd_msg::{parse_netd, NetdMsg};
use crate::policy::{Grant, PortBlocks, PortTable};

verus! {

// --------------------------------------------------------- raw device --

/// May a native call that hands over the raw network device (RECV, SEND,
/// INFO) run, on a machine with `nprocs` processes? Only if it is the only
/// one: the device carries every container's traffic. (Found by fuzzing:
/// with this check in glue only, any Linux process could read and spoof
/// every container's frames.)
pub fn device_call_allowed(nprocs: usize) -> (r: bool)
    ensures
        r <==> nprocs == 1,
{
    nprocs == 1
}

// ------------------------------------------------------------ tenants --

/// Which tenant each process belongs to (process `k` is entry `k`), from the
/// operator's configuration. Fixed once built: there is no call that
/// changes it.
pub struct Tenants {
    of: Vec<u8>,
}

impl Tenants {
    pub closed spec fn tenant(self, p: u8) -> Option<u8> {
        if (p as int) < self.of@.len() { Some(self.of@[p as int]) } else { None }
    }

    /// Processes `a` and `b` are both known and belong to the same tenant.
    pub open spec fn same(self, a: u8, b: u8) -> bool {
        &&& self.tenant(a) is Some
        &&& self.tenant(a) == self.tenant(b)
    }

    pub fn new(of: Vec<u8>) -> (t: Tenants)
        ensures
            forall|p: u8| #[trigger] t.tenant(p) == (if (p as int) < of@.len() { Some(of@[p as int]) } else { None }),
    {
        Tenants { of }
    }

    pub fn tenant_of(&self, p: u8) -> (r: Option<u8>)
        ensures
            r == self.tenant(p),
    {
        if (p as usize) < self.of.len() { Some(self.of[p as usize]) } else { None }
    }

    pub fn same_tenant(&self, a: u8, b: u8) -> (r: bool)
        ensures
            r == self.same(a, b),
    {
        match (self.tenant_of(a), self.tenant_of(b)) {
            (Some(x), Some(y)) => x == y,
            _ => false,
        }
    }
}

/// Whatever sockets pass around a pool, each stays with its tenant: a socket
/// owned by a process of tenant `t` before `pass_within` is owned by a
/// process of tenant `t` after it.
pub proof fn lemma_pass_keeps_tenant<T>(before: Owned<T>, after: Owned<T>, h: int, from: u8, to: u8, tenants: Tenants)
    requires
        before.owns(h, from),
        tenants.same(from, to),
        after.owns(h, to),
    ensures
        tenants.tenant(after.tags()[h]->Some_0.owner) == tenants.tenant(before.tags()[h]->Some_0.owner),
{
}

// ------------------------------------------------------- owned slots --

/// Who a socket slot belongs to. `owner` is the process; `link` is the
/// `netd` that runs a TCP socket (0 for UDP); `key` is a TCP socket's id or
/// a UDP socket's bound port (0: unbound).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Tag {
    pub owner: u8,
    pub link: u8,
    pub key: u32,
}

/// A capped table of slots, each empty or holding a value with its `Tag`.
pub struct Owned<T> {
    v: Vec<Option<T>>,
    t: Vec<Option<Tag>>,
    cap: usize,
}

impl<T> Owned<T> {
    pub closed spec fn wf(self) -> bool {
        &&& self.v@.len() == self.t@.len()
        &&& self.t@.len() <= self.cap
        &&& forall|i: int| 0 <= i < self.t@.len() ==> (self.v@[i] is Some <==> self.t@[i] is Some)
    }

    /// The tags, slot by slot (`None`: the slot is empty).
    pub closed spec fn tags(self) -> Seq<Option<Tag>> {
        self.t@
    }

    pub closed spec fn cap_of(self) -> nat {
        self.cap as nat
    }

    /// Slot `h` is live and belongs to `who`.
    pub open spec fn owns(self, h: int, who: u8) -> bool {
        0 <= h < self.tags().len() && self.tags()[h] is Some && self.tags()[h]->Some_0.owner == who
    }

    pub open spec fn live(self, h: int) -> bool {
        0 <= h < self.tags().len() && self.tags()[h] is Some
    }

    pub fn new(cap: usize) -> (s: Owned<T>)
        ensures
            s.wf(),
            s.tags().len() == 0,
            s.cap_of() == cap,
    {
        Owned { v: Vec::new(), t: Vec::new(), cap }
    }

    pub fn len(&self) -> (n: usize)
        requires
            self.wf(),
        ensures
            n == self.tags().len(),
            n <= self.cap_of(),
    {
        self.t.len()
    }

    /// Slot `h`'s tag, if it is live.
    pub fn tag(&self, h: usize) -> (r: Option<Tag>)
        requires
            self.wf(),
        ensures
            r == (if h < self.tags().len() { self.tags()[h as int] } else { None }),
    {
        if h < self.t.len() {
            self.t[h]
        } else {
            None
        }
    }

    /// Slot `h` on behalf of process `who`: only if it is `who`'s.
    pub fn get(&self, h: usize, who: u8) -> (r: Option<&T>)
        requires
            self.wf(),
        ensures
            r is Some <==> self.owns(h as int, who),
    {
        if h < self.t.len() {
            match self.t[h] {
                Some(tg) => {
                    if tg.owner == who {
                        match &self.v[h] {
                            Some(x) => Some(x),
                            None => None,
                        }
                    } else {
                        None
                    }
                },
                None => None,
            }
        } else {
            None
        }
    }

    /// Slot `h` on behalf of process `who`, to change in place: only if it is
    /// `who`'s. Trusted (like `Slots::get_mut`): a `&mut T` cannot reach the
    /// tag, so no tag and no slot's liveness changes.
    #[verifier::external_body]
    pub fn get_mut(&mut self, h: usize, who: u8) -> (r: Option<&mut T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).tags() == old(self).tags(),
            final(self).cap_of() == old(self).cap_of(),
            r is Some <==> old(self).owns(h as int, who),
    {
        match self.t.get(h) {
            Some(Some(tg)) if tg.owner == who => match self.v.get_mut(h) {
                Some(Some(x)) => Some(x),
                _ => None,
            },
            _ => None,
        }
    }

    /// Slot `h` for the core's own housekeeping (whoever owns it). Trusted
    /// like `get_mut`.
    #[verifier::external_body]
    pub fn get_any_mut(&mut self, h: usize) -> (r: Option<&mut T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).tags() == old(self).tags(),
            final(self).cap_of() == old(self).cap_of(),
            r is Some <==> old(self).live(h as int),
    {
        match self.v.get_mut(h) {
            Some(Some(x)) => Some(x),
            _ => None,
        }
    }

    pub fn get_any(&self, h: usize) -> (r: Option<&T>)
        requires
            self.wf(),
        ensures
            r is Some <==> self.live(h as int),
    {
        if h < self.v.len() {
            match &self.v[h] {
                Some(x) => Some(x),
                None => None,
            }
        } else {
            None
        }
    }

    /// Put `x` with tag `tg` in the lowest empty slot (appending only below
    /// the cap). No other slot changes; a full table gives `x` back.
    pub fn insert(&mut self, tg: Tag, x: T) -> (r: Result<usize, T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).cap_of() == old(self).cap_of(),
            match r {
                Ok(h) => {
                    &&& h < final(self).tags().len()
                    &&& final(self).tags() == (if h < old(self).tags().len() {
                        old(self).tags().update(h as int, Some(tg))
                    } else {
                        old(self).tags().push(Some(tg))
                    })
                    &&& (h < old(self).tags().len() ==> old(self).tags()[h as int] is None)
                    &&& (h >= old(self).tags().len() ==> h == old(self).tags().len())
                },
                Err(_) => final(self).tags() == old(self).tags(),
            },
    {
        let n = self.t.len();
        let mut i: usize = 0;
        while i < n
            invariant
                n == self.t@.len(),
                i <= n,
                self.wf(),
                self.t@ == old(self).t@,
                self.v@ == old(self).v@,
                self.cap == old(self).cap,
            decreases n - i,
        {
            if self.t[i].is_none() {
                self.t.set(i, Some(tg));
                self.v.set(i, Some(x));
                return Ok(i);
            }
            i += 1;
        }
        if n < self.cap {
            self.t.push(Some(tg));
            self.v.push(Some(x));
            Ok(n)
        } else {
            Err(x)
        }
    }

    /// Empty slot `h` (the core's housekeeping, or after an owner check).
    pub fn remove(&mut self, h: usize) -> (r: Option<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).cap_of() == old(self).cap_of(),
            final(self).tags() == (if h < old(self).tags().len() {
                old(self).tags().update(h as int, None)
            } else {
                old(self).tags()
            }),
            r is Some <==> old(self).live(h as int),
    {
        if h < self.t.len() {
            let mut out: Option<T> = None;
            self.v.set_and_swap(h, &mut out);
            self.t.set(h, None);
            out
        } else {
            None
        }
    }

    /// Process `who` closes slot `h`: only its own.
    pub fn remove_own(&mut self, h: usize, who: u8) -> (r: Option<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).cap_of() == old(self).cap_of(),
            final(self).tags() == (if old(self).owns(h as int, who) {
                old(self).tags().update(h as int, None)
            } else {
                old(self).tags()
            }),
            r is Some <==> old(self).owns(h as int, who),
    {
        match self.tag(h) {
            Some(tg) => {
                if tg.owner == who {
                    self.remove(h)
                } else {
                    None
                }
            },
            None => None,
        }
    }

    /// Process `who` changes slot `h`'s key: only its own.
    pub fn set_key(&mut self, h: usize, who: u8, key: u32) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).cap_of() == old(self).cap_of(),
            r <==> old(self).owns(h as int, who),
            r ==> final(self).tags() == old(self).tags().update(
                h as int,
                Some(Tag { key, ..old(self).tags()[h as int]->Some_0 }),
            ),
            !r ==> final(self).tags() == old(self).tags(),
    {
        if h < self.t.len() {
            match self.t[h] {
                Some(tg) => {
                    if tg.owner == who {
                        self.t.set(h, Some(Tag { key, ..tg }));
                        return true;
                    }
                },
                None => {},
            }
        }
        false
    }

    /// Socket `h` passes from process `from` to process `to` of the same
    /// tenant, keeping its netd and id. Anything else changes nothing.
    pub fn pass_within(&mut self, h: usize, from: u8, to: u8, tenants: &Tenants) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).cap_of() == old(self).cap_of(),
            r <==> old(self).owns(h as int, from) && tenants.same(from, to),
            r ==> final(self).tags() == old(self).tags().update(
                h as int,
                Some(Tag { owner: to, ..old(self).tags()[h as int]->Some_0 }),
            ),
            !r ==> final(self).tags() == old(self).tags(),
    {
        if !tenants.same_tenant(from, to) {
            return false;
        }
        if h < self.t.len() {
            match self.t[h] {
                Some(tg) => {
                    if tg.owner == from {
                        self.t.set(h, Some(Tag { owner: to, ..tg }));
                        return true;
                    }
                },
                None => {},
            }
        }
        false
    }

    /// The first live slot of `owner` with key `key`.
    pub fn find_owner_key(&self, owner: u8, key: u32) -> (r: Option<usize>)
        requires
            self.wf(),
        ensures
            match r {
                Some(h) => self.tags()[h as int] == Some(Tag { owner, key, link: self.tags()[h as int]->Some_0.link })
                    && h < self.tags().len(),
                None => forall|h: int| #![auto] 0 <= h < self.tags().len() && self.tags()[h] is Some
                    ==> !(self.tags()[h]->Some_0.owner == owner && self.tags()[h]->Some_0.key == key),
            },
    {
        let mut i: usize = 0;
        while i < self.t.len()
            invariant
                self.wf(),
                i <= self.t@.len(),
                forall|h: int| #![auto] 0 <= h < i && self.t@[h] is Some
                    ==> !(self.t@[h]->Some_0.owner == owner && self.t@[h]->Some_0.key == key),
            decreases self.t@.len() - i,
        {
            match self.t[i] {
                Some(tg) => {
                    if tg.owner == owner && tg.key == key {
                        return Some(i);
                    }
                },
                None => {},
            }
            i += 1;
        }
        None
    }

    /// The first live slot run by `link` with key `key` (a `netd` naming one
    /// of its sockets by id).
    pub fn find_link_key(&self, link: u8, key: u32) -> (r: Option<usize>)
        requires
            self.wf(),
        ensures
            match r {
                Some(h) => h < self.tags().len() && self.tags()[h as int] is Some
                    && self.tags()[h as int]->Some_0.link == link && self.tags()[h as int]->Some_0.key == key,
                None => true,
            },
    {
        let mut i: usize = 0;
        while i < self.t.len()
            invariant
                self.wf(),
                i <= self.t@.len(),
            decreases self.t@.len() - i,
        {
            match self.t[i] {
                Some(tg) => {
                    if tg.link == link && tg.key == key {
                        return Some(i);
                    }
                },
                None => {},
            }
            i += 1;
        }
        None
    }

    /// A process ended: every slot it owned is emptied and handed back, and
    /// every other slot is untouched.
    pub fn release_owner(&mut self, owner: u8) -> (out: Vec<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).cap_of() == old(self).cap_of(),
            final(self).tags().len() == old(self).tags().len(),
            forall|h: int| 0 <= h < final(self).tags().len() ==> !final(self).owns(h, owner),
            forall|h: int| #![auto] 0 <= h < old(self).tags().len() && !old(self).owns(h, owner)
                ==> final(self).tags()[h] == old(self).tags()[h],
            forall|h: int| #![auto] 0 <= h < old(self).tags().len() && old(self).owns(h, owner)
                ==> final(self).tags()[h] is None,
    {
        let mut out: Vec<T> = Vec::new();
        let mut i: usize = 0;
        let n = self.t.len();
        while i < n
            invariant
                self.wf(),
                n == self.t@.len(),
                n == old(self).t@.len(),
                self.cap == old(self).cap,
                i <= n,
                forall|h: int| 0 <= h < i ==> !self.owns(h, owner),
                forall|h: int| #![auto] 0 <= h < n && !old(self).owns(h, owner) ==> self.t@[h] == old(self).t@[h],
                forall|h: int| #![auto] 0 <= h < i && old(self).owns(h, owner) ==> self.t@[h] is None,
                forall|h: int| #![auto] i <= h < n ==> self.t@[h] == old(self).t@[h],
            decreases n - i,
        {
            let mine = match self.t[i] {
                Some(tg) => tg.owner == owner,
                None => false,
            };
            if mine {
                match self.remove(i) {
                    Some(x) => out.push(x),
                    None => {},
                }
            }
            i += 1;
        }
        out
    }
}

// ----------------------------------------------------------------- UDP --

/// A port someone holds is taken.
pub proof fn lemma_held_taken(t: PortTable, p: u16, o: u8)
    requires
        t.held(p, o),
    ensures
        t.taken(p),
{
    let i = choose|i: int| 0 <= i < t.e@.len() && t.e@[i] == Some(crate::policy::Claim { port: p, owner: o });
    assert(t.e@[i] is Some && t.e@[i]->Some_0.port == p);
}

/// One holder per port.
pub proof fn lemma_held_unique(t: PortTable, p: u16, o1: u8, o2: u8)
    requires
        t.wf(),
        t.held(p, o1),
        t.held(p, o2),
    ensures
        o1 == o2,
{
    let i = choose|i: int| 0 <= i < t.e@.len() && t.e@[i] == Some(crate::policy::Claim { port: p, owner: o1 });
    let j = choose|j: int| 0 <= j < t.e@.len() && t.e@[j] == Some(crate::policy::Claim { port: p, owner: o2 });
    if i != j {
        assert(t.e@[i]->Some_0.port == t.e@[j]->Some_0.port);
    }
}

/// The UDP sockets and the UDP port table, kept together so that a socket's
/// bound port is always one its owner holds.
pub struct UdpTable<T> {
    ports: PortTable,
    socks: Owned<T>,
    next: u16,
}

/// The lowest ephemeral port (picked by the core for an unbound socket).
pub const EPHEMERAL: u16 = 49152;

impl<T> UdpTable<T> {
    pub closed spec fn wf(self) -> bool {
        &&& self.ports.wf()
        &&& self.socks.wf()
        &&& forall|h: int| #![auto] 0 <= h < self.socks.tags().len() && self.socks.tags()[h] is Some
                && self.socks.tags()[h]->Some_0.key != 0 ==> {
                    &&& self.socks.tags()[h]->Some_0.key < 0x10000
                    &&& self.ports.held(self.socks.tags()[h]->Some_0.key as u16, self.socks.tags()[h]->Some_0.owner)
                }
        &&& self.one_per_port()
        &&& self.next >= EPHEMERAL
    }

    pub closed spec fn tags(self) -> Seq<Option<Tag>> {
        self.socks.tags()
    }

    /// Process `o` holds UDP port `p` in the port table.
    pub closed spec fn held(self, p: u16, o: u8) -> bool {
        self.ports.held(p, o)
    }

    pub open spec fn owns(self, h: int, who: u8) -> bool {
        0 <= h < self.tags().len() && self.tags()[h] is Some && self.tags()[h]->Some_0.owner == who
    }

    /// The facts the claims above rest on, for any table the functions here
    /// can produce: a bound socket's port is held by its owner.
    pub proof fn lemma_bound_held(self, h: int)
        requires
            self.wf(),
            0 <= h < self.tags().len(),
            self.tags()[h] is Some,
            self.tags()[h]->Some_0.key != 0,
        ensures
            self.tags()[h]->Some_0.key < 0x10000,
            self.held(self.tags()[h]->Some_0.key as u16, self.tags()[h]->Some_0.owner),
    {
    }

    pub fn new(cap: usize) -> (t: UdpTable<T>)
        ensures
            t.wf(),
            t.tags().len() == 0,
    {
        UdpTable { ports: PortTable::new(), socks: Owned::new(cap), next: EPHEMERAL }
    }

    pub fn len(&self) -> (n: usize)
        requires
            self.wf(),
        ensures
            n == self.tags().len(),
    {
        self.socks.len()
    }

    pub fn tag(&self, h: usize) -> (r: Option<Tag>)
        requires
            self.wf(),
        ensures
            r == (if h < self.tags().len() { self.tags()[h as int] } else { None }),
    {
        self.socks.tag(h)
    }

    /// Who holds UDP port `port`, if anyone.
    pub fn owner_of(&self, port: u16) -> (r: Option<u8>)
        requires
            self.wf(),
        ensures
            r matches Some(o) ==> self.held(port, o),
    {
        self.ports.owner_of(port)
    }

    /// A new, unbound socket for process `owner`.
    pub fn open(&mut self, owner: u8, x: T) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            forall|p: u16, o: u8| final(self).held(p, o) == old(self).held(p, o),
            r matches Some(h) ==> final(self).owns(h as int, owner) && final(self).tags()[h as int]->Some_0.key == 0,
    {
        match self.socks.insert(Tag { owner, link: 0, key: 0 }, x) {
            Ok(h) => {
                proof {
                    assert forall|j: int| #![auto] 0 <= j < self.socks.tags().len() && self.socks.tags()[j] is Some
                        && self.socks.tags()[j]->Some_0.key != 0 implies
                        self.socks.tags()[j]->Some_0.key < 0x10000 && self.ports.held(self.socks.tags()[j]->Some_0.key as u16, self.socks.tags()[j]->Some_0.owner) by {
                        assert(j != h as int);
                        assert(self.socks.tags()[j] == old(self).socks.tags()[j]);
                    }
                }
                Some(h)
            },
            Err(_) => None,
        }
    }

    pub fn get(&self, h: usize, who: u8) -> (r: Option<&T>)
        requires
            self.wf(),
        ensures
            r is Some <==> self.owns(h as int, who),
    {
        self.socks.get(h, who)
    }

    pub fn get_mut(&mut self, h: usize, who: u8) -> (r: Option<&mut T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).tags() == old(self).tags(),
            forall|p: u16, o: u8| final(self).held(p, o) == old(self).held(p, o),
            r is Some <==> old(self).owns(h as int, who),
    {
        self.socks.get_mut(h, who)
    }

    /// The bound port of process `who`'s socket `h`; 0 if it is unbound or not
    /// `who`'s. A non-zero answer is a port `who` holds, so a datagram sent
    /// from it carries a source port its own process holds.
    pub fn port_of(&self, h: usize, who: u8) -> (r: u16)
        requires
            self.wf(),
        ensures
            r != 0 ==> self.owns(h as int, who) && self.held(r, who) && self.tags()[h as int]->Some_0.key == r as u32,
    {
        match self.socks.tag(h) {
            Some(tg) => {
                if tg.owner == who && tg.key != 0 {
                    proof { self.lemma_bound_held(h as int); }
                    tg.key as u16
                } else {
                    0
                }
            },
            None => 0,
        }
    }

    /// Process `who` binds its unbound socket `h` to `port`, or, for port 0,
    /// to a free ephemeral port picked by the core. `restricted`/`allowed`
    /// are its allow-list, which binds by number obey and ephemeral ports do
    /// not (so an allow-listed client can still send, e.g. DNS).
    pub fn bind(&mut self, h: usize, who: u8, port: u16, restricted: bool, allowed: &[u16]) -> (r: Grant)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r == Grant::Granted ==> {
                &&& old(self).owns(h as int, who)
                &&& old(self).tags()[h as int]->Some_0.key == 0
                &&& final(self).owns(h as int, who)
                &&& final(self).tags()[h as int]->Some_0.key != 0
                &&& final(self).held(final(self).tags()[h as int]->Some_0.key as u16, who)
                &&& (port != 0 ==> final(self).tags()[h as int]->Some_0.key == port as u32)
                &&& (port != 0 && restricted ==> exists|k: int| 0 <= k < allowed@.len() && allowed@[k] == port)
                &&& (port == 0 ==> final(self).tags()[h as int]->Some_0.key >= EPHEMERAL as u32)
            },
            final(self).tags().len() == old(self).tags().len(),
            forall|j: int| #![auto] 0 <= j < old(self).tags().len() && j != h ==> final(self).tags()[j] == old(self).tags()[j],
            r != Grant::Granted ==> final(self).tags() == old(self).tags(),
            forall|p: u16, o: u8| o != who ==> (final(self).held(p, o) == old(self).held(p, o)),
    {
        match self.socks.tag(h) {
            Some(tg) => {
                if tg.owner != who || tg.key != 0 {
                    return Grant::InUse;
                }
            },
            None => return Grant::NotAllowed,
        }
        let mut tries: u32 = 0;
        loop
            invariant
                self.wf(),
                self.socks.tags() == old(self).socks.tags(),
                old(self).owns(h as int, who),
                old(self).tags()[h as int]->Some_0.key == 0,
                forall|q: u16, o: u8| self.ports.held(q, o) == old(self).ports.held(q, o),
                tries <= 4096,
            decreases 4096 - tries,
        {
            let p = if port == 0 {
                let p = self.next;
                self.next = if self.next == 0xffff { EPHEMERAL } else { self.next + 1 };
                p
            } else {
                port
            };
            let ghost before = self.ports;
            let g = self.ports.claim(p, who, restricted && port != 0, allowed);
            match g {
                Grant::Granted => {
                    proof {
                        // Every bound socket's port was taken before the claim, and
                        // `p` was not: so no socket is bound to `p`, and each keeps its port.
                        assert forall|j: int| #![auto] 0 <= j < self.socks.tags().len() && self.socks.tags()[j] is Some
                            && self.socks.tags()[j]->Some_0.key != 0 implies
                            self.socks.tags()[j]->Some_0.key != p as u32
                            && self.ports.held(self.socks.tags()[j]->Some_0.key as u16, self.socks.tags()[j]->Some_0.owner) by {
                            let k = self.socks.tags()[j]->Some_0.key as u16;
                            let o = self.socks.tags()[j]->Some_0.owner;
                            assert(before.held(k, o));
                            lemma_held_taken(before, k, o);
                        }
                        assert forall|q: u16, o: u8| o != who implies (self.ports.held(q, o) == old(self).ports.held(q, o)) by {
                            if q == p {
                                if self.ports.held(q, o) {
                                    lemma_held_unique(self.ports, q, o, who);
                                }
                                if before.held(q, o) {
                                    lemma_held_taken(before, q, o);
                                }
                            }
                        }
                    }
                    let ok = self.socks.set_key(h, who, p as u32);
                    proof {
                        assert(ok);
                        assert(self.socks.tags()[h as int]->Some_0.key == p as u32);
                        assert forall|j: int| #![auto] 0 <= j < self.socks.tags().len() && self.socks.tags()[j] is Some
                            && self.socks.tags()[j]->Some_0.key != 0 implies
                            self.socks.tags()[j]->Some_0.key < 0x10000 && self.ports.held(self.socks.tags()[j]->Some_0.key as u16, self.socks.tags()[j]->Some_0.owner) by {
                            if j != h as int {
                                assert(self.socks.tags()[j] == old(self).socks.tags()[j]);
                            }
                        }
                        assert forall|i: int, j: int| #![auto]
                            0 <= i < self.socks.tags().len() && 0 <= j < self.socks.tags().len() && i != j
                            && self.socks.tags()[i] is Some && self.socks.tags()[j] is Some
                            && self.socks.tags()[i]->Some_0.key != 0
                            implies self.socks.tags()[i]->Some_0.key != self.socks.tags()[j]->Some_0.key by {
                            if i != h as int && j != h as int {
                                assert(self.socks.tags()[i] == old(self).socks.tags()[i]);
                                assert(self.socks.tags()[j] == old(self).socks.tags()[j]);
                            } else if i == h as int {
                                assert(self.socks.tags()[j] == old(self).socks.tags()[j]);
                            } else {
                                assert(self.socks.tags()[i] == old(self).socks.tags()[i]);
                            }
                        }
                        assert(self.one_per_port());
                    }
                    return Grant::Granted;
                },
                Grant::Full => {
                    return g;
                },
                _ => {},
            }
            tries = tries + 1;
            if port != 0 || tries >= 4096 {
                return g;
            }
        }
    }

    /// Process `who` closes its socket `h` (and gives its port back).
    pub fn close(&mut self, h: usize, who: u8) -> (r: Option<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r is Some <==> old(self).owns(h as int, who),
            final(self).tags() == (if old(self).owns(h as int, who) {
                old(self).tags().update(h as int, None)
            } else {
                old(self).tags()
            }),
            forall|p: u16, o: u8| o != who ==> (final(self).held(p, o) == old(self).held(p, o)),
    {
        let port = self.port_of(h, who);
        let r = self.socks.remove_own(h, who);
        if port != 0 {
            let ghost before = self.ports;
            self.ports.release(port, who);
            proof {
                assert forall|j: int| #![auto] 0 <= j < self.socks.tags().len() && self.socks.tags()[j] is Some
                    && self.socks.tags()[j]->Some_0.key != 0 implies
                    self.socks.tags()[j]->Some_0.key < 0x10000 && self.ports.held(self.socks.tags()[j]->Some_0.key as u16, self.socks.tags()[j]->Some_0.owner) by {
                    assert(j != h as int);
                    assert(self.socks.tags()[j] == old(self).socks.tags()[j]);
                    // j != h and h was bound to `port`, so j is bound elsewhere (`one_per_port`).
                    assert(old(self).socks.tags()[h as int]->Some_0.key == port as u32);
                }
            }
        }
        r
    }

    /// No two live sockets share a bound port.
    pub closed spec fn one_per_port(self) -> bool {
        forall|i: int, j: int| #![auto]
            0 <= i < self.socks.tags().len() && 0 <= j < self.socks.tags().len() && i != j
            && self.socks.tags()[i] is Some && self.socks.tags()[j] is Some
            && self.socks.tags()[i]->Some_0.key != 0
            ==> self.socks.tags()[i]->Some_0.key != self.socks.tags()[j]->Some_0.key
    }

    /// A process ended: its sockets are dropped and its ports released; every
    /// other process's sockets and ports are untouched.
    pub fn release_owner(&mut self, owner: u8) -> (out: Vec<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).tags().len() == old(self).tags().len(),
            forall|h: int| 0 <= h < final(self).tags().len() ==> !final(self).owns(h, owner),
            forall|h: int| #![auto] 0 <= h < old(self).tags().len() && !old(self).owns(h, owner)
                ==> final(self).tags()[h] == old(self).tags()[h],
            forall|p: u16| !final(self).held(p, owner),
            forall|p: u16, o: u8| o != owner ==> (final(self).held(p, o) == old(self).held(p, o)),
    {
        let out = self.socks.release_owner(owner);
        self.ports.release_owner(owner);
        proof {
            assert forall|j: int| #![auto] 0 <= j < self.socks.tags().len() && self.socks.tags()[j] is Some
                && self.socks.tags()[j]->Some_0.key != 0 implies
                self.socks.tags()[j]->Some_0.key < 0x10000 && self.ports.held(self.socks.tags()[j]->Some_0.key as u16, self.socks.tags()[j]->Some_0.owner) by {
                assert(!old(self).socks.owns(j, owner));
                assert(self.socks.tags()[j] == old(self).socks.tags()[j]);
            }
        }
        out
    }

    /// Which socket a datagram for `port` goes to: a socket bound to `port`
    /// whose owner holds `port`, or none.
    pub fn target(&self, port: u16) -> (r: Option<usize>)
        requires
            self.wf(),
        ensures
            r matches Some(h) ==> {
                &&& h < self.tags().len()
                &&& self.tags()[h as int] is Some
                &&& self.tags()[h as int]->Some_0.key == port as u32
                &&& self.held(port, self.tags()[h as int]->Some_0.owner)
            },
    {
        match self.ports.owner_of(port) {
            Some(o) => {
                if port == 0 {
                    return None;
                }
                self.socks.find_owner_key(o, port as u32)
            },
            None => None,
        }
    }

    /// The socket a `target` answer names, to queue the datagram on.
    pub fn deliver_mut(&mut self, h: usize) -> (r: Option<&mut T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).tags() == old(self).tags(),
            forall|p: u16, o: u8| final(self).held(p, o) == old(self).held(p, o),
    {
        self.socks.get_any_mut(h)
    }
}

// ---------------------------------------------------------------- netd --

/// Most TCP servers on a machine.
pub const MAX_NETDS: usize = 16;

/// The TCP servers: for each, the process it runs as, the processes it
/// serves (empty: every process no other `netd` names), and the glue's
/// per-`netd` state `T` (its message queue). Set when it first starts and
/// never changed (a restart keeps its entry).
pub struct NetdMap<T> {
    procs: Vec<u8>,
    serves: Vec<Vec<u8>>,
    v: Vec<T>,
}

impl<T> NetdMap<T> {
    pub closed spec fn wf(self) -> bool {
        &&& self.procs@.len() == self.serves@.len()
        &&& self.procs@.len() == self.v@.len()
        &&& self.procs@.len() <= MAX_NETDS
        &&& forall|i: int, j: int| 0 <= i < self.procs@.len() && 0 <= j < self.procs@.len() && i != j
                ==> self.procs@[i] != self.procs@[j]
    }

    pub closed spec fn len_spec(self) -> nat {
        self.procs@.len()
    }

    pub closed spec fn proc_spec(self, i: int) -> u8 {
        self.procs@[i]
    }

    /// The processes `netd` `i` names.
    pub closed spec fn names(self, i: int) -> Seq<u8> {
        self.serves@[i]@
    }

    /// `netd` `i` serves process `o`: it names `o`, or it names nobody and no
    /// `netd` names `o`.
    pub open spec fn serves(self, i: int, o: u8) -> bool {
        &&& 0 <= i < self.len_spec()
        &&& (self.names(i).contains(o) || (self.names(i).len() == 0 && forall|j: int|
            0 <= j < self.len_spec() ==> !(#[trigger] self.names(j)).contains(o)))
    }

    pub fn new() -> (m: NetdMap<T>)
        ensures
            m.wf(),
            m.len_spec() == 0,
    {
        NetdMap { procs: Vec::new(), serves: Vec::new(), v: Vec::new() }
    }

    pub fn len(&self) -> (n: usize)
        requires
            self.wf(),
        ensures
            n == self.len_spec(),
    {
        self.procs.len()
    }

    /// Which `netd` runs as process `proc`.
    pub fn link_of(&self, proc: u8) -> (r: Option<usize>)
        requires
            self.wf(),
        ensures
            match r {
                Some(i) => i < self.len_spec() && self.proc_spec(i as int) == proc,
                None => forall|i: int| 0 <= i < self.len_spec() ==> self.proc_spec(i) != proc,
            },
    {
        let mut i: usize = 0;
        while i < self.procs.len()
            invariant
                self.wf(),
                i <= self.procs@.len(),
                forall|j: int| 0 <= j < i ==> self.procs@[j] != proc,
            decreases self.procs@.len() - i,
        {
            if self.procs[i] == proc {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Process `proc` starts as a `netd` serving `serves`. A `netd` that ran
    /// before keeps its entry (and what it serves); a new one is added below
    /// the cap. Existing entries never change.
    pub fn start(&mut self, proc: u8, serves: Vec<u8>, x: T) -> (r: Option<usize>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).len_spec() >= old(self).len_spec(),
            forall|i: int| 0 <= i < old(self).len_spec() ==> final(self).names(i) == old(self).names(i)
                && final(self).proc_spec(i) == old(self).proc_spec(i),
            r matches Some(i) ==> i < final(self).len_spec() && final(self).proc_spec(i as int) == proc,
    {
        match self.link_of(proc) {
            Some(i) => Some(i),
            None => {
                if self.procs.len() >= MAX_NETDS {
                    return None;
                }
                let ghost before = self.procs@;
                self.procs.push(proc);
                self.serves.push(serves);
                self.v.push(x);
                proof {
                    assert forall|i: int, j: int| 0 <= i < self.procs@.len() && 0 <= j < self.procs@.len() && i != j
                        implies self.procs@[i] != self.procs@[j] by {
                        if i < before.len() && j < before.len() {
                            assert(self.procs@[i] == before[i] && self.procs@[j] == before[j]);
                        } else if i < before.len() {
                            assert(self.procs@[i] == old(self).proc_spec(i));
                        } else {
                            assert(self.procs@[j] == old(self).proc_spec(j));
                        }
                    }
                }
                Some(self.procs.len() - 1)
            },
        }
    }

    fn names_has(&self, i: usize, o: u8) -> (r: bool)
        requires
            self.wf(),
            i < self.len_spec(),
        ensures
            r == self.names(i as int).contains(o),
    {
        let s = &self.serves[i];
        let mut k: usize = 0;
        while k < s.len()
            invariant
                k <= s@.len(),
                s@ == self.names(i as int),
                forall|m: int| 0 <= m < k ==> s@[m] != o,
            decreases s@.len() - k,
        {
            if s[k] == o {
                return true;
            }
            k += 1;
        }
        false
    }

    /// The `netd` that serves process `o`, if any.
    pub fn serving(&self, o: u8) -> (r: Option<usize>)
        requires
            self.wf(),
        ensures
            match r {
                Some(i) => self.serves(i as int, o),
                None => forall|i: int| !self.serves(i, o),
            },
    {
        let n = self.procs.len();
        let mut i: usize = 0;
        while i < n
            invariant
                self.wf(),
                n == self.len_spec(),
                i <= n,
                forall|j: int| 0 <= j < i ==> !(#[trigger] self.names(j)).contains(o),
            decreases n - i,
        {
            if self.names_has(i, o) {
                return Some(i);
            }
            i += 1;
        }
        let mut i: usize = 0;
        while i < n
            invariant
                self.wf(),
                n == self.len_spec(),
                i <= n,
                forall|j: int| 0 <= j < n ==> !(#[trigger] self.names(j)).contains(o),
                forall|j: int| 0 <= j < i ==> self.names(j).len() != 0,
            decreases n - i,
        {
            if self.serves[i].len() == 0 {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Does `netd` `i` serve process `o`?
    pub fn does_serve(&self, i: usize, o: u8) -> (r: bool)
        requires
            self.wf(),
        ensures
            r == self.serves(i as int, o),
    {
        if i >= self.procs.len() {
            return false;
        }
        if self.names_has(i, o) {
            return true;
        }
        if self.serves[i].len() != 0 {
            return false;
        }
        let n = self.procs.len();
        let mut j: usize = 0;
        while j < n
            invariant
                self.wf(),
                n == self.len_spec(),
                j <= n,
                i < n,
                self.names(i as int).len() == 0,
                !self.names(i as int).contains(o),
                forall|k: int| 0 <= k < j ==> !(#[trigger] self.names(k)).contains(o),
            decreases n - j,
        {
            if self.names_has(j, o) {
                return false;
            }
            j += 1;
        }
        true
    }

    /// `netd` `i`'s own state (its queue). Trusted like `Slots::get_mut`: a
    /// `&mut T` cannot reach which process it is or whom it serves.
    #[verifier::external_body]
    pub fn get_mut(&mut self, i: usize) -> (r: Option<&mut T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).len_spec() == old(self).len_spec(),
            forall|j: int| 0 <= j < old(self).len_spec() ==> final(self).names(j) == old(self).names(j)
                && final(self).proc_spec(j) == old(self).proc_spec(j),
            r is Some <==> i < old(self).len_spec(),
    {
        self.v.get_mut(i)
    }

    pub fn get(&self, i: usize) -> (r: Option<&T>)
        requires
            self.wf(),
        ensures
            r is Some <==> i < self.len_spec(),
    {
        if i < self.v.len() {
            Some(&self.v[i])
        } else {
            None
        }
    }
}

/// Which `netd` gets a TCP frame for port `dst`: one that serves the process
/// holding `dst`, or none (nobody holds it, or nobody serves its holder).
/// A port held through a block (`PortBlocks`) counts as held: the local
/// port of an outgoing connection of an app that runs its own TCP.
pub fn tcp_route<T>(ports: &PortTable, blocks: &PortBlocks, netds: &NetdMap<T>, dst: u16) -> (r: Option<usize>)
    requires
        ports.wf(),
        blocks.wf(),
        netds.wf(),
    ensures
        r matches Some(i) ==> exists|o: u8| (ports.held(dst, o) || blocks.holds(dst, o)) && netds.serves(i as int, o),
{
    match ports.owner_of(dst) {
        Some(o) => netds.serving(o),
        None => match blocks.owner_of(dst) {
            Some(o) => netds.serving(o),
            None => None,
        },
    }
}

/// The frame in message `m` (bytes `m[1..]`) is an unfragmented IPv4 TCP
/// segment with source port `sport`.
pub open spec fn tcp_from(m: Seq<u8>, sport: u16) -> bool {
    &&& m.len() >= 35
    &&& m[13] == 0x08u8 && m[14] == 0x00u8
    &&& (m[15] >> 4u8) == 4u8
    &&& (m[15] & 0x0fu8) >= 5u8
    &&& (m[21] & 0x3fu8) == 0u8 && m[22] == 0u8
    &&& m[24] == 6u8
    &&& 15 + (m[15] & 0x0fu8) as int * 4 + 20 <= m.len()
    &&& sport as int == m[15 + (m[15] & 0x0fu8) as int * 4] as int * 256 + m[16 + (m[15] & 0x0fu8) as int * 4] as int
}

/// The frame in message `m` is ARP.
pub open spec fn is_arp(m: Seq<u8>) -> bool {
    m.len() >= 15 && m[13] == 0x08u8 && m[14] == 0x06u8
}

/// What `netd` `link` may put on the wire: what `parse_netd` accepts (our
/// MAC, and our address or our ARP), and then only ARP or an unfragmented
/// TCP segment from a port held by a process this `netd` serves.
pub open spec fn netd_may_send<T>(m: Seq<u8>, our_ip: [u8; 4], our_mac: [u8; 6], ports: PortTable,
    netds: NetdMap<T>, link: int) -> bool {
    &&& crate::netd_msg::egress_ok(m, our_ip, our_mac)
    &&& (is_arp(m) || exists|sport: u16, o: u8| #![trigger ports.held(sport, o), netds.serves(link, o)]
        tcp_from(m, sport) && ports.held(sport, o) && netds.serves(link, o))
}

/// What a frame from `netd` is, before anyone looks at the port table:
/// refused, ARP (always allowed), or TCP from a source port (allowed if the
/// port's holder is served by this `netd`). The part of `netd_egress` that
/// needs no shared state, for a core that checks the rest against a copy
/// of the port table it reads with no lock (`guest/netstack.rs`).
pub enum Egress {
    Refuse,
    Arp,
    Tcp(u16),
}

pub fn netd_frame_kind(m: &[u8], our_ip: [u8; 4], our_mac: [u8; 6]) -> (r: Egress)
    ensures
        r is Arp ==> crate::netd_msg::egress_ok(m@, our_ip, our_mac) && is_arp(m@),
        r matches Egress::Tcp(sport) ==> crate::netd_msg::egress_ok(m@, our_ip, our_mac) && tcp_from(m@, sport),
{
    match parse_netd(m, our_ip, our_mac) {
        NetdMsg::Frame => {},
        _ => return Egress::Refuse,
    }
    if m[13] == 0x08 && m[14] == 0x06 {
        return Egress::Arp;
    }
    if m.len() < 35 || !(m[13] == 0x08 && m[14] == 0x00) || (m[15] >> 4u8) != 4 || (m[15] & 0x0f) < 5
        || (m[21] & 0x3f) != 0 || m[22] != 0 || m[24] != 6 {
        return Egress::Refuse;
    }
    let off: usize = 15 + (m[15] & 0x0f) as usize * 4;
    if off + 20 > m.len() {
        return Egress::Refuse;
    }
    let sport: u16 = (m[off] as u16) * 256 + m[off + 1] as u16;
    assert(tcp_from(m@, sport));
    Egress::Tcp(sport)
}

/// The frame in message `m` (bytes `m[1..]`, an IPv4 TCP segment as
/// `tcp_from` says) is for `ip`:`dport`.
pub open spec fn tcp_to(m: Seq<u8>, ip: [u8; 4], dport: u16) -> bool {
    &&& m.len() >= 35
    &&& 15 + (m[15] & 0x0fu8) as int * 4 + 20 <= m.len()
    &&& crate::netd_msg::ip_at(m, 31, ip)
    &&& dport as int == m[17 + (m[15] & 0x0fu8) as int * 4] as int * 256 + m[18 + (m[15] & 0x0fu8) as int * 4] as int
}

/// The segment opens a connection: SYN without ACK.
pub open spec fn opens(m: Seq<u8>) -> bool {
    (m[28 + (m[15] & 0x0fu8) as int * 4] & 0x12u8) == 0x02u8
}

/// What a frame from an app that runs its own TCP (`tcp=own`) is: refused,
/// our own ARP, or an IPv4 TCP segment from `sport` to `dst`:`dport` that
/// opens a connection or not. The glue allows a segment only from a port
/// the app holds, and one that opens a connection only to a destination its
/// `out=` list names (`policy::dest_allowed`): an app cannot reach a host
/// the operator did not let it connect to.
pub enum AppEgress {
    Refuse,
    Arp,
    Tcp { sport: u16, dst: [u8; 4], dport: u16, opens: bool },
}

pub fn app_frame_kind(m: &[u8], our_ip: [u8; 4], our_mac: [u8; 6]) -> (r: AppEgress)
    ensures
        r is Arp ==> crate::netd_msg::egress_ok(m@, our_ip, our_mac) && is_arp(m@),
        r matches AppEgress::Tcp { sport, dst, dport, opens: o } ==> crate::netd_msg::egress_ok(m@, our_ip, our_mac)
            && tcp_from(m@, sport) && tcp_to(m@, dst, dport) && o == opens(m@),
{
    match netd_frame_kind(m, our_ip, our_mac) {
        Egress::Refuse => AppEgress::Refuse,
        Egress::Arp => AppEgress::Arp,
        Egress::Tcp(sport) => {
            let ihl: usize = (m[15] & 0x0f) as usize * 4;
            let off: usize = 15 + ihl;
            let dst = [m[31], m[32], m[33], m[34]];
            let dport: u16 = (m[off + 2] as u16) * 256 + m[off + 3] as u16;
            let o = (m[off + 13] & 0x12) == 0x02;
            AppEgress::Tcp { sport, dst, dport, opens: o }
        },
    }
}

/// Decide whether `netd` `link`'s frame (message `m`) may go on the wire.
pub fn netd_egress<T>(m: &[u8], our_ip: [u8; 4], our_mac: [u8; 6], ports: &PortTable, netds: &NetdMap<T>,
    link: usize) -> (r: bool)
    requires
        ports.wf(),
        netds.wf(),
    ensures
        r ==> netd_may_send(m@, our_ip, our_mac, *ports, *netds, link as int),
{
    // The frame's kind is decided once, by `netd_frame_kind` (also used with
    // no lock, against copies of the tables); then the port's holder.
    match netd_frame_kind(m, our_ip, our_mac) {
        Egress::Refuse => false,
        Egress::Arp => true,
        Egress::Tcp(sport) => match ports.owner_of(sport) {
            Some(o) => {
                let ok = netds.does_serve(link, o);
                ok
            },
            None => false,
        },
    }
}

} // verus!
