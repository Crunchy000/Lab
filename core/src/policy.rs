//! Verified resource policy of the container layer: the arithmetic and
//! bookkeeping behind every cap and every ownership rule that the unverified
//! socket, file and process code consults.
//!
//! Proven here (the callers in `guest/` must route every change through
//! these, which the tests and planted bugs check):
//!
//! * `Budget`: a usage counter that can never go above its cap, whatever
//!   sizes are asked for (no overflow), and gives back exactly what was taken.
//!   Used for the overlay's bytes and entries, per-process fds and streams
//!   and the machine's sockets.
//! * `PortTable`: one owner per TCP port, machine-wide; a port outside a
//!   process's allow-list is never granted; a process can release only
//!   its own ports; `release_owner` leaves the dead process holding nothing
//!   and leaves every other process's ports untouched (restart).
//! * `fd_index`: a file descriptor number from the app, whatever it is,
//!   either names a slot inside the table or is refused.
//! * `normalize`: the path the filesystem sees is absolute, has no `.` or
//!   `..` component and no empty one, so it cannot name anything outside
//!   the one root every process is given.

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

// ------------------------------------------------------------- budgets --

pub struct Budget {
    pub cap: u64,
    pub used: u64,
}

impl Budget {
    pub open spec fn ok(self) -> bool {
        self.used <= self.cap
    }

    pub fn new(cap: u64) -> (b: Budget)
        ensures
            b.ok(),
            b.cap == cap,
            b.used == 0,
    {
        Budget { cap, used: 0 }
    }

    /// Reserve `n`. Succeeds exactly when it fits; on failure nothing changes.
    /// Total: it checks its own preconditions, so unverified callers cannot misuse it.
    pub fn take(&mut self, n: u64) -> (r: bool)
        ensures
            final(self).cap == old(self).cap,
            old(self).ok() ==> final(self).ok(),
            old(self).ok() ==> r == (old(self).used + n <= old(self).cap),
            r ==> final(self).used == old(self).used + n,
            !r ==> final(self).used == old(self).used,
            r ==> final(self).ok(),
    {
        if self.used <= self.cap && n <= self.cap - self.used {
            self.used = self.used + n;
            true
        } else {
            false
        }
    }

    /// Give back `n` that was taken (never more than is in use).
    pub fn give(&mut self, n: u64)
        ensures
            final(self).cap == old(self).cap,
            old(self).ok() ==> final(self).ok(),
            n <= old(self).used ==> final(self).used == old(self).used - n,
            n > old(self).used ==> final(self).used == 0,
    {
        self.used = if n <= self.used { self.used - n } else { 0 };
    }

    /// Change a reservation of `old_n` into one of `new_n` (a file growing or
    /// shrinking). Never leaves the budget above its cap.
    pub fn resize(&mut self, old_n: u64, new_n: u64) -> (r: bool)
        ensures
            final(self).cap == old(self).cap,
            old(self).ok() ==> final(self).ok(),
            (old(self).ok() && old_n <= old(self).used) ==> r == (old(self).used - old_n + new_n
                <= old(self).cap),
            r ==> final(self).used == old(self).used - old_n + new_n,
            r ==> final(self).ok(),
            !r ==> final(self).used == old(self).used,
    {
        if old_n <= self.used {
            let rest = self.used - old_n;
            if rest <= self.cap && new_n <= self.cap - rest {
                self.used = rest + new_n;
                return true;
            }
        }
        false
    }
}

// ------------------------------------------------------- fd numbers --

/// The app passes any i64 as a descriptor. It names a slot only if it is in range.
pub fn fd_index(fd: i64, len: usize) -> (r: Option<usize>)
    ensures
        match r {
            Some(i) => i < len && i as int == fd as int && fd >= 0,
            None => fd < 0 || fd >= len as int,
        },
{
    if fd >= 0 && (fd as u64) < len as u64 {
        Some(fd as usize)
    } else {
        None
    }
}

/// The lowest free slot, if any (descriptors are handed out lowest first, as POSIX says).
pub fn first_free(used: &[bool]) -> (r: Option<usize>)
    ensures
        match r {
            Some(i) => i < used.len() && !used[i as int] && forall|j: int| 0 <= j < i ==> used[j],
            None => forall|j: int| 0 <= j < used.len() ==> used[j],
        },
{
    let mut i: usize = 0;
    while i < used.len()
        invariant
            i <= used.len(),
            forall|j: int| 0 <= j < i ==> used[j],
        decreases used.len() - i,
    {
        if !used[i] {
            return Some(i);
        }
        i += 1;
    }
    None
}

// ---------------------------------------------------------------- ports --

pub const MAX_PORTS: usize = 160;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Claim {
    pub port: u16,
    pub owner: u8,
}

/// A fixed table of `MAX_PORTS` slots; a slot is empty or one process's claim.
pub struct PortTable {
    pub e: Vec<Option<Claim>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Grant {
    Granted,
    InUse,
    NotAllowed,
    Full,
}

fn contains(list: &[u16], port: u16) -> (b: bool)
    ensures
        b == exists|k: int| 0 <= k < list@.len() && list@[k] == port,
{
    let mut k: usize = 0;
    while k < list.len()
        invariant
            k <= list@.len(),
            forall|m: int| 0 <= m < k ==> list@[m] != port,
        decreases list.len() - k,
    {
        if list[k] == port {
            return true;
        }
        k += 1;
    }
    false
}

/// The first port of the ephemeral range (RFC 6335): local ports of
/// outgoing connections.
pub const EPHEMERAL: u16 = 49152;

/// A destination of an outgoing connection, as one number: address, port.
pub open spec fn dest(ip: u32, port: u16) -> int {
    ip as u64 * 65536 + port as u64
}

/// May a process whose outgoing allow-list is `allowed` connect to `ip`:`port`?
pub fn dest_allowed(allowed: &[u64], ip: u32, port: u16) -> (b: bool)
    ensures
        b == exists|k: int| 0 <= k < allowed@.len() && allowed@[k] as int == dest(ip, port),
{
    let want = ip as u64 * 65536 + port as u64;
    let mut k: usize = 0;
    while k < allowed.len()
        invariant
            k <= allowed@.len(),
            want as int == dest(ip, port),
            forall|m: int| 0 <= m < k ==> allowed@[m] != want,
        decreases allowed.len() - k,
    {
        if allowed[k] == want {
            return true;
        }
        k += 1;
    }
    false
}

/// The address of an `out=` entry `subnet:PORT`: any other address on
/// the node's own subnet, at that port (the db task's batches to the node
/// that holds a shard, whose address only its lease says: `SQLSHARD.md`).
/// No connection goes to address 0 itself.
pub const SUBNET: u32 = 0;

/// `ip` is another address on the subnet `own`/`prefix`, a subnet of 8 to
/// 30 bits (so never the whole Internet, nor a link of two).
pub open spec fn on_subnet(ip: u32, own: u32, prefix: u8) -> bool {
    &&& 8 <= prefix <= 30
    &&& ip != own
    &&& ip >> ((32 - prefix) as u32) == own >> ((32 - prefix) as u32)
}

/// What an `out=` list allows: a listed address and port, or another
/// address on the node's subnet at a port listed as `subnet:PORT`.
pub open spec fn out_ok(allowed: Seq<u64>, ip: u32, port: u16, own: u32, prefix: u8) -> bool {
    (exists|k: int| 0 <= k < allowed.len() && allowed[k] as int == dest(ip, port))
        || (on_subnet(ip, own, prefix) && exists|k: int| 0 <= k < allowed.len() && allowed[k] as int == dest(SUBNET, port))
}

/// May a process whose `out=` list is `allowed`, on a node at `own`/`prefix`,
/// open a connection to `ip`:`port`?
pub fn out_allowed(allowed: &[u64], ip: u32, port: u16, own: u32, prefix: u8) -> (b: bool)
    ensures
        b == out_ok(allowed@, ip, port, own, prefix),
{
    if dest_allowed(allowed, ip, port) {
        return true;
    }
    if prefix < 8 || prefix > 30 || ip == own {
        return false;
    }
    let s: u32 = (32 - prefix) as u32;
    if ip >> s != own >> s {
        return false;
    }
    dest_allowed(allowed, SUBNET, port)
}

pub open spec fn held_in(e: Seq<Option<Claim>>, port: u16, owner: u8) -> bool {
    exists|i: int| 0 <= i < e.len() && e[i] == Some(Claim { port, owner })
}

pub open spec fn taken_in(e: Seq<Option<Claim>>, port: u16) -> bool {
    exists|i: int| 0 <= i < e.len() && e[i] is Some && e[i]->Some_0.port == port
}

impl PortTable {
    /// Well formed: the size is fixed, and no port appears in two slots (one
    /// owner per port).
    pub open spec fn wf(self) -> bool {
        &&& self.e@.len() == MAX_PORTS
        &&& forall|i: int, j: int|
            0 <= i < MAX_PORTS && 0 <= j < MAX_PORTS && i != j && self.e@[i] is Some && self.e@[j] is Some
                ==> self.e@[i]->Some_0.port != self.e@[j]->Some_0.port
    }

    pub open spec fn held(self, port: u16, owner: u8) -> bool {
        held_in(self.e@, port, owner)
    }

    pub open spec fn taken(self, port: u16) -> bool {
        taken_in(self.e@, port)
    }

    pub fn new() -> (t: PortTable)
        ensures
            t.wf(),
            forall|p: u16| !t.taken(p),
    {
        let mut e: Vec<Option<Claim>> = Vec::new();
        let mut i = 0;
        while i < MAX_PORTS
            invariant
                i <= MAX_PORTS,
                e@.len() == i,
                forall|j: int| 0 <= j < i ==> e@[j] is None,
            decreases MAX_PORTS - i,
        {
            e.push(None);
            i += 1;
        }
        PortTable { e }
    }

    /// Who holds `port`, if anyone.
    pub fn owner_of(&self, port: u16) -> (r: Option<u8>)
        requires
            self.wf(),
        ensures
            match r {
                Some(o) => self.held(port, o),
                None => !self.taken(port),
            },
    {
        let mut i: usize = 0;
        while i < self.e.len()
            invariant
                i <= self.e@.len(),
                forall|j: int|
                    0 <= j < i ==> !(self.e@[j] is Some && self.e@[j]->Some_0.port == port),
            decreases self.e.len() - i,
        {
            if let Some(c) = self.e[i] {
                if c.port == port {
                    return Some(c.owner);
                }
            }
            i += 1;
        }
        None
    }

    /// `owner` asks for `port`. `restricted` says the owner has an allow-list
    /// and `allowed` is that list. Granted only if the port is free, allowed
    /// and there is room; no one else's claim is touched.
    pub fn claim(&mut self, port: u16, owner: u8, restricted: bool, allowed: &[u16]) -> (r: Grant)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r == Grant::Granted ==> final(self).held(port, owner),
            r == Grant::Granted ==> (!restricted || exists|k: int|
                0 <= k < allowed@.len() && allowed@[k] == port),
            r == Grant::Granted ==> !old(self).taken(port),
            r == Grant::InUse ==> old(self).taken(port),
            forall|p: u16, o: u8|
                (p != port || r != Grant::Granted) ==> (final(self).held(p, o) == old(self).held(p, o)),
    {
        if restricted && !contains(allowed, port) {
            return Grant::NotAllowed;
        }
        if self.owner_of(port).is_some() {
            return Grant::InUse;
        }
        let ghost before = self.e@;
        assert(before == old(self).e@);
        let mut i: usize = 0;
        while i < self.e.len()
            invariant
                i <= self.e@.len(),
                self.wf(),
                self.e@ == before,
                old(self).e@ == before,
                !self.taken(port),
                !restricted || exists|k: int| 0 <= k < allowed@.len() && allowed@[k] == port,
                forall|j: int| 0 <= j < i ==> self.e@[j] is Some,
            decreases self.e.len() - i,
        {
            if self.e[i].is_none() {
                proof {
                    assert(forall|k: int|
                        0 <= k < before.len() ==> !(before[k] is Some && before[k]->Some_0.port == port));
                }
                self.e.set(i, Some(Claim { port, owner }));
                proof {
                    let after = before.update(i as int, Some(Claim { port, owner }));
                    assert(self.e@ == after);
                    assert(!taken_in(before, port));
                    assert(after[i as int] == Some(Claim { port, owner }));
                    assert(held_in(after, port, owner));
                    assert(old(self).e@ == before);
                    assert forall|p: u16, o: u8| p != port implies (held_in(after, p, o) == held_in(before, p, o)) by {
                        if held_in(after, p, o) {
                            let k = choose|k: int| 0 <= k < after.len() && after[k] == Some(Claim { port: p, owner: o });
                            assert(k != i as int);
                            assert(before[k] == Some(Claim { port: p, owner: o }));
                        }
                        if held_in(before, p, o) {
                            let k = choose|k: int| 0 <= k < before.len() && before[k] == Some(Claim { port: p, owner: o });
                            assert(after[k] == Some(Claim { port: p, owner: o }));
                        }
                    }
                }
                return Grant::Granted;
            }
            i += 1;
        }
        Grant::Full
    }

    /// An outgoing connection of `owner` needs a local port: the first free
    /// one from `start` on in the ephemeral range (49152 and up, wrapping).
    /// Ephemeral ports are outside any `net=` allow-list, which names the
    /// ports a process may *listen* on. No one else's claim is touched.
    pub fn claim_ephemeral(&mut self, owner: u8, start: u16) -> (r: Option<u16>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            r matches Some(p) ==> p >= EPHEMERAL && final(self).held(p, owner) && !old(self).taken(p),
            forall|p: u16, o: u8|
                (r is None || p != r->Some_0) ==> (final(self).held(p, o) == old(self).held(p, o)),
    {
        let mut port: u16 = if start >= EPHEMERAL { start } else { EPHEMERAL };
        let mut tries: u32 = 0;
        let empty: [u16; 0] = [];
        while tries < 16384
            invariant
                self.wf(),
                port >= EPHEMERAL,
                forall|p: u16, o: u8| self.held(p, o) == old(self).held(p, o),
            decreases 16384 - tries,
        {
            let ghost before = *self;
            match self.claim(port, owner, false, empty.as_slice()) {
                Grant::Granted => {
                    proof {
                        if old(self).taken(port) {
                            let i = choose|i: int| 0 <= i < old(self).e@.len() && old(self).e@[i] is Some
                                && old(self).e@[i]->Some_0.port == port;
                            let o = old(self).e@[i]->Some_0.owner;
                            assert(old(self).held(port, o));
                            assert(before.held(port, o));
                            assert(before.taken(port));
                        }
                    }
                    return Some(port);
                },
                Grant::Full => return None,
                _ => {},
            }
            port = if port == 65535 { EPHEMERAL } else { port + 1 };
            tries += 1;
        }
        None
    }

    /// Does anyone hold a port in `[lo, lo + n)`?
    pub fn any_in(&self, lo: u16, n: u16) -> (r: bool)
        requires
            self.wf(),
        ensures
            !r ==> forall|p: u16| lo as int <= p as int && (p as int) < lo as int + n as int ==> !self.taken(p),
    {
        let mut i: usize = 0;
        while i < self.e.len()
            invariant
                i <= self.e@.len(),
                self.wf(),
                forall|j: int| 0 <= j < i ==> !(self.e@[j] is Some && lo as int <= self.e@[j]->Some_0.port as int
                    && (self.e@[j]->Some_0.port as int) < lo as int + n as int),
            decreases self.e.len() - i,
        {
            if let Some(c) = self.e[i] {
                if c.port >= lo && (c.port as u32) < lo as u32 + n as u32 {
                    return true;
                }
            }
            i += 1;
        }
        false
    }

    /// `owner` gives `port` back. Only a claim by that owner is removed.
    pub fn release(&mut self, port: u16, owner: u8)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            forall|p: u16, o: u8| final(self).held(p, o) ==> old(self).held(p, o),
            forall|p: u16, o: u8|
                old(self).held(p, o) && !(p == port && o == owner) ==> final(self).held(p, o),
            !final(self).held(port, owner),
    {
        let mut i: usize = 0;
        while i < self.e.len()
            invariant
                i <= self.e@.len(),
                self.e@.len() == MAX_PORTS,
                forall|j: int|
                    0 <= j < i ==> (self.e@[j] == old(self).e@[j] && self.e@[j] != Some(
                        Claim { port, owner },
                    )) || (self.e@[j] is None && old(self).e@[j] == Some(Claim { port, owner })),
                forall|j: int| i <= j < MAX_PORTS ==> self.e@[j] == old(self).e@[j],
                old(self).wf(),
            decreases self.e.len() - i,
        {
            if let Some(c) = self.e[i] {
                if c.port == port && c.owner == owner {
                    self.e.set(i, None);
                }
            }
            i += 1;
        }
    }

    /// A process ended: every claim it held goes, every other claim stays.
    pub fn release_owner(&mut self, owner: u8)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            forall|p: u16| !final(self).held(p, owner),
            forall|p: u16, o: u8| final(self).held(p, o) ==> old(self).held(p, o),
            forall|p: u16, o: u8| old(self).held(p, o) && o != owner ==> final(self).held(p, o),
    {
        let mut i: usize = 0;
        while i < self.e.len()
            invariant
                i <= self.e@.len(),
                self.e@.len() == MAX_PORTS,
                forall|j: int|
                    0 <= j < i ==> (self.e@[j] == old(self).e@[j] && !(self.e@[j] is Some
                        && self.e@[j]->Some_0.owner == owner)) || (self.e@[j] is None
                        && old(self).e@[j] is Some && old(self).e@[j]->Some_0.owner == owner),
                forall|j: int| i <= j < MAX_PORTS ==> self.e@[j] == old(self).e@[j],
                old(self).wf(),
            decreases self.e.len() - i,
        {
            if let Some(c) = self.e[i] {
                if c.owner == owner {
                    self.e.set(i, None);
                }
            }
            i += 1;
        }
    }
}

// ------------------------------------------------------ port blocks --

/// Local ports of the outgoing connections of apps that run their own TCP
/// (`tcp=own`): handed out a block at a time, so an app picks each
/// connection's port itself with no call to the core. The blocks lie below
/// the ephemeral range `PortTable::claim_ephemeral` uses (49152 and up).
pub const BLOCK_BASE: u16 = 32768;
pub const BLOCK_PORTS: u16 = 1024;
pub const BLOCKS: usize = 16;

/// Which process holds each block (`None`: free).
pub struct PortBlocks {
    pub b: Vec<Option<u8>>,
}

/// Port `port` lies in block `i`.
pub open spec fn in_block(port: u16, i: int) -> bool {
    &&& 0 <= i < BLOCKS
    &&& BLOCK_BASE as int + i * BLOCK_PORTS as int <= port as int
    &&& (port as int) < BLOCK_BASE as int + (i + 1) * BLOCK_PORTS as int
}

impl PortBlocks {
    pub open spec fn wf(self) -> bool {
        self.b@.len() == BLOCKS
    }

    /// `owner` holds `port` through a block.
    pub open spec fn holds(self, port: u16, owner: u8) -> bool {
        exists|i: int| in_block(port, i) && self.b@[i] == Some(owner)
    }

    pub fn new() -> (t: PortBlocks)
        ensures
            t.wf(),
            forall|p: u16, o: u8| !t.holds(p, o),
    {
        let mut b: Vec<Option<u8>> = Vec::new();
        let mut i = 0;
        while i < BLOCKS
            invariant
                i <= BLOCKS,
                b@.len() == i,
                forall|j: int| 0 <= j < i ==> b@[j] is None,
            decreases BLOCKS - i,
        {
            b.push(None);
            i += 1;
        }
        PortBlocks { b }
    }

    /// Who holds `port` through a block, if anyone.
    pub fn owner_of(&self, port: u16) -> (r: Option<u8>)
        requires
            self.wf(),
        ensures
            match r {
                Some(o) => self.holds(port, o),
                None => forall|o: u8| !self.holds(port, o),
            },
    {
        if port < BLOCK_BASE {
            return None;
        }
        let i = ((port - BLOCK_BASE) / BLOCK_PORTS) as usize;
        if i >= BLOCKS {
            proof {
                assert forall|o: u8| !self.holds(port, o) by {
                    assert forall|j: int| !(in_block(port, j) && self.b@[j] == Some(o)) by {}
                }
            }
            return None;
        }
        proof {
            assert(in_block(port, i as int));
            assert forall|j: int| in_block(port, j) implies j == i as int by {}
        }
        self.b[i]
    }

    /// `owner` asks for a block. Granted (its first port) only for a block
    /// nobody holds and no port of which anyone holds in `ports`; no one
    /// else's block is touched.
    pub fn claim(&mut self, owner: u8, ports: &PortTable) -> (r: Option<u16>)
        requires
            old(self).wf(),
            ports.wf(),
        ensures
            final(self).wf(),
            r matches Some(start) ==> exists|i: int| 0 <= i < BLOCKS && start as int == BLOCK_BASE as int + i
                * BLOCK_PORTS as int && old(self).b@[i] is None && final(self).b@[i] == Some(owner)
                && forall|p: u16| in_block(p, i) ==> !ports.taken(p),
            forall|p: u16, o: u8| old(self).holds(p, o) ==> final(self).holds(p, o),
            forall|p: u16, o: u8| final(self).holds(p, o) && o != owner ==> old(self).holds(p, o),
            r is None ==> final(self).b@ == old(self).b@,
    {
        let mut i: usize = 0;
        while i < BLOCKS
            invariant
                self.wf(),
                self.b@ == old(self).b@,
                ports.wf(),
                i <= BLOCKS,
            decreases BLOCKS - i,
        {
            assert((i as int) * (BLOCK_PORTS as int) <= 15 * 1024) by (nonlinear_arith)
                requires i < BLOCKS;
            let start: u16 = BLOCK_BASE + (i as u16) * BLOCK_PORTS;
            if self.b[i].is_none() && !ports.any_in(start, BLOCK_PORTS) {
                let ghost before = self.b@;
                self.b.set(i, Some(owner));
                proof {
                    assert(start as int == BLOCK_BASE as int + (i as int) * BLOCK_PORTS as int);
                    assert(old(self).b@[i as int] is None && self.b@[i as int] == Some(owner));
                    assert forall|p: u16| in_block(p, i as int) implies !ports.taken(p) by {
                        assert(start as int <= p as int && (p as int) < start as int + BLOCK_PORTS as int);
                    }
                    assert forall|p: u16, o: u8| old(self).holds(p, o) implies self.holds(p, o) by {
                        let j = choose|j: int| in_block(p, j) && before[j] == Some(o);
                        assert(j != i as int);
                        assert(self.b@[j] == Some(o));
                    }
                    assert forall|p: u16, o: u8| self.holds(p, o) && o != owner implies old(self).holds(p, o) by {
                        let j = choose|j: int| in_block(p, j) && self.b@[j] == Some(o);
                        assert(j != i as int);
                        assert(before[j] == Some(o));
                    }
                }
                return Some(start);
            }
            i += 1;
        }
        None
    }

    /// A process ended: every block it held goes, every other block stays.
    pub fn release_owner(&mut self, owner: u8)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            forall|p: u16| !final(self).holds(p, owner),
            forall|p: u16, o: u8| final(self).holds(p, o) ==> old(self).holds(p, o),
            forall|p: u16, o: u8| old(self).holds(p, o) && o != owner ==> final(self).holds(p, o),
    {
        let mut i: usize = 0;
        while i < BLOCKS
            invariant
                i <= BLOCKS,
                self.b@.len() == BLOCKS,
                forall|j: int| 0 <= j < i ==> (self.b@[j] == old(self).b@[j] && self.b@[j] != Some(owner))
                    || (self.b@[j] is None && old(self).b@[j] == Some(owner)),
                forall|j: int| i <= j < BLOCKS ==> self.b@[j] == old(self).b@[j],
                old(self).wf(),
            decreases BLOCKS - i,
        {
            if self.b[i] == Some(owner) {
                self.b.set(i, None);
            }
            i += 1;
        }
        proof {
            assert forall|p: u16| !self.holds(p, owner) by {
                assert forall|j: int| !(in_block(p, j) && self.b@[j] == Some(owner)) by {}
            }
            assert forall|p: u16, o: u8| self.holds(p, o) implies old(self).holds(p, o) by {
                let j = choose|j: int| in_block(p, j) && self.b@[j] == Some(o);
                assert(old(self).b@[j] == Some(o));
            }
            assert forall|p: u16, o: u8| old(self).holds(p, o) && o != owner implies self.holds(p, o) by {
                let j = choose|j: int| in_block(p, j) && old(self).b@[j] == Some(o);
                assert(self.b@[j] == Some(o));
            }
        }
    }
}

/// `owner` asks for `port` to listen on (a `PortTable` claim), but not a
/// port in a block someone else holds: so no port has two holders across
/// the two tables.
pub fn claim_listen(ports: &mut PortTable, blocks: &PortBlocks, port: u16, owner: u8, restricted: bool,
    allowed: &[u16]) -> (r: Grant)
    requires
        old(ports).wf(),
        blocks.wf(),
    ensures
        final(ports).wf(),
        r == Grant::Granted ==> final(ports).held(port, owner) && !old(ports).taken(port)
            && forall|o: u8| o != owner ==> !blocks.holds(port, o),
        r == Grant::Granted ==> (!restricted || exists|k: int| 0 <= k < allowed@.len() && allowed@[k] == port),
        forall|p: u16, o: u8| (p != port || r != Grant::Granted) ==> (final(ports).held(p, o) == old(ports).held(p, o)),
{
    match blocks.owner_of(port) {
        Some(o) if o != owner => Grant::InUse,
        _ => ports.claim(port, owner, restricted, allowed),
    }
}

// ----------------------------------------------------------------- paths --

/// `s[k..]` starts a component that is exactly `.`
pub open spec fn is_dot(s: Seq<u8>, k: int) -> bool {
    &&& s[k] == 46
    &&& (k + 1 == s.len() || s[k + 1] == 47)
}

/// `s[k..]` starts a component that is exactly `..`
pub open spec fn is_dotdot(s: Seq<u8>, k: int) -> bool {
    &&& s[k] == 46
    &&& k + 1 < s.len()
    &&& s[k + 1] == 46
    &&& (k + 2 == s.len() || s[k + 2] == 47)
}

/// A canonical path below the root: empty (the root itself), or `/a/b/c` where
/// every component is non-empty and neither `.` nor `..`.
pub open spec fn canon(s: Seq<u8>) -> bool {
    s.len() == 0 || (s[0] == 47 && forall|i: int|
        #![trigger s[i]]
        0 <= i < s.len() && s[i] == 47 ==> {
            &&& i + 1 < s.len()
            &&& s[i + 1] != 47
            &&& !is_dot(s, i + 1)
            &&& !is_dotdot(s, i + 1)
        })
}

proof fn lemma_canon_prefix(s: Seq<u8>, idx: int)
    requires
        canon(s),
        0 <= idx < s.len(),
        s[idx] == 47,
    ensures
        canon(s.take(idx)),
{
    let t = s.take(idx);
    if idx > 0 {
        assert(s[0] == 47);
        assert(t[0] == 47);
        assert forall|i: int| #![trigger t[i]] 0 <= i < t.len() && t[i] == 47 implies {
            &&& i + 1 < t.len()
            &&& t[i + 1] != 47
            &&& !is_dot(t, i + 1)
            &&& !is_dotdot(t, i + 1)
        } by {
            assert(s[i] == 47);
            assert(i + 1 < s.len() && s[i + 1] != 47);
            assert(i + 1 != idx);
            assert(t[i + 1] == s[i + 1]);
            if i + 2 < t.len() {
                assert(t[i + 2] == s[i + 2]);
            }
            if i + 3 < t.len() {
                assert(t[i + 3] == s[i + 3]);
            }
        }
    }
}

proof fn lemma_canon_push(base: Seq<u8>, comp: Seq<u8>)
    requires
        canon(base),
        comp.len() > 0,
        forall|k: int| 0 <= k < comp.len() ==> comp[k] != 47,
        !(comp.len() == 1 && comp[0] == 46),
        !(comp.len() == 2 && comp[0] == 46 && comp[1] == 46),
    ensures
        canon(base.push(47).add(comp)),
{
    let t = base.push(47).add(comp);
    let n = base.len() as int;
    assert(t[0] == 47) by {
        if n > 0 {
            assert(t[0] == base[0]);
        } else {
            assert(t[0] == 47);
        }
    }
    assert forall|i: int| #![trigger t[i]] 0 <= i < t.len() && t[i] == 47 implies {
        &&& i + 1 < t.len()
        &&& t[i + 1] != 47
        &&& !is_dot(t, i + 1)
        &&& !is_dotdot(t, i + 1)
    } by {
        if i < n {
            assert(base[i] == 47);
            assert(i + 1 < n && base[i + 1] != 47);
            assert(t[i + 1] == base[i + 1]);
            if i + 2 < n {
                assert(t[i + 2] == base[i + 2]);
            } else if i + 2 == n {
                assert(t[i + 2] == 47);
            }
            if i + 3 < n {
                assert(t[i + 3] == base[i + 3]);
            } else if i + 3 == n {
                assert(t[i + 3] == 47);
            }
        } else if i == n {
            assert(t[i + 1] == comp[0]);
            if comp.len() >= 2 {
                assert(t[i + 2] == comp[1]);
            }
            if comp.len() >= 3 {
                assert(t[i + 3] == comp[2]);
            }
        } else {
            assert(t[i] == comp[i - n - 1]);
            assert(false);
        }
    }
}

/// The path the filesystem sees: absolute, `.` and `..` resolved lexically
/// (`..` at the root stays at the root), no empty or trailing component.
pub fn normalize(p: &[u8]) -> (r: Vec<u8>)
    ensures
        r@.len() > 0,
        r@.len() == 1 ==> r@[0] == 47,
        r@.len() > 1 ==> canon(r@),
{
    let n = p.len();
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < n
        invariant
            n == p@.len(),
            i <= n,
            canon(out@),
        decreases n - i,
    {
        if p[i] == 47 {
            i += 1;
            continue;
        }
        let mut j: usize = i;
        while j < n && p[j] != 47
            invariant
                i <= j <= n,
                n == p@.len(),
                forall|k: int| i <= k < j ==> p@[k] != 47,
            decreases n - j,
        {
            j += 1;
        }
        let len = j - i;
        if len == 1 && p[i] == 46 {
            // `.`: nothing
        } else if len == 2 && p[i] == 46 && p[i + 1] == 46 {
            // `..`: drop the last component, if any
            let mut k: usize = out.len();
            while k > 0 && out[k - 1] != 47
                invariant
                    k <= out@.len(),
                    forall|m: int| k <= m < out@.len() ==> out@[m] != 47,
                decreases k,
            {
                k -= 1;
            }
            if k > 0 {
                proof {
                    lemma_canon_prefix(out@, (k - 1) as int);
                }
                out.truncate(k - 1);
            }
        } else {
            let ghost base = out@;
            proof {
                let comp = p@.subrange(i as int, j as int);
                assert(comp.len() > 0);
                assert forall|m: int| 0 <= m < comp.len() implies comp[m] != 47 by {
                    assert(comp[m] == p@[i as int + m]);
                }
                if comp.len() == 1 {
                    assert(comp[0] == p@[i as int]);
                }
                if comp.len() == 2 {
                    assert(comp[0] == p@[i as int]);
                    assert(comp[1] == p@[i as int + 1]);
                }
                lemma_canon_push(base, comp);
            }
            out.push(47);
            let mut m: usize = i;
            while m < j
                invariant
                    i <= m <= j,
                    j <= n,
                    n == p@.len(),
                    out@ == base.push(47).add(p@.subrange(i as int, m as int)),
                decreases j - m,
            {
                out.push(p[m]);
                m += 1;
                proof {
                    assert(p@.subrange(i as int, m as int) =~= p@.subrange(i as int, m as int - 1).push(p@[m as int - 1]));
                }
            }
            proof {
                assert(p@.subrange(i as int, j as int) == p@.subrange(i as int, m as int));
            }
        }
        i = j;
    }
    if out.len() == 0 {
        out.push(47);
    }
    out
}

// ------------------------------------------------------- tenant secrets --

/// `/secrets/`: the base image's directory of per-tenant secrets.
pub spec const SECRETS_SPEC: Seq<u8> = seq![47u8, 115, 101, 99, 114, 101, 116, 115, 47];
pub const SECRETS_LEN: usize = 9;

/// `s` lies in `p` from index `at` on.
pub open spec fn at(p: Seq<u8>, s: Seq<u8>, at: int) -> bool {
    &&& 0 <= at
    &&& at + s.len() <= p.len()
    &&& forall|i: int| 0 <= i < s.len() ==> p[at + i] == s[i]
}

/// `p` names something under `/secrets/` (a tenant's directory or inside it).
pub open spec fn under_secrets(p: Seq<u8>) -> bool {
    at(p, SECRETS_SPEC, 0)
}

/// A tenant whose name is `own` may see `p`: everything outside `/secrets/`,
/// and under it only its own directory `/secrets/<own>` and what is inside.
pub open spec fn visible_spec(p: Seq<u8>, own: Seq<u8>) -> bool {
    !under_secrets(p) || (
        at(p, own, 9)
        && (p.len() == 9 + own.len() || p[9 + own.len() as int] == 47u8)
    )
}

/// Whether the tenant named `own` (non-empty, no `/`) may see the base
/// image's `p`. Proven exact: true if and only if `visible_spec`. So a
/// tenant never sees another tenant's secrets, whatever the two names are
/// (`lemma_secrets_apart`).
pub fn visible(p: &[u8], own: &[u8]) -> (r: bool)
    requires
        own@.len() > 0,
    ensures
        r == visible_spec(p@, own@),
{
    let pre: [u8; 9] = [47u8, 115, 101, 99, 114, 101, 116, 115, 47];
    proof {
        assert(pre@ =~= SECRETS_SPEC);
    }
    if p.len() < SECRETS_LEN {
        return true;
    }
    let mut i: usize = 0;
    while i < SECRETS_LEN
        invariant
            i <= SECRETS_LEN,
            p@.len() >= 9,
            pre@ == SECRETS_SPEC,
            forall|j: int| 0 <= j < i ==> p@[j] == SECRETS_SPEC[j],
        decreases SECRETS_LEN - i,
    {
        if p[i] != pre[i] {
            assert(p@[i as int] != SECRETS_SPEC[i as int]);
            assert(!under_secrets(p@));
            return true;
        }
        i += 1;
    }
    assert(under_secrets(p@));
    let n = own.len();
    assert(p@.len() < 9 + n ==> !at(p@, own@, 9));
    if p.len() - SECRETS_LEN < n {
        return false;
    }
    let mut j: usize = 0;
    while j < n
        invariant
            j <= n,
            n == own@.len(),
            p@.len() >= 9 + n,
            under_secrets(p@),
            forall|m: int| 0 <= m < j ==> p@[9 + m] == own@[m],
        decreases n - j,
    {
        if p[SECRETS_LEN + j] != own[j] {
            assert(p@[9 + j as int] != own@[j as int]);
            assert(!at(p@, own@, 9));
            return false;
        }
        j += 1;
    }
    assert(at(p@, own@, 9));
    p.len() == SECRETS_LEN + n || p[SECRETS_LEN + n] == 47
}

/// Two tenants with different names never both see one path inside
/// `/secrets/<name>/`: a secret is visible to its own tenant only.
pub proof fn lemma_secrets_apart(p: Seq<u8>, a: Seq<u8>, b: Seq<u8>)
    requires
        a.len() > 0,
        b.len() > 0,
        forall|i: int| 0 <= i < a.len() ==> a[i] != 47u8,
        forall|i: int| 0 <= i < b.len() ==> b[i] != 47u8,
        a != b,
        under_secrets(p),
        visible_spec(p, a),
        visible_spec(p, b),
    ensures
        false,
{
    if a.len() < b.len() {
        // `b` continues where `a` ends, so `p[9 + a.len()]` is both `/` and a byte of `b`.
        assert(p[9 + a.len() as int] == b[a.len() as int]);
    } else if b.len() < a.len() {
        assert(p[9 + b.len() as int] == a[b.len() as int]);
    } else {
        assert(a =~= b) by {
            assert forall|i: int| 0 <= i < a.len() implies a[i] == b[i] by {
                assert(p[9 + i] == a[i]);
                assert(p[9 + i] == b[i]);
            }
        }
    }
}

} // verus!
