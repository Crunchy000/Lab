//! Verified split virtqueue (virtio 1.2 §2.7), driver side.
//!
//! The virtqueue is a pair of lock-free single-producer/single-consumer rings
//! in memory shared with the device, so this is the multicore SPSC ring of
//! `verus-multicore` with the far end played by hardware:
//!
//! ```text
//!   driver ── desc table + avail ring (read-only for the device) ──▶ device
//!   driver ◀── used ring (read-only for the driver) ───────────────── device
//! ```
//!
//! As in the SPSC proof, every slot has exactly one owner at a time and the
//! ownership changes hands at one index store (`avail.idx` / `used.idx`):
//!
//! * Every descriptor is either **free** (on the driver's free stack) or
//!   belongs to exactly **one in-flight request**. The ghost map `own` records
//!   which; the invariant `wf` proves the partition.
//! * A descriptor is **locked** (the device may read it) from the moment its
//!   chain is published until the device reports that chain in the used ring.
//!   `VqMem::write_desc` refuses locked descriptors, so the driver provably
//!   never changes memory the device is reading.
//! * `publish` requires the chain to be complete before `avail.idx` moves, so
//!   the device can never observe a half-built chain.
//! * The used ring is untrusted input. Any `used.idx` and any element are
//!   handled: out-of-range ids, ids that are not in flight, duplicate
//!   completions and `used.idx` jumps are reported as `DeviceBug` and the
//!   driver state stays consistent.
//!
//! Functional spec: `pending()` maps each in-flight head to the caller's token.
//! `submit` adds exactly one entry and `poll` removes exactly the one the
//! device names, returning the token that was submitted with it. So every
//! request completes at most once, with its own buffers.

#![allow(unused_imports)]

use crate::hw::*;
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

broadcast use DmaBuf::axiom_dmabuf;

/// One buffer of a request, as the caller describes it.
#[derive(Clone, Copy)]
pub struct Buf {
    pub addr: u64,
    pub len: u32,
    /// The device writes this buffer (VIRTQ_DESC_F_WRITE).
    pub write: bool,
}

pub open spec fn buf_of(d: Desc) -> Buf {
    Buf { addr: d.addr, len: d.len, write: d.write }
}

pub open spec fn nats(s: Seq<u16>) -> Seq<nat> {
    s.map_values(|x: u16| x as nat)
}

/// The descriptor we intend to write at position `j` of a chain.
pub open spec fn planned(bufs: Seq<Buf>, descs: Seq<u16>, j: int) -> Desc {
    Desc {
        addr: bufs[j].addr,
        len: bufs[j].len,
        write: bufs[j].write,
        has_next: j + 1 < descs.len(),
        next: if j + 1 < descs.len() { descs[j + 1] } else { 0 },
    }
}

pub struct Slot<T> {
    descs: Vec<u16>,
    token: T,
}

pub enum Bug {
    /// `used.idx` moved by more than the queue size.
    UsedIdxJump,
    /// Used element names a descriptor outside the table.
    IdOutOfRange,
    /// Used element names a head that is not in flight (e.g. a duplicate).
    NotInFlight,
}

pub enum Poll<T> {
    Empty,
    Done { head: u16, token: T, len: u32 },
    DeviceBug(Bug),
    /// A device bug was seen earlier; the queue refuses further work.
    Broken,
}

pub struct VirtQueue<T> {
    mem: VqMem,
    size: u16,
    free: Vec<u16>,
    in_flight: Vec<Option<Slot<T>>>,
    avail_idx: u16,
    last_used: u16,
    broken: bool,
    /// own[d] == -1: descriptor d is free; otherwise the head of its request.
    own: Ghost<Seq<int>>,
}

// ------------------------------------------------------------- lemmas ------

/// A chain written link by link is the chain the device walks.
proof fn lemma_chain_build(desc: Seq<Desc>, s: Seq<nat>, j: int, fuel: nat)
    requires
        0 <= j < s.len(),
        fuel >= s.len() - j,
        forall|i: int| 0 <= i < s.len() ==> (#[trigger] s[i]) < desc.len(),
        forall|i: int|
            0 <= i < s.len() - 1 ==> (#[trigger] desc[s[i] as int]).has_next && desc[s[i] as int].next
                == s[i + 1],
        !desc[s[s.len() - 1] as int].has_next,
    ensures
        chain(desc, s[j], fuel) == Some(s.subrange(j, s.len() as int)),
    decreases s.len() - j,
{
    if j == s.len() - 1 {
        assert(s.subrange(j, s.len() as int) =~= seq![s[j]]);
    } else {
        assert(desc[s[j] as int].has_next);
        lemma_chain_build(desc, s, j + 1, (fuel - 1) as nat);
        assert(seq![s[j]] + s.subrange(j + 1, s.len() as int) =~= s.subrange(j, s.len() as int));
    }
}

/// Writing descriptors outside a chain does not change it.
proof fn lemma_chain_frame(d1: Seq<Desc>, d2: Seq<Desc>, h: nat, fuel: nat)
    requires
        chain(d1, h, fuel) is Some,
        d1.len() == d2.len(),
        forall|i: int|
            0 <= i < chain(d1, h, fuel)->Some_0.len() ==> d1[#[trigger] chain(d1, h, fuel)->Some_0[i] as int]
                == d2[chain(d1, h, fuel)->Some_0[i] as int],
    ensures
        chain(d2, h, fuel) == chain(d1, h, fuel),
    decreases fuel,
{
    let c = chain(d1, h, fuel)->Some_0;
    assert(c[0] == h);
    if d1[h as int].has_next {
        let n = d1[h as int].next as nat;
        let t = chain(d1, n, (fuel - 1) as nat)->Some_0;
        assert forall|i: int| 0 <= i < t.len() implies d1[#[trigger] t[i] as int] == d2[t[i] as int] by {
            assert(c[i + 1] == t[i]);
        }
        lemma_chain_frame(d1, d2, n, (fuel - 1) as nat);
    }
}

/// Distinct values below `q`: at most `q` of them.
proof fn lemma_pigeon(s: Seq<u16>, q: nat)
    requires
        s.no_duplicates(),
        forall|i: int| 0 <= i < s.len() ==> (#[trigger] s[i] as nat) < q,
    ensures
        s.len() <= q,
{
    let t = s.map_values(|x: u16| x as int);
    assert forall|i: int, j: int| 0 <= i < t.len() && 0 <= j < t.len() && i != j implies t[i] != t[j] by {
        assert(s[i] != s[j]);
    }
    t.unique_seq_to_set();
    vstd::set_lib::lemma_int_range(0, q as int);
    assert(t.to_set().subset_of(vstd::set_lib::set_int_range(0, q as int))) by {
        assert forall|x: int| t.to_set().contains(x) implies vstd::set_lib::set_int_range(0, q as int).contains(x) by {
            let i = choose|i: int| 0 <= i < t.len() && t[i] == x;
            assert((s[i] as nat) < q);
        }
    }
    vstd::set_lib::lemma_len_subset(t.to_set(), vstd::set_lib::set_int_range(0, q as int));
}

proof fn lemma_nats_set(s: Seq<u16>, d: nat)
    ensures
        nats(s).to_set().contains(d) <==> s.contains(d as u16) && d < 0x10000,
{
    if nats(s).to_set().contains(d) {
        let i = choose|i: int| 0 <= i < nats(s).len() && nats(s)[i] == d;
        assert(s[i] as nat == d);
    }
    if s.contains(d as u16) && d < 0x10000 {
        let i = choose|i: int| 0 <= i < s.len() && s[i] == d as u16;
        assert(nats(s)[i] == d);
    }
}

// -------------------------------------------------------------- queue ------

impl<T> VirtQueue<T> {
    pub closed spec fn qsize(&self) -> nat {
        self.size as nat
    }

    /// In-flight requests: `pending()[h] == Some(token)` iff head `h` is in flight.
    pub closed spec fn pending(&self) -> Seq<Option<T>> {
        self.in_flight@.map_values(|s: Option<Slot<T>>| match s {
            Some(x) => Some(x.token),
            None => None,
        })
    }

    /// What the device sees for in-flight request `h`: the buffers of its chain.
    pub closed spec fn device_view(&self, h: nat) -> Seq<Buf> {
        self.in_flight@[h as int]->Some_0.descs@.map_values(|d: u16| buf_of(self.mem.desc()[d as int]))
    }

    pub closed spec fn mem_view(&self) -> VqMem {
        self.mem
    }

    closed spec fn slot_ok(&self, h: int) -> bool {
        let s = self.in_flight@[h]->Some_0.descs@;
        &&& s.len() >= 1
        &&& s[0] == h
        &&& s.no_duplicates()
        &&& forall|i: int|
            0 <= i < s.len() ==> (#[trigger] s[i]) < self.size && self.own@[s[i] as int] == h
                && self.mem.locked().contains(s[i] as nat)
        &&& chain(self.mem.desc(), h as nat, self.size as nat) == Some(nats(s))
    }

    pub closed spec fn wf(&self) -> bool {
        &&& 0 < self.size
        &&& self.mem.size() == self.size as nat
        &&& self.mem.desc().len() == self.size as nat
        &&& self.mem.avail().len() == self.size as nat
        &&& self.mem.avail_idx() == self.avail_idx
        &&& self.in_flight@.len() == self.size
        &&& self.own@.len() == self.size
        &&& self.free@.no_duplicates()
        &&& forall|i: int|
            0 <= i < self.free@.len() ==> (#[trigger] self.free@[i]) < self.size
                && self.own@[self.free@[i] as int] == -1
        &&& forall|d: int|
            0 <= d < self.size && #[trigger] self.own@[d] == -1 ==> self.free@.contains(d as u16)
                && !self.mem.locked().contains(d as nat)
        &&& forall|d: int|
            0 <= d < self.size && #[trigger] self.own@[d] != -1 ==> {
                &&& 0 <= self.own@[d] < self.size
                &&& self.in_flight@[self.own@[d]] is Some
                &&& self.in_flight@[self.own@[d]]->Some_0.descs@.contains(d as u16)
            }
        &&& forall|h: int| 0 <= h < self.size && (#[trigger] self.in_flight@[h]) is Some ==> self.slot_ok(h)
    }

    /// Take over freshly set-up queue memory.
    pub fn new(mem: VqMem, size: u16) -> (r: Self)
        requires
            0 < size,
            mem.size() == size as nat,
            mem.desc().len() == size as nat,
            mem.avail().len() == size as nat,
            mem.avail_idx() == 0,
            mem.locked() == Set::<nat>::empty(),
        ensures
            r.wf(),
            r.qsize() == size,
            r.pending() == Seq::new(size as nat, |i: int| None::<T>),
            r.mem_view() == mem,
    {
        let mut free: Vec<u16> = Vec::new();
        let mut in_flight: Vec<Option<Slot<T>>> = Vec::new();
        let mut i: u16 = 0;
        while i < size
            invariant
                i <= size,
                free@.len() == i,
                in_flight@.len() == i,
                forall|j: int| 0 <= j < i ==> free@[j] == j as u16,
                forall|j: int| 0 <= j < i ==> in_flight@[j] is None,
            decreases size - i,
        {
            free.push(i);
            in_flight.push(None);
            i = i + 1;
        }
        let ghost own = Seq::new(size as nat, |d: int| -1int);
        let q = VirtQueue { mem, size, free, in_flight, avail_idx: 0, last_used: 0, broken: false, own: Ghost(own) };
        proof {
            assert forall|d: int| 0 <= d < size && #[trigger] q.own@[d] == -1 implies q.free@.contains(d as u16) by {
                assert(q.free@[d] == d as u16);
            }
            assert(q.pending() =~= Seq::new(size as nat, |i: int| None::<T>));
        }
        q
    }

    pub proof fn lemma_pending_len(&self)
        requires
            self.wf(),
        ensures
            self.pending().len() == self.qsize(),
    {
    }

    pub fn num_free(&self) -> (r: usize)
        requires
            self.wf(),
    {
        self.free.len()
    }

    pub fn mem(&self) -> (r: &VqMem)
        ensures
            *r == self.mem_view(),
    {
        &self.mem
    }

    /// Ask the device to interrupt when it returns a buffer on this queue
    /// (`on`), or not. A hint to the device: the queue is as it was.
    pub fn set_interrupts(&mut self, bus: &mut Bus, on: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).qsize() == old(self).qsize(),
            final(self).pending() == old(self).pending(),
            forall|h: nat| #[trigger] final(self).device_view(h) == old(self).device_view(h),
    {
        self.mem.set_interrupts(bus, on);
    }

    /// Does the device want a notification for the buffers made available
    /// since the last one (`VqMem::notify_wanted`)? A hint: the queue is as
    /// it was.
    pub fn notify_wanted(&mut self, bus: &mut Bus) -> (r: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).qsize() == old(self).qsize(),
            final(self).pending() == old(self).pending(),
            forall|h: nat| #[trigger] final(self).device_view(h) == old(self).device_view(h),
    {
        self.mem.notify_wanted(bus)
    }

    /// Hand a chain of buffers to the device. `Err(token)` if the queue does
    /// not have enough free descriptors (or is broken). Does not notify.
    pub fn submit(&mut self, bus: &mut Bus, bufs: &Vec<Buf>, token: T) -> (r: Result<u16, T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).qsize() == old(self).qsize(),
            match r {
                Ok(h) => {
                    &&& h < old(self).qsize()
                    &&& old(self).pending()[h as int] is None
                    &&& final(self).pending() == old(self).pending().update(h as int, Some(token))
                    &&& final(self).device_view(h as nat) == bufs@
                },
                Err(t) => t == token && final(self).pending() == old(self).pending(),
            },
    {
        let n = bufs.len();
        if self.broken || n == 0 || n > self.free.len() {
            return Err(token);
        }
        let ghost size = self.size as nat;
        let ghost old_free = self.free@;
        let ghost old_desc = self.mem.desc();
        let ghost old_locked = self.mem.locked();
        proof {
            lemma_pigeon(self.free@, size);
        }
        // Take the top n entries of the free stack.
        let total = self.free.len();
        let k = total - n;
        let mut descs: Vec<u16> = Vec::new();
        let mut i: usize = 0;
        while i < n
            invariant
                i <= n,
                k + n == total,
                total == self.free@.len(),
                self.free@ == old_free,
                descs@ == old_free.subrange(k as int, k + i),
            decreases n - i,
        {
            descs.push(self.free[k + i]);
            i = i + 1;
        }
        self.free.truncate(k);
        assert(descs@ =~= old_free.subrange(k as int, k + n));
        proof {
            assert forall|a: int, b: int| 0 <= a < n && 0 <= b < n && a != b implies descs@[a] != descs@[b] by {
                assert(old_free[k + a] != old_free[k + b]);
            }
            assert forall|j: int| 0 <= j < n implies (#[trigger] descs@[j]) < size && self.own@[descs@[j] as int] == -1
                && !old_locked.contains(descs@[j] as nat) by {
                assert(old_free[k + j] == descs@[j]);
            }
        }
        // Write the chain while the device cannot see it.
        let mut i: usize = 0;
        while i < n
            invariant
                i <= n,
                n == descs@.len(),
                n == bufs@.len(),
                self.wf_frame(size, old_locked),
                descs@.no_duplicates(),
                forall|j: int| 0 <= j < n ==> (#[trigger] descs@[j]) < size && !old_locked.contains(descs@[j] as nat),
                forall|j: int| 0 <= j < i ==> self.mem.desc()[(#[trigger] descs@[j]) as int] == planned(bufs@, descs@, j),
                forall|d: int| 0 <= d < size && !descs@.contains(d as u16) ==> #[trigger] self.mem.desc()[d] == old_desc[d],
            decreases n - i,
        {
            let d = descs[i];
            let last = i + 1 == n;
            let next = if last { 0 } else { descs[i + 1] };
            let b = bufs[i];
            self.mem.write_desc(bus, d, Desc { addr: b.addr, len: b.len, write: b.write, has_next: !last, next });
            proof {
                assert forall|j: int| 0 <= j < i + 1 implies self.mem.desc()[(#[trigger] descs@[j]) as int] == planned(bufs@, descs@, j) by {
                    if j < i {
                        assert(descs@[j] != descs@[i as int]);
                    }
                }
            }
            i = i + 1;
        }
        let h = descs[0];
        let ghost s = nats(descs@);
        proof {
            let desc = self.mem.desc();
            assert forall|i: int| 0 <= i < s.len() - 1 implies (#[trigger] desc[s[i] as int]).has_next
                && desc[s[i] as int].next == s[i + 1] by {
                assert(desc[descs@[i] as int] == planned(bufs@, descs@, i));
            }
            assert(desc[descs@[n - 1] as int] == planned(bufs@, descs@, n - 1));
            lemma_chain_build(desc, s, 0, size);
            assert(s.subrange(0, s.len() as int) =~= s);
            assert(s.no_duplicates()) by {
                assert forall|a: int, b: int| 0 <= a < s.len() && 0 <= b < s.len() && a != b implies s[a] != s[b] by {
                    assert(descs@[a] != descs@[b]);
                }
            }
            assert(chain_set(desc, h as nat).disjoint(self.mem.locked())) by {
                assert forall|x: nat| chain_set(desc, h as nat).contains(x) implies !self.mem.locked().contains(x) by {
                    lemma_nats_set(descs@, x);
                    let j = choose|j: int| 0 <= j < descs@.len() && descs@[j] == x as u16;
                }
            }
        }
        // Make it available, then publish: the device may look from here on.
        let slot = self.avail_idx % self.size;
        self.mem.write_avail_slot(bus, slot, h);
        self.mem.publish(bus);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        let ghost old_own = self.own@;
        let ghost old_in_flight = self.in_flight@;
        proof {
            // h was free, so nothing was in flight at h.
            assert(old_own[h as int] == -1);
            if old_in_flight[h as int] is Some {
                assert(self.slot_ok(h as int));
            }
        }
        self.in_flight.set(h as usize, Some(Slot { descs, token }));
        self.own = Ghost(Seq::new(size, |d: int| if descs@.contains(d as u16) { h as int } else { old_own[d] }));
        proof {
            self.lemma_submit_wf(old_desc, old_locked, old_own, old_in_flight, old_free, k as int, h as int);
            assert(self.pending() =~= old(self).pending().update(h as int, Some(token)));
            assert(self.device_view(h as nat) =~= bufs@) by {
                assert forall|j: int| 0 <= j < n implies #[trigger] self.device_view(h as nat)[j] == bufs@[j] by {
                    assert(self.mem.desc()[descs@[j] as int] == planned(bufs@, descs@, j));
                }
            }
        }
        Ok(h)
    }

    /// The parts of `wf` that writing descriptors leaves alone.
    closed spec fn wf_frame(&self, size: nat, locked: Set<nat>) -> bool {
        &&& self.size as nat == size
        &&& self.mem.size() == size
        &&& self.mem.desc().len() == size
        &&& self.mem.avail().len() == size
        &&& self.mem.avail_idx() == self.avail_idx
        &&& self.mem.locked() == locked
    }

    proof fn lemma_submit_wf(
        &self,
        old_desc: Seq<Desc>,
        old_locked: Set<nat>,
        old_own: Seq<int>,
        old_in_flight: Seq<Option<Slot<T>>>,
        old_free: Seq<u16>,
        k: int,
        h: int,
    )
        requires
            // the old queue was well formed
            ({
                let size = self.size as int;
                &&& old_own.len() == size
                &&& old_in_flight.len() == size
                &&& old_desc.len() == size
                &&& old_free.no_duplicates()
                &&& forall|i: int| 0 <= i < old_free.len() ==> (#[trigger] old_free[i]) < size && old_own[old_free[i] as int] == -1
                &&& forall|d: int| 0 <= d < size && #[trigger] old_own[d] == -1 ==> old_free.contains(d as u16) && !old_locked.contains(d as nat)
                &&& forall|d: int| 0 <= d < size && #[trigger] old_own[d] != -1 ==> {
                        &&& 0 <= old_own[d] < size
                        &&& old_in_flight[old_own[d]] is Some
                        &&& old_in_flight[old_own[d]]->Some_0.descs@.contains(d as u16)
                    }
                &&& forall|g: int| 0 <= g < size && (#[trigger] old_in_flight[g]) is Some ==> {
                        let s = old_in_flight[g]->Some_0.descs@;
                        &&& s.len() >= 1
                        &&& s[0] == g
                        &&& s.no_duplicates()
                        &&& forall|i: int| 0 <= i < s.len() ==> (#[trigger] s[i]) < size && old_own[s[i] as int] == g && old_locked.contains(s[i] as nat)
                        &&& chain(old_desc, g as nat, size as nat) == Some(nats(s))
                    }
            }),
            0 < self.size,
            self.mem.size() == self.size as nat,
            self.mem.desc().len() == self.size as nat,
            self.mem.avail().len() == self.size as nat,
            self.mem.avail_idx() == self.avail_idx,
            self.in_flight@.len() == self.size,
            0 <= k <= old_free.len(),
            self.free@ == old_free.subrange(0, k),
            0 <= h < self.size,
            old_in_flight[h] is None,
            self.in_flight@ == old_in_flight.update(h, self.in_flight@[h]),
            self.in_flight@[h] is Some,
            ({
                let s = self.in_flight@[h]->Some_0.descs@;
                &&& s == old_free.subrange(k, old_free.len() as int)
                &&& s.len() >= 1
                &&& s[0] == h
                &&& s.no_duplicates()
                &&& chain(self.mem.desc(), h as nat, self.size as nat) == Some(nats(s))
                &&& self.mem.locked() == old_locked.union(nats(s).to_set())
                &&& forall|d: int| 0 <= d < self.size && !s.contains(d as u16) ==> #[trigger] self.mem.desc()[d] == old_desc[d]
                &&& self.own@ == Seq::new(self.size as nat, |d: int| if s.contains(d as u16) { h } else { old_own[d] })
            }),
        ensures
            self.wf(),
    {
        let size = self.size as int;
        let s = self.in_flight@[h]->Some_0.descs@;
        assert forall|j: int| 0 <= j < s.len() implies (#[trigger] s[j]) < size && old_own[s[j] as int] == -1 by {
            assert(s[j] == old_free[k + j]);
        }
        // free stack
        assert forall|i: int| 0 <= i < self.free@.len() implies (#[trigger] self.free@[i]) < size && self.own@[self.free@[i] as int] == -1 by {
            assert(self.free@[i] == old_free[i]);
            if s.contains(self.free@[i]) {
                let j = choose|j: int| 0 <= j < s.len() && s[j] == self.free@[i];
                assert(old_free[k + j] == old_free[i]);
            }
        }
        assert forall|d: int| 0 <= d < size && #[trigger] self.own@[d] == -1 implies self.free@.contains(d as u16)
            && !self.mem.locked().contains(d as nat) by {
            assert(!s.contains(d as u16));
            assert(old_own[d] == -1);
            let i = choose|i: int| 0 <= i < old_free.len() && old_free[i] == d as u16;
            if i >= k {
                assert(s[i - k] == d as u16);
            }
            assert(self.free@[i] == d as u16);
            lemma_nats_set(s, d as nat);
        }
        assert forall|d: int| 0 <= d < size && #[trigger] self.own@[d] != -1 implies {
            &&& 0 <= self.own@[d] < size
            &&& self.in_flight@[self.own@[d]] is Some
            &&& self.in_flight@[self.own@[d]]->Some_0.descs@.contains(d as u16)
        } by {
            if !s.contains(d as u16) {
                assert(old_own[d] != -1);
                assert(old_own[d] != h);
            }
        }
        assert forall|g: int| 0 <= g < size && (#[trigger] self.in_flight@[g]) is Some implies self.slot_ok(g) by {
            if g != h {
                let t = old_in_flight[g]->Some_0.descs@;
                assert(self.in_flight@[g] == old_in_flight[g]);
                assert forall|i: int| 0 <= i < t.len() implies (#[trigger] t[i]) < size && self.own@[t[i] as int] == g
                    && self.mem.locked().contains(t[i] as nat) by {
                    assert(old_own[t[i] as int] == g);
                    if s.contains(t[i]) {
                        let j = choose|j: int| 0 <= j < s.len() && s[j] == t[i];
                        assert(old_own[s[j] as int] == -1);
                    }
                }
                let c = chain(old_desc, g as nat, size as nat)->Some_0;
                assert(c == nats(t));
                assert forall|i: int| 0 <= i < c.len() implies old_desc[#[trigger] c[i] as int] == self.mem.desc()[c[i] as int] by {
                    assert(c[i] == t[i] as nat);
                    if s.contains(t[i]) {
                        let j = choose|j: int| 0 <= j < s.len() && s[j] == t[i];
                        assert(old_own[s[j] as int] == -1);
                    }
                }
                lemma_chain_frame(old_desc, self.mem.desc(), g as nat, size as nat);
            } else {
                assert forall|i: int| 0 <= i < s.len() implies (#[trigger] s[i]) < size && self.own@[s[i] as int] == g
                    && self.mem.locked().contains(s[i] as nat) by {
                    assert(s.contains(s[i]));
                    lemma_nats_set(s, s[i] as nat);
                }
            }
        }
    }

    /// Check the used ring for one completion. Safe for any device behaviour.
    pub fn poll(&mut self, bus: &mut Bus) -> (r: Poll<T>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).qsize() == old(self).qsize(),
            match r {
                Poll::Done { head, token, len } => {
                    &&& head < old(self).qsize()
                    &&& old(self).pending()[head as int] == Some(token)
                    &&& final(self).pending() == old(self).pending().update(head as int, None)
                },
                _ => final(self).pending() == old(self).pending(),
            },
    {
        if self.broken {
            return Poll::Broken;
        }
        let used = self.mem.used_idx(bus);
        let ready = used.wrapping_sub(self.last_used);
        if ready == 0 {
            return Poll::Empty;
        }
        if ready > self.size {
            self.broken = true;
            return Poll::DeviceBug(Bug::UsedIdxJump);
        }
        let slot = self.last_used % self.size;
        let (id, len) = self.mem.used_elem(bus, slot);
        if id >= self.size as u32 {
            self.broken = true;
            return Poll::DeviceBug(Bug::IdOutOfRange);
        }
        let h = id as u16;
        let ghost old_in_flight = self.in_flight@;
        let ghost old_own = self.own@;
        let ghost old_locked = self.mem.locked();
        let ghost size = self.size as int;
        let taken = self.in_flight[h as usize].take();
        match taken {
            None => {
                assert(self.in_flight@ =~= old_in_flight);
                assert(self.pending() =~= old(self).pending());
                self.broken = true;
                Poll::DeviceBug(Bug::NotInFlight)
            },
            Some(slot) => {
                proof {
                    assert(old_in_flight[h as int] is Some);
                }
                let ghost s = slot.descs@;
                assert(chain(self.mem.desc(), h as nat, self.size as nat) == Some(nats(s)));
                // The device says it is done with chain h: unlock it.
                self.mem.reclaim(Ghost(h as nat));
                let ghost mid_free = self.free@;
                let mut i: usize = 0;
                while i < slot.descs.len()
                    invariant
                        i <= s.len(),
                        s == slot.descs@,
                        self.free@ == mid_free + s.subrange(0, i as int),
                    decreases s.len() - i,
                {
                    self.free.push(slot.descs[i]);
                    i = i + 1;
                }
                assert(self.free@ =~= mid_free + s);
                self.own = Ghost(Seq::new(size as nat, |d: int| if s.contains(d as u16) { -1 } else { old_own[d] }));
                self.last_used = self.last_used.wrapping_add(1);
                proof {
                    self.lemma_poll_wf(old_locked, old_own, old_in_flight, mid_free, h as int, s);
                    assert(self.pending() =~= old(self).pending().update(h as int, None));
                }
                Poll::Done { head: h, token: slot.token, len }
            },
        }
    }

    proof fn lemma_poll_wf(
        &self,
        old_locked: Set<nat>,
        old_own: Seq<int>,
        old_in_flight: Seq<Option<Slot<T>>>,
        old_free: Seq<u16>,
        h: int,
        s: Seq<u16>,
    )
        requires
            ({
                let size = self.size as int;
                &&& old_own.len() == size
                &&& old_in_flight.len() == size
                &&& old_free.no_duplicates()
                &&& forall|i: int| 0 <= i < old_free.len() ==> (#[trigger] old_free[i]) < size && old_own[old_free[i] as int] == -1
                &&& forall|d: int| 0 <= d < size && #[trigger] old_own[d] == -1 ==> old_free.contains(d as u16) && !old_locked.contains(d as nat)
                &&& forall|d: int| 0 <= d < size && #[trigger] old_own[d] != -1 ==> {
                        &&& 0 <= old_own[d] < size
                        &&& old_in_flight[old_own[d]] is Some
                        &&& old_in_flight[old_own[d]]->Some_0.descs@.contains(d as u16)
                    }
                &&& forall|g: int| 0 <= g < size && (#[trigger] old_in_flight[g]) is Some ==> {
                        let t = old_in_flight[g]->Some_0.descs@;
                        &&& t.len() >= 1
                        &&& t[0] == g
                        &&& t.no_duplicates()
                        &&& forall|i: int| 0 <= i < t.len() ==> (#[trigger] t[i]) < size && old_own[t[i] as int] == g && old_locked.contains(t[i] as nat)
                        &&& chain(self.mem.desc(), g as nat, size as nat) == Some(nats(t))
                    }
            }),
            0 < self.size,
            self.mem.size() == self.size as nat,
            self.mem.desc().len() == self.size as nat,
            self.mem.avail().len() == self.size as nat,
            self.mem.avail_idx() == self.avail_idx,
            self.in_flight@.len() == self.size,
            0 <= h < self.size,
            old_in_flight[h] is Some,
            s == old_in_flight[h]->Some_0.descs@,
            self.in_flight@ == old_in_flight.update(h, None),
            self.free@ == old_free + s,
            self.mem.locked() == old_locked.difference(nats(s).to_set()),
            self.own@ == Seq::new(self.size as nat, |d: int| if s.contains(d as u16) { -1 } else { old_own[d] }),
        ensures
            self.wf(),
    {
        let size = self.size as int;
        assert(old_in_flight[h] is Some);
        // s's descriptors were owned by h, so none was on the free stack.
        assert forall|j: int| 0 <= j < s.len() implies (#[trigger] s[j]) < size && old_own[s[j] as int] == h by {}
        assert(self.free@.no_duplicates()) by {
            assert forall|a: int, b: int| 0 <= a < self.free@.len() && 0 <= b < self.free@.len() && a != b
                implies self.free@[a] != self.free@[b] by {
                let n = old_free.len() as int;
                if a < n && b >= n {
                    assert(old_own[old_free[a] as int] == -1);
                    assert(old_own[s[b - n] as int] == h);
                } else if a >= n && b < n {
                    assert(old_own[old_free[b] as int] == -1);
                    assert(old_own[s[a - n] as int] == h);
                } else if a >= n && b >= n {
                    assert(s[a - n] != s[b - n]);
                }
            }
        }
        assert forall|i: int| 0 <= i < self.free@.len() implies (#[trigger] self.free@[i]) < size && self.own@[self.free@[i] as int] == -1 by {
            let n = old_free.len() as int;
            if i >= n {
                assert(s.contains(s[i - n]));
            } else {
                assert(old_own[old_free[i] as int] == -1);
            }
        }
        assert forall|d: int| 0 <= d < size && #[trigger] self.own@[d] == -1 implies self.free@.contains(d as u16)
            && !self.mem.locked().contains(d as nat) by {
            lemma_nats_set(s, d as nat);
            if s.contains(d as u16) {
                let j = choose|j: int| 0 <= j < s.len() && s[j] == d as u16;
                assert(self.free@[old_free.len() + j] == d as u16);
            } else {
                let i = choose|i: int| 0 <= i < old_free.len() && old_free[i] == d as u16;
                assert(self.free@[i] == d as u16);
            }
        }
        assert forall|d: int| 0 <= d < size && #[trigger] self.own@[d] != -1 implies {
            &&& 0 <= self.own@[d] < size
            &&& self.in_flight@[self.own@[d]] is Some
            &&& self.in_flight@[self.own@[d]]->Some_0.descs@.contains(d as u16)
        } by {
            assert(!s.contains(d as u16));
            assert(old_own[d] != -1);
            if old_own[d] == h {
                assert(old_in_flight[h]->Some_0.descs@.contains(d as u16));
            }
        }
        assert forall|g: int| 0 <= g < size && (#[trigger] self.in_flight@[g]) is Some implies self.slot_ok(g) by {
            assert(g != h);
            assert(self.in_flight@[g] == old_in_flight[g]);
            let t = old_in_flight[g]->Some_0.descs@;
            assert forall|i: int| 0 <= i < t.len() implies (#[trigger] t[i]) < size && self.own@[t[i] as int] == g
                && self.mem.locked().contains(t[i] as nat) by {
                assert(old_own[t[i] as int] == g);
                lemma_nats_set(s, t[i] as nat);
                if s.contains(t[i]) {
                    let j = choose|j: int| 0 <= j < s.len() && s[j] == t[i];
                    assert(old_own[s[j] as int] == h);
                }
            }
        }
    }
}

} // verus!
