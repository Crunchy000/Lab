//! Verified ring arithmetic for ring I/O: UDP sends and receives submitted
//! through a submission ring and answered through a completion ring, both in
//! the container's own memory, with one syscall for a whole batch.
//!
//! The rings are shared with the app, which may scribble on them at any time
//! (from any of its threads, on any core). So the core keeps its own copies
//! of the two indices it owns (`sq_head`, `cq_tail`) and reads the app's two
//! (`sq_tail`, `cq_head`) once per call. Every entry is copied in or out
//! through the verified `sys` checks, at an address this module computes.
//!
//! Proven here:
//!
//! * **Bounds.** Every header field, submission entry and completion entry
//!   the core touches lies inside the registered area `[base, base + size)`,
//!   whatever the indices are (including ones the app made up).
//! * **The app's indices are not trusted.** A submission count above the ring
//!   size is refused (the ring is broken, nothing is read); a completion count
//!   above it means no room. The core's own indices move only by its own
//!   steps: one submission consumed per `next_sqe`, one completion per `post`.
//! * **No completion is overwritten.** `post` gives a slot only when the app
//!   (by its own `cq_head`) has room, and that slot is none of the slots
//!   holding completions it has not consumed yet.
//! * **Entries are checked.** A submission entry decodes only to a known
//!   operation, with a length no larger than the largest UDP payload; its
//!   fields are exactly the little-endian bytes the app wrote.

#![allow(unused_imports)]

use vstd::arithmetic::div_mod::*;
use vstd::prelude::*;

verus! {

pub const HDR: u64 = 64;
pub const SQE: u64 = 32;
pub const CQE: u64 = 32;
pub const MAX_ENTRIES: u32 = 256;
/// Header fields: the app writes `SQ_TAIL` and `CQ_HEAD`, the core the rest.
pub const SQ_TAIL: u64 = 0;
pub const SQ_HEAD: u64 = 4;
pub const CQ_TAIL: u64 = 8;
pub const CQ_HEAD: u64 = 12;
pub const ENTRIES: u64 = 16;

pub const OP_SEND: u8 = 1;
pub const OP_RECV: u8 = 2;
/// The largest UDP payload the core sends or receives (as `udp::MAX_UDP_PAYLOAD`).
pub const MAX_LEN: u32 = 8184;

pub open spec fn pow2(e: u32) -> bool {
    e == 1 || e == 2 || e == 4 || e == 8 || e == 16 || e == 32 || e == 64 || e == 128 || e == 256
}

pub open spec fn area_size(e: u32) -> int {
    HDR + e * (SQE + CQE)
}

/// Slot of index `x` in a ring of `e` entries.
pub open spec fn slot(x: u32, e: u32) -> int {
    (x as int) % (e as int)
}

/// The `k`th index after `a`, as a u32 counter.
pub open spec fn plus(a: u32, k: int) -> u32 {
    ((a as int + k) % 0x1_0000_0000) as u32
}

/// `e` divides 2^32: a u32 counter wrapping around does not move its slot.
proof fn lemma_wrap_slot(a: u32, k: int, e: u32)
    requires
        pow2(e),
        k >= 0,
    ensures
        slot(plus(a, k), e) == (a as int + k) % (e as int),
{
    let m: int = if e == 1 { 0x1_0000_0000 } else if e == 2 { 0x8000_0000 } else if e == 4 { 0x4000_0000 }
        else if e == 8 { 0x2000_0000 } else if e == 16 { 0x1000_0000 } else if e == 32 { 0x800_0000 }
        else if e == 64 { 0x400_0000 } else if e == 128 { 0x200_0000 } else { 0x100_0000 };
    assert(m * (e as int) == 0x1_0000_0000int);
    assert((a as int + k) % 0x1_0000_0000int < 0x1_0000_0000int) by {
        lemma_mod_bound(a as int + k, 0x1_0000_0000int);
    }
    lemma_mod_pos_bound(a as int + k, 0x1_0000_0000int);
    lemma_mod_mod(a as int + k, e as int, m);
}

/// Distinct counters less than `e` apart sit in distinct slots.
proof fn lemma_slots_differ(a: u32, k: int, j: int, e: u32)
    requires
        pow2(e),
        0 <= k < j,
        j - k < e,
    ensures
        slot(plus(a, k), e) != slot(plus(a, j), e),
{
    lemma_wrap_slot(a, k, e);
    lemma_wrap_slot(a, j, e);
    if (a as int + k) % (e as int) == (a as int + j) % (e as int) {
        lemma_mod_equivalence(a as int + j, a as int + k, e as int);
        lemma_small_mod((j - k) as nat, e as nat);
        assert(((a as int + j) - (a as int + k)) == j - k);
    }
}

pub open spec fn le16(s: Seq<u8>, i: int) -> int {
    s[i] + s[i + 1] * 0x100
}

pub open spec fn le32(s: Seq<u8>, i: int) -> int {
    s[i] + s[i + 1] * 0x100 + s[i + 2] * 0x1_0000 + s[i + 3] * 0x100_0000
}

pub open spec fn le64(s: Seq<u8>, i: int) -> int {
    le32(s, i) + le32(s, i + 4) * 0x1_0000_0000
}

/// A decoded submission entry: `op` (1 byte), 3 spare, `len` (u32), `buf`
/// (u64), `user_data` (u64), destination `ip` (4 bytes), `port` (u16), 2 spare.
pub struct Sqe {
    pub op: u8,
    pub len: u32,
    pub buf: u64,
    pub user_data: u64,
    pub ip: [u8; 4],
    pub port: u16,
}

fn rd32(b: &[u8], i: usize) -> (r: u32)
    requires
        i + 4 <= b@.len(),
    ensures
        r as int == le32(b@, i as int),
{
    b[i] as u32 + b[i + 1] as u32 * 0x100 + b[i + 2] as u32 * 0x1_0000 + b[i + 3] as u32 * 0x100_0000
}

/// Decode a submission entry the app wrote: a known operation, a length no
/// larger than a UDP payload; every field is exactly the bytes in `b`.
pub fn parse_sqe(b: &[u8]) -> (r: Option<Sqe>)
    requires
        b@.len() == SQE,
    ensures
        match r {
            Some(s) => (s.op == OP_SEND || s.op == OP_RECV)
                && s.op == b@[0]
                && s.len as int == le32(b@, 4)
                && s.len <= MAX_LEN
                && s.buf as int == le64(b@, 8)
                && s.user_data as int == le64(b@, 16)
                && s.ip@ == b@.subrange(24, 28)
                && s.port as int == le16(b@, 28),
            None => !(b@[0] == OP_SEND || b@[0] == OP_RECV) || le32(b@, 4) > MAX_LEN,
        },
{
    let op = b[0];
    if op != OP_SEND && op != OP_RECV {
        return None;
    }
    let len = rd32(b, 4);
    if len > MAX_LEN {
        return None;
    }
    let buf = rd32(b, 8) as u64 + rd32(b, 12) as u64 * 0x1_0000_0000;
    let user_data = rd32(b, 16) as u64 + rd32(b, 20) as u64 * 0x1_0000_0000;
    let ip = [b[24], b[25], b[26], b[27]];
    assert(ip@ =~= b@.subrange(24, 28));
    let port = b[28] as u16 + b[29] as u16 * 0x100;
    Some(Sqe { op, len, buf, user_data, ip, port })
}

/// A completion entry: `user_data` (u64), `res` (i32: bytes, or -errno),
/// `flags` (u32: 1 = datagram truncated), source `ip`, `port`, 18 spare.
pub fn build_cqe(user_data: u64, res: i32, flags: u32, ip: [u8; 4], port: u16) -> (r: [u8; 32])
    ensures
        le64(r@, 0) == user_data as int,
        le32(r@, 8) == (if res >= 0 { res as int } else { res as int + 0x1_0000_0000 }),
        le32(r@, 12) == flags as int,
        r@.subrange(16, 20) == ip@,
        le16(r@, 20) == port as int,
{
    let mut r = [0u8; 32];
    let u: u32 = if res >= 0 { res as u32 } else { (res as i64 + 0x1_0000_0000) as u32 };
    let mut i = 0usize;
    while i < 8
        invariant
            i <= 8,
            r@.len() == 32,
            forall|j: int| 0 <= j < i ==> r@[j] == ((user_data as int / pow256(j)) % 256) as u8,
            forall|j: int| 8 <= j < 32 ==> r@[j] == 0,
        decreases 8 - i,
    {
        r[i] = ((user_data >> (8 * i as u64)) & 0xff) as u8;
        proof { lemma_byte(user_data, i as int); }
        i += 1;
    }
    proof { lemma_le64_bytes(r@, user_data); }
    r[8] = (u % 0x100) as u8;
    r[9] = ((u / 0x100) % 0x100) as u8;
    r[10] = ((u / 0x1_0000) % 0x100) as u8;
    r[11] = (u / 0x100_0000) as u8;
    r[12] = (flags % 0x100) as u8;
    r[13] = ((flags / 0x100) % 0x100) as u8;
    r[14] = ((flags / 0x1_0000) % 0x100) as u8;
    r[15] = (flags / 0x100_0000) as u8;
    r[16] = ip[0];
    r[17] = ip[1];
    r[18] = ip[2];
    r[19] = ip[3];
    r[20] = (port % 0x100) as u8;
    r[21] = (port / 0x100) as u8;
    proof {
        lemma_le32_bytes(u);
        lemma_le32_bytes(flags);
        assert(le32(r@, 8) == u as int);
        assert(le32(r@, 12) == flags as int);
        assert(r@.subrange(16, 20) =~= ip@);
    }
    r
}

pub open spec fn pow256(j: int) -> int
    decreases j,
{
    if j <= 0 { 1 } else { 256 * pow256(j - 1) }
}

proof fn lemma_byte(x: u64, i: int)
    requires
        0 <= i < 8,
    ensures
        ((x >> (8 * i as u64)) & 0xff) as u8 == ((x as int / pow256(i)) % 256) as u8,
{
    reveal_with_fuel(pow256, 9);
    let s = (8 * i) as u64;
    assert(s < 64);
    if i == 0 { assert((x >> 0u64) & 0xff == x % 256) by (bit_vector); }
    else if i == 1 { assert((x >> 8u64) & 0xff == (x / 0x100) % 256) by (bit_vector); }
    else if i == 2 { assert((x >> 16u64) & 0xff == (x / 0x1_0000) % 256) by (bit_vector); }
    else if i == 3 { assert((x >> 24u64) & 0xff == (x / 0x100_0000) % 256) by (bit_vector); }
    else if i == 4 { assert((x >> 32u64) & 0xff == (x / 0x1_0000_0000) % 256) by (bit_vector); }
    else if i == 5 { assert((x >> 40u64) & 0xff == (x / 0x100_0000_0000) % 256) by (bit_vector); }
    else if i == 6 { assert((x >> 48u64) & 0xff == (x / 0x1_0000_0000_0000) % 256) by (bit_vector); }
    else { assert((x >> 56u64) & 0xff == (x / 0x100_0000_0000_0000) % 256) by (bit_vector); }
}

proof fn lemma_le64_bytes(r: Seq<u8>, x: u64)
    requires
        r.len() == 32,
        forall|j: int| 0 <= j < 8 ==> r[j] == ((x as int / pow256(j)) % 256) as u8,
    ensures
        le64(r, 0) == x as int,
{
    reveal_with_fuel(pow256, 9);
    let b0 = x % 256;
    let b1 = (x / 0x100) % 256;
    let b2 = (x / 0x1_0000) % 256;
    let b3 = (x / 0x100_0000) % 256;
    let b4 = (x / 0x1_0000_0000) % 256;
    let b5 = (x / 0x100_0000_0000) % 256;
    let b6 = (x / 0x1_0000_0000_0000) % 256;
    let b7 = (x / 0x100_0000_0000_0000) % 256;
    assert(r[0] as int == b0 && r[1] as int == b1 && r[2] as int == b2 && r[3] as int == b3);
    assert(r[4] as int == b4 && r[5] as int == b5 && r[6] as int == b6 && r[7] as int == b7);
    assert(b0 + b1 * 0x100 + b2 * 0x1_0000 + b3 * 0x100_0000 + (b4 + b5 * 0x100 + b6 * 0x1_0000 + b7 * 0x100_0000) * 0x1_0000_0000 == x) by (bit_vector)
        requires
            b0 == x % 256, b1 == (x / 0x100) % 256, b2 == (x / 0x1_0000) % 256, b3 == (x / 0x100_0000) % 256,
            b4 == (x / 0x1_0000_0000) % 256, b5 == (x / 0x100_0000_0000) % 256,
            b6 == (x / 0x1_0000_0000_0000) % 256, b7 == (x / 0x100_0000_0000_0000) % 256;
}

proof fn lemma_le32_bytes(u: u32)
    ensures
        (u % 0x100) as int + ((u / 0x100) % 0x100) as int * 0x100 + ((u / 0x1_0000) % 0x100) as int * 0x1_0000
            + (u / 0x100_0000) as int * 0x100_0000 == u as int,
        u / 0x100_0000 < 0x100,
{
}

/// A registered ring: where it is, how big, and the core's own two indices.
pub struct Ring {
    pub base: u64,
    pub entries: u32,
    /// Next submission the core will read (the app's `sq_head` is a copy).
    pub sq_head: u32,
    /// Next completion slot the core will fill (the app's `cq_tail` is a copy).
    pub cq_tail: u32,
}

impl Ring {
    pub open spec fn wf(self) -> bool {
        pow2(self.entries) && self.base % 8 == 0 && self.base + area_size(self.entries) <= u64::MAX
    }

    pub open spec fn size(self) -> int {
        area_size(self.entries)
    }

    /// `[a, a + n)` lies inside the registered area.
    pub open spec fn inside(self, a: int, n: int) -> bool {
        self.base <= a && a + n <= self.base + self.size()
    }

    /// Register a ring of `entries` (a power of two up to 256) at `base`.
    pub fn new(base: u64, entries: u32) -> (r: Option<Ring>)
        ensures
            match r {
                Some(g) => g.wf() && g.base == base && g.entries == entries && g.sq_head == 0 && g.cq_tail == 0,
                None => !(pow2(entries) && base % 8 == 0 && base + area_size(entries) <= u64::MAX),
            },
    {
        let ok = entries == 1 || entries == 2 || entries == 4 || entries == 8 || entries == 16 || entries == 32
            || entries == 64 || entries == 128 || entries == 256;
        if !ok || base % 8 != 0 {
            return None;
        }
        let size = HDR + entries as u64 * (SQE + CQE);
        if base > u64::MAX - size {
            return None;
        }
        Some(Ring { base, entries, sq_head: 0, cq_tail: 0 })
    }

    pub fn size_bytes(&self) -> (r: u64)
        requires
            self.wf(),
        ensures
            r as int == self.size(),
    {
        HDR + self.entries as u64 * (SQE + CQE)
    }

    /// Where header field `f` (one of the five offsets) lives.
    pub fn field(&self, f: u64) -> (a: u64)
        requires
            self.wf(),
            f == SQ_TAIL || f == SQ_HEAD || f == CQ_TAIL || f == CQ_HEAD || f == ENTRIES,
        ensures
            a == self.base + f,
            self.inside(a as int, 4),
    {
        self.base + f
    }

    /// How many submissions are waiting, by the app's `sq_tail`; `None` if it
    /// claims more than the ring holds (the ring is broken: read nothing).
    pub fn sq_ready(&self, sq_tail: u32) -> (r: Option<u32>)
        requires
            self.wf(),
        ensures
            match r {
                Some(n) => n <= self.entries && plus(self.sq_head, n as int) == sq_tail,
                None => true,
            },
    {
        let n = sq_tail.wrapping_sub(self.sq_head);
        if n > self.entries {
            return None;
        }
        proof {
            assert(n as int == (sq_tail as int - self.sq_head as int) % 0x1_0000_0000int);
            assert(plus(self.sq_head, n as int) == sq_tail) by {
                lemma_add_mod_noop(self.sq_head as int, n as int, 0x1_0000_0000int);
            }
        }
        Some(n)
    }

    /// Take the next submission, if the app's `sq_tail` says there is one:
    /// the address of its entry (inside the area), and `sq_head` moves by one.
    pub fn next_sqe(&mut self, sq_tail: u32) -> (r: Option<u64>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).base == old(self).base,
            final(self).entries == old(self).entries,
            final(self).cq_tail == old(self).cq_tail,
            match r {
                Some(a) => final(self).sq_head == plus(old(self).sq_head, 1)
                    && a == old(self).base + HDR + slot(old(self).sq_head, old(self).entries) * SQE
                    && old(self).inside(a as int, SQE as int)
                    && a + SQE <= old(self).base + HDR + old(self).entries * SQE,
                None => final(self).sq_head == old(self).sq_head,
            },
    {
        match self.sq_ready(sq_tail) {
            Some(n) if n > 0 => {
                let i = self.sq_head % self.entries;
                let a = self.base + HDR + i as u64 * SQE;
                proof {
                    assert(i < self.entries);
                    assert(i as int * SQE + SQE <= self.entries * SQE) by (nonlinear_arith)
                        requires i < self.entries;
                }
                self.sq_head = self.sq_head.wrapping_add(1);
                Some(a)
            }
            _ => None,
        }
    }

    /// Room in the completion ring by the app's `cq_head` (0 if it claims
    /// more completions outstanding than the ring holds).
    pub fn cq_room(&self, cq_head: u32) -> (r: u32)
        requires
            self.wf(),
        ensures
            r <= self.entries,
            r > 0 ==> plus(cq_head, (self.entries - r) as int) == self.cq_tail,
    {
        let used = self.cq_tail.wrapping_sub(cq_head);
        if used > self.entries {
            return 0;
        }
        proof {
            assert(plus(cq_head, used as int) == self.cq_tail) by {
                lemma_add_mod_noop(cq_head as int, used as int, 0x1_0000_0000int);
            }
        }
        self.entries - used
    }

    /// A completion slot, only if the app has room by its `cq_head`. The slot
    /// is none of those holding completions the app has not consumed (the
    /// ones from `cq_head` up to `cq_tail`), and `cq_tail` moves by one.
    pub fn post(&mut self, cq_head: u32) -> (r: Option<u64>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).base == old(self).base,
            final(self).entries == old(self).entries,
            final(self).sq_head == old(self).sq_head,
            match r {
                Some(a) => {
                    &&& final(self).cq_tail == plus(old(self).cq_tail, 1)
                    &&& a == old(self).base + HDR + old(self).entries * SQE + slot(old(self).cq_tail, old(self).entries) * CQE
                    &&& old(self).inside(a as int, CQE as int)
                    &&& a >= old(self).base + HDR + old(self).entries * SQE
                    &&& exists|used: int| 0 <= used < old(self).entries
                        && plus(cq_head, used) == old(self).cq_tail
                        && forall|k: int| 0 <= k < used ==>
                            slot(#[trigger] plus(cq_head, k), old(self).entries) != slot(old(self).cq_tail, old(self).entries)
                },
                None => final(self).cq_tail == old(self).cq_tail,
            },
    {
        let room = self.cq_room(cq_head);
        if room == 0 {
            return None;
        }
        let i = self.cq_tail % self.entries;
        let a = self.base + HDR + self.entries as u64 * SQE + i as u64 * CQE;
        proof {
            let e = self.entries;
            let used = (e - room) as int;
            assert(i < e);
            assert(i as int * CQE + CQE <= e * CQE) by (nonlinear_arith)
                requires i < e;
            assert forall|k: int| 0 <= k < used implies
                slot(#[trigger] plus(cq_head, k), e) != slot(self.cq_tail, e) by {
                lemma_slots_differ(cq_head, k, used, e);
            }
        }
        self.cq_tail = self.cq_tail.wrapping_add(1);
        Some(a)
    }
}

} // verus!
