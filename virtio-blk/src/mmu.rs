//! Verified isolation: the aarch64 stage-1 page tables the core installs
//! before it runs the app at EL0 (QEMU `-M virt`, 4 KiB granule, 32-bit VA).
//!
//! `walk` is a model of what the MMU does with a virtual address: read the
//! level-1 descriptor, follow it to our level-2 table or take it as a 1 GiB
//! block, and decode the permission bits. `isolated` is the policy:
//!
//! * everything outside the app window is identity mapped (`pa == va`)
//! * the app window (`APP_START..APP_END`, the same virtual addresses in
//!   every process) maps to *that process's own* physical region
//!   (`pb + (va - APP_START)`); processes get disjoint regions
//! * the app (EL0) can read, write or execute **only** inside the app window
//! * the app region is never executable by the core (no ret2user)
//! * device memory (virtio, GIC, UART) is never accessible to the app and never executable
//! * the core region stays mapped for the core
//! * no descriptor is ever "wild" (a table pointer to memory we did not build)
//!
//! `build` returns tables for which `lemma_isolated` proves the policy for
//! every one of the 2^32 virtual addresses, for the physical region `pb` it is
//! given; `lemma_procs_disjoint` and `lemma_no_cross_process` then prove that
//! tables built for different processes can never reach each other's memory. The trusted assumption is that
//! the hardware walk matches `walk` (Arm ARM D8.3, block and table descriptor
//! formats) and that `install` puts the tables where TTBR0 points.

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

// ---------------------------------------------------------------- layout --

/// Core region: image, DMA buffers, core heap, staged app image.
pub const CORE_START: u64 = 0x4000_0000;
pub const CORE_END: u64 = 0x4800_0000;
/// App region: the only memory EL0 can touch.
pub const APP_START: u64 = 0x4800_0000;
pub const APP_END: u64 = 0x4c00_0000;

/// Level-2 block index (2 MiB each) of the regions inside the 1 GiB at 0x4000_0000.
pub const CORE_BLOCKS: u64 = 64;  // 0x4000_0000 .. 0x4800_0000
pub const APP_FIRST: u64 = 64;  // 0x4800_0000
pub const APP_LAST: u64 = 96;  // 0x4c00_0000 (exclusive)

/// Physical memory of the processes: process `k` owns
/// `[APP_PHYS0 + k * APP_SIZE, + APP_SIZE)`. Process 0 is where the single
/// app used to live, so its virtual and physical addresses coincide.
pub const APP_PHYS0: u64 = 0x4800_0000;
pub const APP_SIZE: u64 = 0x0400_0000;
pub const MAX_PROCS: u64 = 4;

/// `pb` is a legal physical base for a process region: 64 MiB aligned, above
/// the core's memory, and inside the 4 GiB the tables can address.
pub open spec fn region_ok(pb: u64) -> bool {
    &&& pb & 0x3ff_ffff == 0
    &&& CORE_END <= pb
    &&& pb + APP_SIZE <= 0x1_0000_0000
}

/// Physical base of process `k`.
pub open spec fn proc_pb(k: nat) -> nat { (APP_PHYS0 + k * APP_SIZE) as nat }

// ----------------------------------------------------- descriptor format --

pub const OA1: u64 = 0x0000_ffff_c000_0000;  // level-1 block output address, bits 47:30
pub const OA2: u64 = 0x0000_ffff_ffe0_0000;  // level-2 block output address, bits 47:21
pub const TBL: u64 = 0x0000_ffff_ffff_f000;  // next-level table address, bits 47:12

/// Normal memory (MAIR attr 1), inner shareable, accessed, EL0 read/write,
/// privileged-execute-never.
pub const APP_FLAGS: u64 = 0x0020_0000_0000_0745;
/// Normal memory, inner shareable, accessed, EL1 read/write only,
/// unprivileged-execute-never.
pub const CORE_FLAGS: u64 = 0x0040_0000_0000_0705;
/// 1 GiB at 0: Device-nGnRnE (MAIR attr 0), accessed, EL1 only, never executable.
pub const DEV_BLOCK: u64 = 0x0060_0000_0000_0401;

pub open spec fn valid(d: u64) -> bool { d & 1 == 1 }
pub open spec fn is_block(d: u64) -> bool { d & 3 == 1 }
/// AP[1]: EL0 may access.
pub open spec fn el0(d: u64) -> bool { d & 0x40 == 0x40 }
/// AP[2]: read-only.
pub open spec fn ro(d: u64) -> bool { d & 0x80 == 0x80 }
/// AttrIndx 0: device memory.
pub open spec fn device(d: u64) -> bool { d & 0x1c == 0 }
pub open spec fn pxn(d: u64) -> bool { d & 0x0020_0000_0000_0000 != 0 }
pub open spec fn uxn(d: u64) -> bool { d & 0x0040_0000_0000_0000 != 0 }

pub struct Access {
    pub pa: u64,
    pub el0_read: bool,
    pub el0_write: bool,
    /// Conservative: EL0 may fetch instructions whenever UXN is clear.
    pub el0_exec: bool,
    pub el1_exec: bool,
    pub device: bool,
}

pub enum Walk {
    Fault,
    Map(Access),
    /// A descriptor the model does not cover (e.g. a table pointer to memory
    /// we did not build). The policy forbids it.
    Wild,
}

pub open spec fn access(d: u64, pa: u64) -> Access {
    Access {
        pa,
        el0_read: el0(d),
        el0_write: el0(d) && !ro(d),
        el0_exec: !uxn(d),
        el1_exec: !pxn(d),
        device: device(d),
    }
}

/// The MMU's translation of `va` (< 2^32) with TTBR0 -> `l1`, whose table
/// descriptors may point only at `l2` (at physical address `l2_addr`).
pub open spec fn walk(l1: Seq<u64>, l2: Seq<u64>, l2_addr: u64, va: u64) -> Walk {
    let d = l1[(va >> 30u64) as int];
    if !valid(d) {
        Walk::Fault
    } else if is_block(d) {
        Walk::Map(access(d, (d & OA1) | (va & 0x3fff_ffffu64)))
    } else if d & TBL == l2_addr {
        let e = l2[((va >> 21u64) & 0x1ffu64) as int];
        if !valid(e) {
            Walk::Fault
        } else if is_block(e) {
            Walk::Map(access(e, (e & OA2) | (va & 0x1f_ffffu64)))
        } else {
            Walk::Wild
        }
    } else {
        Walk::Wild
    }
}

pub open spec fn in_app(va: u64) -> bool { APP_START <= va < APP_END }
pub open spec fn in_core(va: u64) -> bool { CORE_START <= va < CORE_END }

/// The isolation policy for one virtual address.
pub open spec fn isolated(w: Walk, va: u64, pb: u64) -> bool {
    match w {
        Walk::Wild => false,
        Walk::Fault => !in_core(va),
        Walk::Map(a) => {
            &&& in_app(va) ==> a.pa == (pb | (va & 0x3ff_ffffu64))
            &&& !in_app(va) ==> a.pa == va
            &&& (a.el0_read || a.el0_write || a.el0_exec) ==> in_app(va) && !a.device
            &&& in_app(va) ==> !a.el1_exec
            &&& a.device ==> !a.el0_exec && !a.el1_exec
        },
    }
}

// --------------------------------------------------------------- tables --

pub open spec fn block_base(j: u64) -> u64 { 0x4000_0000u64 | (j << 21u64) }

/// The physical block behind app-window entry `j` of a process whose region starts at `pb`.
pub open spec fn app_block(pb: u64, j: u64) -> u64 {
    pb | (block_base(j) & 0x3ff_ffffu64)
}

/// What `build` puts in level-2 entry `j`.
pub open spec fn l2_entry(pb: u64, j: u64) -> u64 {
    if APP_FIRST <= j < APP_LAST {
        app_block(pb, j) | APP_FLAGS
    } else if j < CORE_BLOCKS {
        block_base(j) | CORE_FLAGS
    } else {
        0
    }
}

pub open spec fn tables_ok(l1: Seq<u64>, l2: Seq<u64>, l2_addr: u64, pb: u64) -> bool {
    &&& l1.len() == 4
    &&& l2.len() == 512
    &&& l2_addr & 0xfff == 0
    &&& l2_addr < 0x1_0000_0000
    &&& l1[0] == DEV_BLOCK
    &&& l1[1] == l2_addr | 3
    &&& l1[2] == 0
    &&& l1[3] == 0
    &&& forall|j: int| 0 <= j < 512 ==> #[trigger] l2[j] == l2_entry(pb, j as u64)
}

/// Build the level-1 table (4 entries) and the level-2 table (512 entries)
/// that `install` will put at `l2_addr`.
pub fn build(l2_addr: u64, pb: u64) -> (r: (Vec<u64>, Vec<u64>))
    requires
        l2_addr & 0xfff == 0,
        l2_addr < 0x1_0000_0000,
        region_ok(pb),
    ensures
        tables_ok(r.0@, r.1@, l2_addr, pb),
{
    let mut l2: Vec<u64> = Vec::new();
    let mut j: u64 = 0;
    while j < 512
        invariant
            j <= 512,
            l2@.len() == j,
            forall|k: int| 0 <= k < j ==> #[trigger] l2@[k] == l2_entry(pb, k as u64),
        decreases 512 - j,
    {
        let base = 0x4000_0000u64 | (j << 21u64);
        let e = if APP_FIRST <= j && j < APP_LAST {
            (pb | (base & 0x3ff_ffffu64)) | APP_FLAGS
        } else if j < CORE_BLOCKS {
            base | CORE_FLAGS
        } else {
            0
        };
        l2.push(e);
        j = j + 1;
    }
    let mut l1: Vec<u64> = Vec::new();
    l1.push(DEV_BLOCK);
    l1.push(l2_addr | 3);
    l1.push(0);
    l1.push(0);
    (l1, l2)
}

// --------------------------------------------------------------- proofs --

proof fn lemma_dev(va: u64)
    requires
        va >> 30u64 == 0,
    ensures
        DEV_BLOCK & 1 == 1,
        DEV_BLOCK & 3 == 1,
        DEV_BLOCK & 0x40 == 0,
        DEV_BLOCK & 0x1c == 0,
        DEV_BLOCK & 0x0020_0000_0000_0000 != 0,
        DEV_BLOCK & 0x0040_0000_0000_0000 != 0,
        (DEV_BLOCK & OA1) | (va & 0x3fff_ffffu64) == va,
        va < CORE_START,
{
    assert(DEV_BLOCK & 1 == 1 && DEV_BLOCK & 3 == 1 && DEV_BLOCK & 0x40 == 0 && DEV_BLOCK & 0x1c == 0)
        by (bit_vector);
    assert(DEV_BLOCK & 0x0020_0000_0000_0000 != 0 && DEV_BLOCK & 0x0040_0000_0000_0000 != 0)
        by (bit_vector);
    assert((DEV_BLOCK & OA1) | (va & 0x3fff_ffffu64) == va && va < 0x4000_0000u64) by (bit_vector)
        requires
            va >> 30u64 == 0,
    ;
}

proof fn lemma_table(a: u64)
    requires
        a & 0xfff == 0,
        a < 0x1_0000_0000,
    ensures
        (a | 3) & 1 == 1,
        (a | 3) & 3 == 3,
        (a | 3) & TBL == a,
{
    assert((a | 3) & 1 == 1 && (a | 3) & 3 == 3 && (a | 3) & 0x0000_ffff_ffff_f000u64 == a)
        by (bit_vector)
        requires
            a & 0xfff == 0,
            a < 0x1_0000_0000,
    ;
}

/// Inside the 1 GiB at 0x4000_0000: the level-2 index of `va`, and which
/// region `va` is in, in terms of that index.
proof fn lemma_index(va: u64)
    requires
        va >> 30u64 == 1,
    ensures
        ((va >> 21u64) & 0x1ffu64) < 512,
        block_base((va >> 21u64) & 0x1ffu64) | (va & 0x1f_ffffu64) == va,
        block_base((va >> 21u64) & 0x1ffu64) & 0x1f_ffff == 0,
        block_base((va >> 21u64) & 0x1ffu64) < 0x1_0000_0000,
        in_app(va) <==> (APP_FIRST <= ((va >> 21u64) & 0x1ffu64) < APP_LAST),
        in_core(va) <==> ((va >> 21u64) & 0x1ffu64) < CORE_BLOCKS,
{
    let j = (va >> 21u64) & 0x1ffu64;
    assert(j < 512) by (bit_vector)
        requires
            j == (va >> 21u64) & 0x1ffu64,
    ;
    assert((0x4000_0000u64 | (j << 21u64)) | (va & 0x1f_ffffu64) == va) by (bit_vector)
        requires
            j == (va >> 21u64) & 0x1ffu64,
            va >> 30u64 == 1,
    ;
    assert((0x4000_0000u64 | (j << 21u64)) & 0x1f_ffff == 0 && (0x4000_0000u64 | (j << 21u64))
        < 0x1_0000_0000) by (bit_vector)
        requires
            j < 512,
    ;
    assert((0x4800_0000u64 <= va && va < 0x4c00_0000u64) <==> (64 <= j && j < 96)) by (bit_vector)
        requires
            j == (va >> 21u64) & 0x1ffu64,
            va >> 30u64 == 1,
    ;
    assert((0x4000_0000u64 <= va && va < 0x4800_0000u64) <==> j < 64) by (bit_vector)
        requires
            j == (va >> 21u64) & 0x1ffu64,
            va >> 30u64 == 1,
    ;
}

proof fn lemma_app_block(b: u64)
    requires
        b & 0x1f_ffff == 0,
        b < 0x1_0000_0000,
    ensures
        (b | APP_FLAGS) & 1 == 1,
        (b | APP_FLAGS) & 3 == 1,
        (b | APP_FLAGS) & 0x40 == 0x40,
        (b | APP_FLAGS) & 0x1c != 0,
        (b | APP_FLAGS) & 0x0020_0000_0000_0000 != 0,
        (b | APP_FLAGS) & OA2 == b,
{
    assert((b | APP_FLAGS) & 1 == 1 && (b | APP_FLAGS) & 3 == 1 && (b | APP_FLAGS) & 0x40 == 0x40
        && (b | APP_FLAGS) & 0x1c != 0 && (b | APP_FLAGS) & 0x0020_0000_0000_0000 != 0
        && (b | APP_FLAGS) & OA2 == b) by (bit_vector)
        requires
            b & 0x1f_ffff == 0,
            b < 0x1_0000_0000,
    ;
}

proof fn lemma_core_block(b: u64)
    requires
        b & 0x1f_ffff == 0,
        b < 0x1_0000_0000,
    ensures
        (b | CORE_FLAGS) & 1 == 1,
        (b | CORE_FLAGS) & 3 == 1,
        (b | CORE_FLAGS) & 0x40 == 0,
        (b | CORE_FLAGS) & 0x1c != 0,
        (b | CORE_FLAGS) & 0x0040_0000_0000_0000 != 0,
        (b | CORE_FLAGS) & OA2 == b,
{
    assert((b | CORE_FLAGS) & 1 == 1 && (b | CORE_FLAGS) & 3 == 1 && (b | CORE_FLAGS) & 0x40 == 0
        && (b | CORE_FLAGS) & 0x1c != 0 && (b | CORE_FLAGS) & 0x0040_0000_0000_0000 != 0
        && (b | CORE_FLAGS) & OA2 == b) by (bit_vector)
        requires
            b & 0x1f_ffff == 0,
            b < 0x1_0000_0000,
    ;
}

/// Inside the app window: the physical block behind `va`'s level-2 entry is
/// 2 MiB aligned and addressable, and the translated address is
/// `pb | (va & 0x3ff_ffff)`, which lies in the region `[pb, pb + APP_SIZE)`.
proof fn lemma_app_phys(pb: u64, va: u64)
    requires
        region_ok(pb),
        va >> 30u64 == 1,
        in_app(va),
    ensures
        app_block(pb, (va >> 21u64) & 0x1ffu64) & 0x1f_ffff == 0,
        app_block(pb, (va >> 21u64) & 0x1ffu64) < 0x1_0000_0000,
        app_block(pb, (va >> 21u64) & 0x1ffu64) | (va & 0x1f_ffffu64) == (pb | (va & 0x3ff_ffffu64)),
        pb <= (pb | (va & 0x3ff_ffffu64)) < pb + APP_SIZE,
{
    let j = (va >> 21u64) & 0x1ffu64;
    assert(block_base(j) == (0x4000_0000u64 | (j << 21u64)));
    assert(
        (pb | ((0x4000_0000u64 | (j << 21u64)) & 0x3ff_ffffu64)) & 0x1f_ffff == 0
        && (pb | ((0x4000_0000u64 | (j << 21u64)) & 0x3ff_ffffu64)) < 0x1_0000_0000u64
        && (pb | ((0x4000_0000u64 | (j << 21u64)) & 0x3ff_ffffu64)) | (va & 0x1f_ffffu64) == (pb | (va & 0x3ff_ffffu64))
        && pb <= (pb | (va & 0x3ff_ffffu64)) && (pb | (va & 0x3ff_ffffu64)) < pb + 0x0400_0000u64
    ) by (bit_vector)
        requires
            j == (va >> 21u64) & 0x1ffu64,
            va >> 30u64 == 1,
            0x4800_0000u64 <= va && va < 0x4c00_0000u64,
            pb & 0x3ff_ffff == 0,
            pb <= 0x1_0000_0000u64,
            pb + 0x0400_0000u64 <= 0x1_0000_0000u64,
    ;
}

/// **The isolation theorem**: with the tables `build` makes, every one of
/// the 2^32 virtual addresses satisfies the policy.
pub proof fn lemma_isolated(l1: Seq<u64>, l2: Seq<u64>, l2_addr: u64, pb: u64, va: u64)
    requires
        tables_ok(l1, l2, l2_addr, pb),
        region_ok(pb),
        va < 0x1_0000_0000,
    ensures
        isolated(walk(l1, l2, l2_addr, va), va, pb),
{
    let i = va >> 30u64;
    assert(i < 4) by (bit_vector)
        requires
            i == va >> 30u64,
            va < 0x1_0000_0000,
    ;
    if i == 0 {
        lemma_dev(va);
    } else if i == 1 {
        lemma_table(l2_addr);
        lemma_index(va);
        let j = (va >> 21u64) & 0x1ffu64;
        let b = block_base(j);
        assert(l2[j as int] == l2_entry(pb, j));
        if APP_FIRST <= j < APP_LAST {
            lemma_app_phys(pb, va);
            lemma_app_block(app_block(pb, j));
        } else if j < CORE_BLOCKS {
            lemma_core_block(b);
        } else {
            assert(0u64 & 1 == 0) by (bit_vector);
        }
    } else {
        assert(0u64 & 1 == 0) by (bit_vector);
        assert(va >= 0x8000_0000u64) by (bit_vector)
            requires
                i == va >> 30u64,
                i >= 2,
        ;
    }
}

/// Every address the app can reach is in the app region, and the core
/// region is closed to it.
pub proof fn lemma_app_reach(l1: Seq<u64>, l2: Seq<u64>, l2_addr: u64, pb: u64)
    requires
        tables_ok(l1, l2, l2_addr, pb),
        region_ok(pb),
    ensures
        forall|va: u64|
            va < 0x1_0000_0000 ==> #[trigger] isolated(walk(l1, l2, l2_addr, va), va, pb),
{
    assert forall|va: u64| va < 0x1_0000_0000 implies #[trigger] isolated(walk(l1, l2, l2_addr, va), va, pb) by {
        lemma_isolated(l1, l2, l2_addr, pb, va);
    }
}

/// App memory is readable and writable by the app itself: so a syscall that
/// touches only `in_app` addresses never does more than the app could.
pub proof fn lemma_app_rw(l1: Seq<u64>, l2: Seq<u64>, l2_addr: u64, pb: u64, va: u64)
    requires
        tables_ok(l1, l2, l2_addr, pb),
        region_ok(pb),
        in_app(va),
    ensures
        walk(l1, l2, l2_addr, va) matches Walk::Map(a) && a.el0_read && a.el0_write
            && a.pa == (pb | (va & 0x3ff_ffffu64)),
{
    assert(va >> 30u64 == 1) by (bit_vector)
        requires
            0x4800_0000u64 <= va && va < 0x4c00_0000u64,
    ;
    lemma_table(l2_addr);
    lemma_index(va);
    let j = (va >> 21u64) & 0x1ffu64;
    lemma_app_phys(pb, va);
    lemma_app_block(app_block(pb, j));
    assert(l2[j as int] == l2_entry(pb, j));
    assert((app_block(pb, j) | APP_FLAGS) & 0x80 == 0) by (bit_vector)
        requires
            app_block(pb, j) & 0x1f_ffff == 0,
    ;
}

// ----------------------------------------------------- several processes --

/// The regions of two different processes never overlap.
pub proof fn lemma_procs_disjoint(k: nat, m: nat)
    requires
        k != m,
    ensures
        proc_pb(k) + APP_SIZE <= proc_pb(m) || proc_pb(m) + APP_SIZE <= proc_pb(k),
{
    if k < m {
        assert(m * APP_SIZE >= (k + 1) * APP_SIZE) by (nonlinear_arith)
            requires
                m >= k + 1,
        ;
    } else {
        assert(k * APP_SIZE >= (m + 1) * APP_SIZE) by (nonlinear_arith)
            requires
                k >= m + 1,
        ;
    }
}

/// Process `k`'s region is a legal region as long as `k < MAX_PROCS`.
pub proof fn lemma_proc_region_ok(k: nat)
    requires
        k < MAX_PROCS,
    ensures
        region_ok(proc_pb(k) as u64),
{
    assert(k * APP_SIZE <= 3 * APP_SIZE) by (nonlinear_arith)
        requires
            k <= 3,
    ;
    let pb = proc_pb(k) as u64;
    assert(pb % 0x0400_0000 == 0) by (nonlinear_arith)
        requires
            pb == APP_PHYS0 + k * APP_SIZE,
    ;
    assert(pb & 0x3ff_ffff == pb % 0x0400_0000) by (bit_vector);
}

/// Physical base of process `k`'s region, the one `build` is given.
pub fn proc_base(k: u64) -> (r: u64)
    requires
        k < MAX_PROCS,
    ensures
        r == proc_pb(k as nat),
        region_ok(r),
{
    proof {
        lemma_proc_region_ok(k as nat);
        assert(k * APP_SIZE <= 3 * APP_SIZE) by (nonlinear_arith)
            requires
                k <= 3,
        ;
    }
    APP_PHYS0 + k * APP_SIZE
}

/// **No process can reach another's memory.** With the tables of process
/// `p` (physical base `proc_pb(p)`), anything EL0 can read, write or execute
/// lies inside `p`'s own region; so it is never inside the region of another
/// process `q`, and never in the core's memory or the device window.
pub proof fn lemma_no_cross_process(
    l1: Seq<u64>,
    l2: Seq<u64>,
    l2_addr: u64,
    p: nat,
    q: nat,
    va: u64,
)
    requires
        p < MAX_PROCS,
        q < MAX_PROCS,
        p != q,
        tables_ok(l1, l2, l2_addr, proc_pb(p) as u64),
        va < 0x1_0000_0000,
    ensures
        walk(l1, l2, l2_addr, va) matches Walk::Map(a) ==> ((a.el0_read || a.el0_write || a.el0_exec)
            ==> (proc_pb(p) <= a.pa < proc_pb(p) + APP_SIZE && !(proc_pb(q) <= a.pa < proc_pb(q)
            + APP_SIZE) && !(CORE_START <= a.pa < CORE_END) && !a.device)),
{
    lemma_proc_region_ok(p);
    lemma_procs_disjoint(p, q);
    lemma_isolated(l1, l2, l2_addr, proc_pb(p) as u64, va);
    if walk(l1, l2, l2_addr, va) matches Walk::Map(a) && (a.el0_read || a.el0_write || a.el0_exec) {
        assert(va >> 30u64 == 1) by (bit_vector)
            requires
                0x4800_0000u64 <= va && va < 0x4c00_0000u64,
        ;
        lemma_app_phys(proc_pb(p) as u64, va);
    }
}

} // verus!
