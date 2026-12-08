//! Verified confinement of a VM: the stage-2 tables the core builds for a
//! guest (`guest/vm.rs`) map guest physical addresses (IPAs) only onto that
//! VM's own memory units.
//!
//! `walk` is a model of what the MMU does with an IPA under `VTCR`: a 32-bit
//! IPA space (T0SZ = 32), 4 KiB granule, the walk starting at level 1 with
//! four entries; a level-1 descriptor is a 1 GiB block or points to a
//! level-2 table, and a level-2 descriptor is a 2 MiB block (or points to a
//! level-3 table, which the model does not follow: `Unknown`). Anything not
//! valid faults, and the fault comes to the core (`vm.rs` stops the guest).
//!
//! `confined` is the policy: an IPA either faults, or lies in the guest's
//! RAM (`RAM_IPA` up, the size of its units) and maps to the same offset in
//! the unit that backs it, `pbs[(ipa - RAM_IPA) / APP_SIZE]`. No IPA leads
//! to a table the core did not build. `build` makes the tables and
//! `lemma_confined` proves the policy for every one of the 2^64 IPAs.
//!
//! With `mmu::lemma_no_cross_process` (processes have disjoint units) this
//! is what keeps one VM out of the core's memory, another process's and
//! another VM's. Trusted: the hardware's stage-2 walk matches `walk` with
//! `VTCR` as configured (Arm ARM D8.3; `lemma_vtcr` checks the fields `walk`
//! relies on), and the core installs exactly these tables where VTTBR_EL2
//! points while the guest runs (`vm.rs`, `enter`).

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

use crate::mmu::{APP_SIZE, MAX_UNITS, OA1, OA2, TBL};

verus! {

/// Where the guest's RAM starts (QEMU `virt`'s layout, which Linux knows).
pub const RAM_IPA: u64 = 0x4000_0000;

/// A stage-2 2 MiB block: Normal write-back memory (MemAttr 0b1111),
/// read/write (S2AP 0b11), inner shareable, accessed.
pub const S2_BLOCK: u64 = 0x7fd;

/// VTCR_EL2: T0SZ 32 (4 GiB of IPA), SL0 1 (start at level 1), inner and
/// outer write-back table walks, inner shareable, 4 KiB granule, a 40-bit
/// physical address size, RES1 bit 31.
pub const VTCR: u64 = 0x8002_3560;

/// The fields of `VTCR` that `walk` assumes.
pub proof fn lemma_vtcr()
    ensures
        VTCR & 0x3f == 32,  // T0SZ: IPA bits 31:0, so the level-1 index is ipa[31:30]
        (VTCR >> 6u64) & 3 == 1,  // SL0, with a 4 KiB granule: start at level 1
        (VTCR >> 14u64) & 3 == 0,  // TG0: 4 KiB granule
        (VTCR >> 16u64) & 7 == 2,  // PS: 40 bits, more than any unit's address
{
    assert(VTCR & 0x3f == 32) by (bit_vector);
    assert((VTCR >> 6u64) & 3 == 1) by (bit_vector);
    assert((VTCR >> 14u64) & 3 == 0) by (bit_vector);
    assert((VTCR >> 16u64) & 7 == 2) by (bit_vector);
}

pub enum S2 {
    Fault,
    Pa(u64),
    /// Through a table the model does not follow (a level-2 table
    /// descriptor, or a level-1 one that is not ours).
    Unknown,
}

/// The stage-2 walk of `ipa` through level-1 table `l1` (four entries) and
/// the level-2 table `l2` the core put at `l2_addr`.
pub open spec fn walk(l1: Seq<u64>, l2: Seq<u64>, l2_addr: u64, ipa: u64) -> S2 {
    if ipa >= 0x1_0000_0000 {
        S2::Fault
    } else {
        let d1 = l1[(ipa >> 30u64) as int];
        if d1 & 1 == 0 {
            S2::Fault
        } else if d1 & 3 == 1 {
            S2::Pa((d1 & OA1) | (ipa & 0x3fff_ffff))
        } else if d1 & TBL != l2_addr {
            S2::Unknown
        } else {
            let d2 = l2[((ipa >> 21u64) & 0x1ff) as int];
            if d2 & 1 == 0 {
                S2::Fault
            } else if d2 & 3 == 1 {
                S2::Pa((d2 & OA2) | (ipa & 0x1f_ffff))
            } else {
                S2::Unknown
            }
        }
    }
}

/// The guest's RAM is all of its units, one after the other from `RAM_IPA`.
pub open spec fn ram_of(pbs: Seq<u64>) -> int { pbs.len() * APP_SIZE }

/// The policy for one IPA: a fault, or the same offset in the unit that
/// backs it.
pub open spec fn confined(w: S2, ipa: u64, pbs: Seq<u64>) -> bool {
    match w {
        S2::Fault => true,
        S2::Pa(pa) => {
            &&& RAM_IPA <= ipa
            &&& ipa - RAM_IPA < ram_of(pbs)
            &&& pa == pbs[(ipa - RAM_IPA) / APP_SIZE as int] + (ipa - RAM_IPA) % APP_SIZE as int
        },
        S2::Unknown => false,
    }
}

/// Level-2 entry `j` for a VM with units `pbs`: block `j % 32` of unit
/// `j / 32`, or nothing past its RAM.
pub open spec fn l2_entry(pbs: Seq<u64>, j: int) -> u64 {
    if j < pbs.len() * 32 {
        ((pbs[j / 32] + (j % 32) * 0x20_0000) as u64) | S2_BLOCK
    } else {
        0
    }
}

pub open spec fn tables_ok(l1: Seq<u64>, l2: Seq<u64>, l2_addr: u64, pbs: Seq<u64>) -> bool {
    &&& crate::mmu::units_ok(pbs)
    &&& l1.len() == 4
    &&& l2.len() == 512
    &&& l2_addr & 0xfff == 0
    &&& l2_addr < 0x1_0000_0000_0000
    &&& l1[0] == 0
    &&& l1[1] == l2_addr | 3
    &&& l1[2] == 0
    &&& l1[3] == 0
    &&& forall|j: int| 0 <= j < 512 ==> #[trigger] l2[j] == l2_entry(pbs, j)
}

/// `build`'s precondition, for an unverified caller to check first.
pub fn may_build(l2_addr: u64, pbs: &Vec<u64>) -> (r: bool)
    ensures
        r == (crate::mmu::units_ok(pbs@) && l2_addr & 0xfff == 0 && l2_addr < 0x1_0000_0000_0000),
{
    if l2_addr & 0xfff != 0 || l2_addr >= 0x1_0000_0000_0000 || pbs.len() < 1 || pbs.len() as u64 > MAX_UNITS {
        return false;
    }
    let mut u: usize = 0;
    while u < pbs.len()
        invariant
            u <= pbs@.len(),
            forall|k: int| 0 <= k < u ==> #[trigger] crate::mmu::region_ok(pbs@[k]),
        decreases pbs@.len() - u,
    {
        let pb = pbs[u];
        if pb & 0x3ff_ffff != 0 || pb < crate::mmu::CORE_END || pb > crate::mmu::PA_LIMIT - APP_SIZE {
            proof {
                assert(!crate::mmu::region_ok(pbs@[u as int]));
            }
            return false;
        }
        u = u + 1;
    }
    true
}

/// The level-1 table (four entries) and the level-2 table (512) for a VM
/// whose units are `pbs`, the level-2 table to be put at `l2_addr`.
pub fn build(l2_addr: u64, pbs: &Vec<u64>) -> (r: (Vec<u64>, Vec<u64>))
    requires
        crate::mmu::units_ok(pbs@),
        l2_addr & 0xfff == 0,
        l2_addr < 0x1_0000_0000_0000,
    ensures
        tables_ok(r.0@, r.1@, l2_addr, pbs@),
{
    let n = pbs.len() as u64;
    let mut l2: Vec<u64> = Vec::new();
    let mut j: u64 = 0;
    while j < 512
        invariant
            j <= 512,
            n == pbs@.len(),
            crate::mmu::units_ok(pbs@),
            l2@.len() == j,
            forall|k: int| 0 <= k < j ==> #[trigger] l2@[k] == l2_entry(pbs@, k),
        decreases 512 - j,
    {
        let e = if j < n * 32 {
            let u = j / 32;
            assert(crate::mmu::region_ok(pbs@[u as int]));
            let pb = pbs[u as usize];
            ((pb + (j % 32) * 0x20_0000) as u64) | S2_BLOCK
        } else {
            0
        };
        l2.push(e);
        j = j + 1;
    }
    let mut l1: Vec<u64> = Vec::new();
    l1.push(0);
    l1.push(l2_addr | 3);
    l1.push(0);
    l1.push(0);
    proof {
        assert((l2_addr | 3) & 0xfff == 3 && (l2_addr | 3) & TBL == l2_addr) by (bit_vector)
            requires
                l2_addr & 0xfff == 0,
                l2_addr < 0x1_0000_0000_0000,
        ;
    }
    (l1, l2)
}

/// A block of unit `pb`, `b` blocks in, as a descriptor: its output address
/// is the block's base, and it is a block.
proof fn lemma_block(pb: u64, b: u64, low: u64)
    requires
        crate::mmu::region_ok(pb),
        b < 32,
        low < 0x20_0000,
    ensures
        ((pb + b * 0x20_0000) as u64 | S2_BLOCK) & 3 == 1,
        ((pb + b * 0x20_0000) as u64 | S2_BLOCK) & 1 == 1,
        (((pb + b * 0x20_0000) as u64 | S2_BLOCK) & OA2) | low == pb + b * 0x20_0000 + low,
{
    let base = (pb + b * 0x20_0000) as u64;
    assert(b * 0x20_0000 < APP_SIZE) by (nonlinear_arith)
        requires
            b < 32,
    ;
    assert(base == pb + b * 0x20_0000);
    // pb is 64 MiB aligned and below 2^40, b * 2 MiB below 64 MiB: the sum
    // is 2 MiB aligned and below 2^40.
    assert(base & 0x1f_ffff == 0 && base < 0x100_0000_0000) by (bit_vector)
        requires
            pb & 0x3ff_ffff == 0,
            pb + 0x0400_0000 <= 0x100_0000_0000,
            b < 32,
            base == pb + b * 0x20_0000,
    ;
    assert((base | S2_BLOCK) & 3 == 1 && (base | S2_BLOCK) & 1 == 1) by (bit_vector)
        requires
            base & 0x1f_ffff == 0,
    ;
    assert(((base | S2_BLOCK) & OA2) | low == base + low) by (bit_vector)
        requires
            base & 0x1f_ffff == 0,
            base < 0x100_0000_0000,
            low < 0x20_0000,
    ;
}

/// Confinement, for every IPA.
pub proof fn lemma_confined(l1: Seq<u64>, l2: Seq<u64>, l2_addr: u64, pbs: Seq<u64>, ipa: u64)
    requires
        tables_ok(l1, l2, l2_addr, pbs),
    ensures
        confined(walk(l1, l2, l2_addr, ipa), ipa, pbs),
{
    if ipa >= 0x1_0000_0000 {
        return;
    }
    let i1 = ipa >> 30u64;
    assert(i1 < 4) by (bit_vector)
        requires
            ipa < 0x1_0000_0000,
            i1 == ipa >> 30u64,
    ;
    if i1 != 1 {
        assert(l1[i1 as int] == 0);
        assert(0u64 & 1 == 0) by (bit_vector);
        return;
    }
    let d1 = l1[1];
    assert(d1 & 1 == 1 && d1 & 3 == 3 && d1 & TBL == l2_addr) by (bit_vector)
        requires
            d1 == l2_addr | 3,
            l2_addr & 0xfff == 0,
            l2_addr < 0x1_0000_0000_0000,
    ;
    let j = (ipa >> 21u64) & 0x1ff;
    let low = ipa & 0x1f_ffff;
    // ipa is in [1 GiB, 2 GiB): ipa - RAM_IPA = j * 2 MiB + low.
    assert(ipa - RAM_IPA == j * 0x20_0000 + low && j < 512 && low < 0x20_0000) by (bit_vector)
        requires
            i1 == ipa >> 30u64,
            i1 == 1,
            j == (ipa >> 21u64) & 0x1ff,
            low == ipa & 0x1f_ffff,
    ;
    let d2 = l2[j as int];
    if j >= pbs.len() * 32 {
        assert(d2 == 0);
        assert(0u64 & 1 == 0) by (bit_vector);
        return;
    }
    let u = j / 32;
    let b = j % 32;
    assert(0 <= u < pbs.len());
    assert(crate::mmu::region_ok(pbs[u as int]));
    lemma_block(pbs[u as int], b, low);
    let off = ipa - RAM_IPA;
    assert(off == u * APP_SIZE + (b * 0x20_0000 + low)) by (nonlinear_arith)
        requires
            off == j * 0x20_0000 + low,
            u == j / 32,
            b == j % 32,
            APP_SIZE == 32 * 0x20_0000,
    ;
    assert(b * 0x20_0000 + low < APP_SIZE) by (nonlinear_arith)
        requires
            b < 32,
            low < 0x20_0000,
    ;
    assert(off / APP_SIZE as int == u && off % APP_SIZE as int == b * 0x20_0000 + low) by (nonlinear_arith)
        requires
            off == u * APP_SIZE + (b * 0x20_0000 + low),
            0 <= b * 0x20_0000 + low < APP_SIZE,
            u >= 0,
            APP_SIZE > 0,
    ;
    assert(off < ram_of(pbs)) by (nonlinear_arith)
        requires
            off == j * 0x20_0000 + low,
            j < pbs.len() * 32,
            low < 0x20_0000,
            ram_of(pbs) == pbs.len() * APP_SIZE,
            APP_SIZE == 32 * 0x20_0000,
    ;
}

} // verus!
