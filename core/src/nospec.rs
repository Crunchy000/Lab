//! Speculation hardening (Spectre variant 1, bounds-check bypass).
//!
//! A bounds check is a conditional branch, and the processor predicts it.
//! While the prediction is being resolved it may run the code behind the
//! check with an index the check would have refused. If that code then
//! loads through what it read (`table[i].ptr->field`), the cache keeps a
//! trace of a value from outside the table, and a process that chose `i`
//! can time its way to that value. The fix is Arm's: after the check,
//! recompute the index with a conditional select, which the processor does
//! not predict, followed by `CSDB`, which keeps a later instruction from
//! using a select whose condition was itself still predicted. Then even on
//! the wrong path the index is in bounds (it is 0). On x86-64 a `cmov` is
//! not predicted either and needs no barrier.
//!
//! Proven: `index(i, len)` is `i` when `i < len` and 0 otherwise, so code
//! that has already checked `i < len` sees no change at all (Verus knows
//! `index(i, len) == i` there). Trusted: that the instruction sequence
//! below is what Arm's guidance says it must be, and that the compiler
//! does not turn the check that follows back into a branch the select
//! would depend on (the select is inline assembly, which the compiler can
//! neither see through nor reorder around).
//!
//! The processor model behind the choice of `bhb` (which vector table each
//! core enters the core through) is here too, as plain data with unit
//! tests (`unit/src/tests/nospec.rs`): it is the table Linux keeps of
//! which Arm cores need what (`arch/arm64/kernel/proton-pack.c`).

#![allow(unused_imports)]

use vstd::prelude::*;

verus! {

/// `i` if `i < len`, else 0, with no branch the processor could predict.
#[verifier::external_body]
#[inline(always)]
pub fn index(i: usize, len: usize) -> (r: usize)
    ensures
        r == if i < len { i } else { 0 },
{
    imp::index(i, len)
}

} // verus!

mod imp {
    #[cfg(target_arch = "aarch64")]
    #[inline(always)]
    pub fn index(i: usize, len: usize) -> usize {
        let r: usize;
        // Safety: registers only.
        unsafe {
            core::arch::asm!(
                "cmp {i}, {len}",
                "csel {r}, {i}, xzr, lo",
                "csdb",
                i = in(reg) i, len = in(reg) len, r = lateout(reg) r,
                options(nomem, nostack),
            )
        };
        r
    }

    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    pub fn index(i: usize, len: usize) -> usize {
        let mut r: usize = i;
        // Safety: registers only.
        unsafe {
            core::arch::asm!(
                "cmp {r}, {len}",
                "cmovae {r}, {zero}",
                r = inout(reg) r, len = in(reg) len, zero = in(reg) 0usize,
                options(nomem, nostack),
            )
        };
        r
    }

    // The browser build: a wasm engine's own bounds checks are its business.
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    #[inline(always)]
    pub fn index(i: usize, len: usize) -> usize {
        if i < len { i } else { 0 }
    }
}

/// An address the core is about to copy to or from on a process's behalf,
/// already checked to lie with its `len` bytes inside `[lo, hi)`: the same
/// address, or `lo` on a path the processor only predicted, so that a
/// copy started there before the check resolved still reads and writes
/// only the process's own window (`sys.rs`). No branch, and on aarch64 a
/// `CSDB` after the select.
#[inline(always)]
pub fn window(addr: u64, len: u64, lo: u64, hi: u64) -> u64 {
    #[cfg(target_arch = "aarch64")]
    {
        let r: u64;
        // Safety: registers only. last = hi - len, or 0 if len > hi; the
        // address stays when lo <= addr <= last.
        unsafe {
            core::arch::asm!(
                "subs {last}, {hi}, {len}",
                "csel {last}, {last}, xzr, hs",
                "cmp {a}, {lo}",
                "ccmp {a}, {last}, #2, hs",
                "csel {r}, {a}, {lo}, ls",
                "csdb",
                a = in(reg) addr, len = in(reg) len, lo = in(reg) lo, hi = in(reg) hi,
                last = out(reg) _, r = lateout(reg) r,
                options(nomem, nostack),
            )
        };
        r
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let last = hi.saturating_sub(len);
        if lo <= addr && addr <= last { addr } else { lo }
    }
}

/// How a core keeps a process's branch history from steering the core's
/// own indirect branches (Spectre-BHB, CVE-2022-23960), on the way in from
/// EL0: by the vector table it takes its exceptions through.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Bhb {
    /// Nothing to do: the processor says so (`ECBHB`, or `CSV2_3`), or it
    /// is a core Arm lists as unaffected.
    None,
    /// `CLRBHB` (FEAT_CLRBHB) then `ISB`.
    Clear,
    /// Arm's loop of `k` taken branches then `DSB NSH; ISB`, which
    /// overwrites the history; `k` is per core design.
    Loop(u8),
    /// A core this table does not know, with no feature saying it is
    /// safe: the longest loop (132), which covers every core Arm lists.
    Unknown,
}

/// MIDR_EL1's implementer and part number.
pub fn part(midr: u64) -> (u8, u16) {
    (((midr >> 24) & 0xff) as u8, ((midr >> 4) & 0xfff) as u16)
}

/// The cores the core is run on and tested on, by MIDR part (implementer
/// Arm, 0x41): their names, for the boot log.
pub fn name(midr: u64) -> &'static str {
    match part(midr) {
        (0x41, 0xd07) => "Cortex-A57",
        (0x41, 0xd08) => "Cortex-A72",
        (0x41, 0xd03) => "Cortex-A53",
        (0x41, 0xd0b) => "Cortex-A76",
        (0x41, 0xd0c) => "Neoverse N1",
        (0x41, 0xd40) => "Neoverse V1",
        (0x41, 0xd49) => "Neoverse N2",
        (0x41, 0xd4f) => "Neoverse V2",
        (0x41, 0xd84) => "Neoverse V3",
        (0x41, 0xd8e) => "Neoverse N3",
        (0, _) => "QEMU's -cpu max (implementer 0)",
        _ => "another core",
    }
}

/// The 4-bit ID register field at `shift`.
pub fn field(reg: u64, shift: u32) -> u8 {
    ((reg >> (shift & 63)) & 0xf) as u8
}

/// What a core with these ID registers needs against Spectre-BHB, in
/// Linux's order (`spectre_bhb_enable_mitigation`): unaffected by its ID
/// registers or by name; else ECBHB; else CLRBHB; else the loop for its
/// design; else the longest loop.
///
/// `pfr0` is ID_AA64PFR0_EL1 (CSV2 in bits 59:56), `mmfr1`
/// ID_AA64MMFR1_EL1 (ECBHB in 63:60), `isar2` ID_AA64ISAR2_EL1 (CLRBHB in
/// 31:28).
pub fn bhb(midr: u64, pfr0: u64, mmfr1: u64, isar2: u64) -> Bhb {
    if field(pfr0, 56) >= 3 || field(mmfr1, 60) >= 1 {
        return Bhb::None;
    }
    let (imp, p) = part(midr);
    if imp == 0x41 && matches!(p, 0xd04 | 0xd03 | 0xd05 | 0xd46 | 0xd80) {
        return Bhb::None; // Cortex-A35, A53, A55, A510, A520: in-order, unaffected
    }
    if field(isar2, 28) >= 1 {
        return Bhb::Clear;
    }
    if imp != 0x41 {
        return Bhb::Unknown;
    }
    match p {
        0xd4e | 0xd4f => Bhb::Loop(132),                 // Cortex-X3, Neoverse V2
        0xd4d | 0xd81 | 0xd89 => Bhb::Loop(38),          // Cortex-A715, A720, A720AE
        0xd41 | 0xd42 | 0xd4b | 0xd44 | 0xd4c | 0xd47 | 0xd48 | 0xd49 | 0xd40 => Bhb::Loop(32), // A78, A78AE, A78C, X1, X1C, A710, X2, Neoverse N2, V1
        0xd0b | 0xd0e | 0xd0d | 0xd0c => Bhb::Loop(24), // Cortex-A76, A76AE, A77, Neoverse N1
        0xd07 | 0xd08 => Bhb::Loop(8),                   // Cortex-A57, A72
        _ => Bhb::Unknown,
    }
}

/// The loop lengths there are vector tables for (`guest/asm/el0.S`): a
/// `Loop(k)` runs the shortest table loop of at least `k`, `Unknown` the
/// longest.
pub const LOOPS: [u8; 5] = [8, 24, 32, 38, 132];

/// The table loop a plan runs, or `None` for the tables with no loop.
pub fn loop_len(b: Bhb) -> Option<u8> {
    match b {
        Bhb::Loop(k) => LOOPS.iter().copied().find(|&n| n >= k).or(Some(132)),
        Bhb::Unknown => Some(132),
        _ => None,
    }
}
