//! Verified ELF check: what the core reads from a program image before it
//! loads it into a process.
//!
//! At boot the images are the operator's (or a signed bundle's payload).
//! After boot, a tenant's control task can hand the core a new image for one
//! of its own processes (`envelope.rs`, the LOAD call), so the bytes come
//! from a running EL0 task and nothing about them is trusted: the header may
//! lie about every offset, count and length.
//!
//! Proven, for every byte string:
//!
//! * **Total.** `check` never reads outside the bytes, never overflows and
//!   never panics, whatever the header and program headers claim. (This is
//!   what lets the core run it after boot: `tools/panic_audit.py` needs every
//!   path from the scheduler to be free of panics.)
//! * **Every segment fits.** Each loadable segment `check` returns lies
//!   inside the bytes (`off + filesz <= len`), is no larger in the file than
//!   in memory, and lies inside the app window (`APP_START .. APP_END`), the
//!   same virtual range in every process, which the verified page tables map
//!   to that process's own region only (`mmu.rs`).
//! * **W^X per segment.** No segment returned asks for write and execute
//!   (one that does is refused), and each one's permission is what its
//!   flags ask for: read-write, read-execute or read-only.
//! * **The entry point is in the window,** and at most `MAX_SEGS` segments
//!   are returned.
//!
//! What the segments then do to memory is `sys::load_segment`'s job (verified:
//! it writes only pages the process may write).

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;


use crate::mmu::{APP_START, P_R, P_RW, P_RX};

verus! {

/// A program lies in the first 64 MiB unit of the window, which every
/// process has (the rest of a larger window is mmap area).
pub const APP_END: u64 = 0x4c00_0000;

/// The largest image the check looks at (larger ones are refused): keeps
/// every offset sum far from overflow.
pub const MAX_IMAGE: usize = 0x4000_0000;
/// An ELF64 program header is 56 bytes; a header that says less is refused.
pub const PHENT_MIN: usize = 56;
/// At most this many loadable segments.
pub const MAX_SEGS: usize = 16;
pub const PT_LOAD: u32 = 1;

pub struct Seg {
    pub vaddr: u64,
    pub memsz: u64,
    pub off: usize,
    pub filesz: usize,
    /// The segment's `p_flags` (bit 0 execute, bit 1 write, bit 2 read).
    pub flags: u32,
    /// `P_R`, `P_RW` or `P_RX`: what `flags` ask for (`perm_of`).
    pub perm: u8,
}

pub struct Plan {
    pub entry: u64,
    /// Where the program headers are in memory (the segment that maps file
    /// offset 0, plus `phoff`), or 0 when no segment maps them.
    pub phdr: u64,
    pub phent: u64,
    pub phnum: u64,
    /// The end of the highest segment.
    pub image_end: u64,
    pub segs: Vec<Seg>,
}

#[derive(Debug)]
pub enum Bad {
    /// Not a 64-bit little-endian ELF, or larger than `MAX_IMAGE`.
    NotElf,
    /// A program header, or a segment's file bytes, outside the image.
    Outside,
    /// A segment (or the entry point) outside the app window, or larger in
    /// the file than in memory.
    Window,
    /// A segment both writable and executable.
    WriteExec,
    /// More than `MAX_SEGS` loadable segments.
    TooMany,
}

/// Write and execute are never both asked for.
pub open spec fn wx(flags: u32) -> bool {
    flags & 2 != 0 && flags & 1 != 0
}

/// The page permission a segment's flags ask for.
pub open spec fn perm_of(flags: u32) -> u8 {
    if flags & 2 != 0 { P_RW } else if flags & 1 != 0 { P_RX } else { P_R }
}

pub open spec fn seg_ok(s: Seg, n: int) -> bool {
    &&& s.off + s.filesz <= n
    &&& s.filesz <= s.memsz
    &&& APP_START <= s.vaddr
    &&& s.vaddr + s.memsz <= APP_END
    &&& !wx(s.flags)
    &&& s.perm == perm_of(s.flags)
    &&& (s.perm == P_R || s.perm == P_RW || s.perm == P_RX)
}

/// What a checked image of `n` bytes is.
pub open spec fn plan_ok(p: Plan, n: int) -> bool {
    &&& p.segs@.len() <= MAX_SEGS
    &&& forall|i: int| 0 <= i < p.segs@.len() ==> seg_ok(#[trigger] p.segs@[i], n)
    &&& APP_START <= p.entry < APP_END
    &&& p.image_end <= APP_END
    &&& p.phent >= PHENT_MIN
}

fn rd16(b: &[u8], i: usize) -> (r: u16)
    requires
        i + 2 <= b@.len(),
    ensures
        r as int == crate::bundle::u16_at(b@, i as int),
{
    (b[i] as u16) + (b[i + 1] as u16) * 0x100
}

fn rd32(b: &[u8], i: usize) -> (r: u32)
    requires
        i + 4 <= b@.len(),
    ensures
        r as int == crate::bundle::u32_at(b@, i as int),
{
    (b[i] as u32) + (b[i + 1] as u32) * 0x100 + (b[i + 2] as u32) * 0x1_0000 + (b[i + 3] as u32) * 0x100_0000
}

fn rd64(b: &[u8], i: usize) -> (r: u64)
    requires
        i + 8 <= b@.len(),
        b@.len() <= MAX_IMAGE,
    ensures
        r as int == crate::bundle::u64_at(b@, i as int),
{
    (rd32(b, i) as u64) + (rd32(b, i + 4) as u64) * 0x1_0000_0000
}

/// Check an image and say how to load it.
pub fn check(b: &[u8]) -> (r: Result<Plan, Bad>)
    ensures
        r matches Ok(p) ==> plan_ok(p, b@.len() as int),
{
    let n = b.len();
    if n < 64 || n > MAX_IMAGE {
        return Err(Bad::NotElf);
    }
    // "\x7fELF", class 2 (64-bit), data 1 (little-endian).
    if b[0] != 0x7f || b[1] != 0x45 || b[2] != 0x4c || b[3] != 0x46 || b[4] != 2 || b[5] != 1 {
        return Err(Bad::NotElf);
    }
    let entry = rd64(b, 0x18);
    let phoff = rd64(b, 0x20);
    let phent = rd16(b, 0x36) as usize;
    let phnum = rd16(b, 0x38) as usize;
    if phent < PHENT_MIN || phoff > n as u64 {
        return Err(Bad::Outside);
    }
    if entry < APP_START || entry >= APP_END {
        return Err(Bad::Window);
    }
    let phoff = phoff as usize;
    let mut segs: Vec<Seg> = Vec::new();
    let mut phdr: u64 = 0;
    let mut image_end: u64 = 0;
    let mut i: usize = 0;
    while i < phnum
        invariant
            n == b@.len(),
            n <= MAX_IMAGE,
            phoff <= n,
            PHENT_MIN <= phent < 0x1_0000,
            phnum < 0x1_0000,
            i <= phnum,
            segs@.len() <= MAX_SEGS,
            image_end <= APP_END,
            forall|j: int| 0 <= j < segs@.len() ==> seg_ok(#[trigger] segs@[j], n as int),
        decreases phnum - i,
    {
        // In u64: i < 2^16 and phent < 2^16, so the product is below 2^32,
        // and phoff is at most MAX_IMAGE (2^30): nothing here overflows.
        let iu = i as u64;
        let eu = phent as u64;
        assert(iu * eu <= 0x1_0000_0000) by (nonlinear_arith)
            requires iu <= 0xffff, eu <= 0xffff;
        let prod = iu * eu;
        assert(prod <= 0x1_0000_0000);
        assert(phoff as u64 <= 0x4000_0000);
        let p64 = phoff as u64 + prod;
        if p64 > n as u64 || n as u64 - p64 < PHENT_MIN as u64 {
            return Err(Bad::Outside);
        }
        let p = p64 as usize;
        if rd32(b, p) == PT_LOAD {
            let flags = rd32(b, p + 4);
            let off = rd64(b, p + 8);
            let vaddr = rd64(b, p + 16);
            let filesz = rd64(b, p + 32);
            let memsz = rd64(b, p + 40);
            if off > n as u64 || filesz > n as u64 - off {
                return Err(Bad::Outside);
            }
            if filesz > memsz || vaddr < APP_START || vaddr > APP_END || memsz > APP_END - vaddr {
                return Err(Bad::Window);
            }
            let w = flags & 2 != 0;
            let x = flags & 1 != 0;
            let perm = if w && x {
                return Err(Bad::WriteExec);
            } else if w {
                P_RW
            } else if x {
                P_RX
            } else {
                P_R
            };
            if segs.len() >= MAX_SEGS {
                return Err(Bad::TooMany);
            }
            if off == 0 && phdr == 0 && phoff as u64 <= u64::MAX - vaddr {
                phdr = vaddr + phoff as u64;
            }
            let end = vaddr + memsz;
            if end > image_end {
                image_end = end;
            }
            let s = Seg { vaddr, memsz, off: off as usize, filesz: filesz as usize, flags, perm };
            assert(seg_ok(s, n as int));
            segs.push(s);
        }
        i += 1;
    }
    Ok(Plan { entry, phdr, phent: phent as u64, phnum: phnum as u64, image_end, segs })
}

} // verus!
