//! The layout of the core's log in RAM on a Raspberry Pi 5, which the Pi's
//! Linux reads after the core resets the board (`pi5/ramlog.py`,
//! `pi5/report.sh`).
//!
//! At exit (`guest/ramlog.rs`) the core copies its console log into the
//! last MiB of its own memory, `AT .. AT + SIZE`, header last, and cleans it
//! to the point of coherence. A warm reset (PSCI SYSTEM_RESET) keeps DRAM,
//! and the next Linux boot reserves that MiB (the overlay `lab-ramlog`,
//! `no-map`) and reads it through `/dev/mem`. The core never writes the
//! boot card.
//!
//! Proven: `span` keeps the newest bytes of a log that fit in the region
//! after its header, and says how many it skipped; `header` lays out the
//! magic, the run number (`ramlog=RUN` on the core's command line, fresh
//! for each run, so a log left from an earlier run is never taken for this
//! one), the exit code and the lengths, little-endian, the rest zero.
//!
//! The region is the core's own (`mmu::CORE_START .. CORE_END`, which no
//! process window ever maps: `mmu.rs`), and nothing else in the core uses
//! it: `guest/core.rs` checks at compile time that the heap, the staged
//! programs and the image area all end below `AT`.

#![allow(unused_imports)]

use vstd::prelude::*;

verus! {

/// Where the log goes: the last MiB of the core's memory.
pub const AT: u64 = 0x47f0_0000;
pub const SIZE: u64 = 0x10_0000;
/// The header's bytes, before the log.
pub const HDR: u64 = 64;
/// The most log the region holds.
pub const ROOM: u64 = SIZE - HDR;

/// The header's first 8 bytes.
pub const MAGIC: [u8; 8] = [0x4c, 0x41, 0x42, 0x52, 0x41, 0x4d, 0x4c, 0x47];  // "LABRAMLG"

pub open spec fn le64(h: Seq<u8>, at: int) -> u64 {
    (h[at] as u64) | (h[at + 1] as u64) << 8 | (h[at + 2] as u64) << 16 | (h[at + 3] as u64) << 24
        | (h[at + 4] as u64) << 32 | (h[at + 5] as u64) << 40 | (h[at + 6] as u64) << 48
        | (h[at + 7] as u64) << 56
}

/// The header for `run`: `MAGIC`, then `run`, `code`, `kept` and `total`
/// little-endian at 8, 16, 24 and 32, then zeroes.
pub open spec fn header_ok(h: Seq<u8>, run: u64, code: u64, kept: u64, total: u64) -> bool {
    &&& h.len() == HDR
    &&& forall|i: int| 0 <= i < 8 ==> h[i] == MAGIC[i]
    &&& le64(h, 8) == run
    &&& le64(h, 16) == code
    &&& le64(h, 24) == kept
    &&& le64(h, 32) == total
    &&& forall|i: int| 40 <= i < 64 ==> h[i] == 0
}

/// Of a log of `len` bytes: how many of its oldest to skip, and how many to
/// keep, the newest, as many as fit (`ROOM`).
pub fn span(len: u64) -> (r: (u64, u64))
    ensures
        r.0 + r.1 == len,
        r.1 <= ROOM,
        len <= ROOM ==> r.1 == len,
        len > ROOM ==> r.1 == ROOM,
{
    if len <= ROOM {
        (0, len)
    } else {
        (len - ROOM, ROOM)
    }
}

/// The header for a log of `kept` bytes (the newest of `total`), written
/// by `run`, which ended with `code`.
pub fn header(run: u64, code: u64, kept: u64, total: u64) -> (h: [u8; 64])
    ensures
        header_ok(h@, run, code, kept, total),
{
    let mut h = [0u8; 64];
    let mut i: usize = 0;
    while i < 8
        invariant
            i <= 8,
            h@.len() == 64,
            forall|k: int| 0 <= k < i ==> h@[k] == MAGIC[k],
            forall|k: int| 40 <= k < 64 ==> h@[k] == 0,
        decreases 8 - i,
    {
        h[i] = MAGIC[i];
        i = i + 1;
    }
    put64(&mut h, 8, run);
    put64(&mut h, 16, code);
    put64(&mut h, 24, kept);
    put64(&mut h, 32, total);
    h
}

/// `v` little-endian at `h[at..at + 8]`; every other byte stays.
fn put64(h: &mut [u8; 64], at: usize, v: u64)
    requires
        at + 8 <= 64,
    ensures
        final(h)@.len() == 64,
        le64(final(h)@, at as int) == v,
        forall|k: int| 0 <= k < 64 && !(at <= k < at + 8) ==> final(h)@[k] == old(h)@[k],
{
    let b0 = (v & 0xff) as u8;
    let b1 = ((v >> 8u64) & 0xff) as u8;
    let b2 = ((v >> 16u64) & 0xff) as u8;
    let b3 = ((v >> 24u64) & 0xff) as u8;
    let b4 = ((v >> 32u64) & 0xff) as u8;
    let b5 = ((v >> 40u64) & 0xff) as u8;
    let b6 = ((v >> 48u64) & 0xff) as u8;
    let b7 = ((v >> 56u64) & 0xff) as u8;
    h[at] = b0;
    h[at + 1] = b1;
    h[at + 2] = b2;
    h[at + 3] = b3;
    h[at + 4] = b4;
    h[at + 5] = b5;
    h[at + 6] = b6;
    h[at + 7] = b7;
    proof {
        assert((b0 as u64) | (b1 as u64) << 8 | (b2 as u64) << 16 | (b3 as u64) << 24 | (b4 as u64) << 32
            | (b5 as u64) << 40 | (b6 as u64) << 48 | (b7 as u64) << 56 == v) by (bit_vector)
            requires
                b0 == (v & 0xff) as u8,
                b1 == ((v >> 8u64) & 0xff) as u8,
                b2 == ((v >> 16u64) & 0xff) as u8,
                b3 == ((v >> 24u64) & 0xff) as u8,
                b4 == ((v >> 32u64) & 0xff) as u8,
                b5 == ((v >> 40u64) & 0xff) as u8,
                b6 == ((v >> 48u64) & 0xff) as u8,
                b7 == ((v >> 56u64) & 0xff) as u8,
        ;
    }
}

} // verus!

/// `ramlog=RUN` (decimal) from the kernel command line (`/chosen/bootargs`,
/// which `pi5/install.sh` writes into `core/cmdline.txt`), if it is there
/// and well formed: the run number the log's header carries.
pub fn parse(bootargs: &[u8]) -> Option<u64> {
    let arg = bootargs.split(|&c| c == b' ' || c == b'\n' || c == 0).find_map(|w| w.strip_prefix(b"ramlog="))?;
    if arg.is_empty() {
        return None;
    }
    arg.iter().try_fold(0u64, |n, &c| if c.is_ascii_digit() { n.checked_mul(10)?.checked_add((c - b'0') as u64) } else { None })
}
