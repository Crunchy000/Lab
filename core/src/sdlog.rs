//! Verified gate for the only writes the core makes to a Raspberry Pi 5's
//! SD card: its console log, into a file Linux set aside (`pi5/install.sh`).
//!
//! The card also holds the Pi's Linux. A wrong sector number would
//! overwrite its filesystem, so every write goes through a `Region`:
//!
//! * a region is the sectors `base .. base + count` that `install.sh` found
//!   the file in, as the core's command line says (`sdlog=BASE,COUNT,RUN`);
//! * it is *armed* only after its first sector, read back from the card,
//!   holds `MAGIC` and the run number `RUN` (`install.sh` writes a fresh one
//!   for each boot). A command line pointing anywhere else, or at the file of
//!   an earlier run, arms nothing;
//! * `lba` gives a sector to write only for an armed region, and only inside
//!   it.
//!
//! Proven: `lba(i)` is `Some` exactly when the region is armed and
//! `i < count`, and is then `base + i`, inside the region; a region is armed
//! only through `arm`, and only when the header it was given says `MAGIC`
//! and the run; `header` keeps `MAGIC` and the run in its first 24 bytes, so
//! the file stays the same file for the next run's check, and puts the
//! status, exit code and log length where `pi5/report.sh` reads them.
//!
//! Trusted (`guest/sd.rs`): that the SDHCI driver sends the sector `lba`
//! returned, in the addressing the card uses, and reads the header from
//! `base` before arming.

#![allow(unused_imports)]

use vstd::prelude::*;

verus! {

pub const SECTOR: usize = 512;

/// The file's first 16 bytes, written by `install.sh`.
pub const MAGIC: [u8; 16] = [
    0x4c, 0x41, 0x42, 0x2d, 0x50, 0x49, 0x35, 0x2d, 0x53, 0x44, 0x4c, 0x4f, 0x47, 0x2d, 0x30, 0x31,
];  // "LAB-PI5-SDLOG-01"

/// The header's status word: `install.sh` leaves `ARMED`, the core writes
/// `DONE` once the log is on the card.
pub const ARMED: u32 = 0;
pub const DONE: u32 = 1;

/// The region's sectors on the card, and whether the core may write them.
pub struct Region {
    base: u64,
    count: u64,
    armed: bool,
}

/// `h` starts with `MAGIC` and then `run`, little-endian.
pub open spec fn header_ok(h: Seq<u8>, run: u64) -> bool {
    &&& h.len() >= 24
    &&& forall|i: int| 0 <= i < 16 ==> h[i] == MAGIC[i]
    &&& le64(h, 16) == run
}

pub open spec fn le64(h: Seq<u8>, at: int) -> u64 {
    (h[at] as u64) | (h[at + 1] as u64) << 8 | (h[at + 2] as u64) << 16 | (h[at + 3] as u64) << 24
        | (h[at + 4] as u64) << 32 | (h[at + 5] as u64) << 40 | (h[at + 6] as u64) << 48
        | (h[at + 7] as u64) << 56
}

fn read_le64(h: &[u8], at: usize) -> (r: u64)
    requires
        at + 8 <= h@.len(),
    ensures
        r == le64(h@, at as int),
{
    (h[at] as u64) | (h[at + 1] as u64) << 8 | (h[at + 2] as u64) << 16 | (h[at + 3] as u64) << 24
        | (h[at + 4] as u64) << 32 | (h[at + 5] as u64) << 40 | (h[at + 6] as u64) << 48
        | (h[at + 7] as u64) << 56
}

impl Region {
    pub closed spec fn base_s(self) -> u64 { self.base }
    pub closed spec fn count_s(self) -> u64 { self.count }
    pub closed spec fn armed_s(self) -> bool { self.armed }

    /// The region `base .. base + count` (at least a header and one sector
    /// of log, and not past the end of sector numbers), not armed.
    pub fn new(base: u64, count: u64) -> (r: Option<Region>)
        ensures
            r matches Some(g) ==> g.base_s() == base && g.count_s() == count && !g.armed_s()
                && 2 <= count && base + count <= u64::MAX,
            r is None ==> count < 2 || base + count > u64::MAX,
    {
        if count < 2 || base > u64::MAX - count {
            None
        } else {
            Some(Region { base, count, armed: false })
        }
    }

    pub fn base(&self) -> (r: u64)
        ensures r == self.base_s(),
    {
        self.base
    }

    pub fn count(&self) -> (r: u64)
        ensures r == self.count_s(),
    {
        self.count
    }

    pub fn armed(&self) -> (r: bool)
        ensures r == self.armed_s(),
    {
        self.armed
    }

    /// Arm the region if `h`, its first sector as read from the card, is
    /// this run's header. Returns whether it is armed now.
    pub fn arm(&mut self, h: &[u8], run: u64) -> (r: bool)
        ensures
            final(self).base_s() == old(self).base_s(),
            final(self).count_s() == old(self).count_s(),
            r == final(self).armed_s(),
            r ==> old(self).armed_s() || header_ok(h@, run),
    {
        if h.len() < 24 {
            return self.armed;
        }
        let mut i: usize = 0;
        while i < 16
            invariant
                h@.len() >= 24,
                i <= 16,
                forall|k: int| 0 <= k < i ==> h@[k] == MAGIC[k],
            decreases 16 - i,
        {
            if h[i] != MAGIC[i] {
                return self.armed;
            }
            i = i + 1;
        }
        if read_le64(h, 16) != run {
            return self.armed;
        }
        self.armed = true;
        true
    }

    /// The card's sector for sector `i` of the region: `base + i`, only if
    /// the region is armed and `i < count`.
    pub fn lba(&self, i: u64) -> (r: Option<u64>)
        requires
            self.base_s() + self.count_s() <= u64::MAX,
        ensures
            r matches Some(l) ==> self.armed_s() && i < self.count_s() && l == self.base_s() + i
                && self.base_s() <= l < self.base_s() + self.count_s(),
            r is None ==> !self.armed_s() || i >= self.count_s(),
    {
        if self.armed && i < self.count {
            Some(self.base + i)
        } else {
            None
        }
    }
}

/// The header the core writes once the log is on the card: `MAGIC`, the
/// run, `DONE`, the exit code, the log's length in bytes and how many of
/// its first bytes did not fit (little-endian, at 0, 16, 24, 28, 32, 40);
/// the rest zero.
pub fn header(run: u64, code: u32, len: u64, dropped: u64) -> (h: [u8; 512])
    ensures
        header_ok(h@, run),
{
    let mut h = [0u8; 512];
    let mut i: usize = 0;
    while i < 16
        invariant
            i <= 16,
            h@.len() == 512,
            forall|k: int| 0 <= k < i ==> h@[k] == MAGIC[k],
        decreases 16 - i,
    {
        h.set(i, MAGIC[i]);
        i = i + 1;
    }
    h.set(16, ((run >> 0u64) & 0xff) as u8);
    h.set(17, ((run >> 8u64) & 0xff) as u8);
    h.set(18, ((run >> 16u64) & 0xff) as u8);
    h.set(19, ((run >> 24u64) & 0xff) as u8);
    h.set(20, ((run >> 32u64) & 0xff) as u8);
    h.set(21, ((run >> 40u64) & 0xff) as u8);
    h.set(22, ((run >> 48u64) & 0xff) as u8);
    h.set(23, ((run >> 56u64) & 0xff) as u8);
    let ghost s0 = h@;
    put32(&mut h, 24, DONE);
    put32(&mut h, 28, code);
    put32(&mut h, 32, len as u32);
    put32(&mut h, 36, (len >> 32u64) as u32);
    put32(&mut h, 40, dropped as u32);
    put32(&mut h, 44, (dropped >> 32u64) as u32);
    proof {
        let s = h@;
        assert(forall|k: int| 0 <= k < 24 ==> s[k] == s0[k]);
        let (b0, b1, b2, b3, b4, b5, b6, b7) = (s[16], s[17], s[18], s[19], s[20], s[21], s[22], s[23]);
        assert(b0 == ((run >> 0u64) & 0xff) as u8 && b1 == ((run >> 8u64) & 0xff) as u8);
        assert(b2 == ((run >> 16u64) & 0xff) as u8 && b3 == ((run >> 24u64) & 0xff) as u8);
        assert(b4 == ((run >> 32u64) & 0xff) as u8 && b5 == ((run >> 40u64) & 0xff) as u8);
        assert(b6 == ((run >> 48u64) & 0xff) as u8 && b7 == ((run >> 56u64) & 0xff) as u8);
        assert((b0 as u64) | (b1 as u64) << 8 | (b2 as u64) << 16 | (b3 as u64) << 24 | (b4 as u64) << 32
            | (b5 as u64) << 40 | (b6 as u64) << 48 | (b7 as u64) << 56 == run) by (bit_vector)
            requires
                b0 == ((run >> 0u64) & 0xff) as u8,
                b1 == ((run >> 8u64) & 0xff) as u8,
                b2 == ((run >> 16u64) & 0xff) as u8,
                b3 == ((run >> 24u64) & 0xff) as u8,
                b4 == ((run >> 32u64) & 0xff) as u8,
                b5 == ((run >> 40u64) & 0xff) as u8,
                b6 == ((run >> 48u64) & 0xff) as u8,
                b7 == ((run >> 56u64) & 0xff) as u8,
        ;
    }
    h
}

/// `v` little-endian at `h[at..at + 4]`, `at >= 24`: the first 24 bytes stay.
fn put32(h: &mut [u8; 512], at: usize, v: u32)
    requires
        24 <= at <= 508,
    ensures
        forall|k: int| 0 <= k < 24 ==> final(h)@[k] == old(h)@[k],
        final(h)@.len() == 512,
{
    h.set(at, (v & 0xff) as u8);
    h.set(at + 1, ((v >> 8u32) & 0xff) as u8);
    h.set(at + 2, ((v >> 16u32) & 0xff) as u8);
    h.set(at + 3, ((v >> 24u32) & 0xff) as u8);
}

} // verus!

/// `sdlog=BASE,COUNT,RUN` (decimal) from the kernel command line
/// (`/chosen/bootargs`, which `install.sh` writes into `core/cmdline.txt`),
/// if it is there and well formed. Only the region's place and the run:
/// nothing is written until `Region::arm` has checked the card says so too.
pub fn parse(bootargs: &[u8]) -> Option<(u64, u64, u64)> {
    let arg = bootargs.split(|&c| c == b' ' || c == b'\n' || c == 0).find_map(|w| w.strip_prefix(b"sdlog="))?;
    let mut it = arg.split(|&c| c == b',');
    let mut num = || -> Option<u64> {
        let s = it.next()?;
        if s.is_empty() {
            return None;
        }
        s.iter().try_fold(0u64, |n, &c| if c.is_ascii_digit() { n.checked_mul(10)?.checked_add((c - b'0') as u64) } else { None })
    };
    let (b, c, r) = (num()?, num()?, num()?);
    it.next().is_none().then_some((b, c, r))
}
