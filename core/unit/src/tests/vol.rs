//! `guest/vol.rs`: the raw regions of the disk (the layer store's). The
//! unverified glue between the verified layout (`volume.rs`) and the
//! verified block drivers (`blk.rs`, `nvme.rs`), run against the block
//! device of `device.rs`.
//!
//! Proven (`volume.rs`): the regions are disjoint and on the disk, and
//! every sector a request names is inside its region (`volume::at`).
//!
//! Added here: any mix of reads and writes reads back what was written,
//! whatever the offsets, lengths and order the disk finishes requests in;
//! a request never reaches past its own region; a number with no region,
//! or a write whose bytes cannot be supplied, moves nothing; nothing asked
//! for no regions is refused at boot.
//!
//! What it trusts: that the disk keeps what it said it wrote, and that
//! nothing but the core writes the disk.

use crate::abi::EINVAL;
use crate::arch;
use crate::device::{self, Finish, When};
use crate::files::ENOSPC;
use crate::hw::DmaAlloc;
use crate::machine::Bytes;
use crate::support::{cases, Rng};
use crate::vol;
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

/// `vol.rs` keeps the regions in one static, as the core does, so the tests
/// here take turns.
static TURN: Mutex<()> = Mutex::new(());

fn turn() -> MutexGuard<'static, ()> {
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

/// Any slot: the glue finds the disk wherever the machine has it.
const SLOT: usize = 5;

/// The machine's disk: how many sectors, and how it takes its time.
#[derive(Clone, Copy)]
struct Disk {
    sectors: u64,
    when: When,
    finish: Finish,
}

impl Disk {
    /// A disk of `sectors` that does each request the moment it is told of it.
    fn of(sectors: u64) -> Disk {
        Disk { sectors, when: When::Notified, finish: Finish::InOrder }
    }

    /// A disk of `sectors` that does each request at once or, as `r` says,
    /// finishes some a few moments later (the core waits for them).
    fn any(sectors: u64, r: &mut Rng) -> Disk {
        let finish = if r.chance(1, 2) { Finish::InOrder } else { Finish::Mixed(r.u64()) };
        Disk { sectors, when: r.pick(&[When::Notified, When::Published]), finish }
    }
}

/// The machine starts with a disk of `m.sectors` and raw regions of `mib`
/// MiB; what `vol::init` says.
fn boot_regions(m: Disk, mib: &[Option<u64>]) -> Result<String, &'static str> {
    device::fresh();
    arch::reset();
    let mut d = device::blk(m.sectors);
    (d.when, d.finish) = (m.when, m.finish);
    d.blk().disk = Bytes::default();
    device::plug(SLOT, d);
    let mut alloc = DmaAlloc::guest_ram();
    let r = vol::init(&mut alloc, mib);
    device::clean();
    r
}

/// Nothing asked for a region: `init` says so, and touches no disk.
#[test]
fn no_regions_asked_for_is_refused_at_boot() {
    let _t = turn();
    assert!(boot_regions(Disk::of(4096), &[None, None]).is_err());
    assert!(boot_regions(Disk::of(4096), &[]).is_err());
}

/// Regions that do not fit on the disk stop the boot.
#[test]
fn regions_that_do_not_fit_are_refused() {
    let _t = turn();
    assert!(boot_regions(Disk::of(64 + 2048), &[Some(1), Some(1)]).is_err());
    assert!(boot_regions(Disk::of(64 + 4096 + 100), &[Some(1), Some(1)]).is_ok());
}

fn rwrite(k: usize, off: u64, data: &[u8]) -> i64 {
    let mut fill = |o: u64, dst: &mut [u8]| {
        dst.copy_from_slice(&data[o as usize..o as usize + dst.len()]);
        true
    };
    vol::region_io(k, off, data.len() as u64, vol::Io::Write(&mut fill))
}

fn rread(k: usize, off: u64, len: u64) -> (i64, Vec<u8>) {
    let mut out = vec![0u8; len as usize];
    let mut put = |o: u64, src: &[u8]| {
        out[o as usize..o as usize + src.len()].copy_from_slice(src);
        true
    };
    let n = vol::region_io(k, off, len, vol::Io::Read(&mut put));
    (n, out)
}

/// Two raw regions (and a number between them with none): any mix of
/// reads and writes, at any offsets and lengths (block-aligned or not, past
/// the end or not), with the disk finishing requests in any order, reads
/// back what a model of each region says; a write past the end is cut short
/// there, one at the end is ENOSPC; and no request ever touches a sector
/// outside the region it was made for.
#[test]
fn raw_regions_read_back_what_was_written_and_never_reach_past_their_own() {
    let _t = turn();
    cases(40, |r: &mut Rng| {
        let mib = [Some(1), None, Some(2)];
        let m = Disk::any(64 + 3 * 2048 + 100, r);
        let what = boot_regions(m, &mib).expect("the regions fit");
        assert!(what.contains("2 raw region(s)"), "{what}");
        assert_eq!(vol::region_size(0), Some(1 << 20));
        assert_eq!(vol::region_size(1), None);
        assert_eq!(vol::region_size(2), Some(2 << 20));
        let mut model: BTreeMap<usize, Vec<u8>> = [(0, vec![0u8; 1 << 20]), (2, vec![0u8; 2 << 20])].into();
        // Where each region is on the disk: the requests of process k must
        // stay in [lo, hi).
        let mut spans: BTreeMap<usize, (u64, u64)> = BTreeMap::new();
        for _ in 0..12 {
            let k = r.pick(&[0usize, 2]);
            let size = model[&k].len() as u64;
            let off = match r.below(4) {
                0 => r.below(size / 4096) * 4096,
                1 => size - r.below(9000).min(size),
                _ => r.below(size + 100),
            };
            let len = match r.below(3) {
                0 => r.below(20) + 1,
                1 => (r.below(64) + 1) * 4096,
                _ => r.below(600_000) + 1,
            };
            let before = device::with(SLOT, |d| d.blk().requests.len());
            if r.chance(1, 2) {
                let data = r.bytes(len as usize);
                let n = rwrite(k, off, &data);
                if off >= size {
                    assert_eq!(n, -ENOSPC, "write at {off} of {size}");
                } else {
                    let want = len.min(size - off);
                    assert_eq!(n, want as i64, "write of {len} at {off} of {size}");
                    model.get_mut(&k).unwrap()[off as usize..(off + want) as usize].copy_from_slice(&data[..want as usize]);
                }
            } else {
                let (n, got) = rread(k, off, len);
                let want = if off >= size { 0 } else { len.min(size - off) };
                assert_eq!(n, want as i64, "read of {len} at {off} of {size}");
                assert_eq!(&got[..want as usize], &model[&k][off as usize..(off + want) as usize], "read of {len} at {off}");
            }
            let reqs = device::with(SLOT, |d| d.blk().requests[before..].to_vec());
            let sp = spans.entry(k).or_insert((u64::MAX, 0));
            for q in reqs.iter().filter(|q| q.ty != device::T_FLUSH) {
                sp.0 = sp.0.min(q.sector);
                sp.1 = sp.1.max(q.sector + q.len / 512);
            }
        }
        // Each process's requests stay inside a span of its region's size,
        // and the two spans do not meet.
        for (k, (lo, hi)) in &spans {
            if *hi > 0 {
                assert!(hi - lo <= model[k].len() as u64 / 512, "process {k}'s requests span {lo}..{hi}");
            }
        }
        if let (Some(a), Some(b)) = (spans.get(&0), spans.get(&2)) {
            if a.1 > 0 && b.1 > 0 {
                assert!(a.1 <= b.0 || b.1 <= a.0, "the regions' requests meet: {a:?} {b:?}");
            }
        }
        // And what is on the disk is the model, wherever the regions are.
        for (&k, want) in &model {
            let (n, got) = rread(k, 0, want.len() as u64);
            assert_eq!(n, want.len() as i64);
            assert!(got == *want, "process {k}'s region as a whole");
        }
    });
}

/// A number with no region, or a write whose bytes cannot be supplied,
/// moves nothing.
#[test]
fn a_region_access_without_a_region_or_with_bad_memory_is_refused() {
    let _t = turn();
    boot_regions(Disk::of(64 + 2048 + 100), &[Some(1), None]).expect("fits");
    assert_eq!(rwrite(1, 0, &[1, 2, 3]), -EINVAL);
    let before = device::with(SLOT, |d| d.blk().written.len());
    let mut fill = |_: u64, _: &mut [u8]| false;
    assert_eq!(vol::region_io(0, 0, 8192, vol::Io::Write(&mut fill)), -14, "EFAULT");
    assert_eq!(device::with(SLOT, |d| d.blk().written.len()), before, "nothing written");
}
