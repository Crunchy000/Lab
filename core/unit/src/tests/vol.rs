//! `guest/vol.rs`: persistent volumes. The unverified glue between the
//! verified layout (`volume.rs`) and the verified block driver (`blk.rs`),
//! run against the block device of `device.rs`, whose disk a test can copy,
//! cut short and change byte by byte.
//!
//! Proven (`volume.rs`): the regions are disjoint and on the disk, each half
//! stays inside its region, and a header is believed only when it is whole
//! and its payload fits the half. Tested in QEMU (`guest/persist.sh`): one
//! crash, a reboot, a corrupted copy, a sync over the volume's size, nothing
//! written outside the region.
//!
//! Added here: a save cut short after any of its writes, or part way
//! through one, leaves a disk from which the next start loads the copy
//! saved before it or the new one, never anything else; a copy with any
//! byte of it changed is passed over for the one before; a start that
//! cannot read the volume (the disk fails, stops answering or breaks its
//! queue), or reads a copy the core will not use (`refuse`), leaves it
//! alone until a start that can; a process that asked for
//! a volume gets one that holds what it asked for, and exactly what `room`
//! says; and no two processes' saves ever write the same sector, through
//! any mix of saves, crashes and starts.
//!
//! What it trusts: that the disk keeps what it said it wrote (the disk must
//! be write-through, see the top of `vol.rs` and `tests/blk.rs`), that a
//! sector is written whole or not at all, and that nothing but the core
//! writes the disk. The SHA-256 of a payload finds a torn or damaged copy,
//! not a forged one.
//!
//! Not pinned down: which half a copy goes to and in what order a save
//! writes (only what a crash at any point leaves); how much more than it
//! asked for a volume holds; what a volume of 0 KiB does (today it has no
//! halves: `has` is true, `room` is 0, a start loads nothing and a save is
//! refused); what the core prints when a volume cannot be read (only that
//! it says something, naming the process); how long a request is waited for.

use crate::abi::EINVAL;
use crate::arch;
use crate::device::{self, Finish, When};
use crate::files::ENOSPC;
use crate::hw::DmaAlloc;
use crate::machine::Bytes;
use crate::support::{cases, Rng};
use crate::vol;
use crate::volume::{HDR, HDR_SECTORS, MAGIC, MAX_SECTORS, MAX_VOLS};
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

/// Linux's EIO, which a save that the disk did not complete returns.
const EIO: i64 = 5;

/// `vol.rs` keeps the volumes in one static, as the core does, so the tests
/// here take turns.
static TURN: Mutex<()> = Mutex::new(());

fn turn() -> MutexGuard<'static, ()> {
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

/// Any slot: the glue finds the disk wherever the machine has it.
const SLOT: usize = 5;

/// Sectors enough for volumes of `kib` KiB: two copies of each, with room
/// to spare for headers and rounding (how much is the glue's choice).
fn capacity_for(kib: &[Option<u64>]) -> u64 {
    64 + kib.iter().flatten().map(|k| 4 * k + 64).sum::<u64>()
}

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

    /// Room for volumes of `kib` KiB, on a disk that does each request at
    /// once or, as `r` says, finishes some a few moments later (the core
    /// waits for them).
    fn any(kib: &[Option<u64>], r: &mut Rng) -> Disk {
        let finish = if r.chance(1, 2) { Finish::InOrder } else { Finish::Mixed(r.u64()) };
        Disk { sectors: capacity_for(kib), when: r.pick(&[When::Notified, When::Published]), finish }
    }
}

/// The machine starts with `m`, holding `disk`, and the core lays out
/// volumes of `kib` KiB for processes 0, 1, ... (`None`: none). What
/// `vol::init` says.
fn boot(m: Disk, disk: Bytes, kib: &[Option<u64>]) -> Result<String, &'static str> {
    device::fresh();
    arch::reset();
    let mut d = device::blk(m.sectors);
    (d.when, d.finish) = (m.when, m.finish);
    d.blk().disk = disk;
    device::plug(SLOT, d);
    let mut alloc = DmaAlloc::guest_ram();
    let r = vol::init(&mut alloc, kib, &[]);
    device::clean();
    r
}

/// The machine starts with `disk`, and each process with a volume starts
/// (`load`): what each loads.
fn restart(m: Disk, disk: Bytes, kib: &[Option<u64>]) -> Vec<Option<Vec<u8>>> {
    boot(m, disk, kib).expect("the volumes fit");
    (0..kib.len()).map(vol::load).collect()
}

fn disk() -> Bytes {
    device::with(SLOT, |d| d.blk().disk.clone())
}

/// Every write the disk has done since the machine started: (sector, bytes).
fn written() -> Vec<(u64, Vec<u8>)> {
    device::with(SLOT, |d| d.blk().written.clone())
}

/// `disk` after `writes[..i]`, and the first `part` sectors of `writes[i]`:
/// what is left if the machine stops there.
fn cut(disk: &Bytes, writes: &[(u64, Vec<u8>)], i: usize, part: usize) -> Bytes {
    let mut d = disk.clone();
    for (sector, bytes) in &writes[..i] {
        d.write(sector * 512, bytes);
    }
    if let Some((sector, bytes)) = writes.get(i) {
        d.write(sector * 512, &bytes[..(part * 512).min(bytes.len())]);
    }
    d
}

fn le64(b: &[u8]) -> u64 {
    u64::from_le_bytes(b.try_into().unwrap())
}

/// The copies on the disk, from the headers its writes left, read by hand
/// from `volume.rs`'s format (magic, sequence number, payload length,
/// digest, check; the payload `HDR_SECTORS` after): (header sector,
/// sequence number, payload length), oldest first.
fn copies() -> Vec<(u64, u64, u64)> {
    let disk = disk();
    let mut at: Vec<u64> = written().iter().filter(|(_, b)| b.starts_with(&MAGIC)).map(|w| w.0).collect();
    at.sort_unstable();
    at.dedup();
    let mut c: Vec<(u64, u64, u64)> = at
        .into_iter()
        .filter_map(|s| {
            let h = disk.read(s * 512, HDR);
            (h[..8] == MAGIC).then(|| (s, le64(&h[8..16]), le64(&h[16..24])))
        })
        .collect();
    c.sort_by_key(|c| c.1);
    c
}

/// Change one byte of the copy whose header is at `sector`: one of its
/// header or one of its payload, `r` says which.
fn damage(disk: &mut Bytes, (sector, _, plen): (u64, u64, u64), r: &mut Rng) {
    let at = match r.below(HDR as u64 + plen) {
        i if i < HDR as u64 => sector * 512 + i,
        i => (sector + HDR_SECTORS) * 512 + i - HDR as u64,
    };
    let b = disk.read(at, 1)[0];
    disk.write(at, &[b ^ (1 << r.below(8))]);
}

/// A payload for a volume that holds `room` bytes: a size near the edges of
/// a sector, of a 4 KiB request, or of the volume.
fn payload(r: &mut Rng, room: u64) -> Vec<u8> {
    let n = r.near(&[0, 1, 511, 512, 4095, 4096, 4097, 8192, room - 1, room]).min(room);
    r.bytes(n as usize)
}

// ------------------------------------------------------------ examples --

/// Each process that asks for a volume (`vol=<KiB>`) has one that holds at
/// least what it asked for, and exactly what `room` says: a save of `room`
/// bytes is taken, one byte more is refused (ENOSPC) with nothing written.
/// A new volume loads empty. A process that did not ask has none: no room,
/// nothing to load, and a save is refused (EINVAL). Up to `MAX_VOLS`
/// volumes fit on a disk large enough.
#[test]
fn each_process_that_asks_gets_a_volume_that_holds_what_it_asked_for() {
    let _t = turn();
    cases(40, |r| {
        let n = 1 + r.below(MAX_VOLS as u64 + 4) as usize;
        let mut kib: Vec<Option<u64>> = (0..n).map(|_| r.chance(2, 3).then(|| r.pick(&[1, 2, 3, 4, 5, 7, 8, 9, 63, 64, 65]))).collect();
        while kib.iter().flatten().count() > MAX_VOLS {
            let k = kib.iter().position(|k| k.is_some()).unwrap();
            kib[k] = None;
        }
        if kib.iter().all(|k| k.is_none()) {
            kib[r.below(n as u64) as usize] = Some(1);
        }
        let m = Disk::any(&kib, r);
        boot(m, Bytes::default(), &kib).expect("the volumes fit");
        for (k, asked) in kib.iter().enumerate() {
            assert!(!vol::down(k));
            assert_eq!(vol::has(k), asked.is_some(), "process {k}");
            match asked {
                Some(asked) => {
                    assert!(vol::room(k) >= asked * 1024, "process {k} asked for {asked} KiB and got {} bytes", vol::room(k));
                    assert_eq!(vol::load(k), Some(Vec::new()), "a new volume is empty");
                }
                None => {
                    assert_eq!((vol::room(k), vol::load(k), vol::save(k, b"x")), (0, None, Err(-EINVAL)), "process {k}");
                }
            }
        }
        assert_eq!((vol::has(n), vol::room(n), vol::load(n), vol::save(n, b"x")), (false, 0, None, Err(-EINVAL)));

        let k = kib.iter().position(|k| k.is_some()).unwrap();
        let room = vol::room(k);
        let writes = written().len();
        assert_eq!(vol::save(k, &vec![0x5a; room as usize + 1]), Err(-ENOSPC));
        assert_eq!(written().len(), writes, "a payload over the room is refused before anything is written");
        let full = r.bytes(room as usize);
        assert_eq!(vol::save(k, &full), Ok(()));
        let loaded = restart(m, disk(), &kib);
        assert_eq!(loaded[k].as_deref(), Some(&full[..]), "a volume holds its room");
        device::clean();
    });
}

/// The core refuses to start the volumes when they cannot work, naming why,
/// and writes nothing: no process asked for one, the machine has no disk,
/// the disk turns initialisation down, there is no DMA memory left, more
/// than `MAX_VOLS` volumes, or volumes larger than the disk (or than
/// `volume::MAX_SECTORS`, which is as much of a disk as the core uses).
#[test]
fn volumes_that_cannot_work_are_refused_at_boot_and_nothing_is_written() {
    let _t = turn();
    let one = [Some(4)];
    let cap = capacity_for(&one);
    assert!(boot(Disk::of(cap), Bytes::default(), &[None, None]).is_err(), "nobody asked");

    device::fresh();
    device::plug(SLOT, device::rng());
    assert!(vol::init(&mut DmaAlloc::guest_ram(), &one, &[]).is_err(), "no disk");

    device::fresh();
    let mut d = device::blk(cap);
    d.refuse_features = true;
    device::plug(SLOT, d);
    assert!(vol::init(&mut DmaAlloc::guest_ram(), &one, &[]).is_err(), "the disk turns its features down");

    for leave in [0u32, 100, 4096] {
        device::fresh();
        device::plug(SLOT, device::blk(cap));
        let mut alloc = DmaAlloc::guest_ram();
        let window = (device::DMA.end - device::DMA.start) as u32;
        let _all_but = alloc.alloc(window - leave, 1).unwrap();
        assert!(vol::init(&mut alloc, &one, &[]).is_err(), "{leave} bytes of DMA memory left");
        assert!(device::with(SLOT, |d| d.blk().written.is_empty()));
    }

    let many = vec![Some(1); MAX_VOLS + 1];
    assert!(boot(Disk::of(capacity_for(&many)), Bytes::default(), &many).is_err(), "more than MAX_VOLS volumes");
    assert!(boot(Disk::of(capacity_for(&many[1..])), Bytes::default(), &many[1..]).is_ok(), "MAX_VOLS volumes");

    for kib in [vec![Some(64)], vec![Some(8), None, Some(8)], vec![Some(u64::MAX / 1024)], vec![Some(u64::MAX)]] {
        // Two copies of what was asked for do not fit.
        let sectors = kib.iter().flatten().fold(0u64, |a, k| a.saturating_add(k.saturating_mul(2)));
        let small = sectors.saturating_mul(2).saturating_sub(1).min(MAX_SECTORS);
        assert!(boot(Disk::of(small), Bytes::default(), &kib).is_err(), "{kib:?} on {small} sectors");
        assert!(written().is_empty());
    }

    // A disk larger than the core uses is used up to `MAX_SECTORS`.
    for cap in [MAX_SECTORS, MAX_SECTORS + 1, u64::MAX] {
        assert_eq!(restart(Disk::of(cap), Bytes::default(), &one), vec![Some(Vec::new())], "a disk of {cap} sectors");
        assert_eq!(vol::save(0, b"on a large disk"), Ok(()));
        assert_eq!(restart(Disk::of(cap), disk(), &one), vec![Some(b"on a large disk".to_vec())]);
    }
    device::clean();
}

/// What is saved is what the next start loads, whatever its size, through
/// saves one after another (both halves used, each overwritten in turn),
/// with or without a restart of the machine between them.
#[test]
fn what_is_saved_is_what_the_next_start_loads() {
    let _t = turn();
    cases(30, |r| {
        let kib = [Some(1 + r.below(20))];
        let m = Disk::any(&kib, r);
        boot(m, Bytes::default(), &kib).unwrap();
        assert_eq!(vol::load(0), Some(Vec::new()));
        let room = vol::room(0);
        for _ in 0..1 + r.below(5) {
            let p = payload(r, room);
            assert_eq!(vol::save(0, &p), Ok(()));
            if r.chance(1, 2) {
                assert_eq!(vol::load(0).as_deref(), Some(&p[..]), "a start of the process alone");
            } else {
                assert_eq!(restart(m, disk(), &kib), vec![Some(p)], "a restart of the machine");
            }
        }
        device::clean();
    });
}

// ------------------------------------------------- crashes and damage --

/// A save cut short anywhere (after any number of its writes, or part way
/// through one, a sector at a time) leaves a disk from which the next start
/// loads the copy saved before it or the new one, never anything else; the
/// new one once the save has returned, checked for every point a save can
/// stop at. What keeps the copy before is that a save writes the half not
/// holding it, and that a copy whose payload does not match its header's
/// digest is passed over; writing the header last is a second guard, which
/// that check hides (`mutants.py` lists the bug of writing it first as one
/// no test can see).
#[test]
fn a_save_cut_short_anywhere_loads_the_copy_before_it_or_the_new_one() {
    let _t = turn();
    cases(10, |r| {
        let kib = [Some(1 + r.below(12))];
        let m = Disk::any(&kib, r);
        let mut before = restart(m, Bytes::default(), &kib)[0].clone().unwrap();
        let room = vol::room(0);
        for round in 0..4 {
            let p = payload(r, room);
            let (from, done) = (disk(), written().len());
            assert_eq!(vol::save(0, &p), Ok(()));
            let (to, writes) = (disk(), written()[done..].to_vec());
            for i in 0..=writes.len() {
                let sectors = writes.get(i).map_or(0, |w| w.1.len().div_ceil(512));
                for part in 0..sectors.max(1) {
                    let got = restart(m, cut(&from, &writes, i, part), &kib).remove(0).expect("the disk works");
                    assert!(got == before || got == p, "round {round}: stopped after {i} of {} writes and {part} sectors: loaded {} bytes, saved {} before and {} now", writes.len(), got.len(), before.len(), p.len());
                }
            }
            assert_eq!(restart(m, to, &kib), vec![Some(p.clone())], "the save returned");
            before = p;
        }
        device::clean();
    });
}

/// A copy with any byte of its header or its payload changed on the disk is
/// passed over: the next start loads the copy before it. With both copies
/// changed the volume starts empty, as a new one, and what is saved next is
/// what the start after loads (the damaged copy, newer as it was, is not
/// preferred to it).
#[test]
fn a_copy_changed_on_the_disk_is_passed_over_for_the_one_before() {
    let _t = turn();
    cases(60, |r| {
        let kib = [Some(1 + r.below(12))];
        let m = Disk::any(&kib, r);
        restart(m, Bytes::default(), &kib);
        let room = vol::room(0);
        let (older, newer) = (payload(r, room), payload(r, room));
        for _ in 0..r.below(3) {
            assert_eq!(vol::save(0, &payload(r, room)), Ok(()));
        }
        assert_eq!(vol::save(0, &older), Ok(()));
        assert_eq!(vol::save(0, &newer), Ok(()));
        let c = copies();
        let (old_c, new_c) = (c[c.len() - 2], c[c.len() - 1]);
        let saved = disk();

        let mut d = saved.clone();
        damage(&mut d, new_c, r);
        assert_eq!(restart(m, d, &kib), vec![Some(older.clone())], "the newer copy damaged");
        let mut d = saved.clone();
        damage(&mut d, old_c, r);
        assert_eq!(restart(m, d, &kib), vec![Some(newer.clone())], "the older copy damaged");
        let mut d = saved;
        damage(&mut d, old_c, r);
        damage(&mut d, new_c, r);
        assert_eq!(restart(m, d, &kib), vec![Some(Vec::new())], "both damaged");
        let next = payload(r, room);
        assert_eq!(vol::save(0, &next), Ok(()));
        assert_eq!(restart(m, disk(), &kib), vec![Some(next)]);
        device::clean();
    });
}

/// A start that cannot read the volume, because the disk fails its requests
/// (IOERR), stops answering or breaks its queue, leaves the process without
/// `/data` (`load` gives `None`) and without a volume (`has` false, `down`
/// true) until a start that can read it, and says so, naming the process.
/// Nothing is written meanwhile, not even by a save once the disk works
/// again (EIO): with no newest copy known, the save could land on it. A
/// disk that fails its requests is tried again at the next start; one that
/// stopped answering or broke its queue keeps the request the core sent,
/// so the volume is gone until the machine restarts, which loads the copy
/// as it was. The other process's volume, on the same disk, is no
/// different.
#[test]
fn a_volume_that_cannot_be_read_at_a_start_is_left_alone_until_one_can() {
    let _t = turn();
    for how in ["fails", "stops answering", "breaks its queue"] {
        let kib = [Some(8), Some(8)];
        let m = Disk::of(capacity_for(&kib));
        let (p0, p1) = (b"process 0's /data".to_vec(), b"process 1's".to_vec());
        restart(m, Bytes::default(), &kib);
        assert_eq!((vol::save(0, &p0), vol::save(1, &p1)), (Ok(()), Ok(())));
        restart(m, disk(), &kib);
        assert_eq!(vol::save(0, &p0), Ok(()));
        let saved = disk();

        boot(m, saved.clone(), &kib).unwrap();
        arch::step(1000);
        match how {
            "fails" => device::with(SLOT, |d| d.blk().status = Some(device::S_IOERR)),
            "stops answering" => device::with(SLOT, |d| d.when = When::Asked),
            _ => lie(SLOT),
        }
        let writes = written().len();
        assert_eq!(vol::load(0), None, "{how}");
        assert_eq!((vol::has(0), vol::down(0)), (false, true), "{how}");
        let said = arch::said();
        assert!(said.len() == 1 && said[0].contains("process 0"), "{how}: the core said {said:?}");
        if how == "fails" {
            device::with(SLOT, |d| d.blk().status = None);
        }
        assert_eq!(vol::save(0, b"over the copy"), Err(-EIO), "{how}: even when the disk works again");
        assert_eq!(written().len(), writes, "{how}: nothing written");

        if how == "fails" {
            assert_eq!(vol::load(0), Some(p0.clone()), "the next start");
            assert_eq!(vol::load(1), Some(p1.clone()));
            assert_eq!((vol::has(0), vol::down(0)), (true, false));
        } else {
            assert_eq!((vol::load(0), vol::load(1)), (None, None), "{how}: the next start");
            assert!(vol::down(0) && vol::down(1));
            assert_eq!(restart(m, saved.clone(), &kib), vec![Some(p0.clone()), Some(p1.clone())], "{how}: the machine restarted");
        }
        device::faults();
    }
}

/// A copy that was read but that the core will not use (`refuse`: it does
/// not fit in the process's disk limit, or is not a snapshot the core can
/// read) is left alone as one that could not be read is: the process has
/// no volume (`has` false, `down` true) and its saves are refused (EIO)
/// with nothing written, so that a `/data` holding part of the copy, or
/// none of it, is never saved over it. Until its next start, which loads
/// the copy as it was. The other process's volume, on the same disk, saves
/// on as before.
#[test]
fn a_copy_the_core_will_not_use_is_left_alone_until_the_next_start() {
    let _t = turn();
    let kib = [Some(8), Some(8)];
    let m = Disk::of(capacity_for(&kib));
    let (p0, p1) = (b"a /data too big for its disk limit now".to_vec(), b"process 1's".to_vec());
    restart(m, Bytes::default(), &kib);
    assert_eq!((vol::save(0, &p0), vol::save(1, &p1)), (Ok(()), Ok(())));
    assert_eq!(restart(m, disk(), &kib), vec![Some(p0.clone()), Some(p1.clone())]);

    vol::refuse(0);
    assert_eq!((vol::has(0), vol::down(0)), (false, true));
    assert_eq!((vol::has(1), vol::down(1)), (true, false), "the other process");
    let writes = written().len();
    assert_eq!(vol::save(0, b"an empty /data"), Err(-EIO));
    assert_eq!(written().len(), writes, "nothing written");
    let p1 = b"process 1 saves on".to_vec();
    assert_eq!(vol::save(1, &p1), Ok(()));

    assert_eq!(vol::load(0), Some(p0.clone()), "the next start");
    assert_eq!((vol::has(0), vol::down(0)), (true, false));
    assert_eq!(restart(m, disk(), &kib), vec![Some(p0), Some(p1)], "the machine restarted");
    device::faults();
}

/// A disk that stops answering during a save fails it (EIO), in bounded
/// time, and the volume is then gone until the machine restarts: every
/// later save fails and writes nothing. The restarted machine loads the
/// copy saved before.
#[test]
fn a_disk_that_stops_answering_fails_the_save_and_keeps_the_copy_before() {
    let _t = turn();
    let kib = [Some(16)];
    let m = Disk::of(capacity_for(&kib));
    restart(m, Bytes::default(), &kib);
    let before = b"saved whole".to_vec();
    assert_eq!(vol::save(0, &before), Ok(()));
    arch::step(1000);
    device::with(SLOT, |d| d.when = When::Asked);
    let t = arch::peek();
    assert_eq!(vol::save(0, &[7; 10_000]), Err(-EIO));
    assert!(arch::peek() - t < 60_000_000, "the save gave up within a minute");
    let writes = written().len();
    device::with(SLOT, |d| d.when = When::Notified);
    assert_eq!(vol::save(0, b"later"), Err(-EIO));
    assert_eq!(written().len(), writes);
    assert_eq!(restart(m, disk(), &kib), vec![Some(before)]);
    device::faults();
}

/// The device writes a used element no honest device would (an id past the
/// queue) and publishes it.
fn lie(slot: usize) {
    let (num, _, _, used) = device::with(slot, |d| d.queue(0));
    let idx = u16::from_le_bytes(device::peek(used + 2, 2).try_into().unwrap());
    device::poke(used + 4 + 8 * (idx as u64 % num as u64), &[num.to_le_bytes(), 0u32.to_le_bytes()].concat());
    device::poke(used + 2, &idx.wrapping_add(1).to_le_bytes());
}

// --------------------------------------------------------------- random --

/// Any mix of saves of any size by any process, saves cut short at any
/// point, and restarts: each start loads, for each process, the copy it
/// last saved whole, or the one whose save was cut short (if it got far
/// enough); a save by one process never changes what another loads; and no
/// sector is ever written by the saves of two processes.
#[test]
fn every_start_loads_each_process_its_own_last_copy() {
    let _t = turn();
    cases(40, |r| {
        let kib: Vec<Option<u64>> = (0..2 + r.below(3)).map(|_| r.chance(4, 5).then(|| 1 + r.below(10))).collect();
        let with: Vec<usize> = (0..kib.len()).filter(|&k| kib[k].is_some()).collect();
        if with.is_empty() {
            return;
        }
        let m = Disk::any(&kib, r);
        let mut last: Vec<Option<Vec<u8>>> = kib.iter().map(|k| k.map(|_| Vec::new())).collect();
        assert_eq!(restart(m, Bytes::default(), &kib), last);
        let mut owner: BTreeMap<u64, usize> = BTreeMap::new();
        for step in 0..12 {
            let k = r.pick(&with);
            let p = payload(r, vol::room(k));
            let (from, done) = (disk(), written().len());
            assert_eq!(vol::save(k, &p), Ok(()), "step {step}");
            let writes = written()[done..].to_vec();
            for (sector, bytes) in &writes {
                for s in *sector..sector + bytes.len().div_ceil(512) as u64 {
                    let o = *owner.entry(s).or_insert(k);
                    assert_eq!(o, k, "step {step}: sector {s} written for processes {o} and {k}");
                }
            }
            match r.below(3) {
                0 => last[k] = Some(p),
                1 => {
                    last[k] = Some(p);
                    assert_eq!(restart(m, disk(), &kib), last, "step {step}: a restart");
                }
                _ => {
                    let i = r.below(writes.len() as u64 + 1) as usize;
                    let part = r.below(9) as usize;
                    let got = restart(m, cut(&from, &writes, i, part), &kib);
                    for j in 0..kib.len() {
                        if j == k {
                            let g = got[j].clone().unwrap();
                            assert!(Some(&g) == last[j].as_ref() || g == p, "step {step}: cut short after {i} writes");
                            last[j] = Some(g);
                        } else {
                            assert_eq!(got[j], last[j], "step {step}: process {j}, when {k}'s save was cut short");
                        }
                    }
                }
            }
        }
        device::clean();
    });
}

/// A VM's volume (`vol=<KiB>` on a `vm=` process) is its raw disk: exactly
/// that many KiB in whole 4 KiB blocks, read and written only inside its
/// own region, a block at a time, at a multiple of 8 sectors. It is not a
/// `/data` volume: nothing to load, no room, a save refused. Beside it, the
/// other processes' volumes keep their copies: a VM writing every block of
/// its disk changes none of their sectors, and what it wrote it reads back.
#[test]
fn a_vms_volume_is_a_raw_disk_inside_its_own_region() {
    let _t = turn();
    cases(20, |r| {
        let vm_kib = r.pick(&[4, 8, 12, 64]);
        let n = 2 + r.below(3) as usize;
        let vmk = r.below(n as u64) as usize;
        let kib: Vec<Option<u64>> = (0..n).map(|k| if k == vmk { Some(vm_kib) } else { r.chance(1, 2).then_some(4) }).collect();
        let raw: Vec<bool> = (0..n).map(|k| k == vmk).collect();
        device::fresh();
        arch::reset();
        let cap = capacity_for(&kib) + vm_kib * 2;
        device::plug(SLOT, device::blk(cap));
        vol::init(&mut DmaAlloc::guest_ram(), &kib, &raw).expect("the volumes fit");
        assert_eq!(vol::raw_sectors(vmk), Some(vm_kib * 2), "{vm_kib} KiB of raw disk");
        assert_eq!((vol::has(vmk), vol::room(vmk), vol::load(vmk), vol::save(vmk, b"x")), (false, 0, None, Err(-EINVAL)));
        for k in (0..n).filter(|&k| k != vmk) {
            assert_eq!(vol::raw_sectors(k), None);
            assert!(!vol::raw(k, false, 0, &mut [0; 4096]), "process {k} is not a VM");
            if kib[k].is_some() {
                assert_eq!(vol::save(k, b"theirs"), Ok(()));
            }
        }
        let theirs = written();
        let sectors = vm_kib * 2;
        let mut blocks = Vec::new();
        for s in (0..sectors).step_by(8) {
            let b = r.bytes(4096);
            let mut w = b.clone();
            assert!(vol::raw(vmk, true, s, &mut w), "block at {s}");
            blocks.push(b);
        }
        // Not a block, not inside, not 4 KiB: refused, nothing written.
        let before = written().len();
        for (s, len) in [(sectors, 4096), (sectors + 8, 4096), (u64::MAX - 7, 4096), (1, 4096), (4, 4096), (0, 512), (0, 4097)] {
            assert!(!vol::raw(vmk, true, s, &mut vec![0; len]), "sector {s}, {len} bytes");
            assert!(!vol::raw(vmk, false, s, &mut vec![0; len]), "sector {s}, {len} bytes");
        }
        assert_eq!(written().len(), before);
        // Its writes are all inside one run of sectors none of the others'
        // writes touched.
        let mine: Vec<(u64, Vec<u8>)> = written()[theirs.len()..].to_vec();
        let lo = mine.iter().map(|w| w.0).min().unwrap();
        assert!(mine.iter().all(|(s, b)| *s >= lo && s + b.len().div_ceil(512) as u64 <= lo + sectors));
        for (s, b) in &theirs {
            let end = s + b.len().div_ceil(512) as u64;
            assert!(end <= lo || *s >= lo + sectors, "another volume's sector {s} is in the VM's disk");
        }
        for (i, b) in blocks.iter().enumerate() {
            let mut got = vec![0; 4096];
            assert!(vol::raw(vmk, false, i as u64 * 8, &mut got));
            assert_eq!(&got, b, "block {i}");
        }
        // And the others' copies are still there.
        for k in (0..n).filter(|&k| k != vmk && kib[k].is_some()) {
            assert_eq!(vol::load(k).as_deref(), Some(&b"theirs"[..]), "process {k}");
        }
        device::clean();
    });
}
