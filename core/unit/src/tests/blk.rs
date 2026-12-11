//! `blk.rs`: the virtio-blk driver (virtio 1.2 §5.2), run against the block
//! device of `device.rs`: a disk of any capacity, written from §5.2.6, which
//! checks each request's layout and the sectors it names, and can be made
//! to offer other features, refuse them, offer a small queue or answer with
//! any status.
//!
//! Proven (ASSURANCE.md, "The virtio 1.2 initialisation sequence is followed
//! in order"; `blk.rs`): initialisation goes through §3.1.1 one step at a
//! time, accepts only offered features and sets no queue up until the
//! device keeps FEATURES_OK; every request the device can see is well formed
//! (§5.2.6: a 16-byte device-readable header with the right type and
//! sector, the data the right way round, a 1-byte device-writable status)
//! and inside the disk; a request's buffers come back exactly once, from
//! `poll`.
//!
//! Added here: the same seen by the device, in memory; that what is written
//! is what is read back, against a disk kept by the test, through any mix of
//! requests finished in any order and with the device working at any time;
//! that each refusal (a header or status buffer too small, data not in
//! whole sectors, a sector past the end, a full queue) gives the buffers
//! back and sends nothing; that the status is the byte the device wrote;
//! and that each way a device can turn initialisation down ends it with
//! FAILED set and DRIVER_OK not.
//!
//! What the device is trusted with. The driver accepts VERSION_1, and
//! FLUSH when offered, and no other feature, whatever is offered. With
//! FLUSH, a write is stable once a flush completed after it; a device that
//! does not offer FLUSH must keep every completed write stable (§5.2.6.2,
//! case 1): one with a volatile cache that does not say so is not caught. Without RO, which §5.2.6.1 says a driver
//! SHOULD accept, a read-only disk is driven as a writable one, whose writes
//! fail with IOERR. The used length is not looked at: the status byte alone
//! says whether a request worked, read from the status buffer whatever the
//! device did, so a device that never writes it leaves the byte the buffer
//! held before.
//!
//! Not pinned down: which descriptors a request is given; whether a request
//! refused because the queue is full has had its header written (today it
//! has: the header buffer is the caller's, and no chain names it); what a
//! status buffer longer than a byte holds past its first.

use crate::blk::*;
use crate::device::{self, Access, Finish, When};
use crate::hw::*;
use crate::support::{cases, Rng};
use std::collections::BTreeMap;

fn up(bus: &mut Bus, alloc: &mut DmaAlloc) -> Result<BlkDev, &'static str> {
    let t = Transport::find(bus, BLK_DEVICE).expect("the disk is there");
    BlkDev::init(bus, t, alloc).map_err(|e| match e {
        InitErr::NotABlockDevice => "NotABlockDevice",
        InitErr::NoVersion1 => "NoVersion1",
        InitErr::FeaturesRejected => "FeaturesRejected",
        InitErr::QueueTooSmall => "QueueTooSmall",
        InitErr::OutOfDmaMemory => "OutOfDmaMemory",
    })
}

/// A machine with a disk of `capacity` sectors in slot 0, brought up.
fn disk(capacity: u64, when: When, finish: Finish) -> (Bus, BlkDev, DmaAlloc) {
    device::fresh();
    let mut d = device::blk(capacity);
    d.when = when;
    d.finish = finish;
    device::plug(0, d);
    let mut bus = Bus::model();
    let mut alloc = DmaAlloc::guest_ram();
    let dev = up(&mut bus, &mut alloc).expect("the disk comes up");
    device::clean();
    (bus, dev, alloc)
}

/// The buffers of a request of `sectors` sectors, with a header and a status
/// buffer of the lengths given.
fn buffers(alloc: &mut DmaAlloc, hdr: u32, sectors: u32, status: u32) -> Req {
    Req {
        hdr: alloc.alloc(hdr, 16).expect("DMA memory"),
        data: alloc.alloc(sectors * SECTOR, 512).expect("DMA memory"),
        status: alloc.alloc(status, 1).expect("DMA memory"),
    }
}

fn addrs(r: &Req) -> [(u64, u32); 3] {
    [(r.hdr.get_addr(), r.hdr.get_len()), (r.data.get_addr(), r.data.get_len()), (r.status.get_addr(), r.status.get_len())]
}

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Read => "read",
        Kind::Write => "write",
        Kind::Flush => "flush",
    }
}

fn status_name(s: &Status) -> String {
    match s {
        Status::Ok => "Ok".to_string(),
        Status::IoErr => "IoErr".to_string(),
        Status::Unsupported => "Unsupported".to_string(),
        Status::Bogus(b) => format!("Bogus({b})"),
    }
}

fn shown(c: &Completion) -> String {
    match c {
        Completion::Empty => "Empty".to_string(),
        Completion::Done { head, ticket, status } => {
            format!("Done {{ head: {head}, {} at {}, {} }}", kind_name(ticket.kind), ticket.sector, status_name(status))
        }
        Completion::DeviceBug(_) => "DeviceBug".to_string(),
        Completion::Broken => "Broken".to_string(),
    }
}

/// The device gives back what it has: it takes what was made available and
/// finishes everything it took.
fn device_finishes_all() {
    device::with(0, |d| {
        d.when = When::Asked;
        d.finish = Finish::InOrder;
    });
    device::serve(0, 0);
}

// ------------------------------------------------------- initialisation --

/// A disk comes up live with one queue of `QSIZE`, its capacity read from
/// configuration space, having accepted VERSION_1, FLUSH if offered, and
/// nothing else, whatever it offered (QEMU's set, the bare minimum,
/// read-only, every bit).
#[test]
fn a_disk_comes_up_accepting_version_1_and_flush_alone_whatever_it_offers() {
    let offers = [
        (device::BLK_OFFERS, 8),
        (device::VERSION_1, 1),
        (device::VERSION_1 | device::BLK_RO | device::BLK_FLUSH, 0),
        (device::VERSION_1, (1 << 32) - 1),
        (device::VERSION_1, 1 << 32),
        (u64::MAX, u64::MAX),
    ];
    for (offered, capacity) in offers {
        device::fresh();
        let mut d = device::blk(capacity);
        d.offered = offered;
        device::plug(0, d);
        let mut bus = Bus::model();
        let mut alloc = DmaAlloc::guest_ram();
        let dev = up(&mut bus, &mut alloc).expect("the disk comes up");
        assert_eq!(dev.capacity(), capacity);
        assert_eq!(dev.can_flush(), offered & device::BLK_FLUSH != 0);
        device::with(0, |d| {
            assert_eq!(d.accepted(), device::VERSION_1 | (offered & device::BLK_FLUSH), "offered {offered:#x}");
            assert_eq!(d.status(), ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK);
            let (num, _, _, used) = d.queue(0);
            assert!(d.live(0) && num == QSIZE as u32 && used == dev.queue_mem().used_addr());
        });
        device::clean();
    }
}

/// Each way a device can turn initialisation down (no VERSION_1, features
/// refused, a queue smaller than `QSIZE` or none, no DMA memory left for the
/// queue) is an error that names it, with FAILED set and DRIVER_OK not. A
/// device of another type is refused before it is touched. A queue of
/// exactly `QSIZE` is enough.
#[test]
fn each_way_a_disk_can_turn_initialisation_down_ends_it_with_failed_set() {
    for case in 0..6 {
        device::fresh();
        let mut d = device::blk(8);
        let mut alloc = DmaAlloc::guest_ram();
        let want = match case {
            0 => {
                d.offered &= !device::VERSION_1;
                "NoVersion1"
            }
            1 => {
                d.refuse_features = true;
                "FeaturesRejected"
            }
            2 => {
                d.queue_max = vec![QSIZE as u32 - 1];
                "QueueTooSmall"
            }
            3 => {
                d.queue_max = vec![0];
                "QueueTooSmall"
            }
            4 => {
                let window = (device::DMA.end - device::DMA.start) as u32;
                let _all_but = alloc.alloc(window - 100, 1).expect("the window");
                "OutOfDmaMemory"
            }
            _ => {
                d.queue_max = vec![QSIZE as u32];
                "comes up"
            }
        };
        device::plug(0, d);
        let mut bus = Bus::model();
        let got = up(&mut bus, &mut alloc).err().unwrap_or("comes up");
        assert_eq!(got, want);
        let status = device::with(0, |d| d.status());
        if want == "comes up" {
            assert_eq!(status, ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK);
        } else {
            assert!(status & FAILED != 0 && status & DRIVER_OK == 0, "{want}: status {status:#x}");
            assert!(!device::with(0, |d| d.live(0)), "{want}: no queue is live");
        }
        device::clean();
    }

    device::fresh();
    device::plug(0, device::rng());
    let mut bus = Bus::model();
    let t = Transport::find(&mut bus, RNG_DEVICE).expect("the entropy device is there");
    device::watch();
    assert!(matches!(BlkDev::init(&mut bus, t, &mut DmaAlloc::guest_ram()), Err(InitErr::NotABlockDevice)));
    assert_eq!(device::log(), vec![], "a device of another type is not touched");
    device::clean();
}

// ------------------------------------------------------------- requests --

/// A request reaches the device as §5.2.6 lays it out: a chain of the
/// 16-byte header (type, a zero, the sector, little-endian), the data
/// (device-writable for a read, readable for a write) and the one status
/// byte the device writes, however long the header and status buffers are;
/// the queue is notified; and the request comes back with its own buffers,
/// the read's data as the disk holds it.
#[test]
fn a_request_reaches_the_device_as_section_5_2_6_lays_it_out() {
    let mut r = Rng::new(1);
    let (mut bus, mut dev, mut alloc) = disk(64, When::Asked, Finish::Held);
    let on_disk = r.bytes(64 * 512);
    device::with(0, |d| d.blk().disk.write(0, &on_disk));
    for (kind, sector, sectors, hdr, st) in [(Kind::Read, 0, 1, 16, 1), (Kind::Write, 63, 1, 16, 1), (Kind::Read, 5, 8, 64, 8), (Kind::Write, 56, 8, 17, 2)] {
        let req = buffers(&mut alloc, hdr, sectors, st);
        let [(h_at, _), (d_at, d_len), (s_at, _)] = addrs(&req);
        let data = r.bytes(d_len as usize);
        let mut req = req;
        if let Kind::Write = kind {
            req.data.fill(&mut bus, &data);
        }
        let head = dev.submit(&mut bus, kind, sector, req).ok().expect("a request inside the disk");
        assert_eq!(device::with(0, |d| std::mem::take(&mut d.notified)), vec![0], "submit notifies the queue");

        let c = device::with(0, |d| d.holds(0)).into_iter().find(|c| c.head == head).expect("the device holds the request");
        let ty: u32 = match kind {
            Kind::Read => {
                assert_eq!((c.readable.clone(), c.writable.clone()), (vec![(h_at, 16)], vec![(d_at, d_len), (s_at, 1)]));
                device::T_IN
            }
            Kind::Write => {
                assert_eq!((c.readable.clone(), c.writable.clone()), (vec![(h_at, 16), (d_at, d_len)], vec![(s_at, 1)]));
                device::T_OUT
            }
            Kind::Flush => unreachable!(),
        };
        let header = [&ty.to_le_bytes()[..], &0u32.to_le_bytes(), &sector.to_le_bytes()].concat();
        assert_eq!(device::peek(h_at, 16), header, "the header of a {} at {sector}", kind_name(kind));

        device::serve(0, 0);
        device::finish(0, 0, 0);
        let seen = device::with(0, |d| *d.blk().requests.last().unwrap());
        assert_eq!((seen.head, seen.ty, seen.sector, seen.len), (head, ty, sector, d_len as u64));
        match dev.poll(&mut bus) {
            Completion::Done { head: h, mut ticket, status } => {
                assert_eq!((h, ticket.sector, kind_name(ticket.kind), status_name(&status)), (head, sector, kind_name(kind), "Ok".to_string()));
                assert_eq!(addrs(&ticket.req), [(h_at, hdr), (d_at, d_len), (s_at, st)], "the request's own buffers");
                let at = sector as usize * 512;
                match kind {
                    Kind::Read => assert_eq!(ticket.req.data.read_all(&mut bus), on_disk[at..at + d_len as usize]),
                    Kind::Write => assert_eq!(device::with(0, |d| d.blk().disk.read(at as u64, d_len as usize)), data),
                    Kind::Flush => unreachable!(),
                }
            }
            c => panic!("{}", shown(&c)),
        }
    }
    device::clean();
}

/// A request is refused, its buffers given back and nothing sent, when its
/// header buffer is under 16 bytes, its status buffer empty, its data not
/// whole sectors, or any sector it names past the end of the disk (at every
/// capacity, the largest included); one sector less is taken. A full queue
/// (`QSIZE / 3` requests, each a chain of three) refuses too, sending
/// nothing the device can see.
#[test]
fn a_request_outside_the_rules_is_refused_with_its_buffers_and_nothing_sent() {
    for capacity in [0, 1, 64, u64::MAX - 1, u64::MAX] {
        let (mut bus, mut dev, mut alloc) = disk(capacity, When::Asked, Finish::InOrder);
        let last = capacity.saturating_sub(1);
        let mut ask = |bus: &mut Bus, dev: &mut BlkDev, kind: Kind, sector: u64, hdr: u32, bytes: u32, status: u32| -> bool {
            let req = Req {
                hdr: alloc.alloc(hdr, 16).unwrap(),
                data: alloc.alloc(bytes, 512).unwrap(),
                status: alloc.alloc(status, 1).unwrap(),
            };
            let given = addrs(&req);
            device::watch();
            match dev.submit(bus, kind, sector, req) {
                Ok(_) => {
                    device::serve(0, 0);
                    match dev.poll(bus) {
                        Completion::Done { status: Status::Ok, .. } => true,
                        c => panic!("{}", shown(&c)),
                    }
                }
                Err(back) => {
                    assert_eq!(addrs(&back), given, "the buffers come back");
                    assert_eq!(device::log(), vec![], "nothing is sent");
                    false
                }
            }
        };
        for kind in [Kind::Read, Kind::Write] {
            let fits = capacity > 0;
            assert_eq!(ask(&mut bus, &mut dev, kind, last, 16, 512, 1), fits, "the last sector of {capacity}");
            assert!(!ask(&mut bus, &mut dev, kind, last, 15, 512, 1), "a 15-byte header");
            assert!(!ask(&mut bus, &mut dev, kind, last, 16, 512, 0), "no status byte");
            for bytes in [0, 1, 511, 513, 1023] {
                assert!(!ask(&mut bus, &mut dev, kind, 0, 16, bytes, 1), "{bytes} bytes of data");
            }
            for sector in [capacity, capacity.saturating_add(1), u64::MAX] {
                assert!(!ask(&mut bus, &mut dev, kind, sector, 16, 512, 1), "sector {sector} of {capacity}");
            }
            if capacity >= 2 {
                assert!(ask(&mut bus, &mut dev, kind, capacity - 2, 16, 1024, 1), "the last two sectors");
                assert!(!ask(&mut bus, &mut dev, kind, capacity - 1, 16, 1024, 1), "two sectors from the last one");
                assert!(!ask(&mut bus, &mut dev, kind, capacity - 1, 16, 4096, 1), "eight sectors from the last one");
            }
        }
        device::clean();
    }

    // A request is a chain of three descriptors, so a queue of `QSIZE` holds
    // `QSIZE / 3` of them.
    let (mut bus, mut dev, mut alloc) = disk(64, When::Asked, Finish::Held);
    for i in 0..QSIZE as u64 / 3 {
        let req = buffers(&mut alloc, 16, 1, 1);
        dev.submit(&mut bus, Kind::Read, i, req).ok().expect("room in the queue");
    }
    let req = buffers(&mut alloc, 16, 1, 1);
    let given = addrs(&req);
    let hdr = given[0];
    device::watch();
    let back = dev.submit(&mut bus, Kind::Read, 0, req).err().expect("a full queue refuses");
    assert_eq!(addrs(&back), given);
    for a in device::log() {
        match a {
            Access::Write { addr, len } => assert!(addr >= hdr.0 && addr + len as u64 <= hdr.0 + hdr.1 as u64, "a refused request writes only its own header"),
            Access::Read { .. } | Access::Wmb | Access::Rmb | Access::Mb | Access::Step => {}
        }
    }
    assert_eq!(device::with(0, |d| d.holds(0).len()), QSIZE as usize / 3, "the device was given nothing more");
    device::clean();
}

/// The status is the byte the device wrote: 0 OK, 1 IOERR, 2 UNSUPP
/// (§5.2.6), any other named as bogus, whatever length the device reports.
#[test]
fn the_status_is_the_byte_the_device_wrote() {
    let (mut bus, mut dev, mut alloc) = disk(8, When::Asked, Finish::InOrder);
    for byte in 0..=255u8 {
        let want = match byte {
            0 => "Ok".to_string(),
            1 => "IoErr".to_string(),
            2 => "Unsupported".to_string(),
            b => format!("Bogus({b})"),
        };
        let lie = [None, Some(0), Some(u32::MAX)][byte as usize % 3];
        device::with(0, |d| {
            d.blk().status = Some(byte);
            d.used_len = lie;
        });
        let kind = if byte % 2 == 0 { Kind::Read } else { Kind::Write };
        let req = buffers(&mut alloc, 16, 1, 1);
        dev.submit(&mut bus, kind, 7, req).ok().expect("a request inside the disk");
        device::serve(0, 0);
        match dev.poll(&mut bus) {
            Completion::Done { status, .. } => assert_eq!(status_name(&status), want, "length {lie:?}"),
            c => panic!("{}", shown(&c)),
        }
    }
    device::clean();
}

/// A read-only disk (§5.2.6.2) fails every write with IOERR and keeps what
/// it holds; reads go on working.
#[test]
fn a_read_only_disk_fails_writes_and_keeps_what_it_holds() {
    device::fresh();
    let mut d = device::blk(16);
    d.offered |= device::BLK_RO;
    d.when = When::Published;
    let before = Rng::new(5).bytes(16 * 512);
    d.blk().disk.write(0, &before);
    device::plug(0, d);
    let mut bus = Bus::model();
    let mut alloc = DmaAlloc::guest_ram();
    let mut dev = up(&mut bus, &mut alloc).expect("the disk comes up");
    for sector in 0..16 {
        let mut req = buffers(&mut alloc, 16, 1, 1);
        req.data.fill(&mut bus, &vec![0xaa; 512]);
        dev.submit(&mut bus, Kind::Write, sector, req).ok().expect("a request inside the disk");
        match dev.poll(&mut bus) {
            Completion::Done { status: Status::IoErr, .. } => {}
            c => panic!("{}", shown(&c)),
        }
        let req = buffers(&mut alloc, 16, 1, 1);
        dev.submit(&mut bus, Kind::Read, sector, req).ok().expect("a request inside the disk");
        match dev.poll(&mut bus) {
            Completion::Done { status: Status::Ok, mut ticket, .. } => {
                let at = sector as usize * 512;
                assert_eq!(ticket.req.data.read_all(&mut bus), before[at..at + 512]);
            }
            c => panic!("{}", shown(&c)),
        }
    }
    device::clean();
}

/// A used ring no honest device writes is named, and the disk then does no
/// more work: `poll` answers `Broken`, and `submit` gives the buffers back.
#[test]
fn a_disk_whose_used_ring_lies_stops() {
    let (mut bus, mut dev, mut alloc) = disk(8, When::Asked, Finish::Held);
    let req = buffers(&mut alloc, 16, 1, 1);
    dev.submit(&mut bus, Kind::Read, 0, req).ok().expect("a request inside the disk");
    let used = dev.queue_mem().used_addr();
    device::poke(used + 4, &[(QSIZE as u32).to_le_bytes(), 1u32.to_le_bytes()].concat());
    device::poke(used + 2, &1u16.to_le_bytes());
    assert_eq!(shown(&dev.poll(&mut bus)), "DeviceBug");
    assert_eq!(shown(&dev.poll(&mut bus)), "Broken");
    let req = buffers(&mut alloc, 16, 1, 1);
    let given = addrs(&req);
    let back = dev.submit(&mut bus, Kind::Write, 1, req).err().expect("a broken disk takes nothing");
    assert_eq!(addrs(&back), given);
    assert_eq!(device::with(0, |d| d.holds(0).len()), 1, "the device was given nothing more");
    device::clean();
}

// --------------------------------------------------------------- random --

/// Any mix of reads and writes, finished in any order with the device
/// working at any time: each comes back once, with its own buffers, kind
/// and sector, and every read gives what the writes before it put there
/// (against a disk kept here). Requests in flight together never overlap
/// where one of them writes: what the device does with those is its own
/// order, which no caller can rely on.
#[test]
fn what_is_written_is_what_is_read_back_through_any_mix_of_requests() {
    cases(150, |r: &mut Rng| {
        let capacity = 1 + r.below(64);
        let when = r.pick(&[When::Notified, When::Published, When::Asked]);
        let finish = match r.below(4) {
            0 => Finish::InOrder,
            1 => Finish::Reversed,
            2 => Finish::Mixed(r.u64()),
            _ => Finish::Held,
        };
        let (mut bus, mut dev, mut alloc) = disk(capacity, when, finish);
        let mut disk_now = vec![0u8; capacity as usize * 512];
        // In flight, by head: write?, first sector, sectors, data address, what a read must give.
        let mut out: BTreeMap<u16, (bool, u64, u64, u64, Vec<u8>)> = BTreeMap::new();
        let back = |out: &mut BTreeMap<u16, (bool, u64, u64, u64, Vec<u8>)>, bus: &mut Bus, c: Completion| -> bool {
            match c {
                Completion::Empty => false,
                Completion::Done { head, mut ticket, status } => {
                    let (write, sector, _, data_at, want) = out.remove(&head).expect("a request in flight, back once");
                    assert_eq!((kind_name(ticket.kind), ticket.sector, ticket.req.data.get_addr()), (if write { "write" } else { "read" }, sector, data_at));
                    assert_eq!(status_name(&status), "Ok");
                    if !write {
                        assert!(ticket.req.data.read_all(bus) == want, "a read of {} sectors at {sector}", want.len() / 512);
                    }
                    true
                }
                c => panic!("{}", shown(&c)),
            }
        };
        for _ in 0..r.below(300) {
            match r.below(8) {
                0..=2 if out.len() < QSIZE as usize / 3 => {
                    let write = r.chance(1, 2);
                    let sectors = 1 + r.below(capacity.min(8));
                    let sector = r.below(capacity - sectors + 1);
                    let clash = out.values().any(|&(w, s, n, ..)| (w || write) && s < sector + sectors && sector < s + n);
                    if clash {
                        continue;
                    }
                    let mut req = buffers(&mut alloc, 16, sectors as u32, 1);
                    let at = sector as usize * 512..(sector + sectors) as usize * 512;
                    let data_at = req.data.get_addr();
                    let want = if write {
                        let bytes = r.bytes(at.len());
                        req.data.fill(&mut bus, &bytes);
                        disk_now[at].copy_from_slice(&bytes);
                        Vec::new()
                    } else {
                        disk_now[at].to_vec()
                    };
                    let kind = if write { Kind::Write } else { Kind::Read };
                    let head = dev.submit(&mut bus, kind, sector, req).ok().expect("room in the queue, inside the disk");
                    assert!(out.insert(head, (write, sector, sectors, data_at, want)).is_none(), "head {head} was in flight");
                }
                3 | 4 => bus.step(),
                5 => match (when, finish) {
                    (When::Asked, _) => device::serve(0, 0),
                    (_, Finish::Held) => {
                        let taken = device::with(0, |d| d.taken(0).len()) as u64;
                        if taken > 0 {
                            let i = r.below(taken) as usize;
                            device::finish(0, 0, i);
                        }
                    }
                    _ => bus.step(),
                },
                _ => {
                    let c = dev.poll(&mut bus);
                    back(&mut out, &mut bus, c);
                }
            }
        }
        device_finishes_all();
        loop {
            let c = dev.poll(&mut bus);
            if !back(&mut out, &mut bus, c) {
                break;
            }
        }
        assert!(out.is_empty(), "every request came back");
        assert!(device::with(0, |d| d.blk().disk.read(0, disk_now.len())) == disk_now, "the disk holds what was written");
        device::clean();
    });
}

/// A flush reaches the device as §5.2.6 lays it out: the 16-byte header
/// (type FLUSH, sector 0), device-readable, and the status byte, with no
/// data buffer; it comes back with its own buffers. Without FLUSH
/// negotiated, or for a sector other than 0, it is refused and nothing is
/// sent.
#[test]
fn a_flush_is_the_header_and_the_status_and_only_with_flush_negotiated() {
    let (mut bus, mut dev, mut alloc) = disk(64, When::Asked, Finish::Held);
    assert!(dev.can_flush(), "the model offers FLUSH");
    let req = buffers(&mut alloc, 16, 1, 1);
    let req = dev.submit(&mut bus, Kind::Flush, 3, req).err().expect("a flush names sector 0");
    assert!(device::with(0, |d| d.notified.is_empty()));
    let [(h_at, _), (d_at, d_len), (s_at, _)] = addrs(&req);
    let head = dev.submit(&mut bus, Kind::Flush, 0, req).ok().expect("a flush");
    let c = device::with(0, |d| d.holds(0)).into_iter().find(|c| c.head == head).expect("the device holds it");
    assert_eq!((c.readable.clone(), c.writable.clone()), (vec![(h_at, 16)], vec![(s_at, 1)]));
    let header = [&device::T_FLUSH.to_le_bytes()[..], &0u32.to_le_bytes(), &0u64.to_le_bytes()].concat();
    assert_eq!(device::peek(h_at, 16), header);
    device::serve(0, 0);
    device::finish(0, 0, 0);
    assert_eq!(device::with(0, |d| d.blk().flushes), 1);
    match dev.poll(&mut bus) {
        Completion::Done { head: h, ticket, status } => {
            assert_eq!((h, kind_name(ticket.kind), status_name(&status)), (head, "flush", "Ok".to_string()));
            assert_eq!(addrs(&ticket.req)[1], (d_at, d_len), "the data buffer comes back too");
        }
        c => panic!("{}", shown(&c)),
    }
    device::clean();

    // A disk that does not offer FLUSH: a flush is refused.
    device::fresh();
    let mut d = device::blk(64);
    d.offered = device::VERSION_1;
    device::plug(0, d);
    let mut bus = Bus::model();
    let mut alloc = DmaAlloc::guest_ram();
    let mut dev = up(&mut bus, &mut alloc).expect("the disk comes up");
    assert!(!dev.can_flush());
    let req = buffers(&mut alloc, 16, 1, 1);
    assert!(dev.submit(&mut bus, Kind::Flush, 0, req).is_err(), "no flush without FLUSH");
    assert!(device::with(0, |d| d.notified.is_empty()));
    device::clean();
}
