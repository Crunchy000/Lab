//! `blk.rs`, the virtio-blk driver (virtio 1.2 §5.2), against the unit
//! tests' block device (`unit/src/device.rs`, written from §5.2.6), which
//! checks every access the driver makes and each request's layout, on PCI
//! or virtio-mmio, among other devices. Initialisation ends in the first
//! error §3.1.1's order meets (another type of device, no VERSION_1,
//! features refused, a queue too small, no DMA memory left), with FAILED
//! set, or comes up having accepted VERSION_1, and FLUSH exactly when
//! offered, with the capacity the device gives. Then any mix of reads,
//! writes and flushes (taken only with FLUSH, for sector 0), inside the
//! disk or not, with any header and status lengths, finished in any order:
//! a request
//! outside the rules or one the queue has no room for comes back refused
//! with its own buffers; every other one comes back once with its kind,
//! sector and buffers and the status byte the device wrote; a read gives
//! what the writes before it put there (a sparse disk kept here, any
//! capacity up to 2^64 - 1); and a device whose used ring lies stops.
#![no_main]

use core_fuzz::blk::*;
use core_fuzz::device::{self, Finish, When};
use core_fuzz::hw::*;
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;

fn err_name(e: &InitErr) -> &'static str {
    match e {
        InitErr::NotABlockDevice => "NotABlockDevice",
        InitErr::NoVersion1 => "NoVersion1",
        InitErr::FeaturesRejected => "FeaturesRejected",
        InitErr::QueueTooSmall => "QueueTooSmall",
        InitErr::OutOfDmaMemory => "OutOfDmaMemory",
    }
}

fn status_name(s: &Status) -> String {
    match s {
        Status::Ok => "Ok".into(),
        Status::IoErr => "IoErr".into(),
        Status::Unsupported => "Unsupported".into(),
        Status::Bogus(b) => format!("Bogus({b})"),
    }
}

fn addrs(r: &Req) -> [(u64, u32); 3] {
    [(r.hdr.get_addr(), r.hdr.get_len()), (r.data.get_addr(), r.data.get_len()), (r.status.get_addr(), r.status.get_len())]
}

/// In flight, by head: write?, sector, sectors, data address, what a read
/// must give (None: nothing to check).
type Out = BTreeMap<u16, (bool, u64, u64, u64, Option<Vec<u8>>)>;

/// Descriptors in flight: three for a read or write, two for a flush (no
/// sectors).
fn descs(out: &Out) -> u64 {
    out.values().map(|&(_, _, n, ..)| if n == 0 { 2 } else { 3 }).sum()
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let capacity = match i.u8() % 4 {
        0 => [0, 1, 2, (1 << 32) - 1, 1 << 32, u64::MAX - 1, u64::MAX][i.below(7)],
        _ => 1 + i.below(64) as u64,
    };
    let when = [When::Notified, When::Published, When::Asked][i.below(3)];
    let finish = match i.u8() % 4 {
        0 => Finish::InOrder,
        1 => Finish::Reversed,
        2 => Finish::Mixed(i.u64()),
        _ => Finish::Held,
    };

    // The device, how it turns initialisation down if it does, and where it is.
    device::fresh();
    let mut d = device::blk(capacity);
    d.when = when;
    d.finish = finish;
    let knobs = i.u8();
    if knobs & 1 != 0 {
        d.offered = match i.u8() % 4 {
            0 => device::VERSION_1,
            1 => u64::MAX,
            2 => i.u64() & !device::VERSION_1,
            _ => i.u64(),
        };
    }
    d.refuse_features = knobs & 2 != 0 && i.u8() % 4 == 0;
    if knobs & 4 != 0 {
        d.queue_max = vec![[0, 1, QSIZE as u32 - 1, QSIZE as u32, 32768][i.below(5)]];
    }
    d.reset_takes = if knobs & 8 != 0 { i.below(4) as u32 } else { 0 };
    let status_lie = if knobs & 16 != 0 && i.u8() % 2 == 0 { Some(i.u8()) } else { None };
    d.blk().status = status_lie;
    if knobs & 32 != 0 {
        d.used_len = Some(i.u16() as u32);
    }
    if knobs & 64 != 0 && i.bool() {
        d.offered |= device::BLK_RO;
    }
    // A read-only disk (offered RO, §5.2.6.2) fails every write.
    let ro = d.offered & device::BLK_RO != 0;
    let offered = d.offered;
    let (refuse, qmax) = (d.refuse_features, d.queue_max[0]);
    let mmio = i.bool();
    let at = i.below(4);
    // Another device in the way: an entropy device before it.
    if i.bool() {
        if mmio {
            device::plug_mmio(0, device::rng());
        } else {
            device::plug(0, device::rng());
        }
    }
    let slot = if mmio {
        device::plug_mmio(1 + at, d);
        device::MMIO + 1 + at
    } else {
        device::plug(1 + at, d);
        1 + at
    };
    let mut bus = Bus::model();
    let mut alloc = DmaAlloc::guest_ram();
    // DMA memory nearly used up: too little for the queue, or plenty.
    let short = match i.u8() % 8 {
        0 => {
            let left = i.below(256) as u32;
            let window = (device::DMA.end - device::DMA.start) as u32;
            let _ = alloc.alloc(window - left, 1);
            true
        }
        _ => false,
    };
    let other = i.u8() % 16 == 0;
    let t = if other {
        Transport::find(&mut bus, RNG_DEVICE)
    } else {
        Transport::find(&mut bus, BLK_DEVICE)
    };
    let Some(t) = t else {
        assert!(other, "the disk is there");
        return;
    };
    if !other {
        assert_eq!(t.describe(), if mmio { "virtio-mmio v2" } else { "virtio-pci (MSI-X)" });
        assert_eq!(t.pci_slot(), (!mmio).then_some(1 + at as u8));
        assert_eq!(t.mmio_slot(), mmio.then_some(1 + at as u8));
    }
    device::watch();
    let r = BlkDev::init(&mut bus, t, &mut alloc);
    let want = if other {
        "NotABlockDevice"
    } else if offered & device::VERSION_1 == 0 {
        "NoVersion1"
    } else if refuse {
        "FeaturesRejected"
    } else if qmax < QSIZE as u32 {
        "QueueTooSmall"
    } else if short {
        "OutOfDmaMemory"
    } else {
        "comes up"
    };
    let got = match &r {
        Ok(_) => "comes up",
        Err(e) => err_name(e),
    };
    assert_eq!(got, want);
    if other {
        assert!(device::log().is_empty(), "a device of another type is not touched");
        device::clean();
        return;
    }
    let status = device::with(slot, |d| d.status());
    let Ok(mut dev) = r else {
        assert!(status & FAILED != 0 && status & DRIVER_OK == 0, "{want}: status {status:#x}");
        assert!(!device::with(slot, |d| d.live(0)), "{want}: no queue is live");
        device::clean();
        return;
    };
    assert_eq!(status, ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK);
    // VERSION_1, and FLUSH when offered (§5.2.3); nothing else.
    let flush = offered & device::BLK_FLUSH != 0;
    assert_eq!(device::with(slot, |d| d.accepted()), device::VERSION_1 | (offered & device::BLK_FLUSH));
    assert_eq!(dev.can_flush(), flush);
    assert_eq!(dev.capacity(), capacity);
    let used = dev.queue_mem().used_addr();
    assert_eq!(device::with(slot, |d| d.queue(0).3), used);
    device::clean();

    // The disk as the writes put it, sector by sector (absent: zeros). The
    // model keeps its disk at byte `sector * 512` modulo 2^64, so sectors
    // 2^55 apart are the same bytes there, and here.
    let key = |s: u64| s & ((1 << 55) - 1);
    let mut disk: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut out: Out = BTreeMap::new();
    let back = |out: &mut Out, disk: &BTreeMap<u64, Vec<u8>>, bus: &mut Bus, c: Completion| -> bool {
        let _ = disk;
        match c {
            Completion::Empty => false,
            Completion::Done { head, mut ticket, status } => {
                let (write, sector, _, data_at, want) = out.remove(&head).expect("a request in flight, back once");
                let kind = matches!(ticket.kind, Kind::Write);
                assert_eq!((kind, ticket.sector, ticket.req.data.get_addr()), (write, sector, data_at));
                let st = match status_lie {
                    Some(b) => match b {
                        0 => "Ok".to_string(),
                        1 => "IoErr".to_string(),
                        2 => "Unsupported".to_string(),
                        b => format!("Bogus({b})"),
                    },
                    None if write && ro => "IoErr".into(),
                    None => "Ok".into(),
                };
                assert_eq!(status_name(&status), st);
                if let Some(want) = want {
                    assert!(ticket.req.data.read_all(bus) == want, "a read at {sector}");
                }
                true
            }
            Completion::DeviceBug(_) => panic!("an honest device: DeviceBug"),
            Completion::Broken => panic!("an honest device: Broken"),
        }
    };
    let mut flushes = 0;
    let mut steps = 0;
    while !i.done() && steps < 300 {
        steps += 1;
        match i.u8() % 10 {
            0 if i.u8() % 4 == 0 => {
                // A flush (§5.2.6): the header and the status, for sector 0,
                // taken only when FLUSH was accepted; any data buffer given
                // with it is not sent.
                let honest = i.u8() % 4 != 0;
                let (hdr, status_len) = if honest { (16, 1) } else { ([15, 16, 17, 64][i.below(4)], [0, 1, 2][i.below(3)]) };
                let sector = if honest || i.bool() { 0 } else { [1, capacity, u64::MAX][i.below(3)] };
                let fits = flush && hdr >= 16 && status_len >= 1 && sector == 0;
                let req = Req {
                    hdr: alloc.alloc(hdr, 16).unwrap(),
                    data: alloc.alloc(512, 512).unwrap(),
                    status: alloc.alloc(status_len, 1).unwrap(),
                };
                let given = addrs(&req);
                let data_at = req.data.get_addr();
                let room = descs(&out) + 2 <= QSIZE as u64;
                device::watch();
                match dev.submit(&mut bus, Kind::Flush, sector, req) {
                    Ok(head) => {
                        assert!(fits && room, "flush taken: {hdr}/{status_len} at {sector}, FLUSH accepted: {flush}");
                        flushes += 1;
                        assert!(out.insert(head, (false, 0, 0, data_at, None)).is_none(), "head {head} was in flight");
                    }
                    Err(back) => {
                        assert!(!(fits && room), "flush refused: {hdr}/{status_len} at {sector}");
                        assert_eq!(addrs(&back), given, "the buffers come back");
                        for a in device::log() {
                            if let device::Access::Write { addr, len } = a {
                                assert!(fits && addr >= given[0].0 && addr + len as u64 <= given[0].0 + given[0].1 as u64, "a refused flush writes only its own header");
                            }
                        }
                    }
                }
            }
            0..=3 => {
                let write = i.bool();
                let kind = if write { Kind::Write } else { Kind::Read };
                let honest = i.u8() % 4 != 0;
                let (hdr, status_len) = if honest { (16, 1) } else { ([15, 16, 17, 64][i.below(4)], [0, 1, 2][i.below(3)]) };
                let bytes: u32 = if honest || i.bool() {
                    512 * (1 + i.below(8) as u32)
                } else {
                    [0, 1, 511, 513, 1023][i.below(5)]
                };
                let sectors = (bytes / 512) as u64;
                let sector = match i.u8() % 4 {
                    0 => [capacity, capacity.saturating_add(1), u64::MAX, capacity.saturating_sub(1), capacity.saturating_sub(sectors)][i.below(5)],
                    _ if capacity > sectors => (capacity - sectors) - i.u64() % (capacity - sectors).saturating_add(1),
                    _ => 0,
                };
                let fits = hdr >= 16 && status_len >= 1 && bytes > 0 && bytes % 512 == 0 && sector <= capacity && sectors <= capacity - sector;
                // Requests in flight together do not overlap where one of
                // them writes: the device does those in its own order.
                let clash = out.values().any(|&(w, s, n, ..)| (w || write) && s < sector.saturating_add(sectors) && sector < s.saturating_add(n));
                if fits && clash {
                    continue;
                }
                let mut req = Req {
                    hdr: alloc.alloc(hdr, 16).unwrap(),
                    data: alloc.alloc(bytes, 512).unwrap(),
                    status: alloc.alloc(status_len, 1).unwrap(),
                };
                let mut fill = i.bytes(bytes as usize).to_vec();
                fill.resize(bytes as usize, 0x5a);
                if write {
                    req.data.fill(&mut bus, &fill);
                }
                let given = addrs(&req);
                let data_at = req.data.get_addr();
                let room = descs(&out) + 3 <= QSIZE as u64;
                device::watch();
                match dev.submit(&mut bus, kind, sector, req) {
                    Ok(head) => {
                        assert!(fits && room, "taken: {hdr}/{bytes}/{status_len} at {sector} of {capacity}, {} in flight", out.len());
                        let want = if write {
                            if status_lie.is_none() && !ro {
                                for k in 0..sectors {
                                    disk.insert(key(sector + k), fill[k as usize * 512..(k as usize + 1) * 512].to_vec());
                                }
                            }
                            None
                        } else if status_lie.is_none() {
                            let mut v = Vec::new();
                            for k in 0..sectors {
                                v.extend(disk.get(&key(sector + k)).cloned().unwrap_or(vec![0; 512]));
                            }
                            Some(v)
                        } else {
                            None
                        };
                        assert!(out.insert(head, (write, sector, sectors, data_at, want)).is_none(), "head {head} was in flight");
                    }
                    Err(back) => {
                        assert!(!(fits && room), "refused: {hdr}/{bytes}/{status_len} at {sector} of {capacity}");
                        assert_eq!(addrs(&back), given, "the buffers come back");
                        let hdr_at = given[0];
                        for a in device::log() {
                            if let device::Access::Write { addr, len } = a {
                                assert!(fits && addr >= hdr_at.0 && addr + len as u64 <= hdr_at.0 + hdr_at.1 as u64, "a refused request writes only its own header");
                            }
                        }
                    }
                }
            }
            4 | 5 => bus.step(),
            6 => match (when, finish) {
                (When::Asked, _) => device::serve(slot, 0),
                (_, Finish::Held) => {
                    let taken = device::with(slot, |d| d.taken(0).len());
                    if taken > 0 {
                        device::finish(slot, 0, i.below(taken));
                    }
                }
                _ => bus.step(),
            },
            7 if i.u8() % 4 == 0 => {
                // A used ring no honest device writes: the disk stops.
                device::poke(used + 4, &[(QSIZE as u32 + i.below(4) as u32).to_le_bytes(), 1u32.to_le_bytes()].concat());
                let idx = u16::from_le_bytes(device::peek(used + 2, 2).try_into().unwrap());
                device::poke(used + 2, &idx.wrapping_add(QSIZE + 1).to_le_bytes());
                assert!(matches!(dev.poll(&mut bus), Completion::DeviceBug(_)));
                assert!(matches!(dev.poll(&mut bus), Completion::Broken));
                let req = Req { hdr: alloc.alloc(16, 16).unwrap(), data: alloc.alloc(512, 512).unwrap(), status: alloc.alloc(1, 1).unwrap() };
                let given = addrs(&req);
                let held = device::with(slot, |d| d.holds(0).len());
                let back = dev.submit(&mut bus, Kind::Read, 0, req).err().expect("a broken disk takes nothing");
                assert_eq!(addrs(&back), given);
                assert_eq!(device::with(slot, |d| d.holds(0).len()), held, "the device was given nothing more");
                return;
            }
            _ => {
                let c = dev.poll(&mut bus);
                back(&mut out, &disk, &mut bus, c);
            }
        }
    }
    device::with(slot, |d| {
        d.when = When::Asked;
        d.finish = Finish::InOrder;
    });
    let held = device::with(slot, |d| d.taken(0).len());
    for _ in 0..held {
        device::finish(slot, 0, 0);
    }
    device::serve(slot, 0);
    loop {
        let c = dev.poll(&mut bus);
        if !back(&mut out, &disk, &mut bus, c) {
            break;
        }
    }
    assert!(out.is_empty(), "every request came back");
    if status_lie.is_none() {
        assert_eq!(device::with(slot, |d| d.blk().flushes), flushes, "every flush taken reached the device, once");
    }
    for (s, b) in &disk {
        assert!(device::with(slot, |d| d.blk().disk.read(s * 512, 512)) == *b, "the disk holds what was written at {s}");
    }
    device::clean();
});
