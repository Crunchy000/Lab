//! `rng.rs`, the virtio-rng driver (virtio 1.2 §5.4), against the unit
//! tests' entropy device (`unit/src/device.rs`), which checks every access
//! the driver makes, on PCI or virtio-mmio. Initialisation ends in the first
//! error §3.1.1's order meets (another type of device, no VERSION_1,
//! features refused, a queue too small, no DMA memory), with FAILED set, or
//! comes up having accepted VERSION_1 alone. Then any mix of requests,
//! answered in any order, in any amount and with any reported length: an
//! empty buffer or a full queue is refused with the buffer, touching
//! nothing; each buffer comes back once, holding exactly the bytes the
//! device put in it, so every byte the device gave reaches one caller; a
//! length that does not fit its buffer is named (`BadLength`); and a device
//! whose used ring lies stops the source.
#![no_main]

use core_fuzz::device::{self, Finish, When};
use core_fuzz::hw::*;
use core_fuzz::rng::*;
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;

fn err_name(e: &InitErr) -> &'static str {
    match e {
        InitErr::NotAnRngDevice => "NotAnRngDevice",
        InitErr::MissingFeatures => "MissingFeatures",
        InitErr::FeaturesRejected => "FeaturesRejected",
        InitErr::QueueTooSmall => "QueueTooSmall",
        InitErr::OutOfDmaMemory => "OutOfDmaMemory",
    }
}

fn shown(e: &Entropy) -> String {
    match e {
        Entropy::Empty => "Empty".into(),
        Entropy::Bytes { buf, len } => format!("Bytes {{ buffer at {:#x}, len: {len} }}", buf.get_addr()),
        Entropy::BadLength { buf } => format!("BadLength {{ buffer at {:#x} }}", buf.get_addr()),
        Entropy::DeviceBug => "DeviceBug".into(),
        Entropy::Broken => "Broken".into(),
    }
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let when = [When::Notified, When::Published, When::Asked][i.below(3)];
    let finish = match i.u8() % 4 {
        0 => Finish::InOrder,
        1 => Finish::Reversed,
        2 => Finish::Mixed(i.u64()),
        _ => Finish::Held,
    };
    device::fresh();
    let mut d = device::rng();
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
        d.queue_max = vec![[0, 1, RNG_QSIZE as u32 - 1, RNG_QSIZE as u32, 256][i.below(5)]];
    }
    d.reset_takes = if knobs & 8 != 0 { i.below(4) as u32 } else { 0 };
    let lie = if knobs & 16 != 0 && i.bool() { Some([0, 1, 31, 32, 33, u32::MAX][i.below(6)]) } else { None };
    d.used_len = lie;
    let most = if knobs & 32 != 0 { Some([0, 1, 100, 256, 1000][i.below(5)]) } else { None };
    d.rng().most = most;
    let (offered, refuse, qmax) = (d.offered, d.refuse_features, d.queue_max[0]);
    let mmio = i.bool();
    let at = i.below(4);
    if i.bool() {
        if mmio {
            device::plug_mmio(0, device::blk(8));
        } else {
            device::plug(0, device::blk(8));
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
    let short = i.u8() % 8 == 0;
    if short {
        let window = (device::DMA.end - device::DMA.start) as u32;
        let _ = alloc.alloc(window - i.below(128) as u32, 1);
    }
    let other = i.u8() % 16 == 0;
    let t = if other { Transport::find(&mut bus, BLK_DEVICE) } else { Transport::find(&mut bus, RNG_DEVICE) };
    let Some(t) = t else {
        assert!(other, "the entropy device is there");
        return;
    };
    device::watch();
    let r = RngDev::init(&mut bus, t, &mut alloc);
    let want = if other {
        "NotAnRngDevice"
    } else if offered & device::VERSION_1 == 0 {
        "MissingFeatures"
    } else if refuse {
        "FeaturesRejected"
    } else if qmax < RNG_QSIZE as u32 {
        "QueueTooSmall"
    } else if short {
        "OutOfDmaMemory"
    } else {
        "comes up"
    };
    assert_eq!(r.as_ref().err().map(err_name).unwrap_or("comes up"), want);
    if other {
        assert!(device::log().is_empty(), "a device of another type is not touched");
        device::clean();
        return;
    }
    let status = device::with(slot, |d| d.status());
    let Ok(mut dev) = r else {
        assert!(status & FAILED != 0 && status & DRIVER_OK == 0, "{want}: status {status:#x}");
        device::clean();
        return;
    };
    assert_eq!(status, ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK);
    assert_eq!(device::with(slot, |d| d.accepted()), device::VERSION_1);
    device::clean();

    // In flight, by address: the order asked and the length. Back: what each
    // held, in the order asked.
    let mut out: BTreeMap<u64, (usize, u32)> = BTreeMap::new();
    let mut back: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    let mut asked = 0usize;
    let came = |e: Entropy, bus: &mut Bus, out: &mut BTreeMap<u64, (usize, u32)>, back: &mut BTreeMap<usize, Vec<u8>>| -> bool {
        match e {
            Entropy::Empty => false,
            Entropy::Bytes { mut buf, len } => {
                let (k, cap) = out.remove(&buf.get_addr()).expect("a buffer asked for, back once");
                match lie {
                    Some(l) => assert!(l <= cap && len == l),
                    None => {
                        assert_eq!(len, most.map_or(cap, |m| m.min(cap)), "as many bytes as the device put there");
                        back.insert(k, buf.read_range(bus, 0, len));
                    }
                }
                true
            }
            Entropy::BadLength { buf } => {
                let (_, cap) = out.remove(&buf.get_addr()).expect("a buffer asked for, back once");
                assert!(lie.is_some_and(|l| l > cap), "an honest device's length fits");
                true
            }
            e => panic!("an honest device: {}", shown(&e)),
        }
    };
    let mut steps = 0;
    while !i.done() && steps < 300 {
        steps += 1;
        match i.u8() % 8 {
            0..=2 => {
                let len = match i.u8() % 4 {
                    0 => 0,
                    1 => 32,
                    _ => 1 + i.below(4096) as u32,
                };
                let buf = alloc.alloc(len, 8).unwrap();
                let a = buf.get_addr();
                device::watch();
                match dev.request(&mut bus, buf) {
                    Ok(_) => {
                        assert!(len > 0 && out.len() < RNG_QSIZE as usize, "taken: {len}, {} in flight", out.len());
                        out.insert(a, (asked, len));
                        asked += 1;
                    }
                    Err(b) => {
                        assert!(len == 0 || out.len() == RNG_QSIZE as usize, "refused: {len}");
                        assert_eq!(b.get_addr(), a);
                        assert!(device::log().is_empty(), "a refused buffer touches nothing");
                    }
                }
            }
            3 => bus.step(),
            4 => match (when, finish) {
                (When::Asked, _) => device::serve(slot, 0),
                (_, Finish::Held) => {
                    let taken = device::with(slot, |d| d.taken(0).len());
                    if taken > 0 {
                        device::finish(slot, 0, i.below(taken));
                    }
                }
                _ => bus.step(),
            },
            5 if i.u8() % 4 == 0 => {
                let used = device::with(slot, |d| d.queue(0).3);
                let idx = u16::from_le_bytes(device::peek(used + 2, 2).try_into().unwrap());
                device::poke(used + 4 + 8 * (idx % RNG_QSIZE) as u64, &[(RNG_QSIZE as u32 + i.below(4) as u32).to_le_bytes(), 32u32.to_le_bytes()].concat());
                device::poke(used + 2, &idx.wrapping_add(1).to_le_bytes());
                loop {
                    match dev.poll(&mut bus) {
                        Entropy::DeviceBug => break,
                        e => assert!(came(e, &mut bus, &mut out, &mut back), "the elements before the lie"),
                    }
                }
                assert_eq!(shown(&dev.poll(&mut bus)), "Broken");
                assert!(dev.request(&mut bus, alloc.alloc(32, 8).unwrap()).is_err(), "a broken source takes nothing");
                return;
            }
            _ => {
                let e = dev.poll(&mut bus);
                came(e, &mut bus, &mut out, &mut back);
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
        let e = dev.poll(&mut bus);
        if !came(e, &mut bus, &mut out, &mut back) {
            break;
        }
    }
    assert!(out.is_empty(), "every buffer came back");
    if lie.is_none() {
        let given = device::with(slot, |d| d.rng().given.clone());
        assert!(back.into_values().flatten().collect::<Vec<u8>>() == given, "every byte the device gave reached one caller, in order");
    }
    device::clean();
});
