//! `rng.rs`: the virtio-rng driver (virtio 1.2 §5.4), the machine's source
//! of entropy, run against the entropy device of `device.rs`: it fills each
//! buffer it is given (or as much of it as a test allows) and keeps every
//! byte it gave.
//!
//! Proven (ASSURANCE.md, "The entropy device only ever writes inside the
//! buffer it was given, and a length it makes up is rejected"; `rng.rs`):
//! initialisation goes through §3.1.1, accepts only VERSION_1 and sets the
//! queue up before DRIVER_OK; every buffer the device can see is one
//! device-writable descriptor covering exactly the caller's buffer (§5.4.6.1:
//! never a readable one); the number of bytes taken from the used ring lies
//! inside the buffer, and a length the device made up is refused; buffers
//! go back to the caller exactly once.
//!
//! Added here: the same seen by the device, in memory; that the bytes a
//! caller gets are the ones the device put in that buffer, each to one
//! caller, through any mix of requests answered in any order and any amount;
//! that an empty buffer and a full queue are refused, with the buffer given
//! back and nothing sent; each length a device can lie with, at the edges;
//! and each way initialisation can be turned down.
//!
//! Left to the callers (`guest/entropy.rs`, tested by `guest/entropy.sh`):
//! using only the first `len` bytes (§5.4.6.1).
//!
//! Not pinned down: which descriptors a buffer is given; what a buffer
//! holds past the length the device reported; whether a length of 0, which
//! no device gives (§5.4.6.2: one or more bytes), is passed on as no bytes
//! or refused as made up (today the first).

use crate::device::{self, Finish, When};
use crate::hw::*;
use crate::rng::*;
use crate::support::{cases, Rng};
use std::collections::BTreeMap;

fn up(bus: &mut Bus, alloc: &mut DmaAlloc) -> Result<RngDev, &'static str> {
    let t = Transport::find(bus, RNG_DEVICE).expect("the entropy device is there");
    RngDev::init(bus, t, alloc).map_err(|e| match e {
        InitErr::NotAnRngDevice => "NotAnRngDevice",
        InitErr::MissingFeatures => "MissingFeatures",
        InitErr::FeaturesRejected => "FeaturesRejected",
        InitErr::QueueTooSmall => "QueueTooSmall",
        InitErr::OutOfDmaMemory => "OutOfDmaMemory",
    })
}

/// A machine with the entropy device in slot 0, brought up.
fn source(when: When, finish: Finish) -> (Bus, RngDev, DmaAlloc) {
    device::fresh();
    let mut d = device::rng();
    d.when = when;
    d.finish = finish;
    device::plug(0, d);
    let mut bus = Bus::model();
    let mut alloc = DmaAlloc::guest_ram();
    let dev = up(&mut bus, &mut alloc).expect("the device comes up");
    device::clean();
    (bus, dev, alloc)
}

fn shown(e: &Entropy) -> String {
    match e {
        Entropy::Empty => "Empty".to_string(),
        Entropy::Bytes { buf, len } => format!("Bytes {{ buffer at {:#x}, len: {len} }}", buf.get_addr()),
        Entropy::BadLength { buf } => format!("BadLength {{ buffer at {:#x} }}", buf.get_addr()),
        Entropy::DeviceBug => "DeviceBug".to_string(),
        Entropy::Broken => "Broken".to_string(),
    }
}

/// Every byte the device has given so far.
fn given() -> Vec<u8> {
    device::with(0, |d| d.rng().given.clone())
}

// ------------------------------------------------------- initialisation --

/// An entropy device comes up with its queue live at `RNG_QSIZE`, having
/// accepted VERSION_1 and nothing else, whatever it offered.
#[test]
fn an_entropy_device_comes_up_accepting_version_1_alone() {
    for offered in [device::RNG_OFFERS, device::VERSION_1, u64::MAX] {
        device::fresh();
        let mut d = device::rng();
        d.offered = offered;
        device::plug(0, d);
        let mut bus = Bus::model();
        let mut alloc = DmaAlloc::guest_ram();
        up(&mut bus, &mut alloc).expect("the device comes up");
        device::with(0, |d| {
            assert_eq!(d.accepted(), device::VERSION_1, "offered {offered:#x}");
            assert_eq!(d.status(), ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK);
            assert!(d.live(0) && d.queue(0).0 == RNG_QSIZE as u32);
        });
        device::clean();
    }
}

/// Each way a device can turn initialisation down (no VERSION_1, features
/// refused, a queue smaller than `RNG_QSIZE` or none, no DMA memory left) is
/// an error that names it, with FAILED set and DRIVER_OK not. A device of
/// another type is refused before it is touched. A queue of exactly
/// `RNG_QSIZE` is enough.
#[test]
fn each_way_an_entropy_device_can_turn_initialisation_down_ends_it_with_failed_set() {
    for case in 0..6 {
        device::fresh();
        let mut d = device::rng();
        let mut alloc = DmaAlloc::guest_ram();
        let want = match case {
            0 => {
                d.offered &= !device::VERSION_1;
                "MissingFeatures"
            }
            1 => {
                d.refuse_features = true;
                "FeaturesRejected"
            }
            2 => {
                d.queue_max = vec![RNG_QSIZE as u32 - 1];
                "QueueTooSmall"
            }
            3 => {
                d.queue_max = vec![0];
                "QueueTooSmall"
            }
            4 => {
                let window = (device::DMA.end - device::DMA.start) as u32;
                let _all_but = alloc.alloc(window - 100, 1).unwrap();
                "OutOfDmaMemory"
            }
            _ => {
                d.queue_max = vec![RNG_QSIZE as u32];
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
        }
        device::clean();
    }

    device::fresh();
    device::plug(0, device::net([2, 0, 0, 0, 0, 1]));
    let mut bus = Bus::model();
    let t = Transport::find(&mut bus, NET_DEVICE).expect("the network device is there");
    device::watch();
    assert!(matches!(RngDev::init(&mut bus, t, &mut DmaAlloc::guest_ram()), Err(InitErr::NotAnRngDevice)));
    assert_eq!(device::log(), vec![], "a device of another type is not touched");
    device::clean();
}

// ------------------------------------------------------------- requests --

/// A buffer reaches the device whole, as one buffer it may write, and the
/// queue is notified; it comes back holding the bytes the device put there,
/// as many as the device says, which may be fewer than the buffer holds. An
/// empty buffer is given back untouched.
#[test]
fn a_buffer_comes_back_with_the_bytes_the_device_put_in_it() {
    let (mut bus, mut dev, mut alloc) = source(When::Asked, Finish::InOrder);
    let empty = alloc.alloc(0, 1).unwrap();
    device::watch();
    let back = dev.request(&mut bus, empty).err().expect("an empty buffer is refused");
    assert_eq!((back.get_len(), device::log()), (0, vec![]), "it comes back untouched");

    for (len, most) in [(1, None), (64, None), (4096, None), (256, Some(1)), (256, Some(100)), (256, Some(256)), (256, Some(1000))] {
        device::with(0, |d| d.rng().most = most);
        let buf = alloc.alloc(len, 8).unwrap();
        let at = buf.get_addr();
        device::with(0, |d| d.notified.clear());
        let head = dev.request(&mut bus, buf).ok().expect("a buffer of one byte or more");
        assert_eq!(device::with(0, |d| d.notified.clone()), vec![REQUESTQ as u32], "the queue is notified");
        let c = device::with(0, |d| d.holds(0)).into_iter().find(|c| c.head == head).expect("the device holds it");
        assert_eq!((c.readable, c.writable), (vec![], vec![(at, len)]), "one buffer, the device's to write");

        let before = given().len();
        device::serve(0, 0);
        let put = given()[before..].to_vec();
        assert_eq!(put.len() as u32, most.map_or(len, |m| m.min(len)));
        match dev.poll(&mut bus) {
            Entropy::Bytes { mut buf, len: n } => {
                assert_eq!((buf.get_addr(), n as usize), (at, put.len()), "the buffer, and as many bytes as the device put there");
                assert_eq!(buf.read_range(&mut bus, 0, n), put);
            }
            e => panic!("{}", shown(&e)),
        }
    }
    assert_eq!(shown(&dev.poll(&mut bus)), "Empty");
    device::clean();
}

/// A length the device reports is believed when it fits the buffer, the
/// whole buffer included, and refused when it does not: the buffer comes
/// back as `BadLength`.
#[test]
fn a_length_that_does_not_fit_its_buffer_is_refused() {
    let (mut bus, mut dev, mut alloc) = source(When::Asked, Finish::InOrder);
    let len = 256;
    for (lie, fits) in [(1, true), (len - 1, true), (len, true), (len + 1, false), (u32::MAX, false)] {
        device::with(0, |d| d.used_len = Some(lie));
        let buf = alloc.alloc(len, 8).unwrap();
        let at = buf.get_addr();
        dev.request(&mut bus, buf).ok().expect("a buffer of one byte or more");
        device::serve(0, 0);
        match dev.poll(&mut bus) {
            Entropy::Bytes { buf, len: n } if fits => assert_eq!((buf.get_addr(), n), (at, lie)),
            Entropy::BadLength { buf } if !fits => assert_eq!(buf.get_addr(), at, "length {lie}: the buffer comes back"),
            e => panic!("length {lie}: {}", shown(&e)),
        }
    }
    device::clean();
}

/// The queue holds `RNG_QSIZE` buffers and refuses the next, sending
/// nothing; a device that breaks the used ring is named once and the
/// source then does no more work.
#[test]
fn a_full_queue_refuses_and_a_lying_device_stops_the_source() {
    let (mut bus, mut dev, mut alloc) = source(When::Asked, Finish::Held);
    for _ in 0..RNG_QSIZE {
        let buf = alloc.alloc(32, 8).unwrap();
        dev.request(&mut bus, buf).ok().expect("room in the queue");
    }
    let buf = alloc.alloc(32, 8).unwrap();
    let at = buf.get_addr();
    device::watch();
    let back = dev.request(&mut bus, buf).err().expect("the queue is full");
    assert_eq!((back.get_addr(), device::log()), (at, vec![]));

    let used = device::with(0, |d| d.queue(0).3);
    device::poke(used + 4, &[(RNG_QSIZE as u32).to_le_bytes(), 32u32.to_le_bytes()].concat());
    device::poke(used + 2, &1u16.to_le_bytes());
    assert_eq!(shown(&dev.poll(&mut bus)), "DeviceBug");
    assert_eq!(shown(&dev.poll(&mut bus)), "Broken");
    let buf = alloc.alloc(32, 8).unwrap();
    assert!(dev.request(&mut bus, buf).is_err(), "a broken source takes nothing");
    device::clean();
}

// --------------------------------------------------------------- random --

/// Any mix of requests, answered in any order and in any amount, with the
/// device working at any time: each buffer comes back once, holding exactly
/// the bytes the device put in it (the device fills buffers in the order it
/// takes them, which is the order they were asked for), so every byte the
/// device gave reaches one caller.
#[test]
fn every_byte_the_device_gives_reaches_one_caller() {
    cases(150, |r: &mut Rng| {
        let when = r.pick(&[When::Notified, When::Published, When::Asked]);
        let finish = match r.below(4) {
            0 => Finish::InOrder,
            1 => Finish::Reversed,
            2 => Finish::Mixed(r.u64()),
            _ => Finish::Held,
        };
        let most = if r.chance(1, 2) { None } else { Some(1 + r.below(300) as u32) };
        let (mut bus, mut dev, mut alloc) = source(when, finish);
        device::with(0, |d| d.rng().most = most);
        let mut spare: Vec<DmaBuf> = (0..1 + r.below(RNG_QSIZE as u64)).map(|_| alloc.alloc(1 + r.below(512) as u32, 8).unwrap()).collect();
        let count = spare.len();
        // Asked for, in order: (buffer address, its length); and where in the
        // device's output each one's bytes start, once known.
        let mut asked: Vec<(u64, u32)> = Vec::new();
        let mut out: BTreeMap<u64, usize> = BTreeMap::new();
        let mut taken_bytes = 0usize;
        let back = |e: Entropy, bus: &mut Bus, asked: &[(u64, u32)], out: &mut BTreeMap<u64, usize>, spare: &mut Vec<DmaBuf>, taken: &mut usize| -> bool {
            match e {
                Entropy::Empty => false,
                Entropy::Bytes { mut buf, len } => {
                    let k = out.remove(&buf.get_addr()).expect("a buffer asked for, back once");
                    // The device put min(length, most) bytes in each buffer, in the order asked.
                    let start: usize = asked[..k].iter().map(|&(_, l)| most.map_or(l, |m| m.min(l)) as usize).sum();
                    let want = most.map_or(asked[k].1, |m| m.min(asked[k].1)) as usize;
                    assert_eq!(len as usize, want);
                    assert!(buf.read_range(bus, 0, len) == given()[start..start + want], "the bytes the device put in buffer {k}");
                    *taken += want;
                    spare.push(buf);
                    true
                }
                e => panic!("{}", shown(&e)),
            }
        };
        for _ in 0..r.below(300) {
            match r.below(6) {
                0 | 1 => {
                    if let Some(buf) = spare.pop() {
                        let (at, len) = (buf.get_addr(), buf.get_len());
                        dev.request(&mut bus, buf).ok().expect("room in the queue");
                        out.insert(at, asked.len());
                        asked.push((at, len));
                    }
                }
                2 => bus.step(),
                3 => match (when, finish) {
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
                    let e = dev.poll(&mut bus);
                    back(e, &mut bus, &asked, &mut out, &mut spare, &mut taken_bytes);
                }
            }
        }
        device::with(0, |d| {
            d.when = When::Asked;
            d.finish = Finish::InOrder;
        });
        device::serve(0, 0);
        loop {
            let e = dev.poll(&mut bus);
            if !back(e, &mut bus, &asked, &mut out, &mut spare, &mut taken_bytes) {
                break;
            }
        }
        assert!(out.is_empty() && spare.len() == count, "every buffer came back");
        assert_eq!(taken_bytes, given().len(), "every byte the device gave reached a caller");
        device::clean();
    });
}
