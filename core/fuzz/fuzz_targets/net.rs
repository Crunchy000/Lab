//! `net.rs`, the virtio-net driver (virtio 1.2 §5.1), against the unit
//! tests' network device (`unit/src/device.rs`, written from §5.1.6), which
//! checks every access the driver makes, on PCI or virtio-mmio.
//! Initialisation ends in the first error §3.1.1's order meets (another
//! type of device, VERSION_1 or MAC not offered, features refused, either
//! queue too small, no DMA memory for either queue), with FAILED set, or
//! comes up having accepted VERSION_1 and MAC alone, with the device's
//! address. Then any mix of receive buffers posted, frames arriving, frames
//! sent and buffers taken back, of any length, with the device working at
//! any time, finishing in any order and reporting any length: a buffer too
//! short or a frame too long or empty, or a full queue, is refused with the
//! buffer; every frame received is one that arrived, whole and once, after
//! the header; a length that does not fit its buffer is named
//! (`BadLength`); the device sends exactly the frames given it, in order;
//! every buffer comes back once; the receive queue asks for interrupts only
//! when told; and a queue whose used ring lies stops while the other goes on.
#![no_main]

use core_fuzz::device::{self, Finish, When};
use core_fuzz::hw::*;
use core_fuzz::net::*;
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeSet;

fn err_name(e: &InitErr) -> &'static str {
    match e {
        InitErr::NotANetDevice => "NotANetDevice",
        InitErr::MissingFeatures => "MissingFeatures",
        InitErr::FeaturesRejected => "FeaturesRejected",
        InitErr::QueueTooSmall => "QueueTooSmall",
        InitErr::OutOfDmaMemory => "OutOfDmaMemory",
    }
}

fn shown(x: &Rx) -> String {
    match x {
        Rx::Empty => "Empty".into(),
        Rx::Frame { buf, len } => format!("Frame {{ buffer at {:#x}, len: {len} }}", buf.get_addr()),
        Rx::BadLength { buf } => format!("BadLength {{ buffer at {:#x} }}", buf.get_addr()),
        Rx::DeviceBug => "DeviceBug".into(),
        Rx::Broken => "Broken".into(),
    }
}

fn frame(i: &mut Input) -> Vec<u8> {
    let n = match i.u8() % 4 {
        0 => 1,
        1 => 60,
        2 => FRAME_MAX as usize,
        _ => 1 + i.below(FRAME_MAX as usize),
    };
    let mut f = i.bytes(n).to_vec();
    f.resize(n, 0xa5);
    f
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    // What one and two queues of NET_QSIZE take from the start of the DMA
    // window, alignment included.
    let (one_queue, two_queues) = {
        device::fresh();
        let mut bus = Bus::model();
        let mut a = DmaAlloc::guest_ram();
        let start = a.alloc(0, 1).unwrap().get_addr();
        VqMem::new(&mut bus, &mut a, NET_QSIZE).unwrap();
        let one = a.alloc(0, 1).unwrap().get_addr() - start;
        VqMem::new(&mut bus, &mut a, NET_QSIZE).unwrap();
        let two = a.alloc(0, 1).unwrap().get_addr() - start;
        (one.next_multiple_of(16) as u32, two.next_multiple_of(16) as u32)
    };
    let when = [When::Notified, When::Published, When::Asked][i.below(3)];
    let finish = match i.u8() % 4 {
        0 => Finish::InOrder,
        1 => Finish::Reversed,
        2 => Finish::Mixed(i.u64()),
        _ => Finish::Held,
    };
    let mac: [u8; 6] = std::array::from_fn(|_| i.u8());

    device::fresh();
    let mut d = device::net(mac);
    d.when = when;
    d.finish = finish;
    let knobs = i.u8();
    if knobs & 1 != 0 {
        d.offered = match i.u8() % 4 {
            0 => device::VERSION_1 | device::NET_MAC,
            1 => u64::MAX,
            2 => device::NET_OFFERS & ![device::VERSION_1, device::NET_MAC][i.below(2)],
            _ => i.u64(),
        };
    }
    d.refuse_features = knobs & 2 != 0 && i.u8() % 4 == 0;
    if knobs & 4 != 0 {
        let pick = |i: &mut Input| [0, 1, NET_QSIZE as u32 - 1, NET_QSIZE as u32, 256][i.below(5)];
        d.queue_max = vec![pick(&mut i), pick(&mut i), pick(&mut i)];
    }
    d.reset_takes = if knobs & 8 != 0 { i.below(4) as u32 } else { 0 };
    let lie = if knobs & 16 != 0 && i.u8() % 2 == 0 {
        Some([0, 11, 12, 13, 72, RX_MIN, RX_MIN + 1, u32::MAX][i.below(8)])
    } else {
        None
    };
    d.used_len = lie;
    let offered = d.offered;
    let (refuse, qmax) = (d.refuse_features, d.queue_max.clone());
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
    let window = (device::DMA.end - device::DMA.start) as u32;
    let mut tight = false;
    let short = match i.u8() % 8 {
        0 => {
            let _ = alloc.alloc(window - one_queue + 16, 1);
            true
        }
        1 => {
            let _ = alloc.alloc(window - two_queues + 16, 1);
            true
        }
        2 => {
            let _ = alloc.alloc(window - two_queues, 1);
            tight = true;
            false
        }
        _ => false,
    };
    let other = i.u8() % 16 == 0;
    let t = if other { Transport::find(&mut bus, BLK_DEVICE) } else { Transport::find(&mut bus, NET_DEVICE) };
    let Some(t) = t else {
        assert!(other, "the network device is there");
        return;
    };
    device::watch();
    let r = NetDev::init(&mut bus, t, &mut alloc);
    let want = if other {
        "NotANetDevice"
    } else if offered & device::VERSION_1 == 0 || offered & device::NET_MAC == 0 {
        "MissingFeatures"
    } else if refuse {
        "FeaturesRejected"
    } else if qmax[0] < NET_QSIZE as u32 || qmax[1] < NET_QSIZE as u32 {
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
    assert_eq!(device::with(slot, |d| d.accepted()), device::VERSION_1 | device::NET_MAC);
    assert_eq!(dev.mac(), mac);
    let _ = (dev.interrupt_id(), dev.queue_interrupt(RXQ), dev.queue_interrupt(TXQ));
    device::clean();
    if tight {
        // Exactly the room for the queues: none is left for buffers.
        return;
    }

    let avail = |q: u16| device::with(slot, |d| d.queue(q as usize).2);
    let flags = |q: u16| u16::from_le_bytes(device::peek(avail(q), 2).try_into().unwrap());
    let mut rx_flag = 1u16;
    let mut arrived: Vec<Vec<u8>> = Vec::new();
    let mut sent: Vec<Vec<u8>> = Vec::new();
    let mut rx_out: BTreeSet<u64> = BTreeSet::new();
    let mut tx_out: BTreeSet<u64> = BTreeSet::new();
    let mut lens: std::collections::BTreeMap<u64, u32> = Default::default();
    let mut steps = 0;
    while !i.done() && steps < 300 {
        steps += 1;
        match i.u8() % 12 {
            0 | 1 => {
                let len = match i.u8() % 4 {
                    0 => RX_MIN - 1 - i.below(4) as u32,
                    1 => RX_MIN,
                    _ => RX_MIN + i.below(600) as u32,
                };
                let buf = alloc.alloc(len, 8).unwrap();
                let at = buf.get_addr();
                device::watch();
                match dev.rx_post(&mut bus, buf) {
                    Ok(_) => {
                        assert!(len >= RX_MIN && rx_out.len() < NET_QSIZE as usize, "taken: {len}, {} in flight", rx_out.len());
                        rx_out.insert(at);
                        lens.insert(at, len);
                    }
                    Err(b) => {
                        assert!(len < RX_MIN || rx_out.len() == NET_QSIZE as usize, "refused: {len}");
                        assert_eq!(b.get_addr(), at);
                        assert!(device::log().iter().all(|a| !matches!(a, device::Access::Write { .. })), "a refused buffer touches nothing");
                    }
                }
            }
            2 => {
                let f = frame(&mut i);
                device::deliver(slot, &f);
                arrived.push(f);
            }
            3 | 4 => {
                let len = match i.u8() % 4 {
                    0 => [0, 1, NET_HDR - 1, NET_HDR][i.below(4)],
                    _ => RX_MIN,
                };
                let mut buf = alloc.alloc(len, 8).unwrap();
                let at = buf.get_addr();
                let f = frame(&mut i);
                let n = match i.u8() % 8 {
                    0 => 0,
                    1 => FRAME_MAX + 1,
                    _ => f.len() as u32,
                };
                if len >= NET_HDR + f.len() as u32 {
                    buf.write_at(&mut bus, NET_HDR, &f);
                }
                let fits = n > 0 && n <= FRAME_MAX && len >= NET_HDR && n <= len - NET_HDR;
                match dev.tx_send(&mut bus, buf, n) {
                    Ok(_) => {
                        assert!(fits && tx_out.len() < NET_QSIZE as usize, "sent: {n} in {len}, {} in flight", tx_out.len());
                        tx_out.insert(at);
                        sent.push(f);
                    }
                    Err(b) => {
                        assert!(!fits || tx_out.len() == NET_QSIZE as usize, "refused: {n} in {len}");
                        assert_eq!(b.get_addr(), at);
                    }
                }
            }
            5 => match dev.rx_poll(&mut bus) {
                Rx::Empty => {}
                Rx::Frame { mut buf, len } => {
                    let at = buf.get_addr();
                    assert!(rx_out.remove(&at), "a buffer posted, back once");
                    match lie {
                        Some(l) => assert!(l >= NET_HDR && l <= lens[&at] && len == l - NET_HDR, "the length the device reported"),
                        None => {
                            let f = buf.read_range(&mut bus, NET_HDR, len);
                            let k = arrived.iter().position(|a| *a == f).expect("a frame that arrived, received once");
                            arrived.remove(k);
                        }
                    }
                }
                Rx::BadLength { buf } => {
                    let at = buf.get_addr();
                    assert!(rx_out.remove(&at), "a buffer posted, back once");
                    let l = lie.expect("an honest device's length fits");
                    assert!(l < NET_HDR || l > lens[&at]);
                }
                x => panic!("an honest device: {}", shown(&x)),
            },
            6 => {
                if let Some(buf) = dev.tx_poll(&mut bus) {
                    assert!(tx_out.remove(&buf.get_addr()), "a buffer sent, back once");
                }
            }
            7 => bus.step(),
            8 => {
                let on = i.bool();
                dev.rx_interrupts(&mut bus, on);
                rx_flag = if on { 0 } else { 1 };
                assert_eq!((flags(RXQ), flags(TXQ)), (rx_flag, 1), "the receive queue's flag alone");
            }
            9 => dev.ack_interrupts(&mut bus),
            10 if i.u8() % 4 == 0 => {
                // One queue's used ring lies: it stops, the other goes on.
                let q = if i.bool() { RXQ } else { TXQ };
                let used = device::with(slot, |d| d.queue(q as usize).3);
                let idx = u16::from_le_bytes(device::peek(used + 2, 2).try_into().unwrap());
                device::poke(used + 4 + 8 * (idx % NET_QSIZE) as u64, &[(1000 + i.u16() as u32).to_le_bytes(), 60u32.to_le_bytes()].concat());
                // Elements the device wrote and the driver has not read yet
                // come first; poll until the lie.
                device::poke(used + 2, &idx.wrapping_add(1).to_le_bytes());
                if q == RXQ {
                    loop {
                        match dev.rx_poll(&mut bus) {
                            Rx::DeviceBug => break,
                            Rx::Frame { buf, .. } | Rx::BadLength { buf } => assert!(rx_out.remove(&buf.get_addr())),
                            x => panic!("{}", shown(&x)),
                        }
                    }
                    assert_eq!(shown(&dev.rx_poll(&mut bus)), "Broken");
                    assert!(dev.rx_post(&mut bus, alloc.alloc(RX_MIN, 8).unwrap()).is_err(), "a broken receive queue takes nothing");
                    let mut buf = alloc.alloc(RX_MIN, 8).unwrap();
                    buf.write_at(&mut bus, NET_HDR, &[7; 100]);
                    let full = tx_out.len() == NET_QSIZE as usize;
                    assert_eq!(dev.tx_send(&mut bus, buf, 100).is_ok(), !full, "the transmit queue works");
                } else {
                    while let Some(buf) = dev.tx_poll(&mut bus) {
                        assert!(tx_out.remove(&buf.get_addr()));
                    }
                    assert!(dev.tx_send(&mut bus, alloc.alloc(RX_MIN, 8).unwrap(), 60).is_err(), "a broken transmit queue takes nothing");
                    let full = rx_out.len() == NET_QSIZE as usize;
                    assert_eq!(dev.rx_post(&mut bus, alloc.alloc(RX_MIN, 8).unwrap()).is_ok(), !full, "the receive queue works");
                }
                return;
            }
            _ => {
                let q = i.below(2);
                match (when, finish) {
                    (When::Asked, _) => device::serve(slot, q),
                    (_, Finish::Held) => {
                        let taken = device::with(slot, |d| d.taken(q).len());
                        if taken > 0 {
                            device::finish(slot, q, i.below(taken));
                        }
                    }
                    _ => bus.step(),
                }
            }
        }
    }
    // The device finishes everything.
    device::with(slot, |d| {
        d.when = When::Asked;
        d.finish = Finish::InOrder;
    });
    for q in 0..2 {
        let held = device::with(slot, |d| d.taken(q).len());
        for _ in 0..held {
            device::finish(slot, q, 0);
        }
        device::serve(slot, q);
    }
    loop {
        match dev.rx_poll(&mut bus) {
            Rx::Empty => break,
            Rx::Frame { mut buf, len } => {
                let at = buf.get_addr();
                assert!(rx_out.remove(&at));
                if lie.is_none() {
                    let f = buf.read_range(&mut bus, NET_HDR, len);
                    let k = arrived.iter().position(|a| *a == f).expect("a frame that arrived, received once");
                    arrived.remove(k);
                }
            }
            Rx::BadLength { buf } => assert!(lie.is_some() && rx_out.remove(&buf.get_addr())),
            x => panic!("{}", shown(&x)),
        }
    }
    while let Some(buf) = dev.tx_poll(&mut bus) {
        assert!(tx_out.remove(&buf.get_addr()));
    }
    assert!(tx_out.is_empty(), "every buffer sent came back");
    assert!(rx_out.is_empty() || device::with(slot, |d| d.net().inbox.is_empty()), "a frame waits only while no buffer does");
    assert_eq!(device::with(slot, |d| d.net().sent.clone()), sent, "the device sent exactly the frames given, in order");
    if lie.is_none() {
        let waiting: Vec<Vec<u8>> = device::with(slot, |d| d.net().inbox.iter().cloned().collect());
        assert_eq!(waiting, arrived, "the frames that found no buffer still wait, in order");
    }
    let _ = rx_flag;
    device::clean();
});
