//! `ena.rs` and `hw.rs`'s ENA registers and queue memory, against the unit
//! tests' ENA (`unit/src/device/ena.rs`, the AWS Nitro network card as its
//! Linux driver and documentation describe it), which checks every register
//! access, descriptor, doorbell and buffer. The card reads its registers
//! directly or through memory, slowly or never, may be stuck in reset,
//! fatal, have no reset timeout, answer for another register, refuse its
//! MTU or any admin command, take its time over admin commands, name
//! another command or post one twice, name a doorbell among its control
//! registers, or leave too little DMA memory, and the queues may be of any
//! depth: initialisation ends in the error the driver's order meets, or
//! comes up with the card's MAC. Then any mix of frames sent and received
//! and events, with frames held or sent at once: a frame or buffer outside
//! the rules, or one a full queue has no room for, is refused with its
//! buffer; the card sends exactly the frames handed over, in order; every
//! frame received is the next that arrived, whole, in the next buffer;
//! every buffer comes back once; events are counted and given back. After
//! the card lies (a completion naming another request, posted twice, of a
//! length that does not fit, or a frame split over two buffers) every
//! buffer that comes back is still one that was out, at most once; a
//! length that does not fit is named (`BadLength`); and a completion naming
//! a request not in flight is a device bug after which the queue stops.
#![no_main]

use core_fuzz::device::{self, EnaLie};
use core_fuzz::ena::{EnaDev, InitErr, Rx, FRAME_MAX, RX_MIN};
use core_fuzz::hw::*;
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;

const SLOT: usize = 5;

fn err_name(e: &InitErr) -> &'static str {
    match e {
        InitErr::NotReady => "NotReady",
        InitErr::OutOfDmaMemory => "OutOfDmaMemory",
        InitErr::AdminFailed { .. } => "AdminFailed",
        InitErr::MtuTooSmall => "MtuTooSmall",
        InitErr::BadDoorbell => "BadDoorbell",
    }
}

/// One direction's requests out with the card, by slot, as the driver
/// numbers them (the slot at the queue's tail).
struct Ring {
    out: BTreeMap<u16, (u64, Vec<u8>)>,
    tail: u16,
    depth: u16,
    broken: bool,
}

impl Ring {
    fn room(&self) -> bool {
        !self.broken && self.out.len() + 2 <= self.depth as usize && !self.out.contains_key(&(self.tail % self.depth))
    }
    fn took(&mut self, c: u16, at: u64, bytes: Vec<u8>) {
        assert_eq!(c, self.tail % self.depth, "the slot at the tail");
        self.tail = self.tail.wrapping_add(1);
        assert!(self.out.insert(c, (at, bytes)).is_none());
    }
    /// A buffer came back: one that was out, once. Its slot and bytes.
    fn back(&mut self, at: u64) -> (u16, Vec<u8>) {
        let c = *self.out.iter().find(|(_, (a, _))| *a == at).expect("a buffer that was out, back once").0;
        let (_, b) = self.out.remove(&c).unwrap();
        (c, b)
    }
    fn oldest(&self) -> Option<u16> {
        (0..self.depth).map(|k| self.tail.wrapping_sub(self.out.len() as u16).wrapping_add(k) % self.depth).find(|c| self.out.contains_key(c))
    }
}

fn frame(i: &mut Input) -> Vec<u8> {
    let n = match i.u8() % 4 {
        0 => 14,
        1 => FRAME_MAX as usize,
        _ => 14 + i.below(FRAME_MAX as usize - 13),
    };
    let mut f = i.bytes(n).to_vec();
    f.resize(n, 0x77);
    f
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let depth = match i.u8() % 8 {
        0 => [3u16, 5, 100][i.below(3)],
        _ => [2u16, 4, 8, 16, 64, 256][i.below(6)],
    };
    let knobs = [i.u8(), i.u8()];
    device::fresh();
    let mut e = device::ena();
    e.readless = knobs[0] & 1 == 0;
    let mac: [u8; 6] = std::array::from_fn(|_| i.u8());
    e.mac = mac;
    if knobs[0] & 2 != 0 {
        e.max_mtu = [1000, 1499, 1500, 9216][i.below(4)];
    }
    if knobs[0] & 4 != 0 {
        e.features = [0, 1 << 1, 1 << 14][i.below(3)];
    }
    let mut not_ready = false;
    match knobs[0] >> 3 & 7 {
        // (A reset that never starts is waited for 2^24 polls for each of
        // the card's timeout units: the unit tests have it.)
        2 => e.fatal = true,
        3 => {
            e.reset_timeout = 0;
            not_ready = true;
        }
        4 if e.readless => {
            e.wrong_offset = true;
            not_ready = true;
        }
        // A card that never answers costs 2^20 polls: rarely.
        5 if e.readless && i.u16() == 0x6d75 => {
            e.mute = true;
            not_ready = true;
        }
        _ => {}
    }
    if knobs[0] & 64 != 0 {
        e.fail_admin = Some([8u8, 9, 3, 1][i.below(4)]);
    }
    e.bad_doorbell = knobs[0] & 128 != 0 && i.u8() % 4 == 0;
    e.slow_admin = if knobs[1] & 1 != 0 { 1 + i.below(8) as u32 } else { 0 };
    e.slow_read = if knobs[1] & 2 != 0 { 1 + i.below(8) as u32 } else { 0 };
    let admin_lie = match knobs[1] >> 2 & 7 {
        1 => EnaLie::Id(i.below(40) as u16),
        2 => EnaLie::Twice,
        _ => EnaLie::None,
    };
    e.admin_lie = admin_lie;
    let (max_mtu, features, fail_admin, bad_doorbell, fatal) = (e.max_mtu, e.features, e.fail_admin, e.bad_doorbell, e.fatal);
    device::plug_ena(SLOT, e);
    let mut bus = Bus::model();
    let mut alloc = DmaAlloc::guest_ram();
    let regs = EnaRegs::find(&mut bus, &mut alloc).expect("the card is on the bus");
    assert_eq!(regs.describe(), if knobs[0] & 1 == 0 { "ENA over PCI (polled, readless register reads)" } else { "ENA over PCI (polled)" });
    assert_ne!(regs.base(), 0);
    // Pages of DMA memory left: the admin queue takes two, each I/O queue two.
    let pages = if knobs[1] & 32 != 0 { Some(i.below(7) as u64) } else { None };
    if let Some(p) = pages {
        let at = alloc.alloc(0, 4096).unwrap().get_addr();
        let _ = alloc.alloc((device::DMA.end - at - p * 4096) as u32, 1);
    }
    let r = EnaDev::init(&mut bus, regs, &mut alloc, depth);
    let room = |k: u64| pages.is_none_or(|p| p >= k);
    let fails = |op: u8| fail_admin == Some(op);
    let want = if not_ready {
        "NotReady"
    } else if !room(2) {
        "OutOfDmaMemory"
    } else if fatal {
        // Seen once the reset is over, when the admin queue is set.
        "NotReady"
    } else if matches!(admin_lie, EnaLie::Id(x) if x != 0) || admin_lie == EnaLie::Twice || fails(8) {
        // (The lie is on the first command, the host information page,
        // whose own answer the driver does not need: Get Feature after it
        // meets the lie, a stale completion for Twice.)
        "AdminFailed"
    } else if max_mtu < 1500 {
        "MtuTooSmall"
    } else if !depth.is_power_of_two() || !room(4) {
        "OutOfDmaMemory"
    } else if fails(3) || fails(1) {
        "AdminFailed"
    } else if bad_doorbell {
        "BadDoorbell"
    } else if !room(6) {
        "OutOfDmaMemory"
    } else {
        "comes up"
    };
    assert_eq!(r.as_ref().err().map(err_name).unwrap_or("comes up"), want);
    let Ok(mut d) = r else {
        // A card refusing its MTU is the one fault the driver lets pass.
        let f = device::faults();
        assert!(f.iter().all(|x| x.contains("set an MTU")), "{f:?}");
        return;
    };
    assert_eq!((d.mac(), d.pci_slot() as usize), (mac, SLOT));
    let mtu = device::with_ena(|e| e.mtu);
    assert_eq!(mtu, if features & 1 << 14 != 0 && !fails(9) { 1500 } else { 9001 });
    device::clean();
    if pages.is_some() {
        return;
    }
    let hold = i.bool();
    device::with_ena(|e| e.hold = hold);

    let mut tx = Ring { out: BTreeMap::new(), tail: 0, depth, broken: false };
    let mut rx = Ring { out: BTreeMap::new(), tail: 0, depth, broken: false };
    let mut sent: Vec<Vec<u8>> = Vec::new();
    // Frames that found a buffer and are not yet received, in order.
    let mut arrived: Vec<Vec<u8>> = Vec::new();
    let mut lied = false;
    let mut steps = 0;
    while !i.done() && steps < 300 {
        steps += 1;
        match i.u8() % 12 {
            0..=2 => {
                let f = frame(&mut i);
                let len = if i.u8() % 8 == 0 { [0, 13, 100][i.below(3)] } else { 2048 };
                let n = match i.u8() % 8 {
                    0 => [0, FRAME_MAX + 1, len + 1][i.below(3)],
                    _ => f.len() as u32,
                };
                let mut b = alloc.alloc(len, 64).unwrap();
                b.write_at(&mut bus, 0, &f[..f.len().min(len as usize)]);
                let at = b.get_addr();
                let fits = n > 0 && n <= FRAME_MAX && n <= len;
                let free = tx.room();
                match d.tx_send(&mut bus, b, n) {
                    Ok(c) => {
                        assert!(fits && (free || lied), "taken: {n} in {len}, {} out", tx.out.len());
                        tx.took(c, at, f[..n as usize].to_vec());
                    }
                    Err(b) => {
                        assert!(!fits || !free || lied, "refused: {n} in {len}, {} out", tx.out.len());
                        assert_eq!(b.get_addr(), at);
                    }
                }
            }
            3 => {
                let len = match i.u8() % 8 {
                    0 => [RX_MIN - 1, 0x10000][i.below(2)],
                    1 => RX_MIN,
                    _ => 2048,
                };
                let b = alloc.alloc(len, 64).unwrap();
                let at = b.get_addr();
                let fits = (RX_MIN..=0xffff).contains(&len);
                let free = rx.room();
                match d.rx_post(&mut bus, b) {
                    Ok(c) => {
                        assert!(fits && (free || lied), "posted: {len}, {} out", rx.out.len());
                        rx.took(c, at, Vec::new());
                    }
                    Err(b) => {
                        assert!(!fits || !free || lied, "refused: {len}");
                        assert_eq!(b.get_addr(), at);
                    }
                }
            }
            4 => {
                let f = frame(&mut i);
                if device::ena_receive(&f) {
                    arrived.push(f);
                } else {
                    assert!(lied || rx.out.len() == arrived.len(), "a frame dropped while a buffer was free");
                }
            }
            5 => device::serve_ena(),
            6 => {
                if let Some(b) = d.tx_poll(&mut bus) {
                    let oldest = tx.oldest();
                    let (c, f) = tx.back(b.get_addr());
                    if !lied {
                        assert_eq!(Some(c), oldest, "in the order sent");
                        sent.push(f);
                    }
                }
            }
            7 | 8 => match d.rx_poll(&mut bus) {
                Rx::Empty => {}
                Rx::Frame { mut buf, len } => {
                    let at = buf.get_addr();
                    let oldest = rx.oldest();
                    let (c, _) = rx.back(at);
                    if !lied {
                        assert_eq!(Some(c), oldest, "the next buffer");
                        let f = arrived.remove(0);
                        assert_eq!(buf.read_range(&mut bus, 0, len), f, "the next frame that arrived, whole");
                    }
                }
                Rx::BadLength { buf } => {
                    assert!(lied, "an honest card's length fits");
                    rx.back(buf.get_addr());
                }
                Rx::DeviceBug => {
                    assert!(lied, "an honest card was called buggy");
                    rx.broken = true;
                    assert!(matches!(d.rx_poll(&mut bus), Rx::Broken));
                }
                Rx::Broken => assert!(rx.broken),
            },
            9 => {
                let k = i.below(20);
                let mut posted = 0;
                for _ in 0..k {
                    if device::ena_event() {
                        posted += 1;
                    }
                }
                assert_eq!(d.events(&mut bus), posted, "every event, and its entry given back");
            }
            10 if i.u8() % 4 == 0 => {
                let lie = match i.u8() % 4 {
                    0 => EnaLie::Id(i.below(depth as usize + 4) as u16),
                    1 => EnaLie::Twice,
                    2 => EnaLie::Len([0, 2049, 65535, 100][i.below(4)]),
                    _ => EnaLie::Split,
                };
                device::with_ena(|e| e.lie = lie);
                lied = true;
            }
            _ => bus.step(),
        }
    }
    if lied {
        // Whatever the card did, the driver touched nothing it should not.
        device::clean();
        return;
    }
    device::with_ena(|e| e.hold = false);
    device::serve_ena();
    while let Some(b) = d.tx_poll(&mut bus) {
        let (_, f) = tx.back(b.get_addr());
        sent.push(f);
    }
    assert!(tx.out.is_empty(), "every frame sent came back");
    assert_eq!(device::with_ena(|e| std::mem::take(&mut e.sent)), sent, "the card sent exactly the frames handed over, in order");
    loop {
        match d.rx_poll(&mut bus) {
            Rx::Empty => break,
            Rx::Frame { mut buf, len } => {
                rx.back(buf.get_addr());
                let f = arrived.remove(0);
                assert_eq!(buf.read_range(&mut bus, 0, len), f);
            }
            _ => panic!("an honest card"),
        }
    }
    assert!(arrived.is_empty(), "every frame that found a buffer was received");
    device::clean();
});
