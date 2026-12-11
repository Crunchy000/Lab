//! `net.rs`: the virtio-net driver (virtio 1.2 §5.1), run against the
//! network device of `device.rs`, written from §5.1.6: it takes frames to
//! deliver into the receive buffers it is given, keeps every frame sent, and
//! checks each buffer and header against the section.
//!
//! Proven (ASSURANCE.md, "The virtio 1.2 initialisation sequence is followed
//! in order"; `net.rs`): initialisation goes through §3.1.1, needs
//! VERSION_1 and MAC, accepts only offered features and sets both queues
//! up before DRIVER_OK; every receive buffer the device can see is one
//! device-writable descriptor with room for a whole frame (§5.1.6.3); every
//! frame sent is one device-readable descriptor of exactly the header and
//! the frame, the header zeroed (§5.1.6.2: no offloads); a received length
//! always lies inside its buffer, and one the device made up is refused;
//! buffers go back to the caller once, from the queue they were posted on.
//!
//! Added here: the same seen by the device, in memory; that what arrives is
//! exactly the frames delivered and what leaves is exactly the frames sent,
//! in order, through any mix of calls with the device working at any time;
//! each refusal (a receive buffer under `RX_MIN`, an empty frame, one over
//! `FRAME_MAX` or longer than its buffer, a full queue) gives the buffer
//! back and sends nothing; each length a device can lie with, at the edges;
//! that the two queues are apart, so a device that breaks one leaves the
//! other working; each way initialisation can be turned down; and that
//! asking for an interrupt stores the receive queue's flag alone, with a
//! full barrier after it.
//!
//! Left to the callers: what a received frame holds. Its length is checked
//! only against its buffer, so a buffer longer than `RX_MIN` can come back
//! holding a frame longer than `FRAME_MAX`. The header of a received frame
//! is not looked at. `tx_poll` says only that a buffer is back: a device
//! that breaks the transmit ring is seen as no buffer coming back and every
//! later send refused.
//!
//! Not pinned down: which descriptors a buffer is given; in what order
//! frames come back when the device finishes receive buffers out of order
//! (virtio does not ask for order unless IN_ORDER is negotiated, and here
//! it is not); whether a buffer that comes back holding a header and no
//! frame is a frame of length 0 or a bad length (today the first); whether
//! a frame refused because the transmit queue is full has had its header
//! zeroed (today it has, in the caller's own buffer).

use crate::device::{self, Access, Finish, When};
use crate::hw::*;
use crate::net::*;
use crate::support::{cases, Rng};
use std::collections::BTreeMap;

const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

fn up(bus: &mut Bus, alloc: &mut DmaAlloc) -> Result<NetDev, &'static str> {
    let t = Transport::find(bus, NET_DEVICE).expect("the network device is there");
    NetDev::init(bus, t, alloc).map_err(|e| match e {
        InitErr::NotANetDevice => "NotANetDevice",
        InitErr::MissingFeatures => "MissingFeatures",
        InitErr::FeaturesRejected => "FeaturesRejected",
        InitErr::QueueTooSmall => "QueueTooSmall",
        InitErr::OutOfDmaMemory => "OutOfDmaMemory",
    })
}

/// A machine with the network device in slot 0, brought up.
fn nic(when: When, finish: Finish) -> (Bus, NetDev, DmaAlloc) {
    device::fresh();
    let mut d = device::net(MAC);
    d.when = when;
    d.finish = finish;
    device::plug(0, d);
    let mut bus = Bus::model();
    let mut alloc = DmaAlloc::guest_ram();
    let dev = up(&mut bus, &mut alloc).expect("the device comes up");
    device::clean();
    (bus, dev, alloc)
}

fn shown(x: &Rx) -> String {
    match x {
        Rx::Empty => "Empty".to_string(),
        Rx::Frame { buf, len } => format!("Frame {{ buffer at {:#x}, len: {len} }}", buf.get_addr()),
        Rx::BadLength { buf } => format!("BadLength {{ buffer at {:#x} }}", buf.get_addr()),
        Rx::DeviceBug => "DeviceBug".to_string(),
        Rx::Broken => "Broken".to_string(),
    }
}

/// The queues the driver has notified since this was last asked.
fn notified() -> Vec<u32> {
    device::with(0, |d| std::mem::take(&mut d.notified))
}

/// A frame of `n` random bytes.
fn frame(r: &mut Rng, n: usize) -> Vec<u8> {
    r.bytes(n)
}

/// The length of a frame: the shortest, a small one, the longest, or any.
fn frame_len(r: &mut Rng) -> usize {
    let any = 1 + r.below(FRAME_MAX as u64) as usize;
    r.pick(&[1, 60, any, FRAME_MAX as usize])
}

// ------------------------------------------------------- initialisation --

/// A network device comes up with both queues live at `NET_QSIZE`, its
/// address read from configuration space, having accepted VERSION_1 and MAC
/// and nothing else, whatever it offered.
#[test]
fn a_network_device_comes_up_accepting_version_1_and_mac_alone() {
    let mut r = Rng::new(1);
    for offered in [device::NET_OFFERS, device::VERSION_1 | device::NET_MAC, u64::MAX] {
        device::fresh();
        let mac: [u8; 6] = r.bytes(6).try_into().unwrap();
        let mut d = device::net(mac);
        d.offered = offered;
        device::plug(0, d);
        let mut bus = Bus::model();
        let mut alloc = DmaAlloc::guest_ram();
        let dev = up(&mut bus, &mut alloc).expect("the device comes up");
        assert_eq!(dev.mac(), mac);
        device::with(0, |d| {
            assert_eq!(d.accepted(), device::VERSION_1 | device::NET_MAC, "offered {offered:#x}");
            assert_eq!(d.status(), ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK);
            for q in [RXQ, TXQ] {
                assert!(d.live(q as usize) && d.queue(q as usize).0 == NET_QSIZE as u32, "queue {q}");
            }
        });
        device::clean();
    }
}

/// Each way a device can turn initialisation down (no VERSION_1, no MAC,
/// features refused, either queue smaller than `NET_QSIZE`, no DMA memory
/// left for either queue) is an error that names it, with FAILED set and
/// DRIVER_OK not. A device of another type is refused before it is touched.
/// Queues of exactly `NET_QSIZE` are enough.
#[test]
fn each_way_a_network_device_can_turn_initialisation_down_ends_it_with_failed_set() {
    // What one and two queues of NET_QSIZE take from the start of the window,
    // alignment included, rounded up to the descriptor table's alignment so
    // that the room left starts where a table may.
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
    for case in 0..9 {
        device::fresh();
        let mut d = device::net(MAC);
        let mut alloc = DmaAlloc::guest_ram();
        let window = (device::DMA.end - device::DMA.start) as u32;
        let want = match case {
            0 => {
                d.offered &= !device::VERSION_1;
                "MissingFeatures"
            }
            1 => {
                d.offered &= !device::NET_MAC;
                "MissingFeatures"
            }
            2 => {
                d.refuse_features = true;
                "FeaturesRejected"
            }
            3 => {
                d.queue_max = vec![NET_QSIZE as u32 - 1, 256, 256];
                "QueueTooSmall"
            }
            4 => {
                d.queue_max = vec![256, NET_QSIZE as u32 - 1, 256];
                "QueueTooSmall"
            }
            5 => {
                let _all_but = alloc.alloc(window - one_queue + 16, 1).unwrap();
                "OutOfDmaMemory"
            }
            6 => {
                let _all_but = alloc.alloc(window - two_queues + 16, 1).unwrap();
                "OutOfDmaMemory"
            }
            7 => {
                let _all_but = alloc.alloc(window - two_queues, 1).unwrap();
                "comes up"
            }
            _ => {
                d.queue_max = vec![NET_QSIZE as u32, NET_QSIZE as u32, 0];
                "comes up"
            }
        };
        device::plug(0, d);
        let mut bus = Bus::model();
        let got = up(&mut bus, &mut alloc).err().unwrap_or("comes up");
        assert_eq!(got, want, "case {case}");
        let status = device::with(0, |d| d.status());
        if want == "comes up" {
            assert_eq!(status, ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK);
        } else {
            assert!(status & FAILED != 0 && status & DRIVER_OK == 0, "{want}: status {status:#x}");
        }
        device::clean();
    }

    device::fresh();
    device::plug(0, device::blk(8));
    let mut bus = Bus::model();
    let t = Transport::find(&mut bus, BLK_DEVICE).expect("the disk is there");
    device::watch();
    assert!(matches!(NetDev::init(&mut bus, t, &mut DmaAlloc::guest_ram()), Err(InitErr::NotANetDevice)));
    assert_eq!(device::log(), vec![], "a device of another type is not touched");
    device::clean();
}

// -------------------------------------------------------------- receive --

/// A receive buffer reaches the device whole, as one buffer it may write,
/// and the receive queue is notified; a buffer of `RX_MIN` is enough, one
/// byte less is given back untouched. A frame comes back in the buffer it
/// was put in, after the header, with its own length.
#[test]
fn a_frame_arrives_whole_in_a_buffer_the_device_may_write() {
    let mut r = Rng::new(2);
    let (mut bus, mut dev, mut alloc) = nic(When::Asked, Finish::InOrder);
    let small = alloc.alloc(RX_MIN - 1, 8).unwrap();
    let small_at = small.get_addr();
    device::watch();
    let back = dev.rx_post(&mut bus, small).err().expect("a buffer under RX_MIN is refused");
    assert_eq!((back.get_addr(), device::log()), (small_at, vec![]), "it comes back untouched");

    for (len, n) in [(RX_MIN, 1), (RX_MIN, 60), (RX_MIN, FRAME_MAX as usize), (RX_MIN + 1, 1000), (4096, 0)] {
        let buf = alloc.alloc(len, 8).unwrap();
        let at = buf.get_addr();
        notified();
        let head = dev.rx_post(&mut bus, buf).ok().expect("a buffer of RX_MIN or more");
        assert_eq!(notified(), vec![], "posting alone does not notify");
        dev.kick_rx(&mut bus);
        assert_eq!(notified(), vec![RXQ as u32], "the receive queue is notified");
        let c = device::with(0, |d| d.holds(RXQ as usize)).into_iter().find(|c| c.head == head).expect("the device holds it");
        assert_eq!((c.readable, c.writable), (vec![], vec![(at, len)]), "one buffer, the device's to write");

        let f = frame(&mut r, n);
        device::deliver(0, &f);
        device::serve(0, RXQ as usize);
        match dev.rx_poll(&mut bus) {
            Rx::Frame { mut buf, len: got } => {
                assert_eq!((buf.get_addr(), got as usize), (at, n), "the buffer it was put in, the frame's length");
                assert_eq!(buf.read_range(&mut bus, NET_HDR, got), f);
            }
            x => panic!("{}", shown(&x)),
        }
    }
    assert_eq!(shown(&dev.rx_poll(&mut bus)), "Empty");
    device::clean();
}

/// A length the device reports is believed only when it holds the header
/// and fits the buffer: anything shorter than the header or longer than the
/// buffer gives the buffer back as `BadLength`; a byte more than the header
/// is a frame of one byte, exactly the buffer a frame that fills it.
#[test]
fn a_received_length_that_does_not_fit_its_buffer_is_refused() {
    let (mut bus, mut dev, mut alloc) = nic(When::Asked, Finish::InOrder);
    let len = RX_MIN + 100;
    for (lie, want) in [
        (0, None),
        (1, None),
        (NET_HDR - 1, None),
        (NET_HDR + 1, Some(1)),
        (len - 1, Some(len - 1 - NET_HDR)),
        (len, Some(len - NET_HDR)),
        (len + 1, None),
        (u32::MAX, None),
    ] {
        device::with(0, |d| d.used_len = Some(lie));
        let buf = alloc.alloc(len, 8).unwrap();
        let at = buf.get_addr();
        dev.rx_post(&mut bus, buf).ok().expect("a buffer of RX_MIN or more");
        device::deliver(0, &[0x5a; 60]);
        device::serve(0, RXQ as usize);
        match (dev.rx_poll(&mut bus), want) {
            (Rx::Frame { buf, len: got }, Some(w)) => assert_eq!((buf.get_addr(), got), (at, w), "length {lie}"),
            (Rx::BadLength { buf }, None) => assert_eq!(buf.get_addr(), at, "length {lie}: the buffer comes back"),
            (x, _) => panic!("length {lie}: {}", shown(&x)),
        }
    }
    device::clean();
}

// ------------------------------------------------------------- transmit --

/// A frame is sent as one device-readable buffer of exactly the header and
/// the frame, the header zeroed whatever the buffer held, and the transmit
/// queue is notified; the device sends exactly the frame, and its buffer
/// comes back from `tx_poll`. A frame of `FRAME_MAX` bytes is sent, and so
/// is one that fills its buffer.
#[test]
fn a_frame_is_sent_as_a_zeroed_header_and_exactly_its_bytes() {
    let mut r = Rng::new(3);
    let (mut bus, mut dev, mut alloc) = nic(When::Asked, Finish::InOrder);
    for (len, n) in [(NET_HDR + 1, 1), (100, 60), (RX_MIN, FRAME_MAX), (4096, FRAME_MAX), (4096, 1)] {
        let mut buf = alloc.alloc(len, 8).unwrap();
        let at = buf.get_addr();
        let junk = r.bytes(len as usize);
        buf.fill(&mut bus, &junk);
        let f = frame(&mut r, n as usize);
        buf.write_at(&mut bus, NET_HDR, &f);
        notified();
        let head = dev.tx_send(&mut bus, buf, n).ok().expect("a frame that fits");
        assert_eq!(notified(), vec![], "queueing alone does not notify");
        dev.kick_tx(&mut bus);
        assert_eq!(notified(), vec![TXQ as u32], "the transmit queue is notified");
        let c = device::with(0, |d| d.holds(TXQ as usize)).into_iter().find(|c| c.head == head).expect("the device holds it");
        assert_eq!((c.readable, c.writable), (vec![(at, NET_HDR + n)], vec![]), "the header and the frame, the device's to read");
        assert_eq!(device::peek(at, NET_HDR as usize), vec![0; NET_HDR as usize], "the header is zero: no offloads");

        device::serve(0, TXQ as usize);
        assert_eq!(device::with(0, |d| d.net().sent.pop()), Some(f), "the device sent the frame");
        let back = dev.tx_poll(&mut bus).expect("the buffer comes back");
        assert_eq!(back.get_addr(), at);
    }
    assert!(dev.tx_poll(&mut bus).is_none());
    device::clean();
}

/// A frame is refused, its buffer given back and nothing sent, when it is
/// empty, longer than `FRAME_MAX`, or longer than its buffer holds after the
/// header (a buffer shorter than the header holds none).
#[test]
fn a_frame_that_cannot_be_sent_is_refused_with_its_buffer_and_nothing_sent() {
    let (mut bus, mut dev, mut alloc) = nic(When::Asked, Finish::InOrder);
    for (len, n) in [
        (RX_MIN, 0),
        (RX_MIN, FRAME_MAX + 1),
        (4096, FRAME_MAX + 1),
        (4096, u32::MAX),
        (NET_HDR + 60, 61),
        (NET_HDR, 1),
        (NET_HDR - 1, 1),
        (0, 1),
    ] {
        let buf = alloc.alloc(len, 8).unwrap();
        let at = buf.get_addr();
        device::watch();
        let back = dev.tx_send(&mut bus, buf, n).err().expect("refused");
        assert_eq!((back.get_addr(), device::log()), (at, vec![]), "a frame of {n} in a buffer of {len}: back untouched");
    }
    device::clean();
}

// ---------------------------------------------------------- both queues --

/// Each queue holds `NET_QSIZE` buffers and refuses the next, sending
/// nothing the device can see.
#[test]
fn each_queue_holds_net_qsize_buffers_and_refuses_the_next() {
    let (mut bus, mut dev, mut alloc) = nic(When::Asked, Finish::Held);
    for _ in 0..NET_QSIZE {
        let buf = alloc.alloc(RX_MIN, 8).unwrap();
        dev.rx_post(&mut bus, buf).ok().expect("room in the receive queue");
        let buf = alloc.alloc(RX_MIN, 8).unwrap();
        dev.tx_send(&mut bus, buf, 60).ok().expect("room in the transmit queue");
    }
    let buf = alloc.alloc(RX_MIN, 8).unwrap();
    let at = buf.get_addr();
    device::watch();
    let back = dev.rx_post(&mut bus, buf).err().expect("the receive queue is full");
    assert_eq!((back.get_addr(), device::log()), (at, vec![]));

    let buf = alloc.alloc(RX_MIN, 8).unwrap();
    let at = buf.get_addr();
    device::watch();
    let back = dev.tx_send(&mut bus, buf, 60).err().expect("the transmit queue is full");
    assert_eq!(back.get_addr(), at);
    for a in device::log() {
        if let Access::Write { addr, len } = a {
            assert!(addr >= at && addr + len as u64 <= at + NET_HDR as u64, "a refused frame writes only its own header");
        }
    }
    for q in [RXQ, TXQ] {
        assert_eq!(device::with(0, |d| d.holds(q as usize).len()), NET_QSIZE as usize, "queue {q} was given nothing more");
    }
    device::clean();
}

/// The idle core's wake-up (`rx_interrupts`, `ack_interrupts`). Only the
/// receive queue's `avail.flags` changes: 0 asks the device for an
/// interrupt, VIRTQ_AVAIL_F_NO_INTERRUPT declines (§2.7.7), and both queues
/// start declining. Each change is one 16-bit store followed by a full
/// barrier, so the flag is out before the driver looks at the used ring
/// again (a store, then a load: a write barrier would not order them). An
/// acknowledgement is one write to InterruptACK (§4.2.2). Frames arrive
/// whatever the flag says.
#[test]
fn the_receive_queue_asks_for_an_interrupt_only_when_told() {
    let mut r = Rng::new(9);
    let (mut bus, mut dev, mut alloc) = nic(When::Asked, Finish::InOrder);
    let avail = |q: u16| device::with(0, |d| d.queue(q as usize).2);
    let flags = |q: u16| {
        let b = device::peek(avail(q), 2);
        u16::from_le_bytes([b[0], b[1]])
    };
    assert_eq!((flags(RXQ), flags(TXQ)), (1, 1), "both queues start declining interrupts");
    for on in [true, false, true] {
        device::watch();
        dev.rx_interrupts(&mut bus, on);
        assert_eq!(device::log(), vec![Access::Write { addr: avail(RXQ), len: 2 }, Access::Mb], "one store of avail.flags, then a full barrier");
        assert_eq!((flags(RXQ), flags(TXQ)), (if on { 0 } else { 1 }, 1), "the receive queue's flag alone");
    }
    device::watch();
    dev.ack_interrupts(&mut bus);
    assert_eq!(device::log(), vec![Access::Read { addr: device::isr(0), len: 1 }], "one read of the ISR status");

    let buf = alloc.alloc(RX_MIN, 8).unwrap();
    let at = buf.get_addr();
    dev.rx_post(&mut bus, buf).ok().expect("room in the receive queue");
    let f = frame(&mut r, 60);
    device::deliver(0, &f);
    device::serve(0, RXQ as usize);
    match dev.rx_poll(&mut bus) {
        Rx::Frame { mut buf, len } => {
            assert_eq!((buf.get_addr(), len as usize), (at, f.len()), "a frame arrives with interrupts asked for");
            assert_eq!(buf.read_range(&mut bus, NET_HDR, len), f);
        }
        x => panic!("{}", shown(&x)),
    }
    device::clean();
}

/// A device that breaks one queue's used ring stops that queue alone: the
/// other goes on working. A broken receive queue says so; a broken
/// transmit queue gives no buffer back, and refuses every later send.
#[test]
fn a_device_that_breaks_one_queue_leaves_the_other_working() {
    for broken in [RXQ, TXQ] {
        let mut r = Rng::new(broken as u64);
        let (mut bus, mut dev, mut alloc) = nic(When::Asked, Finish::InOrder);
        let used = device::with(0, |d| d.queue(broken as usize).3);
        device::poke(used + 4, &[1000u32.to_le_bytes(), 60u32.to_le_bytes()].concat());
        device::poke(used + 2, &1u16.to_le_bytes());
        if broken == RXQ {
            assert_eq!(shown(&dev.rx_poll(&mut bus)), "DeviceBug");
            assert_eq!(shown(&dev.rx_poll(&mut bus)), "Broken");
            let buf = alloc.alloc(RX_MIN, 8).unwrap();
            assert!(dev.rx_post(&mut bus, buf).is_err(), "a broken receive queue takes nothing");
        } else {
            assert!(dev.tx_poll(&mut bus).is_none());
            let buf = alloc.alloc(RX_MIN, 8).unwrap();
            assert!(dev.tx_send(&mut bus, buf, 60).is_err(), "a broken transmit queue takes nothing");
        }
        // The other queue.
        if broken == RXQ {
            let mut buf = alloc.alloc(RX_MIN, 8).unwrap();
            let f = frame(&mut r, 100);
            buf.write_at(&mut bus, NET_HDR, &f);
            dev.tx_send(&mut bus, buf, 100).ok().expect("the transmit queue works");
            device::serve(0, TXQ as usize);
            assert_eq!(device::with(0, |d| d.net().sent.clone()), vec![f]);
            assert!(dev.tx_poll(&mut bus).is_some());
        } else {
            let buf = alloc.alloc(RX_MIN, 8).unwrap();
            dev.rx_post(&mut bus, buf).ok().expect("the receive queue works");
            let f = frame(&mut r, 100);
            device::deliver(0, &f);
            device::serve(0, RXQ as usize);
            match dev.rx_poll(&mut bus) {
                Rx::Frame { mut buf, len } => assert_eq!(buf.read_range(&mut bus, NET_HDR, len), f),
                x => panic!("{}", shown(&x)),
            }
        }
        device::clean();
    }
}

// --------------------------------------------------------------- random --

/// Any mix of receive buffers posted, frames arriving, frames sent and
/// buffers taken back, with the device working at any time and finishing
/// in any order: every frame received is one that arrived, whole, once;
/// the device sends exactly the frames given to it, in the order given;
/// every buffer comes back once; and the frames that found no buffer are
/// still waiting at the device, in the order they came.
#[test]
fn what_arrives_is_what_was_delivered_and_what_leaves_is_what_was_sent() {
    cases(150, |r: &mut Rng| {
        let when = r.pick(&[When::Notified, When::Published, When::Asked]);
        let finish = match r.below(4) {
            0 => Finish::InOrder,
            1 => Finish::Reversed,
            2 => Finish::Mixed(r.u64()),
            _ => Finish::Held,
        };
        let (mut bus, mut dev, mut alloc) = nic(when, finish);
        let mut rx_spare: Vec<DmaBuf> = (0..1 + r.below(12)).map(|_| alloc.alloc(RX_MIN + r.below(600) as u32, 8).unwrap()).collect();
        let mut tx_spare: Vec<DmaBuf> = (0..1 + r.below(12)).map(|_| alloc.alloc(RX_MIN, 8).unwrap()).collect();
        let (rx_count, tx_count) = (rx_spare.len(), tx_spare.len());
        let mut arrived: Vec<Vec<u8>> = Vec::new();
        let mut sent: Vec<Vec<u8>> = Vec::new();
        let mut tx_out: BTreeMap<u64, ()> = BTreeMap::new();
        let received = |x: Rx, bus: &mut Bus, arrived: &mut Vec<Vec<u8>>, rx_spare: &mut Vec<DmaBuf>| -> bool {
            match x {
                Rx::Empty => false,
                Rx::Frame { mut buf, len } => {
                    let f = buf.read_range(bus, NET_HDR, len);
                    let i = arrived.iter().position(|a| *a == f).expect("a frame that arrived, received once");
                    arrived.remove(i);
                    rx_spare.push(buf);
                    true
                }
                x => panic!("{}", shown(&x)),
            }
        };
        for _ in 0..r.below(300) {
            match r.below(10) {
                0 | 1 => {
                    if let Some(buf) = rx_spare.pop() {
                        dev.rx_post(&mut bus, buf).ok().expect("room in the receive queue");
                    }
                }
                2 => {
                    let n = frame_len(r);
                    let f = frame(r, n);
                    device::deliver(0, &f);
                    arrived.push(f);
                }
                3 | 4 => {
                    if let Some(mut buf) = tx_spare.pop() {
                        let n = frame_len(r);
                        let f = frame(r, n);
                        buf.write_at(&mut bus, NET_HDR, &f);
                        let at = buf.get_addr();
                        dev.tx_send(&mut bus, buf, n as u32).ok().expect("room in the transmit queue");
                        tx_out.insert(at, ());
                        sent.push(f);
                    }
                }
                5 => {
                    let x = dev.rx_poll(&mut bus);
                    received(x, &mut bus, &mut arrived, &mut rx_spare);
                }
                6 => {
                    if let Some(buf) = dev.tx_poll(&mut bus) {
                        assert!(tx_out.remove(&buf.get_addr()).is_some(), "a buffer sent, back once");
                        tx_spare.push(buf);
                    }
                }
                7 => bus.step(),
                _ => {
                    let q = r.below(2) as usize;
                    match (when, finish) {
                        (When::Asked, _) => device::serve(0, q),
                        (_, Finish::Held) => {
                            let taken = device::with(0, |d| d.taken(q).len()) as u64;
                            if taken > 0 {
                                let i = r.below(taken) as usize;
                                device::finish(0, q, i);
                            }
                        }
                        _ => bus.step(),
                    }
                }
            }
        }
        device::with(0, |d| {
            d.when = When::Asked;
            d.finish = Finish::InOrder;
        });
        device::serve(0, RXQ as usize);
        device::serve(0, TXQ as usize);
        loop {
            let x = dev.rx_poll(&mut bus);
            if !received(x, &mut bus, &mut arrived, &mut rx_spare) {
                break;
            }
        }
        while let Some(buf) = dev.tx_poll(&mut bus) {
            assert!(tx_out.remove(&buf.get_addr()).is_some(), "a buffer sent, back once");
            tx_spare.push(buf);
        }
        let (waiting, out) = device::with(0, |d| (d.net().inbox.iter().cloned().collect::<Vec<_>>(), d.net().sent.clone()));
        assert_eq!(out, sent, "the device sent exactly the frames given, in order");
        assert_eq!(waiting, arrived, "the frames no buffer took wait at the device, in order");
        assert!(tx_out.is_empty() && tx_spare.len() == tx_count, "every transmit buffer came back");
        let rx_with_device = device::with(0, |d| d.holds(RXQ as usize).len());
        assert_eq!(rx_spare.len() + rx_with_device, rx_count, "every receive buffer is back or posted");
        device::clean();
    });
}

/// A device that says it needs no notification (VIRTQ_USED_F_NO_NOTIFY in
/// `used.flags`, as QEMU and vhost do while working through a queue) is not
/// notified; once it clears the flag, it is. Each queue's own flag counts,
/// and a kick tells the device of every buffer since the last one, once.
#[test]
fn a_device_that_needs_no_notification_is_not_notified() {
    let (mut bus, mut dev, mut alloc) = nic(When::Asked, Finish::InOrder);
    let used = |q: u16| device::with(0, |d| d.queue(q as usize)).3;
    for (q, other) in [(RXQ, TXQ), (TXQ, RXQ)] {
        let post = |dev: &mut NetDev, bus: &mut Bus, alloc: &mut DmaAlloc| {
            let buf = alloc.alloc(4096, 8).unwrap();
            if q == RXQ {
                assert!(dev.rx_post(bus, buf).is_ok());
            } else {
                assert!(dev.tx_send(bus, buf, 60).is_ok());
            }
        };
        let kick = |dev: &mut NetDev, bus: &mut Bus| if q == RXQ { dev.kick_rx(bus) } else { dev.kick_tx(bus) };
        notified();
        device::poke(used(q), &1u16.to_le_bytes());
        post(&mut dev, &mut bus, &mut alloc);
        post(&mut dev, &mut bus, &mut alloc);
        kick(&mut dev, &mut bus);
        assert_eq!(notified(), vec![], "queue {q}: the device asked for no notification");
        device::poke(used(other), &1u16.to_le_bytes());
        device::poke(used(q), &0u16.to_le_bytes());
        kick(&mut dev, &mut bus);
        assert_eq!(notified(), vec![q as u32], "queue {q}: its own flag is clear, whatever the other's");
        device::poke(used(other), &0u16.to_le_bytes());
    }
}
