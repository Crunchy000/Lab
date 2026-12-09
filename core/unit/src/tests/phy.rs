//! `guest/phy.rs`: the verified virtio-net driver (`net.rs`) as a plain
//! frame interface, the unverified glue under the core's network stack and
//! the web app, run against the network device of `device.rs`.
//!
//! Proven (`net.rs`): a frame handed over fits its buffer after the header,
//! a receive buffer comes back only from the device, once, and a frame is
//! sent only within `FRAME_MAX`. Tested in QEMU: every guest test that uses
//! the network goes through here.
//!
//! Added here: the receive queue is filled with buffers at the start and
//! each buffer goes straight back to the device after its frame is copied
//! out, so the core keeps receiving however many frames come; a frame
//! received is the frame the device delivered, and one sent is the frame
//! given; a frame that cannot be sent (empty, longer than `FRAME_MAX`, no
//! buffer free) is refused with nothing sent; sending resumes as the device
//! gives buffers back; a length the device made up is counted and its
//! buffer posted again; a receive queue the device lies about is fenced off
//! and said so, and sending goes on; a transmit queue it lies about stops
//! sending and nothing else; and the idle core's interrupt is asked for
//! only while the receive queue works.
//!
//! What it trusts: the device (QEMU) to report the true length of what it
//! received. A receive buffer is posted again as it is, so a longer length,
//! within the buffer, would hand the core the tail of an earlier frame that
//! used the same buffer.
//!
//! With no virtio-net card and an ENA (AWS Nitro), the same interface runs
//! on the ENA of `device/ena.rs`: frames go both ways intact through many
//! passes of its rings, a split frame is counted and its buffers posted
//! again, the card's events are drained as frames are sent, and no
//! interrupt is asked for (the ENA is polled).
//!
//! Not pinned down: how many buffers are kept for sending (at least one);
//! what a frame of no bytes (a length of exactly the header) gives; what is
//! counted for a lying transmit queue; the text said when a queue is fenced
//! off (only that something is said).

use crate::arch;
use crate::device::{self, Access, Finish, When};
use crate::hw::{Bus, DmaAlloc};
use crate::net::{InitErr, FRAME_MAX, NET_HDR, NET_QSIZE, RXQ, TXQ};
use crate::phy::{self, VirtioNet};
use crate::support::{cases, Rng};

const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0xab, 0xcd, 0xef];
const SLOT: usize = 7;

fn shown(e: &phy::Err) -> &'static str {
    match e {
        phy::Err::NoDevice => "NoDevice",
        phy::Err::OutOfDmaMemory => "OutOfDmaMemory",
        phy::Err::Init(InitErr::NotANetDevice) => "Init(NotANetDevice)",
        phy::Err::Init(InitErr::MissingFeatures) => "Init(MissingFeatures)",
        phy::Err::Init(InitErr::FeaturesRejected) => "Init(FeaturesRejected)",
        phy::Err::Init(InitErr::QueueTooSmall) => "Init(QueueTooSmall)",
        phy::Err::Init(InitErr::OutOfDmaMemory) => "Init(OutOfDmaMemory)",
        phy::Err::EnaInit(_) => "EnaInit",
    }
}

/// A machine with a network device that works as `when` and `finish` say,
/// and the core's frame interface brought up on it.
fn nic(when: When, finish: Finish) -> VirtioNet {
    device::fresh();
    arch::reset();
    let mut d = device::net(MAC);
    (d.when, d.finish) = (when, finish);
    device::plug(SLOT, d);
    let (nic, what) = VirtioNet::new(Bus::model(), &mut DmaAlloc::guest_ram()).ok().expect("the device comes up");
    assert_eq!(what, "virtio-pci (MSI-X)");
    device::clean();
    nic
}

/// Receive buffers the device holds.
fn posted() -> usize {
    device::with(SLOT, |d| d.holds(RXQ as usize).len())
}

/// Frames the device has sent, in order, once it has had a moment to look
/// at its queues (QEMU's device runs beside the core).
fn sent() -> Vec<Vec<u8>> {
    device::step();
    device::with(SLOT, |d| d.net().sent.clone())
}

/// A frame of `n` bytes that says which it is.
fn frame(n: usize, tag: u64) -> Vec<u8> {
    let mut r = Rng::new(tag);
    r.bytes(n)
}

/// The device writes a used element no honest device would (an id past the
/// queue) on queue `q`, and publishes it.
fn lie(q: u16) {
    let (num, _, _, used) = device::with(SLOT, |d| d.queue(q as usize));
    let idx = u16::from_le_bytes(device::peek(used + 2, 2).try_into().unwrap());
    device::poke(used + 4 + 8 * (idx as u64 % num as u64), &[num.to_le_bytes(), 0u32.to_le_bytes()].concat());
    device::poke(used + 2, &idx.wrapping_add(1).to_le_bytes());
}

// ------------------------------------------------------------ examples --

/// The interface comes up on a network device in any slot with its MAC,
/// every receive buffer the queue holds given to the device (`NET_QSIZE`),
/// and buffers to send. Without a device it says so (`NoDevice`); a device
/// that turns initialisation down, or too little DMA memory for the queues,
/// is `Init` with the driver's reason; memory for the queues but not for the
/// buffers is `OutOfDmaMemory`.
#[test]
fn the_interface_comes_up_with_every_receive_buffer_posted() {
    let mut n = nic(When::Notified, Finish::InOrder);
    assert_eq!(n.mac(), MAC);
    assert_eq!(posted(), NET_QSIZE as usize);
    assert!(n.tx_room() > 0);
    assert_eq!((n.stats.rx_frames, n.stats.tx_frames, n.stats.device_faults), (0, 0, 0));

    let cases: [(&str, fn(&mut device::Dev), u32); 5] = [
        ("NoDevice", |_| {}, 0),
        ("Init(FeaturesRejected)", |d| d.refuse_features = true, 0),
        ("Init(QueueTooSmall)", |d| d.queue_max = vec![NET_QSIZE as u32 / 2; 2], 0),
        ("Init(OutOfDmaMemory)", |_| {}, 64),
        ("OutOfDmaMemory", |_| {}, 32 * 1024),
    ];
    for (want, change, leave) in cases {
        device::fresh();
        if want != "NoDevice" {
            let mut d = device::net(MAC);
            change(&mut d);
            device::plug(SLOT, d);
        } else {
            device::plug(SLOT, device::rng());
        }
        let mut alloc = DmaAlloc::guest_ram();
        if leave > 0 {
            let window = (device::DMA.end - device::DMA.start) as u32;
            let _all_but = alloc.alloc(window - leave, 1).unwrap();
        }
        let got = VirtioNet::new(Bus::model(), &mut alloc).err().map_or("comes up", |e| shown(&e));
        assert_eq!(got, want);
    }
}

/// A frame received is the frame the device delivered, of any length up to
/// `FRAME_MAX`, and its buffer goes straight back to the device: the core
/// keeps receiving through many times as many frames as it has buffers,
/// with the device holding all of them after each. Nothing delivered is
/// nothing received.
#[test]
fn a_frame_received_is_the_one_delivered_and_its_buffer_goes_back() {
    let mut n = nic(When::Notified, Finish::InOrder);
    assert_eq!(n.recv_frame(), None);
    let mut count = 0;
    for (i, len) in [1, 14, 60, 1500, FRAME_MAX as usize].into_iter().cycle().take(4 * NET_QSIZE as usize).enumerate() {
        let f = frame(len, i as u64);
        device::deliver(SLOT, &f);
        assert_eq!(n.recv_frame(), Some(f), "frame {i}");
        assert_eq!(posted(), NET_QSIZE as usize, "after frame {i}");
        count += 1;
    }
    assert_eq!(n.recv_frame(), None);
    assert_eq!(n.stats.rx_frames, count);
    device::clean();
}

/// A received length the device made up (shorter than the header, or longer
/// than the buffer) is counted as a fault and its buffer posted again; the
/// frames around it come through.
#[test]
fn a_made_up_length_is_counted_and_its_buffer_posted_again() {
    let mut n = nic(When::Notified, Finish::InOrder);
    for bad in [0, NET_HDR - 1, 1537, u32::MAX] {
        device::with(SLOT, |d| d.used_len = Some(bad));
        device::deliver(SLOT, &frame(60, 1));
        device::with(SLOT, |d| d.used_len = None);
        let good = frame(70, bad as u64);
        device::deliver(SLOT, &good);
        assert_eq!(n.recv_frame(), Some(good), "a length of {bad}");
        assert_eq!(posted(), NET_QSIZE as usize);
    }
    assert_eq!((n.stats.device_faults, n.stats.rx_frames), (4, 4));
    device::clean();
}

/// A receive queue the device lies about (a used element no honest device
/// writes) is fenced off: nothing more is received from it, the fault is
/// counted and the core says so; sending goes on.
#[test]
fn a_receive_queue_the_device_lies_about_is_fenced_off_and_sending_goes_on() {
    let mut n = nic(When::Notified, Finish::InOrder);
    lie(RXQ);
    assert_eq!(n.recv_frame(), None);
    assert_eq!(n.stats.device_faults, 1);
    assert_eq!(arch::said().len(), 1);
    device::deliver(SLOT, &frame(60, 2));
    assert_eq!(n.recv_frame(), None);
    assert_eq!(n.stats.device_faults, 1, "counted once");
    let f = frame(100, 3);
    assert!(n.send_frame(&f));
    assert_eq!(sent(), vec![f]);
    device::faults();
}

/// A frame sent is the bytes given, after a header of zeros (the model
/// faults any other header), of any length from one byte to `FRAME_MAX`.
/// An empty frame, or one longer than `FRAME_MAX`, is refused with nothing
/// sent and no buffer used.
#[test]
fn a_frame_sent_is_the_bytes_given_and_one_too_long_is_refused() {
    let mut n = nic(When::Notified, Finish::InOrder);
    let room = n.tx_room();
    let mut want = Vec::new();
    for (i, len) in [1, 14, 60, 1500, FRAME_MAX as usize].into_iter().enumerate() {
        let f = frame(len, i as u64);
        assert!(n.send_frame(&f), "{len} bytes");
        want.push(f);
    }
    assert_eq!(sent(), want);
    assert!(!n.send_frame(&[]));
    assert!(!n.send_frame(&frame(FRAME_MAX as usize + 1, 9)));
    assert!(!n.send_frame(&frame(64 * 1024, 9)));
    assert_eq!(sent(), want, "nothing more sent");
    assert_eq!(n.tx_room(), room, "every buffer back");
    assert_eq!(n.stats.tx_frames, want.len() as u64);
    device::clean();
}

/// While the device keeps the frames it was given, sending stops when no
/// buffer is free (`send_frame` false, nothing sent); as the device gives
/// buffers back, sending resumes, as many frames as buffers came back.
#[test]
fn sending_stops_when_no_buffer_is_free_and_resumes_as_buffers_come_back() {
    let mut n = nic(When::Notified, Finish::Held);
    let room = n.tx_room();
    for i in 0..room {
        assert!(n.send_frame(&frame(60, i as u64)), "frame {i} of {room}");
    }
    assert_eq!(n.tx_room(), 0);
    assert!(!n.send_frame(&frame(60, 99)), "no buffer free");
    assert_eq!(sent().len(), room);
    for _ in 0..3 {
        device::finish(SLOT, TXQ as usize, 0);
    }
    assert_eq!(n.tx_room(), 3);
    for i in 0..3 {
        assert!(n.send_frame(&frame(60, 100 + i)));
    }
    assert!(!n.send_frame(&frame(60, 200)));
    assert_eq!(sent().len(), room + 3);
    device::clean();
}

/// With every buffer in flight, `send_frame` waits for the device to give
/// one back (up to `TX_WAIT_US`) instead of dropping the frame: a frame
/// dropped here is a TCP segment its sender resends only after its
/// retransmission timeout (a second, for netd's smoltcp). With a device
/// that finishes some sends only later, a burst of twice the buffers all
/// goes out, each frame once and in order.
#[test]
fn a_burst_longer_than_the_buffers_waits_for_them_instead_of_dropping() {
    let mut n = nic(When::Notified, Finish::Mixed(7));
    let room = n.tx_room();
    for i in 0..2 * room {
        assert!(n.send_frame(&frame(60, i as u64)), "frame {i} of {}", 2 * room);
    }
    let got = sent();
    assert_eq!(got.len(), 2 * room);
    for (i, f) in got.iter().enumerate() {
        assert_eq!(f, &frame(60, i as u64), "frame {i}");
    }
    device::clean();
}

/// A transmit queue the device lies about stops sending (every later frame
/// is refused, nothing sent) and nothing else: frames still come in.
#[test]
fn a_transmit_queue_the_device_lies_about_stops_sending_and_nothing_else() {
    let mut n = nic(When::Notified, Finish::InOrder);
    assert!(n.send_frame(&frame(60, 1)));
    lie(TXQ);
    let room = n.tx_room();
    for i in 0..3 {
        assert!(!n.send_frame(&frame(60, 10 + i)));
    }
    assert_eq!(n.tx_room(), room, "a refused frame's buffer is kept");
    assert_eq!(sent().len(), 1);
    let f = frame(80, 4);
    device::deliver(SLOT, &f);
    assert_eq!(n.recv_frame(), Some(f));
    device::faults();
}

/// The idle core's wake-up. The interface asks the device for an interrupt
/// when a frame arrives (the receive queue's `avail.flags` 0) and stops
/// asking (1, as it starts), and an acknowledgement reaches the device
/// (one read of the ISR status). Once the receive queue is fenced off it
/// never asks again, so a device that lied about that queue cannot keep a
/// sleeping core's line raised; it can still stop asking. The line is the
/// receive queue's own MSI-X vector: GICv2m's first interrupt (80), the
/// card being the only device.
#[test]
fn interrupts_are_asked_for_only_while_the_receive_queue_works() {
    let mut n = nic(When::Notified, Finish::InOrder);
    let flags = || {
        let avail = device::with(SLOT, |d| d.queue(RXQ as usize).2);
        u16::from_le_bytes(device::peek(avail, 2).try_into().unwrap())
    };
    assert_eq!(flags(), 1, "it starts declining");
    n.rx_interrupts(true);
    assert_eq!(flags(), 0);
    n.rx_interrupts(false);
    assert_eq!(flags(), 1);
    device::watch();
    n.ack_interrupts();
    assert_eq!(device::log(), vec![Access::Read { addr: device::isr(SLOT), len: 1 }], "one read of the ISR status");
    assert_eq!(n.interrupt_id(), device::V2M_BASE, "the receive queue's MSI-X vector, the frame's first");

    n.rx_interrupts(true);
    lie(RXQ);
    assert_eq!(n.recv_frame(), None);
    n.rx_interrupts(false);
    assert_eq!(flags(), 1, "it stops asking once the queue is fenced off");
    n.rx_interrupts(true);
    assert_eq!(flags(), 1, "and never asks again");
    device::faults();
}

// --------------------------------------------------------------- random --

/// Any mix of frames delivered, received and sent, with the device taking
/// its time and finishing in any order: every frame delivered is received
/// once, intact (in the order delivered when the device finishes in
/// order), and the device sends exactly the frames `send_frame` took, in
/// the order it took them. The device holds every receive buffer whenever
/// the core is not holding a frame.
#[test]
fn every_frame_delivered_is_received_once_and_every_frame_taken_is_sent() {
    cases(80, |r: &mut Rng| {
        let when = r.pick(&[When::Notified, When::Published]);
        let finish = match r.below(3) {
            0 => Finish::InOrder,
            1 => Finish::Reversed,
            _ => Finish::Mixed(r.u64()),
        };
        let mut n = nic(when, finish);
        let (mut delivered, mut received, mut taken) = (Vec::new(), Vec::new(), Vec::new());
        for step in 0..r.below(300) {
            match r.below(4) {
                0 => {
                    let f = frame(1 + r.near(&[0, 13, 59, 1499, FRAME_MAX as u64 - 1]).min(FRAME_MAX as u64 - 1) as usize, step);
                    device::deliver(SLOT, &f);
                    delivered.push(f);
                }
                1 => received.extend(n.recv_frame()),
                2 => {
                    let f = frame(1 + r.below(FRAME_MAX as u64) as usize, 1 << 32 | step);
                    if n.send_frame(&f) {
                        taken.push(f);
                    }
                }
                _ => device::step(),
            }
        }
        for _ in 0..10 * NET_QSIZE as usize {
            device::step();
            received.extend(n.recv_frame());
        }
        assert_eq!(posted(), NET_QSIZE as usize);
        if finish == Finish::InOrder {
            assert_eq!(received, delivered);
        } else {
            let (mut a, mut b) = (received.clone(), delivered.clone());
            a.sort();
            b.sort();
            assert_eq!(a, b, "each frame delivered is received once");
        }
        assert_eq!(n.stats.rx_frames, received.len() as u64);
        assert_eq!(sent(), taken);
        device::clean();
    });
}

// ------------------------------------------------------------------ ENA --

/// A machine with only an ENA, and the frame interface brought up on it.
fn ena_nic() -> VirtioNet {
    device::fresh();
    arch::reset();
    device::plug_ena(9, device::ena());
    let mut alloc = DmaAlloc::guest_ram();
    match VirtioNet::new(Bus::model(), &mut alloc) {
        Ok((n, what)) => {
            assert!(what.contains("ENA"), "came up on {what}");
            n
        }
        Err(e) => panic!("the interface does not come up on an ENA: {}", shown(&e)),
    }
}

#[test]
fn on_an_ena_frames_go_both_ways_intact_and_no_interrupt_is_asked_for() {
    cases(10, |r: &mut Rng| {
        let mut n = ena_nic();
        assert_eq!(n.mac(), [2, 0, 0, 0, 0, 1]);
        assert_eq!(n.interrupt_id(), 0);
        assert_eq!(n.queue_interrupt(RXQ).0, 0);
        n.rx_interrupts(true);
        n.ack_interrupts();
        let mut want_sent = Vec::new();
        // More frames than either ring has entries, both ways.
        for i in 0..600u64 {
            let len = 14 + r.below(FRAME_MAX as u64 - 13) as usize;
            let f = frame(len, i);
            if r.chance(1, 2) {
                assert!(n.send_frame(&f), "a frame was not sent");
                want_sent.push(f);
            } else {
                assert!(device::ena_receive(&f), "the card had no receive buffer");
                assert_eq!(n.recv_frame(), Some(f));
            }
        }
        n.reclaim_tx();
        assert_eq!(device::with_ena(|e| std::mem::take(&mut e.sent)), want_sent);
        assert_eq!(n.recv_frame(), None);
        assert_eq!(n.stats.device_faults, 0);
        device::clean();
    });
}

#[test]
fn on_an_ena_a_split_frame_is_counted_and_its_buffers_posted_again() {
    let mut n = ena_nic();
    let before = device::ena_rx_buffers();
    device::with_ena(|e| e.lie = device::EnaLie::Split);
    assert!(device::ena_receive(&frame(200, 1)));
    assert_eq!(n.recv_frame(), None);
    assert_eq!(n.stats.device_faults, 2);
    assert_eq!(device::ena_rx_buffers(), before);
    assert!(device::ena_receive(&frame(100, 2)));
    assert_eq!(n.recv_frame(), Some(frame(100, 2)));
    device::clean();
}

#[test]
fn on_an_ena_events_are_drained_as_frames_are_sent() {
    let mut n = ena_nic();
    for round in 0..4 {
        for _ in 0..10 {
            assert!(device::ena_event(), "round {round}: the card's event queue is full");
        }
        assert!(n.send_frame(&frame(60, round)));
    }
    device::clean();
}
