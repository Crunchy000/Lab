//! `ena.rs`: the ENA driver, and `hw.rs`'s ENA registers and queue memory,
//! run against the card of `device/ena.rs`, written from the interface the
//! Linux driver publishes, which checks every register access, readless
//! register read, admin command, descriptor, doorbell and buffer, and can
//! be made to stall a reset, fail any admin command, name a bad doorbell,
//! answer a register read wrongly, name a request it was not given, post a
//! completion twice, lie about a frame's length, split a frame over two
//! buffers or hold frames being sent until the test lets it work.
//!
//! Proven (`ena.rs`): an entry is written only while the card cannot read
//! it; at most `size - 1` entries are the card's at once; each buffer
//! comes back at most once, from the queue it was posted on; a completion
//! naming a slot out of range or not in flight is a device bug after which
//! the queue refuses work; every transmit descriptor is one buffer holding
//! exactly the frame, and every receive descriptor one buffer big enough
//! for a whole frame; a received length lies inside its buffer; the card
//! is reset before its admin queue is set, and an I/O queue gets
//! descriptors only once the card has named its doorbell.
//!
//! Added here: the same seen by the card, in memory and registers; the
//! encoding of every command and descriptor (`hw.rs` is trusted); that the
//! frames sent are the frames handed over and the frames received are the
//! frames that arrived, through many passes of every ring; that each
//! refusal gives the buffer back and sends nothing; that a full queue
//! refuses the next frame and takes one once a frame is sent; that each way
//! a card can turn initialisation down is an error; that events are drained
//! and their entries given back.
//!
//! Not tested anywhere but here: QEMU has no ENA. On an instance, the
//! guest's `ena` glue is the next step.
//!
//! Not pinned down: which slot a frame gets; how long an admin command or
//! a register read is waited for.

use crate::device::{self, EnaLie, ECAM, PCI_MEM};
use crate::ena::{EnaDev, InitErr, Rx, FRAME_MAX, RX_MIN};
use crate::hw::*;
use crate::support::{cases, Rng};
use std::collections::BTreeMap;

const SLOT: usize = 5;

fn up_with(depth: u16, change: impl FnOnce(&mut device::Ena)) -> Result<(Bus, EnaDev, DmaAlloc), InitErr> {
    device::fresh();
    let mut e = device::ena();
    change(&mut e);
    device::plug_ena(SLOT, e);
    let mut bus = Bus::model();
    let mut alloc = DmaAlloc::guest_ram();
    let regs = EnaRegs::find(&mut bus, &mut alloc).expect("the card is on the bus");
    let d = EnaDev::init(&mut bus, regs, &mut alloc, depth)?;
    Ok((bus, d, alloc))
}

fn up(depth: u16) -> (Bus, EnaDev, DmaAlloc) {
    match up_with(depth, |_| {}) {
        Ok(x) => x,
        Err(_) => panic!("the card does not come up"),
    }
}

fn buf(alloc: &mut DmaAlloc, len: u32) -> DmaBuf {
    alloc.alloc(len, 64).expect("DMA memory")
}

/// Send `frame` from a fresh buffer; its slot.
fn send(bus: &mut Bus, d: &mut EnaDev, alloc: &mut DmaAlloc, frame: &[u8]) -> Result<u16, DmaBuf> {
    let mut b = buf(alloc, 2048);
    b.write_at(bus, 0, frame);
    d.tx_send(bus, b, frame.len() as u32)
}

fn frame(r: &mut Rng) -> Vec<u8> {
    let n = 14 + r.below(FRAME_MAX as u64 - 13) as usize;
    r.bytes(n)
}

#[test]
fn the_card_is_found_by_its_ids_reset_and_comes_up_with_its_mac_and_a_1500_byte_mtu() {
    for readless in [true, false] {
        let (_, d, _) = match up_with(256, |e| e.readless = readless) {
            Ok(x) => x,
            Err(_) => panic!("the card does not come up (readless reads: {readless})"),
        };
        assert_eq!(d.mac(), [2, 0, 0, 0, 0, 1]);
        assert_eq!(device::with_ena(|e| e.mtu), 1500);
        assert_eq!(d.pci_slot() as usize, SLOT);
        device::clean();
    }
}

#[test]
fn a_card_whose_mtu_cannot_be_set_comes_up_as_it_is() {
    let (_, _, _) = match up_with(16, |e| e.features = 1 << 1) {
        Ok(x) => x,
        Err(_) => panic!("the card does not come up"),
    };
    assert_eq!(device::with_ena(|e| e.mtu), 9001);
    device::clean();
}

#[test]
fn the_frames_sent_are_the_frames_handed_over_and_every_buffer_comes_back() {
    cases(20, |r: &mut Rng| {
        let depth = r.pick(&[2u16, 4, 16, 256]);
        let (mut bus, mut d, mut alloc) = up(depth);
        let mut want = Vec::new();
        // Many passes of the ring, so both phases are used.
        for _ in 0..3 * depth as usize + 5 {
            let f = frame(r);
            assert!(send(&mut bus, &mut d, &mut alloc, &f).is_ok(), "a good frame was refused");
            want.push(f);
            assert!(d.tx_poll(&mut bus).is_some(), "the buffer of a frame sent does not come back");
        }
        assert_eq!(device::with_ena(|e| std::mem::take(&mut e.sent)), want);
        assert!(d.tx_poll(&mut bus).is_none());
        device::clean();
    });
}

#[test]
fn the_frames_received_are_the_frames_that_arrived() {
    cases(20, |r: &mut Rng| {
        let depth = r.pick(&[2u16, 4, 16, 256]);
        let (mut bus, mut d, mut alloc) = up(depth);
        for _ in 0..depth - 1 {
            assert!(d.rx_post(&mut bus, buf(&mut alloc, 2048)).is_ok());
        }
        assert_eq!(device::ena_rx_buffers(), depth as usize - 1);
        for _ in 0..3 * depth as usize + 5 {
            let f = frame(r);
            assert!(device::ena_receive(&f), "the card had no buffer");
            match d.rx_poll(&mut bus) {
                Rx::Frame { mut buf, len } => {
                    assert_eq!(buf.read_range(&mut bus, 0, len), f);
                    assert!(d.rx_post(&mut bus, buf).is_ok());
                }
                _ => panic!("a frame that arrived was not received"),
            }
        }
        assert!(matches!(d.rx_poll(&mut bus), Rx::Empty));
        device::clean();
    });
}

#[test]
fn a_frame_or_buffer_outside_the_rules_is_refused_with_its_buffer_and_nothing_sent() {
    let (mut bus, mut d, mut alloc) = up(16);
    let b = buf(&mut alloc, 2048);
    let at = b.get_addr();
    let back = |r: Result<u16, DmaBuf>| match r {
        Err(b) => b,
        Ok(_) => panic!("a bad request was taken"),
    };
    let b = back(d.tx_send(&mut bus, b, 0));
    let b = back(d.tx_send(&mut bus, b, FRAME_MAX + 1));
    assert_eq!(b.get_addr(), at);
    let small = buf(&mut alloc, 100);
    back(d.tx_send(&mut bus, small, 101));
    back(d.rx_post(&mut bus, buf(&mut alloc, RX_MIN - 1)));
    assert!(device::with_ena(|e| e.sent.is_empty()));
    assert_eq!(device::ena_rx_buffers(), 0);
    device::clean();
}

#[test]
fn a_full_queue_refuses_the_next_frame_and_takes_one_once_a_frame_is_sent() {
    let (mut bus, mut d, mut alloc) = up(8);
    device::with_ena(|e| e.hold = true);
    for _ in 0..7 {
        assert!(send(&mut bus, &mut d, &mut alloc, &[1; 60]).is_ok());
    }
    assert!(send(&mut bus, &mut d, &mut alloc, &[2; 60]).is_err(), "an eighth frame in a ring of eight");
    device::serve_ena();
    assert!(d.tx_poll(&mut bus).is_some());
    assert!(send(&mut bus, &mut d, &mut alloc, &[3; 60]).is_ok());
    device::clean();
}

#[test]
fn the_driver_writes_no_descriptor_or_buffer_the_card_holds() {
    cases(20, |r: &mut Rng| {
        let (mut bus, mut d, mut alloc) = up(16);
        device::with_ena(|e| e.hold = true);
        for _ in 0..200 {
            match r.below(4) {
                0 => device::serve_ena(),
                1 => {
                    let _ = send(&mut bus, &mut d, &mut alloc, &frame(r));
                }
                2 => {
                    let _ = d.tx_poll(&mut bus);
                }
                _ => {
                    let _ = d.rx_post(&mut bus, buf(&mut alloc, 2048));
                }
            }
        }
        device::clean();
    });
}

#[test]
fn a_completion_naming_a_request_not_in_flight_is_a_device_bug_and_the_queue_stops() {
    for lie in [EnaLie::Id(9), EnaLie::Id(300), EnaLie::Twice] {
        let (mut bus, mut d, mut alloc) = up(16);
        assert!(d.rx_post(&mut bus, buf(&mut alloc, 2048)).is_ok());
        device::with_ena(|e| e.lie = lie);
        assert!(device::ena_receive(&[7; 60]));
        let first = d.rx_poll(&mut bus);
        let bug = match lie {
            EnaLie::Twice => {
                assert!(matches!(first, Rx::Frame { .. }), "the first completion is good");
                d.rx_poll(&mut bus)
            }
            _ => first,
        };
        assert!(matches!(bug, Rx::DeviceBug), "{lie:?} was not called a device bug");
        assert!(matches!(d.rx_poll(&mut bus), Rx::Broken));
        assert!(d.rx_post(&mut bus, buf(&mut alloc, 2048)).is_err(), "a broken queue took a buffer");
        device::clean();
    }
}

#[test]
fn a_length_that_does_not_fit_or_a_split_frame_gives_the_buffer_back_and_no_frame() {
    for lie in [EnaLie::Len(0), EnaLie::Len(2049), EnaLie::Len(65535), EnaLie::Split] {
        let (mut bus, mut d, mut alloc) = up(16);
        for _ in 0..2 {
            assert!(d.rx_post(&mut bus, buf(&mut alloc, 2048)).is_ok());
        }
        device::with_ena(|e| e.lie = lie);
        assert!(device::ena_receive(&[7; 200]));
        let n = if lie == EnaLie::Split { 2 } else { 1 };
        for _ in 0..n {
            match d.rx_poll(&mut bus) {
                Rx::BadLength { buf } => assert!(d.rx_post(&mut bus, buf).is_ok()),
                _ => panic!("{lie:?}: not a bad length"),
            }
        }
        // The next frame is good again.
        assert!(device::ena_receive(&[8; 100]));
        assert!(matches!(d.rx_poll(&mut bus), Rx::Frame { len: 100, .. }));
        device::clean();
    }
}

/// AWS Graviton's ENA firmware refuses Create CQ (status 6, "unknown
/// error") until it has a host information page; the model's does too, by
/// default. The driver gives one first, as Linux and iPXE do: the card
/// comes up, with the page in the DMA window and filled in (the model
/// checks its OS type, driver version 2 and spec 2.0).
#[test]
fn the_card_gets_its_host_information_page_before_its_queues() {
    let _ = up(16);
    let page = device::with_ena(|e| e.host_info).expect("the host information page was given");
    assert_eq!(page % 4096, 0);
    let f = device::faults();
    assert!(f.is_empty(), "{f:?}");
    device::clean();
}

#[test]
fn each_way_a_card_can_turn_initialisation_down_is_an_error() {
    let cases: Vec<(&str, fn(&mut device::Ena), fn(&InitErr) -> bool)> = vec![
        ("a reset that never starts", |e| e.stuck_reset = true, |r| matches!(r, InitErr::NotReady)),
        ("a fatal error after the reset", |e| e.fatal = true, |r| matches!(r, InitErr::NotReady)),
        ("no reset timeout", |e| e.reset_timeout = 0, |r| matches!(r, InitErr::NotReady)),
        ("register reads answered for another register", |e| e.wrong_offset = true, |r| matches!(r, InitErr::NotReady)),
        ("an MTU below 1500", |e| e.max_mtu = 1000, |r| matches!(r, InitErr::MtuTooSmall)),
        ("Get Feature failing", |e| e.fail_admin = Some(8), |r| matches!(r, InitErr::AdminFailed { cmd: 1, status: 1 })),
        // The transmit queue's CQ and SQ come first: commands 2 and 3.
        ("Create CQ failing", |e| e.fail_admin = Some(3), |r| matches!(r, InitErr::AdminFailed { cmd: 2, status: 1 })),
        ("Create SQ failing", |e| e.fail_admin = Some(1), |r| matches!(r, InitErr::AdminFailed { cmd: 3, status: 1 })),
        ("a doorbell among the control registers", |e| e.bad_doorbell = true, |r| matches!(r, InitErr::BadDoorbell)),
    ];
    for (what, change, want) in cases {
        match up_with(16, change) {
            Ok(_) => panic!("{what}: the driver came up"),
            Err(e) => assert!(want(&e), "{what}: the wrong error"),
        }
        let f = device::faults();
        let expected = |x: &String| x.contains("set an MTU") && what.contains("MTU");
        assert!(f.iter().all(expected), "{what}: {f:?}");
    }
}

#[test]
fn a_failed_mtu_change_leaves_the_card_up() {
    match up_with(16, |e| e.fail_admin = Some(9)) {
        Ok(_) => {}
        Err(_) => panic!("the card does not come up"),
    }
    assert_eq!(device::with_ena(|e| e.mtu), 9001);
    device::clean();
}

#[test]
fn events_are_drained_and_their_entries_given_back() {
    let (mut bus, mut d, _) = up(16);
    let mut posted = 0;
    for round in 0..5 {
        let k = 3 + round * 2;
        for _ in 0..k {
            assert!(device::ena_event(), "the card had no room for an event");
        }
        posted += k;
        assert_eq!(d.events(&mut bus), k);
    }
    assert!(posted > 16, "the event queue wrapped");
    assert_eq!(d.events(&mut bus), 0);
    device::clean();
}

#[test]
fn the_driver_touches_only_the_cards_configuration_space_its_bar_and_dma() {
    device::fresh();
    device::plug_ena(SLOT, device::ena());
    device::watch();
    let mut bus = Bus::model();
    let mut alloc = DmaAlloc::guest_ram();
    let regs = EnaRegs::find(&mut bus, &mut alloc).unwrap();
    let mut d = EnaDev::init(&mut bus, regs, &mut alloc, 16).ok().unwrap();
    assert!(send(&mut bus, &mut d, &mut alloc, &[1; 64]).is_ok());
    for a in device::log() {
        let addr = match a {
            device::Access::Read { addr, .. } | device::Access::Write { addr, .. } => addr,
            _ => continue,
        };
        let ok = (ECAM..ECAM + 0x10_0000).contains(&addr) || PCI_MEM.contains(&addr) || device::DMA.contains(&addr);
        assert!(ok, "touched {addr:#x}");
    }
    device::clean();
}

#[test]
fn with_sends_and_receives_interleaved_every_buffer_comes_back_exactly_once() {
    cases(40, |r: &mut Rng| {
        let depth = r.pick(&[2u16, 4, 8, 64]);
        let (mut bus, mut d, mut alloc) = up(depth);
        device::with_ena(|e| e.hold = true);
        // Each buffer out with the card, by address.
        let mut tx_out: BTreeMap<u64, ()> = BTreeMap::new();
        let mut rx_out: BTreeMap<u64, ()> = BTreeMap::new();
        let mut arrived = Vec::new();
        let mut got = Vec::new();
        for _ in 0..400 {
            match r.below(6) {
                0 => device::serve_ena(),
                1 => {
                    let mut b = buf(&mut alloc, 2048);
                    let at = b.get_addr();
                    b.write_at(&mut bus, 0, &[9; 60]);
                    if d.tx_send(&mut bus, b, 60).is_ok() {
                        tx_out.insert(at, ());
                    }
                }
                2 => {
                    if let Some(b) = d.tx_poll(&mut bus) {
                        assert!(tx_out.remove(&b.get_addr()).is_some(), "a transmit buffer came back that was not out");
                    }
                }
                3 => {
                    let b = buf(&mut alloc, 2048);
                    let at = b.get_addr();
                    if d.rx_post(&mut bus, b).is_ok() {
                        rx_out.insert(at, ());
                    }
                }
                4 => {
                    let f = frame(r);
                    if device::ena_receive(&f) {
                        arrived.push(f);
                    }
                }
                _ => match d.rx_poll(&mut bus) {
                    Rx::Frame { mut buf, len } => {
                        assert!(rx_out.remove(&buf.get_addr()).is_some(), "a receive buffer came back that was not out");
                        got.push(buf.read_range(&mut bus, 0, len));
                    }
                    Rx::Empty => {}
                    _ => panic!("a well-behaved card was called buggy"),
                },
            }
            if alloc.alloc(4096, 64).is_none() {
                break;
            }
        }
        while let Rx::Frame { mut buf, len } = d.rx_poll(&mut bus) {
            rx_out.remove(&buf.get_addr());
            got.push(buf.read_range(&mut bus, 0, len));
        }
        assert_eq!(got, arrived, "the frames received are those that arrived, in order");
        assert_eq!(rx_out.len(), device::ena_rx_buffers());
        device::clean();
    });
}

#[test]
fn a_card_that_takes_its_time_over_admin_commands_or_register_reads_is_waited_for() {
    for slow in [1u32, 3, 1000] {
        for (admin, read) in [(slow, 0), (0, slow), (slow, slow)] {
            let (mut bus, mut d, mut alloc) = match up_with(16, |e| {
                e.slow_admin = admin;
                e.slow_read = read;
            }) {
                Ok(x) => x,
                Err(_) => panic!("the card does not come up (slow admin {admin}, slow reads {read})"),
            };
            assert_eq!(d.mac(), [2, 0, 0, 0, 0, 1]);
            assert!(send(&mut bus, &mut d, &mut alloc, &[1; 60]).is_ok());
            assert!(d.tx_poll(&mut bus).is_some());
            device::clean();
        }
    }
}

#[test]
fn an_admin_completion_naming_another_command_or_posted_twice_is_an_error() {
    // The first command's completion (the host information page's, which
    // the driver does not need) names another id, so Get Feature's never
    // comes; or it is posted twice, so Get Feature sees a stale one.
    for lie in [EnaLie::Id(7), EnaLie::Id(0xfff), EnaLie::Twice] {
        match up_with(16, |e| e.admin_lie = lie) {
            Ok(_) => panic!("{lie:?}: the driver came up"),
            Err(e) => {
                assert!(matches!(e, InitErr::AdminFailed { .. }), "{lie:?}: the wrong error");
                // Get Feature's own completion never comes: the console says so.
                if let EnaLie::Id(_) = lie {
                    assert!(matches!(e, InitErr::AdminFailed { cmd: 1, status: crate::ena::ADMIN_NO_COMPLETION }), "{lie:?}");
                }
            }
        }
        device::clean();
    }
}

#[test]
fn a_card_that_never_answers_a_register_read_is_not_ready() {
    match up_with(16, |e| e.mute = true) {
        Ok(_) => panic!("the driver came up"),
        Err(e) => assert!(matches!(e, InitErr::NotReady), "the wrong error"),
    }
    device::clean();
}

/// A frame the card has not given back keeps its slot: when the ring comes
/// round to it, with room in the ring otherwise, the next frame is refused
/// rather than written over a descriptor the card may still read. (A
/// planted bug that dropped this check survived every test until December
/// 2026: the model card gave frames back in order.)
#[test]
fn a_slot_the_card_still_holds_is_not_written_when_the_ring_comes_round_to_it() {
    let (mut bus, mut d, mut alloc) = up(8);
    device::with_ena(|e| e.hold = true);
    // Slot 0's completion never comes.
    device::with_ena(|e| e.lie = EnaLie::Lost);
    assert!(send(&mut bus, &mut d, &mut alloc, &[1; 60]).is_ok());
    device::serve_ena();
    assert!(d.tx_poll(&mut bus).is_none(), "slot 0 came back");
    // Slots 1 to 7, each sent and given back.
    for i in 2..9u8 {
        assert!(send(&mut bus, &mut d, &mut alloc, &[i; 60]).is_ok(), "frame {i}");
        device::serve_ena();
        assert!(d.tx_poll(&mut bus).is_some(), "frame {i} came back");
    }
    // The ring is at slot 0 again, which the card still holds.
    assert!(send(&mut bus, &mut d, &mut alloc, &[9; 60]).is_err(), "a frame written into the slot the card still holds");
    assert!(!device::with_ena(|e| e.sent.iter().any(|f| f[0] == 9)));
    device::clean();
}

/// A buffer the card cannot reach (its addresses are 48 bits) is given
/// back, not sent.
#[test]
fn a_buffer_past_the_cards_reach_is_refused() {
    let (mut bus, mut d, _) = up(16);
    for (at, n) in [(ENA_ADDR_LIMIT - 64, 64u32), (ENA_ADDR_LIMIT - 64, 100), (ENA_ADDR_LIMIT, 60), (ENA_ADDR_LIMIT + 4096, 60), (u64::MAX - 4096, 60)] {
        let mut far = DmaAlloc::span(at, u64::MAX);
        let b = far.alloc(4096.min((u64::MAX - at) as u32), 1).expect("a buffer there");
        assert!(d.tx_send(&mut bus, b, n).is_err(), "a buffer at {at:#x} of {n} bytes was taken");
    }
    assert!(device::with_ena(|e| e.sent.is_empty()));
    device::clean();
}
