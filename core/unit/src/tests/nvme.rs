//! `nvme.rs`: the NVMe driver, and `hw.rs`'s NVMe registers and queue
//! memory, run against the NVMe controller of `device/nvme.rs`: one
//! namespace of any size and block format, written from the NVMe base and
//! NVM command set specifications, which checks every register access,
//! queue entry, doorbell and transfer, and can be made to fail a command,
//! name a command it was not given, post a completion twice, never come up
//! or hold commands until the test lets it work.
//!
//! Proven (`nvme.rs`): an entry is written only while the controller cannot
//! read it; at most `size - 1` entries are the controller's at once; each
//! command completes at most once, with the token it was submitted with; a
//! completion naming a slot out of range or not in flight is a device bug
//! after which the queue refuses work; every Read and Write the controller
//! can see is of namespace 1, inside it, with PRP1 and PRP2 covering exactly
//! the caller's buffer, and FUA on writes; the controller is disabled
//! before its admin queue is set and enabled only after.
//!
//! Added here: the same seen by the controller, in memory and registers;
//! that what is written is what is read back, through requests of one page
//! to 32 (a PRP list past two), against a disk kept by the test; that the
//! largest request follows the controller's MDTS; that each refusal (a
//! buffer not page-aligned, not whole blocks, over the largest, more than
//! two pages without a list or not whole pages, a list not on a page or
//! too short, past the end, a sector not on a block) gives the buffer and
//! the list back and sends nothing; that a
//! full queue refuses the next command and takes it once one completes;
//! that each way a controller can turn initialisation down is an error;
//! and that the volumes (`guest/vol.rs`) run on an NVMe disk.
//!
//! Tested in QEMU: found behind a root port (`guest/rootport.sh`); the
//! volume tests on it (`guest/nvme.sh`) went with the Linux layer, to fix
//! with objstore and sqlrep (ROADMAP.md).
//!
//! Not pinned down: which slot a command gets; how many entries the admin
//! queue has; how long an admin command is waited for.

use crate::device::{self, NvmeLie, ECAM, PCI_MEM};
use crate::hw::*;
use crate::nvme::{Completion, InitErr, Kind, NvmeDev, MAX_IO};
use crate::support::{cases, Rng};
use std::collections::BTreeMap;

const SLOT: usize = 3;

/// A machine with an NVMe controller of `blocks` blocks (changed by
/// `change` first), and the driver brought up on it.
fn up_with(blocks: u64, change: impl FnOnce(&mut device::Nvme)) -> Result<(Bus, NvmeDev, DmaAlloc), InitErr> {
    device::fresh();
    let mut n = device::nvme(blocks);
    change(&mut n);
    device::plug_nvme(SLOT, n);
    let mut bus = Bus::model();
    let mut alloc = DmaAlloc::guest_ram();
    let regs = NvmeRegs::find(&mut bus).expect("the controller is on the bus");
    let d = NvmeDev::init(&mut bus, regs, &mut alloc)?;
    Ok((bus, d, alloc))
}

fn up(blocks: u64) -> (Bus, NvmeDev, DmaAlloc) {
    match up_with(blocks, |_| {}) {
        Ok(x) => x,
        Err(_) => panic!("the controller does not come up"),
    }
}

fn buf(alloc: &mut DmaAlloc, len: u32) -> DmaBuf {
    alloc.alloc(len, 4096).expect("DMA memory")
}

/// Submit and wait for one request; its status and buffer.
fn run(bus: &mut Bus, d: &mut NvmeDev, kind: Kind, sector: u64, data: DmaBuf) -> (u16, DmaBuf) {
    run_list(bus, d, kind, sector, data, None).0
}

/// The same with a PRP list page; the list back too.
fn run_list(bus: &mut Bus, d: &mut NvmeDev, kind: Kind, sector: u64, data: DmaBuf, list: Option<DmaBuf>) -> ((u16, DmaBuf), Option<DmaBuf>) {
    let c = match d.submit(bus, kind, sector, data, list) {
        Ok(c) => c,
        Err(_) => panic!("a good request was refused"),
    };
    for _ in 0..100 {
        match d.poll(bus) {
            Completion::Empty => device::serve_nvme(),
            Completion::Done { cid, ticket, status } => {
                assert_eq!(cid, c, "the completion is of the command submitted");
                return ((status, ticket.data), ticket.list);
            }
            Completion::DeviceBug(_) | Completion::Broken => panic!("a well-behaved controller was called buggy"),
        }
    }
    panic!("no completion")
}

#[test]
fn the_controller_is_found_by_its_class_and_comes_up_with_its_namespace() {
    let (_, d, _) = up(1 << 20);
    assert_eq!(d.capacity(), 1 << 20, "the capacity in 512-byte sectors");
    assert_eq!(d.block_size(), 512);
    assert_eq!(d.pci_slot(), SLOT as u8);
    device::clean();
    // 4 KiB blocks: the capacity is still in 512-byte sectors.
    let (_, d, _) = up_with(1000, |n| n.lbads = 12).ok().expect("4 KiB blocks are taken");
    assert_eq!((d.capacity(), d.block_size()), (8000, 4096));
    device::clean();
}

#[test]
fn what_is_written_is_read_back_in_requests_of_one_page_to_32() {
    cases(40, |r: &mut Rng| {
        let blocks = 512 + r.below(4096);
        let (mut bus, mut d, mut alloc) = up(blocks);
        assert_eq!(d.max_io(), MAX_IO, "QEMU's MDTS (7) allows the driver's largest");
        let mut list = Some(buf(&mut alloc, 4096));
        let mut model: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        for _ in 0..30 {
            let len = r.pick(&[512u32, 1024, 4096, 8192, 12288, 65536, MAX_IO]);
            let sector = r.below(blocks - len as u64 / 512 + 1);
            if r.chance(1, 2) {
                let bytes = r.bytes(len as usize);
                let mut b = buf(&mut alloc, len);
                b.fill(&mut bus, &bytes);
                let ((st, _), l) = run_list(&mut bus, &mut d, Kind::Write, sector, b, list.take());
                list = l;
                assert_eq!(st, 0);
                for (i, s) in bytes.chunks(512).enumerate() {
                    model.insert(sector + i as u64, s.to_vec());
                }
            } else {
                let b = buf(&mut alloc, len);
                let ((st, mut b), l) = run_list(&mut bus, &mut d, Kind::Read, sector, b, list.take());
                list = l;
                assert_eq!(st, 0);
                let got = b.read_all(&mut bus);
                for (i, s) in got.chunks(512).enumerate() {
                    let want = model.get(&(sector + i as u64)).cloned().unwrap_or(vec![0; 512]);
                    assert_eq!(s, &want[..], "sector {} read back wrong", sector + i as u64);
                }
            }
            device::clean();
        }
    });
}

#[test]
fn every_write_is_sent_with_force_unit_access_and_no_read_is() {
    let (mut bus, mut d, mut alloc) = up(256);
    let b = buf(&mut alloc, 4096);
    let (_, b) = run(&mut bus, &mut d, Kind::Write, 8, b);
    run(&mut bus, &mut d, Kind::Read, 8, b);
    let done = device::with_nvme(|n| n.done.clone());
    assert_eq!(done, vec![(0x01, 8, 8, true), (0x02, 8, 8, false)]);
    device::clean();
}

#[test]
fn a_request_outside_the_rules_is_refused_with_its_buffer_and_nothing_sent() {
    let (mut bus, mut d, mut alloc) = up(256);
    let _ = buf(&mut alloc, 512);
    let odd = alloc.alloc(4096, 512).unwrap(); // just after a 512-byte buffer on a page
    assert_ne!(odd.get_addr() % 4096, 0);
    let _ = buf(&mut alloc, 512);
    let odd_list = alloc.alloc(4096, 512).unwrap();
    assert_ne!(odd_list.get_addr() % 4096, 0);
    let page = |alloc: &mut DmaAlloc| Some(buf(alloc, 4096));
    let cases: Vec<(&str, DmaBuf, Option<DmaBuf>, u64)> = vec![
        ("a buffer not on a page", odd, None, 0),
        ("data not in whole blocks", buf(&mut alloc, 700), None, 0),
        ("no data", buf(&mut alloc, 0), None, 0),
        ("more than the largest", buf(&mut alloc, MAX_IO + 4096), page(&mut alloc), 0),
        ("more than two pages and no list", buf(&mut alloc, 12288), None, 0),
        ("more than two pages, not whole pages", buf(&mut alloc, 12288 + 512), page(&mut alloc), 0),
        ("a list not on a page", buf(&mut alloc, 12288), Some(odd_list), 0),
        ("a list too short", buf(&mut alloc, 65536), Some(buf(&mut alloc, 64)), 0),
        ("past the end", buf(&mut alloc, 4096), None, 256 - 7),
        ("starting past the end", buf(&mut alloc, 512), None, 257),
        ("a sector near 2^64", buf(&mut alloc, 512), None, u64::MAX),
    ];
    for (what, b, list, sector) in cases {
        let at = b.get_addr();
        let list_at = list.as_ref().map(|l| l.get_addr());
        device::watch();
        match d.submit(&mut bus, Kind::Write, sector, b, list) {
            Ok(_) => panic!("{what}: was sent"),
            Err((back, l)) => {
                assert_eq!(back.get_addr(), at, "{what}: a different buffer came back");
                assert_eq!(l.map(|l| l.get_addr()), list_at, "{what}: the list did not come back");
            }
        }
        assert!(device::log().is_empty(), "{what}: the refused request touched the machine");
        assert!(device::with_nvme(|n| n.done.is_empty()), "{what}: the controller saw it");
    }
    device::clean();
    // With 4 KiB blocks, a sector not on a block, and a length not whole blocks.
    let (mut bus, mut d, mut alloc) = up_with(256, |n| n.lbads = 12).ok().unwrap();
    for (what, len, sector) in [("a sector not on a block", 4096u32, 3u64), ("half a block", 2048, 0)] {
        let b = buf(&mut alloc, len);
        assert!(d.submit(&mut bus, Kind::Read, sector, b, None).is_err(), "{what}: was sent");
    }
    let b = buf(&mut alloc, 8192);
    let (st, _) = run(&mut bus, &mut d, Kind::Write, 16, b);
    assert_eq!(st, 0);
    assert_eq!(device::with_nvme(|n| n.done.clone()), vec![(0x01, 2, 2, true)], "sector 16 is block 2, 8 KiB is two blocks");
    device::clean();
}

#[test]
fn a_full_queue_refuses_the_next_command_and_takes_one_once_a_command_completes() {
    for mqes in [1u16, 3, 15, 2047] {
        let (mut bus, mut d, mut alloc) = up_with(4096, |n| n.mqes = mqes).ok().unwrap();
        device::with_nvme(|n| n.hold = true);
        let entries = (mqes as usize + 1).min(64);
        let mut sent = 0;
        loop {
            let b = buf(&mut alloc, 512);
            match d.submit(&mut bus, Kind::Read, sent as u64, b, None) {
                Ok(_) => sent += 1,
                Err(_) => break,
            }
            assert!(sent < 100);
        }
        assert_eq!(sent, entries - 1, "a queue of {entries} entries takes {} commands", entries - 1);
        device::serve_nvme();
        assert!(matches!(d.poll(&mut bus), Completion::Done { .. }));
        let b = buf(&mut alloc, 512);
        assert!(d.submit(&mut bus, Kind::Read, 0, b, None).is_ok(), "a completed command's slot is taken again");
        device::clean();
    }
}

#[test]
fn the_driver_writes_no_buffer_or_entry_the_controller_holds() {
    cases(20, |r: &mut Rng| {
        let (mut bus, mut d, mut alloc) = up(1024);
        device::with_nvme(|n| n.hold = true);
        let mut out = 0usize;
        for _ in 0..200 {
            if r.chance(1, 3) {
                device::serve_nvme();
            }
            if r.chance(1, 2) {
                let b = buf(&mut alloc, r.pick(&[512u32, 4096, 8192, 16384, MAX_IO]));
                let k = if r.chance(1, 2) { Kind::Read } else { Kind::Write };
                let list = Some(buf(&mut alloc, 4096));
                if d.submit(&mut bus, k, r.below(700), b, list).is_ok() {
                    out += 1;
                }
            } else {
                match d.poll(&mut bus) {
                    Completion::Done { .. } => out -= 1,
                    Completion::Empty => {}
                    _ => panic!("a well-behaved controller was called buggy"),
                }
            }
            device::clean();
        }
        assert!(out < 64);
    });
}

#[test]
fn the_status_is_the_one_the_controller_posted_and_the_buffer_comes_back() {
    let (mut bus, mut d, mut alloc) = up(256);
    for st in [0x0002u16, 0x0080, 0x0281, 0x7ff] {
        device::with_nvme(|n| n.lie = NvmeLie::Status(st));
        let b = buf(&mut alloc, 512);
        let at = b.get_addr();
        let (got, back) = run(&mut bus, &mut d, Kind::Write, 0, b);
        assert_eq!(got, st);
        assert_eq!(back.get_addr(), at);
    }
    device::clean();
}

#[test]
fn a_completion_naming_a_command_not_in_flight_is_a_device_bug_and_the_queue_stops() {
    for lie in [NvmeLie::Cid(63), NvmeLie::Cid(64), NvmeLie::Cid(0xffff), NvmeLie::Twice] {
        let (mut bus, mut d, mut alloc) = up(256);
        device::with_nvme(|n| n.lie = lie);
        let b = buf(&mut alloc, 512);
        d.submit(&mut bus, Kind::Read, 0, b, None).ok().expect("sent");
        let mut saw = Vec::new();
        for _ in 0..4 {
            saw.push(match d.poll(&mut bus) {
                Completion::Empty => "empty",
                Completion::Done { .. } => "done",
                Completion::DeviceBug(_) => "bug",
                Completion::Broken => "broken",
            });
        }
        let want = if lie == NvmeLie::Twice { vec!["done", "bug", "broken", "broken"] } else { vec!["bug", "broken", "broken", "broken"] };
        assert_eq!(saw, want, "{lie:?}");
        let b = buf(&mut alloc, 512);
        assert!(d.submit(&mut bus, Kind::Read, 0, b, None).is_err(), "{lie:?}: a broken queue took a command");
        device::clean();
    }
}

#[test]
fn each_way_a_controller_can_turn_initialisation_down_is_an_error() {
    let cases: Vec<(&str, fn(&mut device::Nvme), fn(&InitErr) -> bool)> = vec![
        ("a fatal status", |n| n.fatal = true, |e| matches!(e, InitErr::NotReady)),
        ("a fatal status firmware left it in", |n| {
            n.fatal = true;
            n.running = true;
        }, |e| matches!(e, InitErr::NotReady)),
        ("a completion naming another command", |n| n.lie = NvmeLie::Cid(5), |e| matches!(e, InitErr::AdminFailed)),
        ("a completion posted twice", |n| n.lie = NvmeLie::Twice, |e| matches!(e, InitErr::AdminFailed)),
        ("blocks of 256 bytes", |n| n.lbads = 8, |e| matches!(e, InitErr::BadNamespace)),
        ("blocks of 8 KiB", |n| n.lbads = 13, |e| matches!(e, InitErr::BadNamespace)),
        ("metadata in each block", |n| n.ms = 8, |e| matches!(e, InitErr::BadNamespace)),
        ("an empty namespace", |n| n.nsze = 0, |e| matches!(e, InitErr::BadNamespace)),
    ];
    for (what, change, want) in cases {
        match up_with(256, change) {
            Ok(_) => panic!("{what}: came up"),
            Err(e) => assert!(want(&e), "{what}: the wrong error"),
        }
        device::clean();
    }
}

#[test]
fn the_driver_touches_only_the_controllers_configuration_space_its_bar_and_dma() {
    device::fresh();
    device::plug_nvme(SLOT, device::nvme(256));
    device::watch();
    let mut bus = Bus::model();
    let mut alloc = DmaAlloc::guest_ram();
    let regs = NvmeRegs::find(&mut bus).unwrap();
    let mut d = NvmeDev::init(&mut bus, regs, &mut alloc).ok().unwrap();
    let b = buf(&mut alloc, 8192);
    run(&mut bus, &mut d, Kind::Write, 0, b);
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
fn a_command_still_out_in_the_tail_slot_refuses_the_next_though_the_queue_has_room() {
    // Four entries: three commands out at most. The controller completes
    // them last first, so the oldest still holds slot 0 when the tail wraps
    // back to it.
    let (mut bus, mut d, mut alloc) = up_with(4096, |n| n.mqes = 3).ok().unwrap();
    device::with_nvme(|n| {
        n.hold = true;
        n.backwards = true;
    });
    for s in 0..3u64 {
        let b = buf(&mut alloc, 512);
        assert_eq!(d.submit(&mut bus, Kind::Read, s, b, None).ok(), Some(s as u16));
    }
    device::serve_nvme();
    for want in [2u16, 1] {
        assert!(matches!(d.poll(&mut bus), Completion::Done { cid, .. } if cid == want));
    }
    let b = buf(&mut alloc, 512);
    assert_eq!(d.submit(&mut bus, Kind::Read, 3, b, None).ok(), Some(3), "slot 3 is free");
    let b = buf(&mut alloc, 512);
    let at = b.get_addr();
    device::watch();
    let (back, _) = d.submit(&mut bus, Kind::Read, 4, b, None).err().expect("slot 0 is still out");
    assert_eq!(back.get_addr(), at);
    assert!(device::log().is_empty(), "a refused command touches nothing");
    device::serve_nvme();
    for want in [0u16, 3] {
        assert!(matches!(d.poll(&mut bus), Completion::Done { cid, .. } if cid == want));
    }
    assert_eq!(d.submit(&mut bus, Kind::Read, 4, back, None).ok(), Some(0), "slot 0 is taken once it is back");
    device::clean();
}

#[test]
fn with_completions_in_any_order_every_buffer_comes_back_exactly_once() {
    cases(40, |r: &mut Rng| {
        let mqes = r.pick(&[1u16, 2, 3, 7, 63]);
        let (mut bus, mut d, mut alloc) = up_with(4096, |n| n.mqes = mqes).ok().unwrap();
        device::with_nvme(|n| {
            n.hold = true;
            n.backwards = true;
        });
        // Each buffer's address, by command slot, while out.
        let mut out: BTreeMap<u16, u64> = BTreeMap::new();
        let mut back = 0;
        for _ in 0..300 {
            match r.below(3) {
                0 => device::serve_nvme(),
                1 => {
                    let b = buf(&mut alloc, 512);
                    let at = b.get_addr();
                    if let Ok(c) = d.submit(&mut bus, Kind::Read, r.below(4000), b, None) {
                        assert!(out.insert(c, at).is_none(), "slot {c} given to a second command while the first is out");
                    }
                }
                _ => match d.poll(&mut bus) {
                    Completion::Done { cid, ticket, .. } => {
                        assert_eq!(out.remove(&cid), Some(ticket.data.get_addr()), "slot {cid} came back with another buffer");
                        back += 1;
                    }
                    Completion::Empty => {}
                    _ => panic!("a well-behaved controller was called buggy"),
                },
            }
            device::clean();
        }
        assert!(back > 0);
    });
}

#[test]
fn a_long_run_wraps_every_queue_and_its_phase_many_times() {
    let (mut bus, mut d, mut alloc) = up(1024);
    let b = buf(&mut alloc, 4096);
    let (_, mut b) = run(&mut bus, &mut d, Kind::Read, 0, b);
    for i in 0..1000u64 {
        let bytes = vec![(i % 251) as u8; 4096];
        b.fill(&mut bus, &bytes);
        let (st, nb) = run(&mut bus, &mut d, Kind::Write, i % 1000, b);
        assert_eq!(st, 0);
        let (st, mut nb) = run(&mut bus, &mut d, Kind::Read, i % 1000, nb);
        assert_eq!(st, 0);
        assert_eq!(nb.read_all(&mut bus), bytes, "round {i}");
        b = nb;
    }
    device::clean();
}

#[test]
fn a_controller_left_running_by_firmware_is_reset_before_its_admin_queue_is_set() {
    let (mut bus, mut d, mut alloc) = up_with(256, |n| n.running = true).ok().expect("comes up");
    let b = buf(&mut alloc, 512);
    let (st, _) = run(&mut bus, &mut d, Kind::Write, 0, b);
    assert_eq!(st, 0);
    device::clean();
}

#[test]
fn an_admin_command_the_controller_takes_its_time_over_is_waited_for() {
    for slow in [1u32, 2, 100, 5000] {
        let (mut bus, mut d, mut alloc) = up_with(256, |n| n.slow_admin = slow).ok().expect("comes up");
        let b = buf(&mut alloc, 512);
        let (st, _) = run(&mut bus, &mut d, Kind::Write, 0, b);
        assert_eq!(st, 0, "slow {slow}");
        device::clean();
    }
}

#[test]
fn an_admin_command_the_controller_fails_is_an_error() {
    // Identify, Create I/O Completion Queue, Create I/O Submission Queue.
    for op in [0x06u8, 0x05, 0x01] {
        for status in [0x0002u16, 0x0101, 0x7ff] {
            match up_with(256, |n| n.admin_fail = Some((op, status))) {
                Ok(_) => panic!("opcode {op:#x} failed with {status:#x} and the controller came up"),
                Err(e) => assert!(matches!(e, InitErr::AdminFailed), "opcode {op:#x}: the wrong error"),
            }
            device::clean();
        }
    }
}

#[test]
fn a_controller_that_takes_its_time_to_get_ready_or_to_stop_is_waited_for() {
    for slow in [1u32, 2, 1000] {
        for running in [false, true] {
            let (mut bus, mut d, mut alloc) = up_with(256, |n| {
                n.slow_ready = slow;
                n.running = running;
            })
            .ok()
            .expect("comes up");
            let b = buf(&mut alloc, 512);
            let (st, _) = run(&mut bus, &mut d, Kind::Write, 0, b);
            assert_eq!(st, 0, "slow {slow}, running {running}");
            device::clean();
        }
    }
}

#[test]
fn a_controller_without_the_nvm_command_set_or_4_kib_pages_is_not_driven() {
    for (what, bits) in [("no NVM command set", 1u64 << 37), ("pages of 8 KiB at least", 1 << 48), ("pages of 128 MiB at least", 0xf << 48)] {
        device::fresh();
        let mut n = device::nvme(256);
        n.cap_xor = bits;
        device::plug_nvme(SLOT, n);
        let mut bus = Bus::model();
        assert!(NvmeRegs::find(&mut bus).is_none(), "{what}: found");
        device::clean();
    }
}

#[test]
fn the_largest_request_is_the_controllers_mdts_or_the_drivers_own() {
    for (mdts, want) in [(0u8, MAX_IO), (1, 8192), (2, 16384), (3, 32768), (4, 65536), (5, MAX_IO), (7, MAX_IO), (255, MAX_IO)] {
        let (mut bus, mut d, mut alloc) = up_with(1024, |n| n.mdts = mdts).ok().unwrap();
        assert_eq!(d.max_io(), want, "MDTS {mdts}");
        let l = Some(buf(&mut alloc, 4096));
        let ((st, _), l) = run_list(&mut bus, &mut d, Kind::Write, 0, buf(&mut alloc, want), l);
        assert_eq!(st, 0, "MDTS {mdts}: {want} bytes");
        if want < MAX_IO {
            assert!(d.submit(&mut bus, Kind::Write, 0, buf(&mut alloc, want + 4096), l).is_err(), "MDTS {mdts}: over it was sent");
        }
        device::clean();
    }
}
