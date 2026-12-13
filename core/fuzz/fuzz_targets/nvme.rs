//! `nvme.rs` and `hw.rs`'s NVMe registers and queue memory, against the
//! unit tests' NVMe controller (`unit/src/device/nvme.rs`, written from the
//! NVMe base and NVM command set specifications), which checks every
//! register access, queue entry, doorbell and transfer. The controller has
//! any namespace (size, block size, metadata), queue size and timing, may
//! have been left running by firmware, fail an admin command, lack the NVM
//! command set or 4 KiB pages, report a fatal status, or leave too little
//! DMA memory: initialisation ends in the first error the driver's order
//! meets, or comes up with the namespace's capacity in sectors and its
//! block size. Then any mix of reads and writes, held or done at once, in
//! any order: a request outside the rules (not page-aligned, not whole
//! blocks, empty, over two pages, past the end, a sector not on a block) or
//! one a full queue has no room for is refused with its buffer and nothing
//! sent; every other one comes back once, from its own slot, with its kind,
//! sector and buffer and the status the controller posted; a read gives
//! what the writes before it put there; and a completion naming a command
//! not in flight is a device bug after which the queue stops.
#![no_main]

use core_fuzz::device::{self, NvmeLie};
use core_fuzz::hw::*;
use core_fuzz::nvme::{Completion, InitErr, Kind, NvmeDev, MAX_IO};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;

const SLOT: usize = 3;

fn err_name(e: &InitErr) -> &'static str {
    match e {
        InitErr::NotReady => "NotReady",
        InitErr::AdminFailed => "AdminFailed",
        InitErr::BadNamespace => "BadNamespace",
        InitErr::OutOfDmaMemory => "OutOfDmaMemory",
    }
}

/// In flight, by slot: write?, sector, sectors, buffer address, the bytes
/// a write sends.
type Out = BTreeMap<u16, (bool, u64, u64, u64, Vec<u8>)>;

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let nsze = match i.u8() % 4 {
        0 => [0, 1, 7, 8, 1 << 32, u64::MAX >> 3][i.below(6)],
        _ => 16 + i.below(4096) as u64,
    };
    let lbads = match i.u8() % 8 {
        0 => [8, 13][i.below(2)],
        1..=3 => 10 + i.below(3) as u8,
        _ => 9,
    };
    let ms = if i.u8() % 16 == 0 { 8 } else { 0 };
    let mqes = [1u16, 2, 3, 7, 15, 63, 2047][i.below(7)];
    let knobs = i.u8();
    let fatal = knobs & 1 != 0 && i.u8() % 4 == 0;
    let running = knobs & 2 != 0;
    let slow_admin = if knobs & 4 != 0 { 1 + i.below(8) as u32 } else { 0 };
    let slow_ready = if knobs & 8 != 0 { 1 + i.below(8) as u32 } else { 0 };
    let admin_fail = if knobs & 16 != 0 && i.u8() % 2 == 0 { Some(([0x06u8, 0x05, 0x01][i.below(3)], 1 + i.below(0x7ff) as u16)) } else { None };
    let cap_xor = if knobs & 32 != 0 && i.u8() % 4 == 0 { [1u64 << 37, 1 << 48, 0xf << 48, 0xff << 24][i.below(4)] } else { 0 };
    let backwards = i.bool();
    let mdts = [7u8, 0, 1, 2, 3, 4, 5, 255][i.below(8)];
    let init_lie = match i.u8() % 8 {
        0 => NvmeLie::Cid(i.below(9) as u16),
        1 => NvmeLie::Twice,
        _ => NvmeLie::None,
    };

    device::fresh();
    let mut n = device::nvme(nsze);
    n.lbads = lbads;
    n.ms = ms;
    n.mqes = mqes;
    n.fatal = fatal;
    n.running = running;
    n.slow_admin = slow_admin;
    n.slow_ready = slow_ready;
    n.admin_fail = admin_fail;
    n.cap_xor = cap_xor;
    n.backwards = backwards;
    n.mdts = mdts;
    n.lie = init_lie;
    device::plug_nvme(SLOT, n);
    let mut bus = Bus::model();
    let mut alloc = DmaAlloc::guest_ram();
    // Pages of DMA memory left: the admin queue takes two, Identify one,
    // the I/O queue two.
    let pages = if i.u8() % 4 == 0 { Some(i.below(7) as u32) } else { None };
    if let Some(p) = pages {
        let window = (device::DMA.end - device::DMA.start) as u32;
        let _ = alloc.alloc(window - p * 4096, 1);
    }
    let Some(regs) = NvmeRegs::find(&mut bus) else {
        assert!(cap_xor & (1 << 37 | 0xf << 48) != 0, "the controller is on the bus");
        device::clean();
        return;
    };
    assert_eq!(cap_xor & (1 << 37 | 0xf << 48), 0, "a controller without the NVM command set or 4 KiB pages is not driven");
    assert_eq!(regs.describe(), "NVMe over PCI (polled)");
    assert_ne!(regs.base(), 0);
    let r = NvmeDev::init(&mut bus, regs, &mut alloc);
    let fails = |op: u8| admin_fail.is_some_and(|(o, _)| o == op);
    let room = |k: u32| pages.is_none_or(|p| p >= k);
    let want = if fatal && running {
        "NotReady"
    } else if !room(2) {
        "OutOfDmaMemory"
    } else if fatal {
        "NotReady"
    } else if !room(3) {
        "OutOfDmaMemory"
    } else if matches!(init_lie, NvmeLie::Cid(c) if c != 0) || fails(0x06) {
        "AdminFailed"
    } else if nsze == 0 || ms != 0 || !(9..=12).contains(&lbads) {
        "BadNamespace"
    } else if init_lie == NvmeLie::Twice {
        // Identify Controller, next, sees the first Identify's duplicate.
        "AdminFailed"
    } else if !room(5) {
        "OutOfDmaMemory"
    } else if fails(0x05) || fails(0x01) {
        "AdminFailed"
    } else {
        "comes up"
    };
    assert_eq!(r.as_ref().err().map(err_name).unwrap_or("comes up"), want);
    let Ok(mut d) = r else {
        device::clean();
        return;
    };
    let per = 1u64 << (lbads - 9);
    assert_eq!((d.capacity(), d.block_size(), d.pci_slot()), (nsze.saturating_mul(per), per * 512, SLOT as u8));
    device::clean();
    if pages.is_some() {
        // No DMA memory left for buffers.
        return;
    }
    let entries = (mqes as usize + 1).clamp(2, NVME_QMAX as usize);
    let sectors = nsze.saturating_mul(per);
    let hold = i.bool();
    device::with_nvme(|n| n.hold = hold);

    let mut disk: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut out: Out = BTreeMap::new();
    let mut status_lie: Option<u16> = None;
    let mut tail: u16 = 0;
    let back = |c: Completion, bus: &mut Bus, out: &mut Out, disk: &mut BTreeMap<u64, Vec<u8>>, status_lie: &mut Option<u16>| -> bool {
        match c {
            Completion::Empty => false,
            Completion::Done { cid, mut ticket, status } => {
                let (write, sector, n, at, bytes) = out.remove(&cid).expect("a command in flight, back once");
                assert_eq!((matches!(ticket.kind, Kind::Write), ticket.sector, ticket.data.get_addr()), (write, sector, at), "slot {cid} came back with another command");
                if status != 0 {
                    assert_eq!(Some(status), *status_lie, "the status the controller posted");
                    *status_lie = None;
                    return true;
                }
                if write {
                    for k in 0..n {
                        disk.insert(sector + k, bytes[k as usize * 512..(k as usize + 1) * 512].to_vec());
                    }
                } else {
                    let got = ticket.data.read_all(bus);
                    for k in 0..n {
                        let want = disk.get(&(sector + k)).cloned().unwrap_or(vec![0; 512]);
                        assert!(got[k as usize * 512..(k as usize + 1) * 512] == want[..], "sector {} read back wrong", sector + k);
                    }
                }
                true
            }
            Completion::DeviceBug(_) => panic!("a well-behaved controller was called buggy"),
            Completion::Broken => panic!("a well-behaved controller was called broken"),
        }
    };
    let mut steps = 0;
    while !i.done() && steps < 200 {
        steps += 1;
        match i.u8() % 8 {
            0..=2 => {
                let write = i.bool();
                let kind = if write { Kind::Write } else { Kind::Read };
                let len: u32 = match i.u8() % 4 {
                    0 => [0, 512, 700, 2048, MAX_IO + 512][i.below(5)],
                    1 => [12288u32, 65536, MAX_IO, 12288 + 512][i.below(4)],
                    _ => [512u32, 1024, 4096, 8192][i.below(4)],
                };
                let align = if i.u8() % 8 == 0 { 512 } else { 4096 };
                if align == 512 {
                    let _ = alloc.alloc(512, 4096);
                }
                let mut b = alloc.alloc(len, align).unwrap();
                let n = len as u64 / 512;
                let sector = match i.u8() % 4 {
                    0 => [sectors, sectors.saturating_add(1), u64::MAX, sectors.saturating_sub(n), 3][i.below(5)],
                    _ if sectors > n => (sectors - n) - i.u64() % (sectors - n).saturating_add(1),
                    _ => 0,
                };
                let sector = if i.u8() % 4 == 0 { sector } else { sector / per * per };
                // A PRP list page, most of the time (needed past two pages).
                let list = if i.u8() % 8 == 0 { None } else { alloc.alloc(4096, 4096) };
                let listed = list.is_some();
                let fits = b.get_addr() % 4096 == 0
                    && (len <= 8192 || (len % 4096 == 0 && listed))
                    && len > 0
                    && len <= d.max_io()
                    && len % 512 == 0
                    && n % per == 0
                    && sector % per == 0
                    && sector / per <= nsze
                    && n / per <= nsze - sector / per;
                let clash = out.values().any(|&(w, s, k, ..)| (w || write) && s < sector.saturating_add(n) && sector < s.saturating_add(k));
                if fits && clash {
                    continue;
                }
                let mut bytes = i.bytes(len as usize).to_vec();
                bytes.resize(len as usize, 0x3c);
                if write {
                    b.fill(&mut bus, &bytes);
                }
                let at = b.get_addr();
                // A command takes the slot at the submission queue's tail:
                // refused while that slot's command is still out, even
                // with others back (completions in another order).
                let free = out.len() < entries - 1 && !out.contains_key(&(tail % entries as u16));
                device::watch();
                match d.submit(&mut bus, kind, sector, b, list) {
                    Ok(c) => {
                        assert!(fits && free, "taken: {len} at {sector} ({at:#x}), {} in flight", out.len());
                        assert_eq!(c, tail % entries as u16, "the slot at the tail");
                        tail = tail.wrapping_add(1);
                        assert!(out.insert(c, (write, sector, n, at, bytes)).is_none(), "slot {c} given to a second command");
                    }
                    Err((back, l)) => {
                        assert!(!(fits && free), "refused: {len} at {sector}");
                        assert_eq!(back.get_addr(), at);
                        assert_eq!(l.is_some(), listed, "the list came back");
                        if !fits {
                            assert!(device::log().is_empty(), "a refused request touches nothing");
                        }
                    }
                }
            }
            3 => device::serve_nvme(),
            4 => bus.step(),
            5 if status_lie.is_none() && i.bool() => {
                let st = 1 + i.below(0x7ff) as u16;
                device::with_nvme(|n| n.lie = NvmeLie::Status(st));
                status_lie = Some(st);
            }
            6 if i.u8() % 4 == 0 => {
                // A completion naming a command not in flight, or one posted
                // twice: a device bug, and the queue stops.
                let lie = match i.u8() % 3 {
                    0 => NvmeLie::Cid(entries as u16 + i.below(4) as u16),
                    1 => NvmeLie::Cid(0xffff),
                    _ => NvmeLie::Twice,
                };
                // Everything in flight comes back first, so that the lie is
                // on the completion of the command sent next.
                device::with_nvme(|n| n.hold = false);
                device::serve_nvme();
                loop {
                    let c = d.poll(&mut bus);
                    if !back(c, &mut bus, &mut out, &mut disk, &mut status_lie) {
                        break;
                    }
                }
                assert!(out.is_empty());
                device::with_nvme(|n| n.lie = lie);
                let b = alloc.alloc(512 * per as u32, 4096).unwrap();
                let at = b.get_addr();
                let c = d.submit(&mut bus, Kind::Read, 0, b, None).ok().expect("an empty queue takes a command");
                out.insert(c, (false, 0, per, at, Vec::new()));
                let mut bug = false;
                for _ in 0..2 * entries + 4 {
                    match d.poll(&mut bus) {
                        Completion::DeviceBug(_) => {
                            bug = true;
                            break;
                        }
                        Completion::Done { cid, .. } => assert!(out.remove(&cid).is_some()),
                        Completion::Empty => break,
                        Completion::Broken => panic!("broken before a bug"),
                    }
                }
                if matches!(lie, NvmeLie::Cid(_)) || bug {
                    assert!(bug, "{lie:?}: a device bug");
                    assert!(matches!(d.poll(&mut bus), Completion::Broken));
                    let b = alloc.alloc(512 * per as u32, 4096).unwrap();
                    assert!(d.submit(&mut bus, Kind::Read, 0, b, None).is_err(), "a broken queue took a command");
                }
                return;
            }
            _ => {
                let c = d.poll(&mut bus);
                back(c, &mut bus, &mut out, &mut disk, &mut status_lie);
            }
        }
    }
    device::with_nvme(|n| n.hold = false);
    device::serve_nvme();
    loop {
        let c = d.poll(&mut bus);
        if !back(c, &mut bus, &mut out, &mut disk, &mut status_lie) {
            break;
        }
    }
    assert!(out.is_empty(), "every command came back");
    for (s, b) in &disk {
        let lba = s / per;
        let off = (s % per) as usize * 512;
        assert!(device::with_nvme(|n| n.block_bytes(lba))[off..off + 512] == b[..], "the disk holds what was written at sector {s}");
    }
    device::clean();
});
