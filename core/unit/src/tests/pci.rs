//! `hw.rs`, virtio-pci: the trusted PCI transport under the verified
//! drivers, run against `device.rs`'s PCI bus (QEMU's `-M virt` host, its
//! GICv2m frame and QEMU's virtio-pci layout around the model devices).
//!
//! Proven: nothing; it is trusted, like the rest of `hw.rs`. The
//! drivers' proofs do not depend on the transport.
//!
//! Tested here: the host is found from QEMU's own device tree, and only
//! when everything it needs is below 1 GiB; no device tree makes the
//! parser read outside it or panic. A device on the bus is found by its
//! virtio device id (modern or transitional), its BARs are put in its own
//! part of the memory window, and the network, block and entropy drivers
//! work over it, with every rule of the virtio and PCI
//! specifications that `device.rs` checks. Each queue gets its own MSI-X
//! vector, edge-triggered, and the interrupt the transport reports for a
//! queue is the one the device raises; without MSI-X it is the INTx line,
//! level. A device that lies (a structure outside its BARs, a capability
//! list that loops, a notification address outside its structure, an MSI-X
//! table outside its BAR) cannot make the driver touch anything outside the
//! configuration space, its own part of the window or the GICv2m frame.
//! The bus is looked at before the virtio-mmio slots (`mmio.rs`).
//!
//! Tested in QEMU: every guest test (virtio-net-pci, virtio-rng-pci and
//! virtio-blk-pci; MSI-X waking idle cores in `guest/web.sh`).
//!
//! Not pinned down: where in its part of the window a BAR goes; the order
//! of the configuration writes; which vector a queue gets beyond "its own,
//! while there are enough".

use crate::blk::{BlkDev, Completion, Kind, Req, Status};
use crate::device::{self, PciLie, ECAM, PCI_MEM, V2M, V2M_BASE};
use crate::hw::*;
use crate::net::{RXQ, TXQ};
use crate::phy::{self, VirtioNet};
use crate::rng::{Entropy, RngDev};
use crate::support::{cases, Rng};

const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

fn host() -> PciHost {
    PciHost::from_fdt(device::VIRT_DTB).expect("QEMU's device tree has a PCI host")
}

/// A machine with a network card on the PCI bus as device `d` (changed by
/// `change` first), and the frame interface brought up on it.
fn nic_at(d: usize, change: impl FnOnce(&mut device::PciFn)) -> (VirtioNet, &'static str) {
    device::fresh();
    device::plug(d, device::net(MAC));
    device::with_pci(d, change);
    match VirtioNet::new(Bus::model(), &mut DmaAlloc::guest_ram()) {
        Ok(n) => n,
        Err(_) => panic!("the card does not come up"),
    }
}

/// Is `a` in the places a driver may touch: bus 0's configuration space,
/// device `d`'s part of the window, the GICv2m frame, or the DMA window?
fn allowed(a: u64, d: u8) -> bool {
    let (s, e) = host().slot_window(d);
    (ECAM..ECAM + 0x10_0000).contains(&a) || (s..e).contains(&a) || (V2M..V2M + 0x1000).contains(&a) || device::DMA.contains(&a)
}

fn addr(a: &device::Access) -> Option<u64> {
    match *a {
        device::Access::Read { addr, .. } | device::Access::Write { addr, .. } => Some(addr),
        _ => None,
    }
}

// ------------------------------------------------------------ the host --

/// QEMU's device tree for `-M virt,highmem-ecam=off` gives bus 0 at
/// 0x3f00_0000, the 32-bit window 0x1000_0000..0x3eff_0000 and the GICv2m
/// frame at 0x0802_0000; the default machine's ECAM is above 256 GiB, so
/// there is no host the core could reach. Each device number's part of the
/// window is 16 MiB, aligned, inside it, and no two overlap.
#[test]
fn the_host_comes_from_qemus_device_tree() {
    assert_eq!(host(), PciHost { ecam: ECAM, mem: PCI_MEM.start, mem_end: PCI_MEM.end, msi: Some(V2M), its: None, its_ids: 0, buses: 16 });
    assert_eq!(PciHost::from_fdt(device::VIRT_HIGHMEM_DTB), None, "ECAM above 1 GiB");
    let h = host();
    let mut last = 0;
    for d in 0..32 {
        let (s, e) = h.slot_window(d);
        assert_eq!(e - s, PCI_SLOT_WINDOW, "device {d}");
        assert!(s >= PCI_MEM.start && e <= PCI_MEM.end && s >= last && s % PCI_SLOT_WINDOW == 0, "device {d}: {s:#x}..{e:#x}");
        last = e;
    }
}

/// For any bytes (QEMU's tree with bits flipped, cut short anywhere, or
/// noise), the parser returns without a panic, and a host it gives has
/// everything below 1 GiB.
#[test]
fn no_device_tree_makes_the_parser_panic_or_reach_past_1_gib() {
    let tree = device::VIRT_DTB;
    for n in (0..tree.len()).step_by(7) {
        assert_eq!(PciHost::from_fdt(&tree[..n]), None, "cut at {n}");
    }
    cases(3000, |r: &mut Rng| {
        let mut t = tree.to_vec();
        for _ in 0..1 + r.below(8) {
            let i = r.below(t.len() as u64) as usize;
            t[i] ^= 1 << r.below(8);
        }
        if r.chance(1, 4) {
            let n = r.below(t.len() as u64 * 2) as usize;
            t = if n < t.len() { t[..n].to_vec() } else { r.bytes(n) };
        }
        if let Some(h) = PciHost::from_fdt(&t) {
            assert!(h.ecam + 0x10_0000 <= PCI_LIMIT && h.mem < h.mem_end && h.mem_end <= PCI_LIMIT, "{h:?}");
            assert!(h.msi.is_none_or(|m| m + 0x1000 <= PCI_LIMIT), "{h:?}");
        }
    });
}

// ---------------------------------------------------------- the drivers --

/// The network card comes up over virtio-pci with MSI-X, breaking no rule
/// of either specification, and frames go both ways.
#[test]
fn the_network_card_comes_up_over_pci_and_moves_frames() {
    for d in [1, 2, 7] {
        let (mut n, what) = nic_at(d, |_| {});
        assert_eq!(what, "virtio-pci (MSI-X)");
        assert_eq!(n.mac(), MAC);
        device::clean();
        let (b1, b4, on) = device::pci_bars(d);
        let (s, e) = host().slot_window(d as u8);
        assert!(on && (s..e).contains(&b1) && (s..e).contains(&b4), "device {d}: BARs at {b1:#x} and {b4:#x}");
        let mut r = Rng::new(d as u64);
        for i in 0..200 {
            let k = 14 + r.below(1500) as usize;
            let f = r.bytes(k);
            device::deliver(d, &f);
            assert_eq!(n.recv_frame().as_deref(), Some(&f[..]), "frame {i} in");
            let k = 14 + r.below(1500) as usize;
            let g = r.bytes(k);
            assert!(n.send_frame(&g));
            device::step();
            assert_eq!(device::with(d, |x| x.net().sent.last().cloned()), Some(g), "frame {i} out");
        }
        assert_eq!(n.stats.device_faults, 0);
        device::clean();
    }
}

/// The disk and the entropy device work over virtio-pci too: what is
/// written to a sector reads back, and random bytes come from the device.
#[test]
fn the_disk_and_the_entropy_device_work_over_pci() {
    device::fresh();
    device::plug(3, device::blk(64));
    device::plug(4, device::rng());
    let mut bus = Bus::model();
    let mut alloc = DmaAlloc::guest_ram();
    let t = Transport::find_blk(&mut bus).expect("the disk is on the bus");
    assert_eq!((t.describe(), t.pci_slot()), ("virtio-pci (MSI-X)", Some(3)));
    let mut disk = BlkDev::init(&mut bus, t, &mut alloc).ok().expect("the disk comes up");
    assert_eq!(disk.capacity(), 64);
    let data: Vec<u8> = (0..512u32).map(|i| (i * 7) as u8).collect();
    for kind in [Kind::Write, Kind::Read] {
        let mut req = Req { hdr: alloc.alloc(16, 16).unwrap(), data: alloc.alloc(512, 512).unwrap(), status: alloc.alloc(1, 1).unwrap() };
        if matches!(kind, Kind::Write) {
            req.data.fill(&mut bus, &data);
        }
        assert!(disk.submit(&mut bus, kind, 5, req).is_ok());
        let got = loop {
            bus.step();
            match disk.poll(&mut bus) {
                Completion::Empty => continue,
                Completion::Done { status: Status::Ok, ticket, .. } => break ticket,
                _ => panic!("the request failed"),
            }
        };
        if matches!(kind, Kind::Read) {
            let mut r = got.req;
            assert_eq!(r.data.read_all(&mut bus), data);
        }
    }
    let t = Transport::find_rng(&mut bus).expect("the entropy device is on the bus");
    assert_eq!(t.pci_slot(), Some(4));
    let mut rng = RngDev::init(&mut bus, t, &mut alloc).ok().expect("it comes up");
    assert!(rng.request(&mut bus, alloc.alloc(32, 1).unwrap()).is_ok());
    let got = loop {
        bus.step();
        match rng.poll(&mut bus) {
            Entropy::Empty => continue,
            Entropy::Bytes { len, .. } => break len,
            _ => panic!("no bytes"),
        }
    };
    assert_eq!(got, 32);
    device::clean();
}

/// A transitional device (id 0x1000 + type - 1, the type in its subsystem
/// id, a legacy I/O BAR0 left alone) is found as well as a modern one.
#[test]
fn a_transitional_device_is_found_by_its_subsystem_id() {
    let (_n, what) = nic_at(2, |f| f.transitional = true);
    assert_eq!(what, "virtio-pci (MSI-X)");
    device::clean();
}

/// Finding a device again (as `scenario.rs` does) leaves its BARs where
/// they are: they are not moved while it decodes memory.
#[test]
fn finding_a_device_again_does_not_move_its_bars() {
    device::fresh();
    device::plug(2, device::blk(8));
    let mut bus = Bus::model();
    let _a = Transport::find_blk(&mut bus).unwrap();
    let first = device::pci_bars(2);
    let _b = Transport::find_blk(&mut bus).unwrap();
    assert_eq!(device::pci_bars(2), first);
    device::clean();
}

// ---------------------------------------------------------- interrupts --

/// With `gic-version=3` QEMU's device tree names the same host, an ITS and
/// no GICv2m frame.
#[test]
fn the_gicv3_hosts_msis_go_to_its_its() {
    let h = PciHost::from_fdt(device::VIRT_GICV3_DTB).expect("a PCI host");
    assert_eq!(h, PciHost { ecam: ECAM, mem: PCI_MEM.start, mem_end: PCI_MEM.end, msi: None, its: Some(device::ITS), its_ids: 0, buses: 16 });
}

/// Through an ITS each device number has `PCI_VECTORS` LPIs of its own
/// from 8192 up, and `its_event` maps each back to the device (its
/// requester id) and the vector (the event id) it was handed out for.
#[test]
fn each_lpi_maps_back_to_its_device_and_vector() {
    let mut seen = std::collections::HashSet::new();
    for slot in 0..32u8 {
        for v in 0..PCI_VECTORS {
            let lpi = its_lpi(slot, v);
            assert!((ITS_LPI_BASE..ITS_LPI_BASE + ITS_LPIS).contains(&lpi));
            assert!(seen.insert(lpi), "LPI {lpi} handed out twice");
            assert_eq!(its_event(lpi), Some(((slot as u32) << 3, v as u32)));
        }
    }
    for lpi in [0, 32, 1019, ITS_LPI_BASE - 1, ITS_LPI_BASE + ITS_LPIS, u32::MAX] {
        assert_eq!(its_event(lpi), None, "{lpi} is not one of them");
    }
}

/// On the GICv3 machine each queue's MSI-X vector writes its event id to
/// the ITS, the LPI the transport reports is the one the device raises,
/// and the GICv2m frame (there is none) is never touched.
#[test]
fn on_a_gicv3_each_queue_has_its_own_lpi() {
    device::fresh();
    device::gicv3();
    device::plug(1, device::rng());
    device::plug(2, device::net(MAC));
    let mut alloc = DmaAlloc::guest_ram();
    let mut bus = Bus::model();
    let t = Transport::find_rng(&mut bus).unwrap();
    let r = RngDev::init(&mut bus, t, &mut alloc).ok().unwrap();
    let (n, _) = VirtioNet::new(Bus::model(), &mut alloc).ok().unwrap();
    device::clean();
    let rx = n.queue_interrupt(RXQ);
    let tx = n.queue_interrupt(TXQ);
    assert_eq!(rx, (its_lpi(2, 0), true));
    assert_eq!(tx, (its_lpi(2, 1), true));
    assert_eq!(n.interrupt_id(), rx.0);
    assert_eq!(device::pci_interrupt(2, RXQ as usize), Some(rx));
    assert_eq!(device::pci_interrupt(2, TXQ as usize), Some(tx));
    assert_eq!(device::pci_interrupt(1, 0), Some((its_lpi(1, 0), true)), "the entropy device's");
    drop(r);
}

/// Each queue has an MSI-X vector of its own, edge-triggered, and the
/// interrupt the transport reports for it is the one the device raises.
/// GICv2m's numbers are handed out by device number, each MSI-X device
/// counted for its table (up to `PCI_VECTORS`), so two devices never share
/// one, and a device's numbers are the same whichever is switched on first.
#[test]
fn each_queue_has_its_own_msix_vector_the_one_the_device_raises() {
    for rng_first in [true, false] {
        device::fresh();
        device::plug(1, device::rng());
        device::plug(2, device::net(MAC));
        let mut bus = Bus::model();
        let mut alloc = DmaAlloc::guest_ram();
        let rng = |bus: &mut Bus, alloc: &mut DmaAlloc| {
            let t = Transport::find_rng(bus).unwrap();
            RngDev::init(bus, t, alloc).ok().unwrap()
        };
        let r = if rng_first { Some(rng(&mut bus, &mut alloc)) } else { None };
        let (n, _) = VirtioNet::new(Bus::model(), &mut alloc).ok().unwrap();
        let r = r.unwrap_or_else(|| rng(&mut bus, &mut alloc));
        device::clean();
        // The entropy device's table holds 4: 80 to 83 are its, 84 on the card's.
        let rx = n.queue_interrupt(RXQ);
        let tx = n.queue_interrupt(TXQ);
        assert_eq!(rx, (V2M_BASE + 4, true));
        assert_eq!(tx, (V2M_BASE + 5, true));
        assert_eq!(n.interrupt_id(), rx.0, "the card's interrupt is its receive queue's");
        assert_eq!(device::pci_interrupt(2, RXQ as usize), Some(rx));
        assert_eq!(device::pci_interrupt(2, TXQ as usize), Some(tx));
        assert_eq!(device::pci_interrupt(1, 0), Some((V2M_BASE, true)), "the entropy device's");
        drop(r);
    }
}

/// A device whose table holds more vectors than the frame has left gets
/// none, and its queues share its INTx line; the devices before it keep
/// theirs. A table larger than `PCI_VECTORS` is counted as that many.
#[test]
fn a_device_with_no_numbers_left_uses_intx() {
    device::fresh();
    for d in [1, 2, 3] {
        device::plug(d, device::net(MAC));
        device::with_pci(d, |f| f.vectors = 40);
    }
    let mut bus = Bus::model();
    let mut got = Vec::new();
    for nth in 0..3 {
        let t = Transport::find_nth(&mut bus, NET_DEVICE, nth).unwrap();
        got.push((t.pci_slot(), t.describe()));
    }
    assert_eq!(got, vec![(Some(1), "virtio-pci (MSI-X)"), (Some(2), "virtio-pci (MSI-X)"), (Some(3), "virtio-pci (INTx)")]);
    device::clean();
}

/// Every device of one type is found, in order of device number, and only
/// the one asked for is switched on; past the last there is none.
#[test]
fn every_device_of_a_type_is_found_in_turn() {
    device::fresh();
    device::plug(2, device::net(MAC));
    device::plug(3, device::blk(4));
    device::plug(5, device::net(MAC));
    let mut bus = Bus::model();
    let t = Transport::find_nth(&mut bus, NET_DEVICE, 1).expect("the second card");
    assert_eq!(t.pci_slot(), Some(5));
    assert!(!device::pci_bars(2).2, "the first card was switched on");
    assert_eq!(Transport::find_nth(&mut bus, NET_DEVICE, 0).unwrap().pci_slot(), Some(2));
    assert!(Transport::find_nth(&mut bus, NET_DEVICE, 2).is_none());
    device::clean();
}

/// Without MSI-X (no capability, or a table outside its BAR) the queues
/// share the INTx line, level-triggered, and that is what the device
/// raises; a device that takes no vector for a queue gives it none.
#[test]
fn without_msix_the_queues_share_the_intx_line() {
    for lie in [None, Some(PciLie::TableOutside)] {
        let (n, what) = nic_at(2, |f| match lie {
            None => f.msix = false,
            Some(l) => f.lie = l,
        });
        assert_eq!(what, "virtio-pci (INTx)");
        device::clean();
        assert_eq!(n.queue_interrupt(RXQ), (35 + 2, false));
        assert_eq!(n.queue_interrupt(TXQ), (35 + 2, false));
        assert_eq!(device::pci_interrupt(2, 0), Some((37, false)));
    }
    let (n, _) = nic_at(3, |f| f.refuse_vectors = true);
    assert_eq!(n.queue_interrupt(RXQ), (0, true), "no vector, no interrupt");
    assert_eq!(device::pci_interrupt(3, 0), None);
    device::clean();
}

// ------------------------------------------------------------ lies --

/// A device whose structures lie outside its BARs, or whose capability list
/// loops, is not used; one whose notification addresses are outside its
/// structure comes up but is never notified there. In every case nothing
/// outside the configuration space, the device's part of the window, the
/// GICv2m frame and the DMA window is touched.
#[test]
fn a_lying_device_cannot_point_the_driver_elsewhere() {
    for (lie, comes_up) in [(PciLie::CommonOutside, false), (PciLie::CapLoop, false), (PciLie::NotifyOffOutside, true), (PciLie::TableOutside, true)] {
        device::fresh();
        device::plug(2, device::net(MAC));
        device::with_pci(2, |f| f.lie = lie);
        device::watch();
        match VirtioNet::new(Bus::model(), &mut DmaAlloc::guest_ram()) {
            Ok((mut n, _)) => {
                assert!(comes_up, "{lie:?}: used");
                assert!(n.send_frame(&[0x55; 60]));
            }
            Err(e) => assert!(!comes_up && matches!(e, phy::Err::NoDevice), "{lie:?}: not used"),
        }
        for a in device::log().iter().filter_map(addr) {
            assert!(allowed(a, 2), "{lie:?}: touched {a:#x}");
        }
        device::clean();
    }
}

/// A device whose configuration space says anything at all (any bytes of
/// its capability list, BAR types, header, pin or ids) makes the transport
/// touch nothing outside the configuration space, the device's part of the
/// window, the GICv2m frame and the DMA window, and the search ends.
#[test]
fn a_device_whose_configuration_space_lies_cannot_point_the_driver_elsewhere() {
    cases(300, |r: &mut Rng| {
        device::fresh();
        device::plug(2, device::net(MAC));
        let lies: Vec<(u8, u8)> = (0..1 + r.below(8)).map(|_| (0x34 + r.below(0xcc) as u8, r.below(256) as u8)).collect();
        device::with_pci(2, |f| f.cfg_lie = lies.clone());
        device::watch();
        let _ = VirtioNet::new(Bus::model(), &mut DmaAlloc::guest_ram());
        for a in device::log().iter().filter_map(addr) {
            assert!(allowed(a, 2), "{lies:x?}: touched {a:#x}");
        }
        let _ = device::faults();
    });
}

// ---------------------------------------------- Raspberry Pi 5 brcmstb --

/// A BCM2712 PCIe controller: the root port's configuration space at its
/// registers, the link status, and one function's configuration space in
/// the data window when the index names bus 1. Every access is remembered.
struct Brcm {
    base: u64,
    status: u32,
    port: std::collections::HashMap<u64, u32>,
    ep: Option<std::collections::HashMap<u64, u32>>,
    index: u32,
    log: Vec<(char, u64, u32)>,
}

impl Reg32 for Brcm {
    fn r32(&mut self, a: u64) -> u32 {
        assert_eq!(a & 3, 0, "a 32-bit read at {a:#x} is not aligned");
        let o = a - self.base;
        let v = match o {
            0x4068 => self.status,
            0x8000..=0x8fff => match (&self.ep, self.index >> 20) {
                (Some(ep), 1) => *ep.get(&(o - 0x8000)).unwrap_or(&0),
                _ => 0xffff_ffff,
            },
            0..=0xfff => *self.port.get(&o).unwrap_or(&0),
            _ => panic!("a read of {a:#x}, not a register the scan needs"),
        };
        self.log.push(('r', o, v));
        v
    }
    fn w32(&mut self, a: u64, v: u32) {
        let o = a - self.base;
        match o {
            0x9000 => self.index = v,
            0x18 => {
                self.port.insert(o, v);
            }
            _ => panic!("a write of {v:#x} to {a:#x}"),
        }
        self.log.push(('w', o, v));
    }
}

/// The Pi 5's pcie2 as the firmware leaves it with `pciex4_reset=0`: the
/// root port 14e4:2712 at Gen2 x4, RP1 (1de4:0001) behind it.
fn pcie2(status: u32, buses: u32) -> Brcm {
    let cap = |id: u32, next: u32| id | next << 8;
    let mut port = std::collections::HashMap::new();
    port.insert(0x00, 0x2712_14e4);
    port.insert(0x04, 1 << 20); // a capability list
    port.insert(0x18, buses);
    port.insert(0x34, 0x48);
    port.insert(0x48, cap(0x01, 0xac)); // power management, then PCIe
    port.insert(0xac, cap(0x10, 0));
    port.insert(0xac + 0x10, 0x0042 << 16); // link status: Gen2 x4
    let mut ep = std::collections::HashMap::new();
    ep.insert(0x00, 0x0001_1de4);
    ep.insert(0x04, 1 << 20);
    ep.insert(0x08, 0x0200_0000);
    ep.insert(0x10, 0x0000_000c);
    ep.insert(0x14, 0x0000_0000);
    ep.insert(0x34, 0x40);
    ep.insert(0x40, cap(0x10, 0));
    ep.insert(0x50, 0x0042 << 16);
    Brcm { base: 0xc012_0000, status, port, ep: Some(ep), index: 0, log: vec![] }
}

#[test]
fn behind_the_pi_5_s_pcie2_root_port_rp1_is_found_with_its_link() {
    let mut c = pcie2(0xb0, 0);
    let p = brcm_scan(&mut c, 0xc012_0000);
    assert_eq!(p.port_id, 0x2712_14e4);
    assert_eq!((p.port_link & 0xf, (p.port_link >> 4) & 0x3f), (2, 4));
    let f = p.ep.expect("RP1 answers");
    assert_eq!((f.bus, f.id, f.class), (1, 0x0001_1de4, 0x02_0000));
    assert_eq!((f.link & 0xf, (f.link >> 4) & 0x3f), (2, 4));
    assert_eq!(f.bars[0], 0xc);
    // The port was given buses 0, 1, 1 and the index names bus 1; nothing
    // else was written.
    let w: Vec<_> = c.log.iter().filter(|a| a.0 == 'w').map(|a| (a.1, a.2)).collect();
    assert_eq!(w, [(0x18, 0x0001_0100), (0x9000, 1 << 20)]);
}

#[test]
fn a_port_the_firmware_numbered_keeps_its_buses() {
    let mut c = pcie2(0x30, 0x0002_0200);
    // Its endpoint is played at bus 1 only: at bus 2 nothing answers.
    let p = brcm_scan(&mut c, 0xc012_0000);
    assert_eq!(p.ep, None);
    let w: Vec<_> = c.log.iter().filter(|a| a.0 == 'w').map(|a| (a.1, a.2)).collect();
    assert_eq!(w, [(0x9000, 2 << 20)]);
}

#[test]
fn nothing_behind_a_port_whose_link_is_down_is_touched() {
    for status in [0, 0x10, 0x20] {
        let mut c = pcie2(status, 0);
        let p = brcm_scan(&mut c, 0xc012_0000);
        assert_eq!(p.ep, None);
        assert!(c.log.iter().all(|a| a.0 == 'r' && a.1 < 0x1000 || a.1 == 0x4068), "{:x?}", c.log);
    }
    // A port that does not answer (all ones) is not looked behind either.
    let mut c = pcie2(0x30, 0);
    c.port.insert(0, 0xffff_ffff);
    c.port.insert(0x04, 0);
    assert_eq!(brcm_scan(&mut c, 0xc012_0000).ep, None);
    assert!(c.log.iter().all(|a| a.0 == 'r'));
}

#[test]
fn a_capability_list_that_loops_ends() {
    let mut c = pcie2(0x30, 0);
    c.port.insert(0xac, 0x10 << 0 | 0x48 << 8);
    c.port.insert(0x48, 0x01 | 0xac << 8);
    c.port.insert(0xac, 0x05 | 0x48 << 8);
    let p = brcm_scan(&mut c, 0xc012_0000);
    assert_eq!(p.port_link, 0);
    assert!(p.ep.is_some());
}
