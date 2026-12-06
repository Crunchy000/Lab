//! `hw.rs`, virtio-pci: the trusted PCI transport under the same verified
//! drivers, run against `device.rs`'s PCI bus (QEMU's `-M virt` host, its
//! GICv2m frame and QEMU's virtio-pci layout around the model devices).
//!
//! Proven: nothing; it is trusted, like the virtio-mmio registers. The
//! drivers' proofs do not depend on the transport: the specs of
//! `Transport` are the same for both.
//!
//! Tested here: the host is found from QEMU's own device tree, and only
//! when everything it needs is below 1 GiB; no device tree makes the
//! parser read outside it or panic. A device on the bus is found by its
//! virtio device id (modern or transitional), its BARs are put in its own
//! part of the memory window, and the network, block and entropy drivers
//! work over it as over virtio-mmio, with every rule of the virtio and PCI
//! specifications that `device.rs` checks. Each queue gets its own MSI-X
//! vector, edge-triggered, and the interrupt the transport reports for a
//! queue is the one the device raises; without MSI-X it is the INTx line,
//! level. A device that lies (a structure outside its BARs, a capability
//! list that loops, a notification address outside its structure, an MSI-X
//! table outside its BAR) cannot make the driver touch anything outside the
//! configuration space, its own part of the window or the GICv2m frame.
//! virtio-mmio is still looked at first.
//!
//! Tested in QEMU: `guest/pci.sh` (the guest tests over virtio-net-pci,
//! virtio-rng-pci and virtio-blk-pci, MSI-X waking idle cores).
//!
//! Not pinned down: where in its part of the window a BAR goes; the order
//! of the configuration writes; which vector a queue gets beyond "its own,
//! while there are enough".

use crate::blk::{BlkDev, Completion, Kind, Req, Status};
use crate::device::{self, PciLie, ECAM, PCI, PCI_MEM, V2M, V2M_BASE};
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
    device::plug_pci(d, device::net(MAC));
    device::with_pci(d, change);
    match VirtioNet::new(Bus::model(), &mut DmaAlloc::guest_ram()) {
        Ok(n) => n,
        Err(_) => panic!("the card does not come up"),
    }
}

/// Is `a` in the places a driver may touch: the virtio-mmio slots (looked
/// at first), bus 0's configuration space, device `d`'s part of the window,
/// the GICv2m frame, or the DMA window?
fn allowed(a: u64, d: u8) -> bool {
    let (s, e) = host().slot_window(d);
    let mmio = device::MMIO_BASE..device::MMIO_BASE + device::SLOTS as u64 * device::SLOT_SIZE;
    mmio.contains(&a) || (ECAM..ECAM + 0x10_0000).contains(&a) || (s..e).contains(&a) || (V2M..V2M + 0x1000).contains(&a) || device::DMA.contains(&a)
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
    assert_eq!(host(), PciHost { ecam: ECAM, mem: PCI_MEM.start, mem_end: PCI_MEM.end, msi: Some(V2M) });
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
/// of either specification, and frames go both ways as over virtio-mmio.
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
            device::deliver(PCI + d, &f);
            assert_eq!(n.recv_frame().as_deref(), Some(&f[..]), "frame {i} in");
            let k = 14 + r.below(1500) as usize;
            let g = r.bytes(k);
            assert!(n.send_frame(&g));
            device::step();
            assert_eq!(device::with(PCI + d, |x| x.net().sent.last().cloned()), Some(g), "frame {i} out");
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
    device::plug_pci(3, device::blk(64));
    device::plug_pci(4, device::rng());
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

/// virtio-mmio is looked at first: with a network card in a virtio-mmio
/// slot and one on the PCI bus, the slot's is used and the bus's is not
/// touched; with only the bus's, it is.
#[test]
fn virtio_mmio_is_looked_at_first() {
    device::fresh();
    device::plug(5, device::net(MAC));
    device::plug_pci(2, device::net(MAC));
    let mut bus = Bus::model();
    let t = Transport::find_net(&mut bus).unwrap();
    assert_eq!((t.describe(), t.pci_slot()), ("virtio-mmio v2", None));
    assert!(!device::pci_bars(2).2, "the PCI card was switched on");
    device::fresh();
    let t = Transport::find_net(&mut bus);
    assert!(t.is_none(), "no card, no PCI host");
}

/// Finding a device again (as `scenario.rs` does) leaves its BARs where
/// they are: they are not moved while it decodes memory.
#[test]
fn finding_a_device_again_does_not_move_its_bars() {
    device::fresh();
    device::plug_pci(2, device::blk(8));
    let mut bus = Bus::model();
    let _a = Transport::find_blk(&mut bus).unwrap();
    let first = device::pci_bars(2);
    let _b = Transport::find_blk(&mut bus).unwrap();
    assert_eq!(device::pci_bars(2), first);
    device::clean();
}

// ---------------------------------------------------------- interrupts --

/// Each queue has an MSI-X vector of its own, edge-triggered, and the
/// interrupt the transport reports for it is the one the device raises:
/// GICv2m numbers 8d .. 8d + 7 for device d, so two devices never share one.
#[test]
fn each_queue_has_its_own_msix_vector_the_one_the_device_raises() {
    device::fresh();
    device::plug_pci(1, device::rng());
    device::plug_pci(2, device::net(MAC));
    let mut bus = Bus::model();
    let mut alloc = DmaAlloc::guest_ram();
    let t = Transport::find_rng(&mut bus).unwrap();
    let r = RngDev::init(&mut bus, t, &mut alloc).ok().unwrap();
    let (n, _) = VirtioNet::new(Bus::model(), &mut alloc).ok().unwrap();
    device::clean();
    let rx = n.queue_interrupt(RXQ);
    let tx = n.queue_interrupt(TXQ);
    assert_eq!(rx, (V2M_BASE + 16, true));
    assert_eq!(tx, (V2M_BASE + 17, true));
    assert_eq!(n.interrupt_id(), rx.0, "the card's interrupt is its receive queue's");
    assert_eq!(device::pci_interrupt(2, RXQ as usize), Some(rx));
    assert_eq!(device::pci_interrupt(2, TXQ as usize), Some(tx));
    assert_eq!(device::pci_interrupt(1, 0), Some((V2M_BASE + 8, true)), "the entropy device's");
    drop(r);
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
        device::plug_pci(2, device::net(MAC));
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
