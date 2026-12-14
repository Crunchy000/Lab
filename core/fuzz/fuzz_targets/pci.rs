//! `hw.rs`, virtio-pci and the PCI code under it (finding a function on bus
//! 0, sizing and placing its BARs, walking its capabilities, MSI-X through
//! a GICv2m frame or an ITS, INTx), on the model machine's PCI bus
//! (`unit/src/device.rs`): up to four virtio devices (entropy, disk,
//! network) and an NVMe controller at any device numbers, each with or
//! without MSI-X, transitional or modern, refusing vectors, slow to reset,
//! or lying in one of the model's ways; a machine with a GICv2m frame or an
//! ITS, described by a device tree or by ACPI tables; and virtio-mmio
//! devices after the bus.
//!
//! Without a lie in configuration space, the device found is the nth of its
//! type by device number, then by virtio-mmio slot, and none once past the
//! last; a PCI device whose structures lie is not used but still counts.
//! It uses MSI-X exactly when it has a capability whose table is inside its
//! BAR and the frame has numbers left for it (an ITS always has); brought
//! up by hand through the transport, every queue's interrupt is the one the
//! device raises, its configuration reads as the device's, a queue past
//! the transport's room has no size, and the device sees nothing the
//! virtio or PCI specifications forbid.
//!
//! With any bytes of a device's configuration space lying as well (its
//! capability list, BAR types, header, pin, ids), and a reset that may
//! never finish: no panic, no endless wait, and the driver touches nothing
//! but bus 0's configuration space, the part of the memory window that
//! device's BARs may be in, the GICv2m frame and the DMA window.
#![no_main]

use core_fuzz::device::{self, Access, PciLie, DMA, ECAM, V2M};
use core_fuzz::hw::*;
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Rng,
    Blk,
    Net,
}

impl Kind {
    fn id(self) -> u32 {
        match self {
            Kind::Rng => RNG_DEVICE,
            Kind::Blk => BLK_DEVICE,
            Kind::Net => NET_DEVICE,
        }
    }
    fn queues(self) -> u16 {
        if self == Kind::Net { 2 } else { 1 }
    }
}

struct Pdev {
    slot: u8,
    kind: Kind,
    msix: bool,
    vectors: u16,
    refuse: bool,
    lie: PciLie,
}

const MAC: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
const CAPACITY: u64 = 77;

fn addr(a: &Access) -> Option<u64> {
    match *a {
        Access::Read { addr, .. } | Access::Write { addr, .. } => Some(addr),
        _ => None,
    }
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let its = i.bool();
    let acpi = i.bool();
    let lying = i.u8() % 4 == 0;
    device::fresh();
    if its {
        device::gicv3();
    }
    if acpi {
        device::acpi();
    }
    let mut pci: Vec<Pdev> = Vec::new();
    let mut nvme_at = None;
    for _ in 0..i.below(5) {
        let slot = i.below(32) as u8;
        if pci.iter().any(|p| p.slot == slot) || nvme_at == Some(slot) {
            continue;
        }
        let k = i.u8() % 8;
        if k == 7 {
            if nvme_at.is_none() {
                device::plug_nvme(slot as usize, device::nvme(8));
                nvme_at = Some(slot);
            }
            continue;
        }
        let kind = [Kind::Rng, Kind::Blk, Kind::Net][k as usize % 3];
        let mut d = match kind {
            Kind::Rng => device::rng(),
            Kind::Blk => device::blk(CAPACITY),
            Kind::Net => device::net(MAC),
        };
        let knobs = i.u8();
        if knobs & 1 != 0 {
            d.reset_takes = 1 + i.below(4) as u32;
        }
        device::plug(slot as usize, d);
        let msix = knobs & 2 == 0;
        let vectors = [4u16, 1, 2, 32, 40, 64][i.below(6)];
        let refuse = knobs & 4 != 0 && i.u8() % 4 == 0;
        let lie = if knobs & 8 != 0 {
            [PciLie::CommonOutside, PciLie::CapLoop, PciLie::NotifyOffOutside, PciLie::TableOutside][i.below(4)]
        } else {
            PciLie::None
        };
        let transitional = knobs & 16 != 0;
        let mut cfg_lie = Vec::new();
        if lying && knobs & 32 != 0 {
            for _ in 0..1 + i.below(8) {
                let at = match i.u8() % 4 {
                    // The capability pointer, the status word, a capability
                    // (MSI-X at 0x40, virtio at 0x50 to 0x90), or anywhere.
                    0 => [0x34u8, 0x06, 0x0e, 0x3d, 0x00, 0x02, 0x2e][i.below(7)],
                    1 => 0x40 + i.below(0x60) as u8,
                    2 => 0x10 + i.below(24) as u8,
                    _ => i.u8(),
                };
                cfg_lie.push((at, i.u8()));
            }
        }
        device::with_pci(slot as usize, |f| {
            f.msix = msix;
            f.vectors = vectors;
            f.refuse_vectors = refuse;
            f.lie = lie;
            f.transitional = transitional;
            f.cfg_lie = cfg_lie;
        });
        if lying && knobs & 64 != 0 && i.u16() == 0x7273 {
            // A reset that never finishes: RESET_POLLS reads of Status, so
            // rarely.
            device::with(slot as usize, |d| d.reset_takes = u32::MAX);
        }
        pci.push(Pdev { slot, kind, msix, vectors, refuse, lie });
    }
    // Devices in virtio-mmio slots, found after the bus.
    let mut mmio: Vec<(u8, Kind)> = Vec::new();
    for _ in 0..i.below(3) {
        let slot = i.below(32) as u8;
        if mmio.iter().any(|m| m.0 == slot) {
            continue;
        }
        let kind = [Kind::Rng, Kind::Blk, Kind::Net][i.below(3)];
        device::plug_mmio(
            slot as usize,
            match kind {
                Kind::Rng => device::rng(),
                Kind::Blk => device::blk(CAPACITY),
                Kind::Net => device::net(MAC),
            },
        );
        mmio.push((slot, kind));
    }
    pci.sort_by_key(|p| p.slot);
    mmio.sort_by_key(|m| m.0);
    let any_pci = !pci.is_empty() || nvme_at.is_some();
    let host = pci_host();
    assert_eq!(host.is_some(), any_pci, "a PCI host exactly when the machine has one");
    let strict = !lying;
    let mut bus = Bus::model();
    let mut alloc = DmaAlloc::guest_ram();

    for _ in 0..6 {
        if i.done() {
            break;
        }
        let kind = [Kind::Rng, Kind::Blk, Kind::Net][i.below(3)];
        let nth = i.below(4);
        let how = i.u8() % 4;
        device::watch();
        let t = match how {
            0 if nth == 0 => match kind {
                Kind::Rng => Transport::find_rng(&mut bus),
                Kind::Blk => Transport::find_blk(&mut bus),
                Kind::Net => Transport::find_net(&mut bus),
            },
            1 if nth == 0 => match &host {
                Some(h) => Transport::find_pci(&mut bus, h, kind.id()),
                None => Transport::find_mmio(&mut bus, kind.id(), 0),
            },
            _ => Transport::find_nth(&mut bus, kind.id(), nth),
        };
        let on_pci: Vec<&Pdev> = pci.iter().filter(|p| p.kind == kind).collect();
        let on_mmio: Vec<u8> = mmio.iter().filter(|m| m.1 == kind).map(|m| m.0).collect();
        // The expected device: Ok(PCI device) or Err(mmio slot), or None.
        let pci_only = how == 1 && nth == 0 && host.is_some();
        let want: Option<Result<&Pdev, u8>> = match on_pci.get(nth) {
            Some(p) => Some(Ok(*p)),
            None if pci_only => None,
            None => on_mmio.get(nth - on_pci.len()).map(|&s| Err(s)),
        };
        let Some(mut t) = t else {
            if strict {
                match want {
                    None => {}
                    Some(Ok(p)) => assert!(matches!(p.lie, PciLie::CommonOutside | PciLie::CapLoop), "device {} not found", p.slot),
                    Some(Err(s)) => panic!("virtio-mmio slot {s} not found"),
                }
            }
            check_touched(&host, &allowed(&pci, strict, want));
            continue;
        };
        assert_eq!(t.get_device_id(), kind.id());
        if strict {
            match want {
                Some(Ok(p)) => {
                    assert!(!matches!(p.lie, PciLie::CommonOutside | PciLie::CapLoop), "a device whose structures lie was used");
                    assert_eq!(t.pci_slot(), Some(p.slot));
                    assert_eq!(t.mmio_slot(), None);
                    // GICv2m numbers: 64 from 80, handed out by device number,
                    // each device with an MSI-X capability counted for its
                    // table, up to `PCI_VECTORS`.
                    let before: u32 = pci.iter().filter(|q| q.slot < p.slot && q.msix).map(|q| q.vectors.min(PCI_VECTORS) as u32).sum();
                    let fits = its || before + p.vectors.min(PCI_VECTORS) as u32 <= 64;
                    let msi = p.msix && p.lie != PciLie::TableOutside && fits;
                    assert_eq!(t.describe(), if msi { "virtio-pci (MSI-X)" } else { "virtio-pci (INTx)" }, "device {}", p.slot);
                    assert!(device::pci_bars(p.slot as usize).2, "the device found decodes memory");
                }
                Some(Err(s)) => {
                    assert_eq!((t.mmio_slot(), t.pci_slot(), t.describe()), (Some(s), None, "virtio-mmio v2"));
                }
                None => panic!("found a {} device past the last", kind.id()),
            }
        }
        let slot = t.pci_slot();
        let mut may = allowed(&pci, strict, want);
        may.extend(slot);
        // Bring it up by hand, as a driver does (§3.1.1).
        t.reset(&mut bus);
        t.add_status(&mut bus, ACKNOWLEDGE);
        t.add_status(&mut bus, DRIVER);
        let offered = t.device_features(&mut bus);
        if offered & F_VERSION_1 == 0 {
            assert!(!strict, "a well-behaved device offers VERSION_1");
            t.add_status(&mut bus, FAILED);
            check_touched(&host, &may);
            continue;
        }
        t.set_features(&mut bus, F_VERSION_1);
        t.add_status(&mut bus, FEATURES_OK);
        if !t.confirm_features(&mut bus) {
            assert!(!strict, "a well-behaved device keeps FEATURES_OK");
            t.add_status(&mut bus, FAILED);
            check_touched(&host, &may);
            continue;
        }
        let past = PCI_QUEUES as u16 + i.below(4) as u16;
        let n = t.read_queue_max(&mut bus, past);
        if slot.is_some() {
            assert_eq!(n, 0, "queue {past}: past the transport's room");
        }
        let mut up = 0;
        for q in 0..kind.queues() {
            let max = t.read_queue_max(&mut bus, q);
            if max == 0 {
                assert!(!strict, "queue {q} has no size");
                continue;
            }
            let size = 1u16 << (15 - (max.min(8) as u16).leading_zeros());
            let Some(mem) = VqMem::new(&mut bus, &mut alloc, size) else { return };
            t.setup_queue(&mut bus, q, &mem);
            up += 1;
        }
        t.add_status(&mut bus, DRIVER_OK);
        for q in 0..kind.queues() {
            t.notify(&mut bus, q);
        }
        t.ack_interrupts(&mut bus);
        // Each device's own configuration; with lies, either.
        let mac = if kind == Kind::Net || !strict { t.net_mac(&mut bus) } else { MAC };
        let cap = if kind == Kind::Blk || !strict { t.blk_capacity(&mut bus) } else { CAPACITY };
        if strict {
            assert_eq!(up, kind.queues());
            match kind {
                Kind::Net => assert_eq!(mac, MAC),
                Kind::Blk => assert_eq!(cap, CAPACITY),
                Kind::Rng => {}
            }
            if let (Some(s), Some(Ok(p))) = (slot, want) {
                for q in 0..kind.queues() {
                    let got = t.queue_interrupt(q);
                    let raised = device::pci_interrupt(s as usize, q as usize);
                    assert_eq!(Some(got).filter(|&g| g != (0, true)), raised, "device {s} queue {q}: the interrupt reported is the one raised");
                    if p.refuse && p.msix && t.describe() == "virtio-pci (MSI-X)" {
                        assert_eq!(got, (0, true), "a vector refused, no interrupt");
                    }
                }
                assert_eq!(t.interrupt_id(), t.queue_interrupt(0).0);
            }
            device::clean();
        }
        check_touched(&host, &may);
    }
    if !strict {
        let _ = device::faults();
    }
    device::clean();
});

/// The devices whose part of the window a search may touch: the one it
/// should find (switched on even if its structures then lie); with lies in
/// configuration space, which device is of which type is anyone's guess.
fn allowed(pci: &[Pdev], strict: bool, want: Option<Result<&Pdev, u8>>) -> Vec<u8> {
    if !strict {
        return pci.iter().map(|p| p.slot).collect();
    }
    match want {
        Some(Ok(p)) => vec![p.slot],
        _ => Vec::new(),
    }
}

/// Everything the driver touched since `watch`: bus 0's configuration
/// space, the configuration space of the one function the core looks at
/// behind a bus-0 device that reads as a root port (device 0, function 0
/// of the bus `bridge_bus` gives it, inside ECAM), the part of the window
/// one of `slots`' BARs may be in, the GICv2m frame, the DMA window, or a
/// virtio-mmio slot.
fn check_touched(host: &Option<PciHost>, slots: &[u8]) {
    for a in device::log().iter().filter_map(addr) {
        let behind = host.as_ref().is_some_and(|h| {
            (0..32u8).filter_map(|s| h.bridge_bus(s)).any(|b| {
                let cfg = h.ecam + ((b as u64) << 20);
                (cfg..cfg + 0x1000).contains(&a)
            })
        });
        let in_window = host.as_ref().is_some_and(|h| {
            slots.iter().any(|&s| {
                let (lo, hi) = h.slot_window(s);
                (lo..hi).contains(&a)
            })
        });
        let ok = (ECAM..ECAM + 0x10_0000).contains(&a)
            || behind
            || in_window
            || (V2M..V2M + 0x1000).contains(&a)
            || DMA.contains(&a)
            || (0x0a00_0000..0x0a00_0000 + 32 * 0x200).contains(&a);
        assert!(ok, "touched {a:#x}");
    }
}
