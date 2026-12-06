//! `hw.rs`, virtio-mmio: the trusted virtio-mmio version 2 transport (virtio
//! 1.2 §4.2) under the same verified drivers, run against `device.rs`'s 32
//! slots of QEMU's `-M virt` (Firecracker's devices are virtio-mmio too).
//!
//! Proven: nothing; it is trusted, like the virtio-pci registers. The
//! drivers' proofs do not depend on the transport: the specs of
//! `Transport` are the same for both.
//!
//! Tested here: a device is found in the first slot that is a version 2
//! device of its type, ruling a slot out at the first register that does
//! (§4.2.3.1.1); the PCI bus is looked at first and the slots after it, as
//! Linux finds both, and `find_nth` counts the bus's devices before the
//! slots'; the network, block and entropy drivers work over the slots with
//! every rule `device.rs` checks (32-bit control registers among them); a
//! slot's queues share its level-triggered interrupt line, which is
//! acknowledged in InterruptACK.
//!
//! Tested in QEMU: `guest/mmio.sh` (guest tests with the virtio-mmio
//! devices, through `guest/qemu-mmio.sh`).

use crate::blk::{BlkDev, Completion, Kind, Req, Status};
use crate::device::{self, MMIO, MMIO_BASE, SLOT_SIZE};
use crate::hw::*;
use crate::net::{RXQ, TXQ};
use crate::phy::VirtioNet;
use crate::rng::{Entropy, RngDev};
use crate::support::Rng;

const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

fn in_slots(a: u64) -> bool {
    (MMIO_BASE..MMIO_BASE + 32 * SLOT_SIZE).contains(&a)
}

fn addr(a: &device::Access) -> Option<u64> {
    match a {
        device::Access::Read { addr, .. } | device::Access::Write { addr, .. } => Some(*addr),
        _ => None,
    }
}

/// A device is found in the first slot holding a virtio-mmio version 2
/// device of the type asked for. Slots with no device (id 0), a legacy
/// device (version 1) or a wrong magic number are passed over, touching no
/// register past the one that rules them out (§4.2.2.2, §4.2.3.1.1).
#[test]
fn a_device_is_found_in_the_first_slot_that_is_a_version_2_device_of_its_type() {
    device::fresh();
    let mut bus = Bus::model();
    let mut legacy = device::blk(1);
    legacy.version = 1;
    let mut bogus = device::blk(2);
    bogus.magic = 0x7472_6977;
    device::plug_mmio(3, legacy);
    device::plug_mmio(4, bogus);
    device::plug_mmio(5, device::net([2, 0, 0, 0, 0, 5]));
    device::plug_mmio(7, device::blk(7));
    device::plug_mmio(9, device::blk(9));
    device::plug_mmio(31, device::rng());
    let mut t = Transport::find_blk(&mut bus).expect("a block device");
    assert_eq!((t.get_device_id(), t.blk_capacity(&mut bus)), (BLK_DEVICE, 7), "the one in slot 7");
    assert_eq!((t.describe(), t.pci_slot(), t.mmio_slot()), ("virtio-mmio v2", None, Some(7)));
    let mut t = Transport::find_net(&mut bus).expect("a network device");
    assert_eq!(t.net_mac(&mut bus), [2, 0, 0, 0, 0, 5]);
    assert_eq!(Transport::find_rng(&mut bus).and_then(|t| t.mmio_slot()), Some(31), "the last slot");
    assert!(Transport::find(&mut bus, 9).is_none(), "no console");
    assert_eq!(Transport::find_nth(&mut bus, BLK_DEVICE, 1).and_then(|t| t.mmio_slot()), Some(9), "the second disk");
    assert!(Transport::find_nth(&mut bus, BLK_DEVICE, 2).is_none(), "no third disk");
    device::clean();
    device::fresh();
    assert!(Transport::find(&mut bus, BLK_DEVICE).is_none(), "an empty machine");
    device::clean();
}

/// The PCI bus is looked at first: with a network card on the bus and one
/// in a slot, the bus's is used and no slot is touched; the slot's is the
/// next one (`find_nth` counts the bus's first), and is found alone when
/// the bus has none of its type.
#[test]
fn the_pci_bus_is_looked_at_first_then_the_slots() {
    device::fresh();
    device::plug(2, device::net(MAC));
    device::plug_mmio(5, device::net(MAC));
    device::plug(3, device::blk(8));
    let mut bus = Bus::model();
    device::watch();
    let t = Transport::find_net(&mut bus).unwrap();
    assert_eq!((t.describe(), t.pci_slot(), t.mmio_slot()), ("virtio-pci (MSI-X)", Some(2), None));
    assert!(!device::log().iter().filter_map(addr).any(in_slots), "a slot was touched");
    let t = Transport::find_nth(&mut bus, NET_DEVICE, 1).unwrap();
    assert_eq!((t.describe(), t.pci_slot(), t.mmio_slot()), ("virtio-mmio v2", None, Some(5)));
    assert!(Transport::find_nth(&mut bus, NET_DEVICE, 2).is_none());
    device::clean();

    device::fresh();
    device::plug(3, device::blk(8));
    device::plug_mmio(5, device::net(MAC));
    let mut bus = Bus::model();
    let t = Transport::find_net(&mut bus).unwrap();
    assert_eq!(t.mmio_slot(), Some(5), "no card on the bus: the slot's");
    device::clean();
}

/// Without a PCI host only the slots are looked at.
#[test]
fn without_a_pci_host_only_the_slots_are_looked_at() {
    device::fresh();
    let mut bus = Bus::model();
    device::watch();
    assert!(Transport::find_net(&mut bus).is_none());
    let log = device::log();
    assert!(!log.is_empty(), "the slots were not looked at");
    assert!(log.iter().filter_map(addr).all(in_slots), "something but the slots was touched");
    device::clean();
}

/// The network card comes up in a slot and frames go both ways; every
/// control register is read and written 32 bits wide (§4.2.2.2), and the
/// queues share the slot's level-triggered line (GIC 48 + slot).
#[test]
fn the_network_card_comes_up_in_a_slot_and_moves_frames() {
    for s in [0, 5, 31] {
        device::fresh();
        device::plug_mmio(s, device::net(MAC));
        device::watch();
        let (mut n, what) = VirtioNet::new(Bus::model(), &mut DmaAlloc::guest_ram()).ok().expect("the card comes up");
        assert_eq!(what, "virtio-mmio v2");
        assert_eq!(n.mac(), MAC);
        for a in device::log() {
            if let device::Access::Read { addr, len } | device::Access::Write { addr, len } = a {
                if in_slots(addr) && (addr - MMIO_BASE) % SLOT_SIZE < 0x100 {
                    assert_eq!(len, 4, "a control register at {addr:#x} accessed {len} bytes wide");
                }
            }
        }
        assert_eq!(n.queue_interrupt(RXQ), (48 + s as u32, false));
        assert_eq!(n.queue_interrupt(TXQ), (48 + s as u32, false));
        let mut r = Rng::new(s as u64);
        for i in 0..100 {
            let k = 14 + r.below(1500) as usize;
            let f = r.bytes(k);
            device::deliver(MMIO + s, &f);
            assert_eq!(n.recv_frame().as_deref(), Some(&f[..]), "frame {i} in");
            let k = 14 + r.below(1500) as usize;
            let g = r.bytes(k);
            assert!(n.send_frame(&g));
            device::step();
            assert_eq!(device::with(MMIO + s, |x| x.net().sent.last().cloned()), Some(g), "frame {i} out");
        }
        assert_eq!(n.stats.device_faults, 0);
        device::clean();
    }
}

/// The interrupt is acknowledged by writing both bits (used buffer,
/// configuration change) to InterruptACK, 32 bits wide (§4.2.2).
#[test]
fn the_interrupt_is_acknowledged_in_interrupt_ack() {
    device::fresh();
    device::plug_mmio(6, device::rng());
    let mut bus = Bus::model();
    let mut t = Transport::find_rng(&mut bus).unwrap();
    device::watch();
    t.ack_interrupts(&mut bus);
    let ack = MMIO_BASE + 6 * SLOT_SIZE + 0x64;
    assert_eq!(device::log(), vec![device::Access::Write { addr: ack, len: 4 }]);
    device::clean();
}

/// The disk and the entropy device work in slots too: what is written to a
/// sector reads back, and random bytes come from the device.
#[test]
fn the_disk_and_the_entropy_device_work_in_slots() {
    device::fresh();
    device::plug_mmio(1, device::blk(64));
    device::plug_mmio(2, device::rng());
    let mut bus = Bus::model();
    let mut alloc = DmaAlloc::guest_ram();
    let t = Transport::find_blk(&mut bus).expect("the disk");
    assert_eq!(t.mmio_slot(), Some(1));
    let mut disk = BlkDev::init(&mut bus, t, &mut alloc).ok().expect("the disk comes up");
    assert_eq!(disk.capacity(), 64);
    let data: Vec<u8> = (0..512u32).map(|i| (i * 13) as u8).collect();
    for kind in [Kind::Write, Kind::Read] {
        let mut req = Req { hdr: alloc.alloc(16, 16).unwrap(), data: alloc.alloc(512, 512).unwrap(), status: alloc.alloc(1, 1).unwrap() };
        if matches!(kind, Kind::Write) {
            req.data.fill(&mut bus, &data);
        }
        assert!(disk.submit(&mut bus, kind, 9, req).is_ok());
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
    let t = Transport::find_rng(&mut bus).expect("the entropy device");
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
