//! `hw.rs`, `GicInfo`: which interrupt controller the machine has, from its
//! device tree. The core drives a GICv2 (QEMU's default `-M virt`, the
//! Raspberry Pi 5's GIC-400) or a GICv3 (AWS Graviton, QEMU's
//! `gic-version=3`) through `guest/gic.rs`, which runs only on the machine.
//!
//! Proven: nothing; it is trusted. Tested here: QEMU's own device trees
//! give the controller QEMU has, its ITS only with a GICv3, and no tree
//! makes the parser panic, read outside it or give an address above 1 GiB.
//!
//! Tested in QEMU: `guest/gic3.sh` (the guest tests on four cores with a
//! GICv3: SGIs between cores, the timers, a device's interrupt routed to a
//! sleeping core).

use crate::device;
use crate::hw::*;
use crate::support::{cases, Rng};

const VIRT_GICV3_DTB: &[u8] = include_bytes!("../dtb/virt-gicv3.dtb");

#[test]
fn qemus_default_machine_has_a_gicv2_and_no_its() {
    let g = GicInfo::from_fdt(device::VIRT_DTB).expect("a controller");
    assert_eq!(g, GicInfo { v3: false, dist: 0x0800_0000, cpu: 0x0801_0000, cpu_len: 0x1_0000, its: None });
}

#[test]
fn gic_version_3_gives_the_distributor_the_redistributors_and_the_its() {
    let g = GicInfo::from_fdt(VIRT_GICV3_DTB).expect("a controller");
    assert_eq!(g, GicInfo { v3: true, dist: 0x0800_0000, cpu: 0x080a_0000, cpu_len: 0xf6_0000, its: Some(0x0808_0000) });
}

#[test]
fn no_device_tree_makes_the_parser_panic_or_reach_past_1_gib() {
    for tree in [device::VIRT_DTB, VIRT_GICV3_DTB] {
        for n in (0..tree.len()).step_by(7) {
            if let Some(g) = GicInfo::from_fdt(&tree[..n]) {
                panic!("cut at {n}: {g:?}");
            }
        }
        cases(2000, |r: &mut Rng| {
            let mut t = tree.to_vec();
            for _ in 0..1 + r.below(8) {
                let i = r.below(t.len() as u64) as usize;
                t[i] ^= 1 << r.below(8);
            }
            if let Some(g) = GicInfo::from_fdt(&t) {
                assert!(g.dist + 0x1_0000 <= PCI_LIMIT && g.cpu + g.cpu_len <= PCI_LIMIT, "{g:?}");
                assert!(g.its.is_none_or(|a| g.v3 && a + 0x2_0000 <= PCI_LIMIT), "{g:?}");
            }
        });
    }
}
