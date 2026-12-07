//! `hw.rs`, `Acpi`: the machine from its ACPI tables, as a machine booted
//! through UEFI (AWS Graviton) describes itself, in place of a device tree.
//! The UEFI entry leaves the tables in a blob where QEMU puts the device
//! tree (`hw::ACPI_MAGIC`); `GicInfo::from_firmware` and
//! `PciHost::from_firmware` read either.
//!
//! Proven: nothing; it is trusted. Tested here: QEMU's own ACPI tables
//! (`unit/acpi-tables.py`) give the same controller and PCI host as its
//! device tree for the same machine; the IORT's mapping from requester ids
//! to ITS device ids is followed, through an SMMU too; a table whose
//! checksum does not add up is not used; and no blob makes the parser
//! panic, read outside it or give an address above 1 GiB.

use crate::device::{self, acpi_blob, VIRT_GICV2_ACPI, VIRT_GICV3_ACPI};
use crate::hw::*;
use crate::net::{RXQ, TXQ};
use crate::phy::VirtioNet;
use crate::support::{cases, Rng};

const VIRT_GICV3_DTB: &[u8] = include_bytes!("../dtb/virt-gicv3.dtb");

/// The table with this signature in a run of tables: (offset, length).
fn find(tables: &[u8], sig: &[u8; 4]) -> (usize, usize) {
    let mut o = 0;
    while o < tables.len() {
        let len = u32::from_le_bytes(tables[o + 4..o + 8].try_into().unwrap()) as usize;
        if &tables[o..o + 4] == sig {
            return (o, len);
        }
        o += len;
    }
    panic!("no {}", String::from_utf8_lossy(sig));
}

/// Make each table's bytes sum to 0 again.
fn fix_checksums(tables: &mut [u8]) {
    let mut o = 0;
    while o + 36 <= tables.len() {
        let len = u32::from_le_bytes(tables[o + 4..o + 8].try_into().unwrap()) as usize;
        if len < 36 || o + len > tables.len() {
            return;
        }
        tables[o + 9] = 0;
        let sum = tables[o..o + len].iter().fold(0u8, |a, &x| a.wrapping_add(x));
        tables[o + 9] = sum.wrapping_neg();
        o += len;
    }
}

fn gic(tables: &[u8]) -> Option<GicInfo> {
    GicInfo::from_firmware(&acpi_blob(tables))
}

fn host(tables: &[u8]) -> Option<PciHost> {
    PciHost::from_firmware(&acpi_blob(tables))
}

/// With `gic-version=3` the MADT gives what the device tree does: the
/// distributor, the redistributor region and the ITS.
#[test]
fn qemus_gicv3_tables_give_what_its_device_tree_does() {
    assert_eq!(gic(VIRT_GICV3_ACPI), GicInfo::from_fdt(VIRT_GICV3_DTB));
    assert!(gic(VIRT_GICV3_ACPI).is_some());
}

/// The default machine's MADT: a GICv2 (its distributor and CPU
/// interface), no ITS.
#[test]
fn qemus_gicv2_tables_give_a_gicv2_and_no_its() {
    let g = gic(VIRT_GICV2_ACPI).expect("a controller");
    let d = GicInfo::from_fdt(device::VIRT_DTB).unwrap();
    assert_eq!((g.v3, g.dist, g.cpu, g.its), (d.v3, d.dist, d.cpu, d.its));
    assert!(g.cpu_len >= 0x2000);
}

/// The PCI host: ECAM from the MCFG, the 32-bit window from the host
/// bridge's `_CRS` in the DSDT, the GICv2m frame or the ITS from the MADT,
/// and (QEMU's IORT maps every requester id to itself) device ids from 0.
#[test]
fn qemus_tables_give_the_same_pci_host_as_its_device_trees() {
    assert_eq!(host(VIRT_GICV3_ACPI), PciHost::from_fdt(VIRT_GICV3_DTB));
    assert_eq!(host(VIRT_GICV2_ACPI), PciHost::from_fdt(device::VIRT_DTB));
    assert!(host(VIRT_GICV3_ACPI).is_some_and(|h| h.its.is_some() && h.its_ids == 0));
}

/// Each enabled core, by its MPIDR affinity, the boot core first.
#[test]
fn the_cores_are_the_madts_enabled_ones() {
    for (tables, n) in [(VIRT_GICV3_ACPI, 4), (VIRT_GICV2_ACPI, 2)] {
        let blob = acpi_blob(tables);
        let a = Acpi::from_blob(&blob).unwrap();
        let mut cpus = Vec::new();
        a.cpus(|m| cpus.push(m));
        assert_eq!(cpus, (0..n).collect::<Vec<u64>>());
    }
    // Core 2's GICC with its Enabled flag clear: it is not one of them.
    let mut t = VIRT_GICV3_ACPI.to_vec();
    let (o, _) = find(&t, b"APIC");
    let gicc2 = o + 44 + 24 + 2 * 80;
    assert_eq!(t[gicc2], 0xb);
    t[gicc2 + 12] &= !1;
    fix_checksums(&mut t);
    let blob = acpi_blob(&t);
    let mut cpus = Vec::new();
    Acpi::from_blob(&blob).unwrap().cpus(|m| cpus.push(m));
    assert_eq!(cpus, [0, 1, 3]);
}

/// QEMU's IORT with its one mapping changed: the root complex's requester
/// ids `base..` go to `out..` of the node at `to`.
fn iort_mapping(base: u32, num: u32, out: u32, to: Option<u32>) -> Vec<u8> {
    let mut t = VIRT_GICV3_ACPI.to_vec();
    let (o, _) = find(&t, b"IORT");
    // QEMU's IORT: the ITS group at 0x30, the root complex at 0x48 with its
    // one mapping at 0x24 into it.
    let m = o + 0x48 + 0x24;
    t[m..m + 4].copy_from_slice(&base.to_le_bytes());
    t[m + 4..m + 8].copy_from_slice(&num.to_le_bytes());
    t[m + 8..m + 12].copy_from_slice(&out.to_le_bytes());
    if let Some(to) = to {
        t[m + 12..m + 16].copy_from_slice(&to.to_le_bytes());
    }
    fix_checksums(&mut t);
    t
}

/// Requester id r becomes ITS device id `out + r - base`: a host whose bus
/// 0 is mapped elsewhere (as on a machine with several root complexes) has
/// that offset; a mapping that leaves out any of bus 0's requester ids, or
/// leads nowhere, means no ITS for PCI.
#[test]
fn the_iort_maps_requester_ids_to_its_device_ids() {
    assert_eq!(host(&iort_mapping(0, 0xffff, 0x1_0000, None)).unwrap().its_ids, 0x1_0000);
    assert_eq!(host(&iort_mapping(0, 0xff, 0x20, None)).unwrap().its_ids, 0x20);
    for t in [iort_mapping(0, 0xfe, 0, None), iort_mapping(1, 0xffff, 0, None), iort_mapping(0, 0xffff, 0, Some(0x1000))] {
        let h = host(&t).expect("still a host");
        assert_eq!((h.its, h.its_ids), (None, 0), "{h:?}");
    }
}

/// A root complex mapped through an SMMU (as Arm servers often are): the
/// SMMU's own mapping is followed on to the ITS group.
#[test]
fn the_iort_is_followed_through_an_smmu() {
    let mut t = VIRT_GICV3_ACPI.to_vec();
    let (o, len) = find(&t, b"IORT");
    let mut iort = t[o..o + len].to_vec();
    // An SMMUv3 node (type 4) at the end, with one mapping (base 0, 0x10000
    // ids, out 0x500 into the ITS group at 0x30); the root complex's
    // mapping (out 0x100) goes to it.
    let smmu_at = iort.len() as u32;
    let mut smmu = vec![0u8; 68 + 20];
    smmu[0] = 4;
    let sl = smmu.len() as u16;
    smmu[1..3].copy_from_slice(&sl.to_le_bytes());
    smmu[8..12].copy_from_slice(&1u32.to_le_bytes());
    smmu[12..16].copy_from_slice(&68u32.to_le_bytes());
    smmu[68 + 4..68 + 8].copy_from_slice(&0xffffu32.to_le_bytes());
    smmu[68 + 8..68 + 12].copy_from_slice(&0x500u32.to_le_bytes());
    smmu[68 + 12..68 + 16].copy_from_slice(&0x30u32.to_le_bytes());
    iort.extend_from_slice(&smmu);
    let m = 0x48 + 0x24;
    iort[m + 8..m + 12].copy_from_slice(&0x100u32.to_le_bytes());
    iort[m + 12..m + 16].copy_from_slice(&smmu_at.to_le_bytes());
    let nodes = u32::from_le_bytes(iort[36..40].try_into().unwrap()) + 1;
    iort[36..40].copy_from_slice(&nodes.to_le_bytes());
    let l = iort.len() as u32;
    iort[4..8].copy_from_slice(&l.to_le_bytes());
    t.splice(o..o + len, iort);
    fix_checksums(&mut t);
    assert_eq!(host(&t).unwrap().its_ids, 0x600);
}

/// A table whose checksum is off is not read: without its MADT there is no
/// controller, without its MCFG no PCI host.
#[test]
fn a_table_whose_checksum_is_off_is_not_used() {
    for (sig, gic_too) in [(b"APIC", true), (b"MCFG", false), (b"DSDT", false), (b"IORT", false)] {
        let mut t = VIRT_GICV3_ACPI.to_vec();
        let (o, _) = find(&t, sig);
        t[o + 9] ^= 1;
        assert_eq!(gic(&t).is_none(), gic_too, "{}", String::from_utf8_lossy(sig));
        if sig == b"IORT" {
            assert_eq!(host(&t).map(|h| h.its), Some(None), "no IORT, no ITS for PCI");
        } else {
            assert!(sig == b"APIC" || host(&t).is_none());
        }
    }
}

/// No blob, cut anywhere or with bytes changed (and checksums made right
/// again, so the parser reads them), makes the parser panic, read outside
/// it or give an address above 1 GiB.
#[test]
fn no_blob_makes_the_parser_panic_or_reach_past_1_gib() {
    for tables in [VIRT_GICV3_ACPI, VIRT_GICV2_ACPI] {
        let blob = acpi_blob(tables);
        for n in 0..blob.len() {
            let _ = GicInfo::from_firmware(&blob[..n]);
            let _ = PciHost::from_firmware(&blob[..n]);
        }
        cases(3000, |r: &mut Rng| {
            let mut t = tables.to_vec();
            // Mostly the small tables the parser walks, sometimes anywhere.
            let (o, len) = if r.chance(1, 4) {
                (0, t.len())
            } else {
                find(&t, [b"APIC", b"MCFG", b"IORT"][r.below(3) as usize])
            };
            for _ in 0..1 + r.below(6) {
                let i = o + r.below(len as u64) as usize;
                t[i] = if r.chance(1, 2) { r.below(256) as u8 } else { t[i] ^ 1 << r.below(8) };
            }
            fix_checksums(&mut t);
            if let Some(g) = gic(&t) {
                assert!(g.dist + 0x1_0000 <= PCI_LIMIT && g.cpu + g.cpu_len <= PCI_LIMIT, "{g:?}");
                assert!(g.its.is_none_or(|a| g.v3 && a + 0x2_0000 <= PCI_LIMIT), "{g:?}");
            }
            if let Some(h) = host(&t) {
                assert!(h.ecam + 0x10_0000 <= PCI_LIMIT && h.mem < h.mem_end && h.mem_end <= PCI_LIMIT, "{h:?}");
                assert!(h.its.is_none_or(|a| a + 0x2_0000 <= PCI_LIMIT), "{h:?}");
            }
        });
    }
}

/// A machine booted through UEFI, with ACPI tables and no device tree: the
/// network card comes up on the PCI bus with its vectors through the ITS,
/// as on the same machine with a device tree.
#[test]
fn the_card_comes_up_from_acpi_tables_with_lpis() {
    device::fresh();
    device::gicv3();
    device::acpi();
    device::plug(2, device::net([0x52, 0x54, 0, 0x12, 0x34, 0x56]));
    let (n, _) = VirtioNet::new(Bus::model(), &mut DmaAlloc::guest_ram()).ok().expect("the card comes up");
    device::clean();
    assert_eq!(n.queue_interrupt(RXQ), (its_lpi(2, 0), true));
    assert_eq!(n.queue_interrupt(TXQ), (its_lpi(2, 1), true));
    assert_eq!(device::pci_interrupt(2, RXQ as usize), Some((its_lpi(2, 0), true)));
}
