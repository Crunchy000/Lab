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
                assert!(h.ecam + 0x10_0000 <= PCI_LIMIT && pci_window_ok(h.mem, h.mem_end), "{h:?}");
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

/// Replace the SPCR in `tables` with one naming a UART of `ty` at `base`,
/// with this GAS bit width and access size.
fn with_spcr(tables: &[u8], ty: u8, base: u64, width: u8, access: u8) -> Vec<u8> {
    let mut t = tables.to_vec();
    let (o, _) = find(&t, b"SPCR");
    t[o + 36] = ty;
    t[o + 40] = 0;
    t[o + 41] = width;
    t[o + 43] = access;
    t[o + 44..o + 52].copy_from_slice(&base.to_le_bytes());
    fix_checksums(&mut t);
    t
}

fn console(tables: &[u8]) -> Option<Uart> {
    Acpi::from_blob(&acpi_blob(tables))?.console()
}

/// QEMU's SPCR names its PL011 at 0x0900_0000 (32-bit registers, 9600
/// baud, as QEMU says); AWS Graviton's names a 16550 at 0x090a_0000 with
/// byte registers (Linux: `SPCR: console: uart,mmio,0x90a0000,115200`).
/// Both kinds of 16550 register spacing, and the SBSA generic UART (a
/// PL011 subset), are read; anything else, or a UART above 1 GiB or not
/// in memory space, is not a console the core can use.
#[test]
fn the_console_is_the_uart_the_spcr_names() {
    assert_eq!(console(VIRT_GICV3_ACPI), Some(Uart { kind: UartKind::Pl011, base: 0x0900_0000, wide: true, baud: 9600 }));
    let graviton = with_spcr(VIRT_GICV3_ACPI, 0x0, 0x090a_0000, 8, 1);
    assert_eq!(console(&graviton).map(|u| (u.kind, u.base, u.wide)), Some((UartKind::Ns16550, 0x090a_0000, false)));
    let gas = with_spcr(VIRT_GICV3_ACPI, 0x12, 0x090a_0000, 32, 3);
    assert_eq!(console(&gas).map(|u| (u.kind, u.wide)), Some((UartKind::Ns16550, true)));
    // An access size of 0 leaves it to the bit width.
    assert_eq!(console(&with_spcr(VIRT_GICV3_ACPI, 0x1, 0x1000, 32, 0)).map(|u| u.wide), Some(true));
    assert_eq!(console(&with_spcr(VIRT_GICV3_ACPI, 0xe, 0x1000, 32, 3)).map(|u| u.kind), Some(UartKind::Pl011));
    for (ty, base) in [(0x5, 0x1000), (0x3, PCI_LIMIT - 0x800), (0x3, 0x1_0000_0000), (0x3, 0)] {
        assert_eq!(console(&with_spcr(VIRT_GICV3_ACPI, ty, base, 32, 3)), None, "type {ty:#x} at {base:#x}");
    }
    let mut io = with_spcr(VIRT_GICV3_ACPI, 0x0, 0x3f8, 8, 1);
    let (o, _) = find(&io, b"SPCR");
    io[o + 40] = 1; // I/O space: no such thing on Arm
    fix_checksums(&mut io);
    assert_eq!(console(&io), None);
    assert_eq!(Acpi::from_blob(&acpi_blob(VIRT_GICV3_ACPI)).unwrap().oem(), Some(*b"BOCHS "));
    assert!(firmware_is_qemu(&acpi_blob(VIRT_GICV3_ACPI)));
    assert!(firmware_is_qemu(VIRT_GICV3_DTB));
    let mut amazon = VIRT_GICV3_ACPI.to_vec();
    amazon[10..16].copy_from_slice(b"AMAZON");
    assert!(!firmware_is_qemu(&acpi_blob(&amazon)));
}

/// A blob with a memory map of these (type, start, end) after the tables,
/// as the EFI loader leaves it (`hw::EFI_MAP_MAGIC`), descriptors of
/// `dsize` bytes.
fn with_map(descs: &[(u32, u64, u64)], dsize: usize) -> Vec<u8> {
    let mut b = acpi_blob(VIRT_GICV3_ACPI);
    while b.len() % 8 != 0 {
        b.push(0);
    }
    let at = b.len() as u32;
    b[12..16].copy_from_slice(&at.to_le_bytes());
    b.extend_from_slice(&EFI_MAP_MAGIC);
    b.extend_from_slice(&(dsize as u32).to_le_bytes());
    b.extend_from_slice(&(descs.len() as u32).to_le_bytes());
    for &(ty, s, e) in descs {
        let mut d = vec![0u8; dsize];
        d[0..4].copy_from_slice(&ty.to_le_bytes());
        d[8..16].copy_from_slice(&s.to_le_bytes());
        d[24..32].copy_from_slice(&((e - s) / 4096).to_le_bytes());
        b.extend_from_slice(&d);
    }
    b
}

/// The memory the core takes is the run of usable memory (loader and boot
/// services' code and data, free memory) from the core's start, in any
/// order of descriptors, up to the first memory the firmware keeps; the
/// usable memory above 4 GiB is counted apart. These are the layouts edk2
/// gave QEMU (`guest/uefi-memory.sh`) and Graviton's (a gigabyte from
/// 0x4000_0000, the PCI window above it, the rest of the RAM from 4 GiB).
#[test]
fn the_memory_map_gives_the_run_of_usable_memory_from_the_core() {
    const G: u64 = 0x4000_0000;
    let qemu_1g = [
        (2, G, 0x4100_0000),
        (7, 0x4100_0000, 0x4400_0000),
        (4, 0x4400_0000, 0x4402_0000),
        (7, 0x4402_0000, 0x7c05_6000),
        (1, 0x7c05_6000, 0x7c3e_0000),
        (9, 0x7c3e_0000, 0x7c3f_0000),
        (5, 0x7c3f_0000, 0x7c47_0000),
        (7, 0x7c73_0000, 0x7e77_a000),
        (11, 0x0400_0000, 0x0800_0000),
    ];
    for dsize in [40, 48] {
        let b = with_map(&qemu_1g, dsize);
        let m = EfiMap::from_blob(&b).expect("a map");
        assert_eq!(m.run_end(G), Some(0x7c3e_0000));
        assert_eq!(m.run_end(0x7c3f_0000), None, "runtime services' memory is not the core's");
        assert_eq!(m.run_end(0x0400_0000), None, "nor is MMIO");
        // The same in any order.
        let mut rev = qemu_1g;
        rev.reverse();
        assert_eq!(EfiMap::from_blob(&with_map(&rev, dsize)).unwrap().run_end(G), Some(0x7c3e_0000));
        // The tables are still there for everything else.
        assert!(PciHost::from_firmware(&b).is_some() && GicInfo::from_firmware(&b).is_some());
    }
    let graviton = [(7, G, 0x7800_0000), (9, 0x7800_0000, 0x7880_0000), (7, 0x7880_0000, 2 * G), (7, 4 * G, 4 * G + 0x3c00_0000)];
    let b = with_map(&graviton, 48);
    let m = EfiMap::from_blob(&b).unwrap();
    assert_eq!(m.run_end(G), Some(0x7800_0000));
    assert_eq!(m.usable_split(4 * G), (0x3800_0000 + 0x0780_0000, 0x3c00_0000));
    // No map: the blob says none (offset 0), a map of the wrong magic,
    // descriptors too small, or more than the blob holds.
    assert!(EfiMap::from_blob(&acpi_blob(VIRT_GICV3_ACPI)).is_none());
    let mut bad = with_map(&graviton, 48);
    let at = u32::from_le_bytes(bad[12..16].try_into().unwrap()) as usize;
    bad[at] ^= 1;
    assert!(EfiMap::from_blob(&bad).is_none());
    assert!(EfiMap::from_blob(&with_map(&graviton, 32)).is_none());
    let mut short = with_map(&graviton, 48);
    short.truncate(short.len() - 1);
    assert!(EfiMap::from_blob(&short).is_none());
    // Descriptors that wrap or claim 2^64 bytes cannot make the run end
    // below where it started, nor the sums overflow.
    let huge = with_map(&[(7, G, G + 0x1000)], 40);
    let mut h = huge.clone();
    let d = h.len() - 40;
    h[d + 24..d + 32].copy_from_slice(&u64::MAX.to_le_bytes());
    let m = EfiMap::from_blob(&h).unwrap();
    assert_eq!(m.run_end(G), Some(u64::MAX));
    assert_eq!(m.usable_split(4 * G).0, 3 * G);
}

/// No memory map, cut anywhere or with bytes changed, makes the reader
/// panic or read outside the blob; a run it gives always holds where it
/// started, and every byte of it is in some usable descriptor.
#[test]
fn no_memory_map_makes_the_reader_panic() {
    let base = with_map(&[(7, 0x4000_0000, 0x5000_0000), (4, 0x5000_0000, 0x5001_0000), (9, 0x5001_0000, 0x5002_0000), (7, 0x5002_0000, 0x6000_0000)], 48);
    for n in 0..base.len() {
        if let Some(m) = EfiMap::from_blob(&base[..n]) {
            let _ = m.run_end(0x4000_0000);
        }
    }
    cases(3000, |r: &mut Rng| {
        let mut b = base.clone();
        let at = u32::from_le_bytes(b[12..16].try_into().unwrap()) as usize;
        for _ in 0..1 + r.below(6) {
            let i = at + r.below((b.len() - at) as u64) as usize;
            b[i] = if r.chance(1, 2) { r.below(256) as u8 } else { b[i] ^ 1 << r.below(8) };
        }
        let Some(m) = EfiMap::from_blob(&b) else { return };
        let mut descs = Vec::new();
        m.each(|ty, s, e| descs.push((ty, s, e)));
        let start = 0x4000_0000 + r.below(0x2000_0000);
        if let Some(end) = m.run_end(start) {
            assert!(end > start);
            // Every byte from start to end is usable: walk the run.
            let mut p = start;
            while p < end {
                let next = descs.iter().filter(|&&(ty, s, e)| efi_usable(ty) && s <= p && p < e).map(|&(_, _, e)| e).max();
                p = next.expect("a usable descriptor at every byte of the run");
            }
        }
        let _ = m.usable_split(r.below(u64::MAX));
    });
}

/// QEMU's GICv3 tables with the host bridge's 32-bit window in its `_CRS`
/// moved to `[min, max]` (the DWord memory range QEMU writes there).
fn with_window(min: u32, max: u32) -> Vec<u8> {
    let mut t = VIRT_GICV3_ACPI.to_vec();
    let (o, len) = find(&t, b"DSDT");
    let crs = (o..o + len - 6).find(|&k| &t[k..k + 6] == b"\x08_CRS\x11").expect("a _CRS");
    // A DWord Address Space descriptor (0x87, length 0x17) of the memory
    // kind (0): minimum at +10, maximum at +14, length at +22.
    let d = (crs..o + len - 26).find(|&k| t[k] == 0x87 && t[k + 1] == 0x17 && t[k + 3] == 0).expect("a memory range");
    t[d + 10..d + 14].copy_from_slice(&min.to_le_bytes());
    t[d + 14..d + 18].copy_from_slice(&max.to_le_bytes());
    t[d + 22..d + 26].copy_from_slice(&(max - min + 1).to_le_bytes());
    fix_checksums(&mut t);
    t
}

/// AWS Graviton's host bridge decodes 0x8000_0000..0xffff_ffff (Linux
/// there: `root bus resource [mem 0x80000000-0xffffffff window]`), above
/// the gigabyte where the core reaches devices. The core takes the part
/// it maps as its second device gigabyte, from 0xc000_0000 (`PCI_HIGH`),
/// and puts its BARs there; a window wholly between 1 and 3 GiB, or above
/// 4 GiB, is none it can use.
#[test]
fn a_window_above_1_gib_is_used_from_3_gib() {
    let h = host(&with_window(0x8000_0000, 0xffff_ffff)).expect("a host");
    assert_eq!((h.mem, h.mem_end), PCI_HIGH);
    assert_eq!(h.slot_window(0), (0xc000_0000, 0xc000_0000 + PCI_SLOT_WINDOW));
    assert_eq!(h.slot_window(31).1, 0xc000_0000 + 32 * PCI_SLOT_WINDOW);
    let low = host(&with_window(0x1000_0000, 0x3efe_ffff)).expect("QEMU's own");
    assert_eq!((low.mem, low.mem_end), (0x1000_0000, 0x3eff_0000));
    assert_eq!(host(&with_window(0x4000_0000, 0xbfff_ffff)), None, "1..3 GiB: RAM or nothing the core maps");
    assert!(pci_window_ok(0xc000_0000, 0x1_0000_0000) && !pci_window_ok(0x8000_0000, 0x1_0000_0000));
    assert_eq!(pci_reachable(0x2_0000_0000, 0x3_0000_0000), None);
    assert_eq!(pci_reachable(0xd000_0000, 0x2_0000_0000), Some((0xd000_0000, 0x1_0000_0000)));
}

/// `tables` with the host bridge's `Name (_CRS, Buffer)` rewritten as AWS
/// Graviton writes it, `Method (_CRS, 0, flags) { Return (Buffer) }`
/// (`14 41 08 "_CRS" 00 a4 11 ...` in its DSDT), with `tail` put in the
/// method after the `Return`. The DSDT grows; its length and checksum are
/// made right again.
fn crs_as_method(tables: &[u8], flags: u8, tail: &[u8]) -> Vec<u8> {
    let (o, len) = find(tables, b"DSDT");
    // The host bridge's: its template starts with the bus number range (a
    // Word Address Space descriptor, 0x88, of the bus kind, 2).
    let at = (o..o + len - 16)
        .find(|&k| &tables[k..k + 6] == b"\x08_CRS\x11" && tables[k + 6..k + 16].windows(4).any(|w| w == [0x88, 0x0d, 0x00, 0x02]))
        .expect("the host bridge's named _CRS");
    // The buffer: its PkgLength, then what it counts.
    let lead = tables[at + 6];
    let follow = (lead >> 6) as usize;
    let mut blen = if follow == 0 { (lead & 0x3f) as usize } else { (lead & 0xf) as usize };
    for i in 0..follow {
        blen |= (tables[at + 7 + i] as usize) << (4 + 8 * i);
    }
    let buffer = &tables[at + 6..at + 6 + blen];
    // The method's body after its PkgLength: name, flags, Return, Buffer.
    let mut body = b"_CRS".to_vec();
    body.push(flags);
    body.extend_from_slice(&[0xa4, 0x11]);
    body.extend_from_slice(buffer);
    body.extend_from_slice(tail);
    // A two-byte PkgLength, as AWS's: it counts itself.
    let n = body.len() + 2;
    assert!(n < 0x1000);
    let mut method = vec![0x14, 0x40 | (n & 0xf) as u8, (n >> 4) as u8];
    method.extend_from_slice(&body);
    let mut out = tables[..at].to_vec();
    out.extend_from_slice(&method);
    out.extend_from_slice(&tables[at + 6 + blen..]);
    let grown = (len + out.len() - tables.len()) as u32;
    out[o + 4..o + 8].copy_from_slice(&grown.to_le_bytes());
    fix_checksums(&mut out);
    out
}

/// AWS Graviton's DSDT gives the host bridge's resources from a method
/// that only returns its template: the core reads that the same as QEMU's
/// named buffer, and finds the same host (before, it found no PCI at all on
/// a c7g.medium, so no network card and no NVMe disk). A method that takes
/// arguments, or that does anything before its `Return`, is not read.
#[test]
fn a_crs_method_that_returns_its_template_is_read() {
    let named = with_window(0x8000_0000, 0xffff_ffff);
    let want = host(&named).expect("a host from the named _CRS");
    let aws = crs_as_method(&named, 0, &[]);
    assert_ne!(aws, named);
    assert_eq!(host(&aws), Some(want), "Method (_CRS) {{ Return (ResourceTemplate) }}");
    // Serialized, or with code after the Return (never run): still read.
    assert_eq!(host(&crs_as_method(&named, 0x08, &[0xa3])), Some(want));
    // A method of one argument: its result may depend on it.
    assert_eq!(host(&crs_as_method(&named, 0x01, &[])), None);
    // QEMU's own tables as a method: the same host as its device tree gives.
    let qemu = crs_as_method(VIRT_GICV3_ACPI, 0, &[]);
    assert_eq!(host(&qemu), host(VIRT_GICV3_ACPI));
    assert!(host(&qemu).is_some());
}

/// The ACPI tables of an AWS c7g.medium, as its firmware gave them to the
/// loader (rebuilt from the hex the loader prints on the serial console:
/// `uefi/tables-from-log.py`), December 2026: FACP, DSDT, APIC, SPCR,
/// GTDT, MCFG, SLIT, IORT, PPTT, OEM "AMAZON".
const AWS_C7G_MEDIUM_ACPI: &[u8] = include_bytes!("../acpi/aws-c7g-medium.acpi");

/// What the core reads from a real Graviton instance's tables: its console
/// (a 16550 at 0x090a_0000), its GICv3 and ITS, and its PCI host (ECAM at
/// 0x2000_0000, the window from 3 GiB), whose `_CRS` is a method.
#[test]
fn an_aws_c7g_medium_s_tables_give_its_console_gic_and_pci_host() {
    let blob = acpi_blob(AWS_C7G_MEDIUM_ACPI);
    assert!(!firmware_is_qemu(&blob));
    let a = Acpi::from_blob(&blob).expect("the tables");
    assert_eq!(&a.oem().expect("an OEM id"), b"AMAZON");
    let u = a.console().expect("the SPCR's UART");
    assert_eq!((u.kind, u.base, u.wide), (UartKind::Ns16550, 0x090a_0000, false));
    assert!(gic(AWS_C7G_MEDIUM_ACPI).is_some());
    let h = host(AWS_C7G_MEDIUM_ACPI).expect("the PCI host, from Method (_CRS)");
    assert_eq!(h.ecam, 0x2000_0000);
    assert_eq!((h.mem, h.mem_end), PCI_HIGH);
    assert!(h.its.is_some());
}

/// The network card comes up on such a host, its BARs in the top
/// gigabyte, its vectors through the ITS.
#[test]
fn the_card_comes_up_with_its_bars_above_3_gib() {
    device::fresh();
    device::gicv3();
    device::acpi_tables(with_window(0x8000_0000, 0xffff_ffff));
    device::plug(2, device::net([0x52, 0x54, 0, 0x12, 0x34, 0x56]));
    let (n, _) = VirtioNet::new(Bus::model(), &mut DmaAlloc::guest_ram()).ok().expect("the card comes up");
    device::clean();
    let (bar1, bar4, on) = device::pci_bars(2);
    assert!(on);
    for b in [bar1, bar4] {
        assert!(device::PCI_MEM_HIGH.contains(&b) && (0xc000_0000 + 2 * PCI_SLOT_WINDOW..0xc000_0000 + 3 * PCI_SLOT_WINDOW).contains(&b), "{b:#x}");
    }
    assert_eq!(n.queue_interrupt(RXQ), (its_lpi(2, 0), true));
}

/// A PC's MADT lists local APICs, not GIC CPU interfaces: each enabled
/// one's id, 8-bit (type 0) or x2APIC (type 9), in order. One that is only
/// "online capable", and a structure cut short, are not cores.
#[test]
fn a_pcs_cores_are_the_madts_enabled_local_apics() {
    let mut madt = Vec::new();
    madt.extend_from_slice(b"APIC");
    madt.extend_from_slice(&[0; 40]); // the rest of the header, the APIC address and flags
    for (id, flags) in [(0u8, 1u32), (1, 1), (2, 2), (3, 0), (5, 1)] {
        madt.extend_from_slice(&[0, 8, id, id]);
        madt.extend_from_slice(&flags.to_le_bytes());
    }
    madt.extend_from_slice(&[1, 12, 0, 0, 0, 0, 0xc0, 0xfe, 0, 0, 0, 0]); // an I/O APIC: not a core
    for (id, flags) in [(300u32, 1u32), (301, 0)] {
        madt.extend_from_slice(&[9, 16, 0, 0]);
        madt.extend_from_slice(&id.to_le_bytes());
        madt.extend_from_slice(&flags.to_le_bytes());
        madt.extend_from_slice(&[0; 4]);
    }
    let len = madt.len() as u32;
    madt[4..8].copy_from_slice(&len.to_le_bytes());
    fix_checksums(&mut madt);
    let blob = acpi_blob(&madt);
    let a = Acpi::from_blob(&blob).unwrap();
    let mut ids = Vec::new();
    a.lapics(|id| ids.push(id));
    assert_eq!(ids, [0, 1, 5, 300]);
    let mut gicc = 0;
    a.cpus(|_| gicc += 1);
    assert_eq!(gicc, 0, "no GIC CPU interface in a PC's table");
    // Arm's tables have no local APIC.
    let mut n = 0;
    Acpi::from_blob(&acpi_blob(VIRT_GICV3_ACPI)).unwrap().lapics(|_| n += 1);
    assert_eq!(n, 0);
}
