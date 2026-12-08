//! `hw.rs`'s firmware readers: the PCI host and the interrupt controller
//! from what firmware leaves at the start of RAM, a flattened device tree
//! (`PciHost::from_fdt`, `GicInfo::from_fdt`) or the blob of ACPI tables
//! the UEFI entry leaves there (`Acpi`: the MADT, MCFG, DSDT `_CRS` and
//! IORT, and the SPCR's console), and the ITS's LPI numbering (`its_lpi`, `its_event`).
//!
//! Starting from QEMU's own device trees and ACPI tables (`unit/src/dtb`,
//! `unit/src/acpi`) or from nothing, with bytes changed, words written,
//! tables cut short and checksums made right again or not: no panic, no
//! read outside the blob, and whatever the readers give lies below
//! `PCI_LIMIT` (bus 0's MiB of ECAM, the memory window or its part in
//! `PCI_HIGH`, the GICv2m frame,
//! the ITS's two frames, the distributor and the CPU interface or
//! redistributors); each device number's part of the window lies inside
//! it, aligned, after the last; a core is named by its affinity bits alone.
//! Unchanged, QEMU's tables give what its device trees for the same
//! machines do. Every LPI `its_lpi` hands out is one `its_event` maps back
//! to its device and vector, and no other number maps at all.
#![no_main]

use core_fuzz::device::{acpi_blob, VIRT_DTB, VIRT_GICV2_ACPI, VIRT_GICV3_ACPI, VIRT_GICV3_DTB, VIRT_HIGHMEM_DTB};
use core_fuzz::hw::*;
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

/// Make each table in `tables` sum to 0 again, as far as the lengths hold.
fn fix_checksums(tables: &mut [u8]) {
    let mut o = 0usize;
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

/// The offset of the table with this signature in a run of tables.
fn find(tables: &[u8], sig: &[u8; 4]) -> Option<usize> {
    let mut o = 0usize;
    while o + 8 <= tables.len() {
        let len = u32::from_le_bytes(tables[o + 4..o + 8].try_into().unwrap()) as usize;
        if &tables[o..o + 4] == sig {
            return Some(o);
        }
        if len == 0 {
            return None;
        }
        o += len;
    }
    None
}

fn u32_of(i: &mut Input) -> u32 {
    i.u16() as u32 | (i.u16() as u32) << 16
}

fn below(a: u64, l: u64) -> bool {
    a.checked_add(l).is_some_and(|e| e <= PCI_LIMIT)
}

fn check_host(h: &PciHost) {
    assert!(below(h.ecam, 0x10_0000), "{h:?}");
    assert!(pci_window_ok(h.mem, h.mem_end), "{h:?}");
    assert!(h.msi.is_none_or(|m| below(m, 0x1000)), "{h:?}");
    assert!(h.its.is_none_or(|m| below(m, 0x2_0000)), "{h:?}");
    let mut last = 0;
    for s in 0..32u8 {
        let (lo, hi) = h.slot_window(s);
        if (lo, hi) == (0, 0) {
            continue;
        }
        assert!(h.mem <= lo && lo < hi && hi <= h.mem_end && lo >= last, "{h:?}: device {s} at {lo:#x}..{hi:#x}");
        assert!((hi - lo).is_power_of_two() && lo % (hi - lo) == 0 && hi - lo <= PCI_SLOT_WINDOW, "{h:?}: device {s} at {lo:#x}..{hi:#x}");
        last = hi;
    }
}

fn check_gic(g: &GicInfo) {
    assert!(below(g.dist, 0x1_0000), "{g:?}");
    assert!(g.cpu_len >= 0x2000 && below(g.cpu, g.cpu_len), "{g:?}");
    assert!(g.its.is_none_or(|i| g.v3 && below(i, 0x2_0000)), "{g:?}");
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    // LPIs: each one handed out maps back; nothing else maps.
    let (slot, v, lpi) = (i.u8(), i.u16(), i.u16() as u32 | (i.u8() as u32) << 16);
    let l = its_lpi(slot, v);
    assert_eq!(its_event(l), Some(((slot as u32 % 32) << 3, (v % PCI_VECTORS) as u32)));
    let back = its_event(lpi);
    assert_eq!(back.is_some(), (ITS_LPI_BASE..ITS_LPI_BASE + ITS_LPIS).contains(&lpi));
    if let Some((dev, ev)) = back {
        assert_eq!(its_lpi((dev >> 3) as u8, ev as u16), lpi);
    }

    // Each device number's part of any window.
    let (mem, len) = (i.u64() % (PCI_LIMIT + 1), [0u64, 1, 31, 32, 33, 0x1000, 0x2000_0000][i.below(7)] + i.u8() as u64);
    let h = PciHost { ecam: 0, mem, mem_end: mem + len, msi: None, its: None, its_ids: 0, buses: 1 };
    let mut last = 0;
    for s in 0..32u8 {
        let (lo, hi) = h.slot_window(s);
        if (lo, hi) != (0, 0) {
            assert!(mem <= lo && lo >= last && lo < hi && hi <= mem + len && (hi - lo).is_power_of_two() && lo % (hi - lo) == 0, "{h:?}: device {s} at {lo:#x}..{hi:#x}");
            last = hi;
        }
    }

    let base = i.u8() % 6;
    let acpi = base >= 3 && base < 5;
    let mut b: Vec<u8> = match base {
        0 => VIRT_DTB.to_vec(),
        1 => VIRT_GICV3_DTB.to_vec(),
        2 => VIRT_HIGHMEM_DTB.to_vec(),
        3 => VIRT_GICV2_ACPI.to_vec(),
        4 => VIRT_GICV3_ACPI.to_vec(),
        _ => {
            let n = i.below(4096);
            let mut v = i.bytes(n).to_vec();
            if i.bool() && v.len() >= 4 {
                v[..4].copy_from_slice(&0xd00d_feedu32.to_be_bytes());
            }
            v
        }
    };
    let pristine = b.clone();
    let mut changed = false;
    while !i.done() && b.len() > 0 {
        changed = true;
        match i.u8() % 8 {
            // Somewhere in a named ACPI table: where the readers look.
            0 if acpi => {
                let sig = [b"APIC", b"MCFG", b"DSDT", b"IORT"][i.below(4)];
                let Some(o) = find(&b, sig) else { continue };
                let at = o + i.below(0x200);
                let w = u32_of(&mut i);
                if at + 4 <= b.len() {
                    b[at..at + 4].copy_from_slice(&w.to_le_bytes());
                }
            }
            1 => {
                let at = i.below(b.len());
                b[at] ^= 1 << (i.u8() % 8);
            }
            2 => {
                let at = i.below(b.len());
                b[at] = i.u8();
            }
            3 => {
                let at = i.below(b.len());
                let w = u32_of(&mut i);
                let n = (b.len() - at).min(4);
                let w = if acpi { w.to_le_bytes() } else { w.to_be_bytes() };
                b[at..at + n].copy_from_slice(&w[..n]);
            }
            4 => {
                let n = i.below(b.len() + 1);
                b.truncate(n);
            }
            5 if acpi => fix_checksums(&mut b),
            7 if acpi => match i.u8() % 4 {
                // QEMU's IORT: the root complex at 0x48, its one mapping at
                // 0x24 into it; point the mapping back at the root complex
                // itself (or anywhere), so the walk never reaches an ITS.
                0 => {
                    if let Some(o) = find(&b, b"IORT") {
                        let to = if i.bool() { 0x48 } else { i.u8() as u32 };
                        let at = o + 0x48 + 0x24 + 12;
                        if at + 4 <= b.len() {
                            b[at..at + 4].copy_from_slice(&to.to_le_bytes());
                            fix_checksums(&mut b);
                        }
                    }
                }
                // Every `_CRS` in the DSDT renamed: no window for the host.
                1 => {
                    if let Some(o) = find(&b, b"DSDT") {
                        for k in o..b.len().saturating_sub(4) {
                            if &b[k..k + 4] == b"_CRS" {
                                b[k + 3] = b'X';
                            }
                        }
                        fix_checksums(&mut b);
                    }
                }
                // A DSDT of its header alone.
                2 => {
                    if let Some(o) = find(&b, b"DSDT") {
                        let len = u32::from_le_bytes(b[o + 4..o + 8].try_into().unwrap()) as usize;
                        if len >= 36 && o + len <= b.len() {
                            b.drain(o + 36..o + len);
                            b[o + 4..o + 8].copy_from_slice(&36u32.to_le_bytes());
                            fix_checksums(&mut b);
                        }
                    }
                }
                // A `_CRS` buffer's size given as a DWordConst (0x0c).
                _ => {
                    let nth = i.below(8);
                    let hits: Vec<usize> = b.windows(7).enumerate().filter(|(_, w)| &w[..6] == b"\x08_CRS\x11").map(|(k, _)| k).collect();
                    if let Some(&k) = hits.get(nth % hits.len().max(1)) {
                        // The package length (one to four bytes), then the
                        // size's opcode.
                        let lead = b[k + 6];
                        let at = k + 7 + (lead >> 6) as usize;
                        if at < b.len() {
                            b[at] = 0x0c;
                            fix_checksums(&mut b);
                        }
                    }
                }
            },
            _ => {
                let at = i.below(b.len());
                let k = i.below(64);
                let extra = i.bytes(k).to_vec();
                b.splice(at..at, extra);
            }
        }
    }
    let blob = if acpi { acpi_blob(&b) } else { b };

    let host = PciHost::from_firmware(&blob);
    let gic = GicInfo::from_firmware(&blob);
    if let Some(h) = &host {
        check_host(h);
    }
    if let Some(g) = &gic {
        check_gic(g);
    }
    // Either reader on the other kind of blob finds nothing.
    if acpi {
        assert_eq!(PciHost::from_fdt(&blob), None);
        assert_eq!(GicInfo::from_fdt(&blob), None);
        let a = Acpi::from_blob(&blob).expect("a blob the entry left");
        let mut cpus = Vec::new();
        a.cpus(|m| cpus.push(m));
        assert!(cpus.iter().all(|&m| m & !0xff_00ff_ffff == 0), "{cpus:x?}");
        let _ = a.table(b"FACP");
        // The console the SPCR names is in the device gigabyte.
        if let Some(u) = a.console() {
            assert!(u.base != 0 && u.base + 0x1000 <= PCI_LIMIT, "{u:?}");
        }
        let _ = a.oem();
        a.each(|sig, len, _, _| assert!(sig.len() == 4 && len >= 36));
        let _ = EfiMap::from_blob(&blob).map(|m| m.run_end(0x4000_0000));
    } else if !blob.starts_with(&ACPI_MAGIC) {
        assert!(Acpi::from_blob(&blob).is_none());
        assert_eq!(PciHost::from_fdt(&blob), host);
        assert_eq!(GicInfo::from_fdt(&blob), gic);
    }
    if !changed {
        // QEMU's own: the same host and controller whichever way the
        // machine was described, all of it below 1 GiB, or (the default
        // machine's ECAM above 256 GiB) no host.
        match base {
            0 | 1 | 3 | 4 => {
                let tree = if base == 0 || base == 3 { VIRT_DTB } else { VIRT_GICV3_DTB };
                assert_eq!(host, PciHost::from_fdt(tree));
                assert!(host.is_some());
                let g = GicInfo::from_fdt(tree).expect("a controller");
                let got = gic.expect("a controller");
                assert_eq!((got.v3, got.dist, got.cpu, got.its), (g.v3, g.dist, g.cpu, g.its));
            }
            2 => assert_eq!(host, None, "ECAM above 1 GiB"),
            _ => {}
        }
        if acpi {
            assert_eq!(blob[16..], pristine[..]);
        }
    }
});
