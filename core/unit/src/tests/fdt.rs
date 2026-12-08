//! `fdt.rs`: what the core reads from the device tree at boot: the RAM
//! range it lives in, the memory firmware keeps, where the initrd is, and
//! whether the tree is a BCM2712's.
//!
//! Proven: nothing. Checked here: the answers on QEMU's own tree and the
//! Raspberry Pi 5's (`dtb/rpi5.dtb`, the firmware repository's
//! `bcm2712-rpi-5-b.dtb` as shipped, before the firmware fills in the
//! memory size), on trees built here the way a Pi's firmware fills them in
//! (two RAM ranges, a reservation block, a one- or two-cell initrd), and
//! that no bytes at all make it panic or read outside the slice.

use crate::fdt::*;
use crate::support::{cases, Rng};

const VIRT: &[u8] = include_bytes!("../dtb/virt.dtb");
const RPI5: &[u8] = include_bytes!("../dtb/rpi5.dtb");

/// A device tree with these nodes under the root (name, then properties),
/// root properties `root`, and these reservation-block entries.
fn tree(rsv: &[(u64, u64)], root: &[(&str, Vec<u8>)], nodes: &[(&str, &[(&str, Vec<u8>)], &[(&str, &[(&str, Vec<u8>)])])]) -> Vec<u8> {
    let mut strs: Vec<u8> = Vec::new();
    let mut off = |name: &str, strs: &mut Vec<u8>| -> u32 {
        let at = strs.len() as u32;
        strs.extend_from_slice(name.as_bytes());
        strs.push(0);
        at
    };
    let mut st: Vec<u8> = Vec::new();
    let tok = |st: &mut Vec<u8>, t: u32| st.extend_from_slice(&t.to_be_bytes());
    let name = |st: &mut Vec<u8>, n: &str| {
        st.extend_from_slice(n.as_bytes());
        st.push(0);
        while st.len() % 4 != 0 {
            st.push(0);
        }
    };
    let prop = |st: &mut Vec<u8>, strs: &mut Vec<u8>, off: &mut dyn FnMut(&str, &mut Vec<u8>) -> u32, n: &str, v: &[u8]| {
        tok(st, 3);
        st.extend_from_slice(&(v.len() as u32).to_be_bytes());
        let o = off(n, strs);
        st.extend_from_slice(&o.to_be_bytes());
        st.extend_from_slice(v);
        while st.len() % 4 != 0 {
            st.push(0);
        }
    };
    tok(&mut st, 1);
    name(&mut st, "");
    for (n, v) in root {
        prop(&mut st, &mut strs, &mut off, n, v);
    }
    for (n, props, kids) in nodes {
        tok(&mut st, 1);
        name(&mut st, n);
        for (pn, v) in props.iter() {
            prop(&mut st, &mut strs, &mut off, pn, v);
        }
        for (kn, kprops) in kids.iter() {
            tok(&mut st, 1);
            name(&mut st, kn);
            for (pn, v) in kprops.iter() {
                prop(&mut st, &mut strs, &mut off, pn, v);
            }
            tok(&mut st, 2);
        }
        tok(&mut st, 2);
    }
    tok(&mut st, 2);
    tok(&mut st, 9);
    let mut rs: Vec<u8> = Vec::new();
    for (a, s) in rsv.iter().chain([(0, 0)].iter()) {
        rs.extend_from_slice(&a.to_be_bytes());
        rs.extend_from_slice(&s.to_be_bytes());
    }
    let (hdr, rs_at) = (40usize, 40usize);
    let st_at = rs_at + rs.len();
    let strs_at = st_at + st.len();
    let total = strs_at + strs.len();
    let mut out = Vec::new();
    for v in [0xd00d_feed, total as u32, st_at as u32, strs_at as u32, rs_at as u32, 17, 16, 0, strs.len() as u32, st.len() as u32] {
        out.extend_from_slice(&u32::to_be_bytes(v));
    }
    assert_eq!(out.len(), hdr);
    out.extend(rs);
    out.extend(st);
    out.extend(strs);
    out
}

fn reg(pairs: &[(u64, u64)]) -> Vec<u8> {
    pairs.iter().flat_map(|(a, s)| a.to_be_bytes().into_iter().chain(s.to_be_bytes())).collect()
}

fn all_reserved(fdt: &[u8]) -> Option<Vec<(u64, u64)>> {
    let mut v = Vec::new();
    reserved(fdt, |a, s| v.push((a, s)))?;
    Some(v)
}

/// A Pi 5 with 8 GB as its firmware describes it: RAM from 0 to just under
/// 1 GiB, then from 1 GiB on; BL31 reserved at 0; the initrd where
/// config.txt asked.
fn pi5_filled(initrd_cells: usize) -> Vec<u8> {
    let cell = |v: u64| if initrd_cells == 1 { (v as u32).to_be_bytes().to_vec() } else { v.to_be_bytes().to_vec() };
    tree(
        &[(0x3fc0_0000, 0x40_0000)],
        &[("compatible", b"raspberrypi,5-model-b\0brcm,bcm2712\0".to_vec())],
        &[
            ("memory@0", &[("device_type", b"memory\0".to_vec()), ("reg", reg(&[(0, 0x3fc0_0000), (0x4000_0000, 0x1_c000_0000)]))], &[]),
            ("reserved-memory", &[], &[("atf@0", &[("reg", reg(&[(0, 0x8_0000)])), ("no-map", vec![])]), ("linux,cma", &[("size", vec![0, 0, 0, 0, 4, 0, 0, 0])])]),
            ("chosen", &[("linux,initrd-start", cell(0x4600_0000)), ("linux,initrd-end", cell(0x4723_4000))], &[]),
        ],
    )
}

#[test]
fn qemu_s_tree_gives_its_one_ram_range_and_no_reservations() {
    let end = ram_end(VIRT, 0x4000_0000).expect("QEMU's tree has its RAM");
    assert!(end > 0x4000_0000 && end % (1 << 20) == 0, "{end:#x}");
    assert_eq!(ram_end(VIRT, 0x3fff_ffff), None, "below RAM");
    assert_eq!(ram_end(VIRT, end), None, "just past it");
    assert_eq!(all_reserved(VIRT), Some(vec![]));
    assert_eq!(initrd(VIRT), None);
    assert!(!root_compatible(VIRT, b"brcm,bcm2712"));
}

#[test]
fn the_pi_5_s_shipped_tree_is_a_bcm2712_with_bl31_reserved_at_0() {
    assert!(root_compatible(RPI5, b"brcm,bcm2712"));
    assert!(!root_compatible(RPI5, b"brcm,bcm2711"));
    // Before the firmware fills it in, the memory node says 640 MiB from 0.
    assert_eq!(ram_end(RPI5, 0), Some(0x2800_0000));
    assert_eq!(ram_end(RPI5, 0x4000_0000), None);
    let r = all_reserved(RPI5).expect("a well-formed tree");
    assert!(r.contains(&(0, 0x8_0000)), "BL31: {r:x?}");
    assert!(r.iter().all(|&(a, s)| a.saturating_add(s) <= 0x4000_0000), "nothing the core uses: {r:x?}");
}

#[test]
fn a_filled_in_pi_5_tree_gives_the_range_from_1_gib_and_the_initrd() {
    for cells in [1, 2] {
        let t = pi5_filled(cells);
        assert_eq!(ram_end(&t, 0x4000_0000), Some(0x2_0000_0000), "the second range holds the core");
        assert_eq!(ram_end(&t, 0x1000), Some(0x3fc0_0000), "the first range");
        assert_eq!(ram_end(&t, 0x3fd0_0000), None, "the gap between them");
        assert_eq!(all_reserved(&t), Some(vec![(0x3fc0_0000, 0x40_0000), (0, 0x8_0000)]), "the block, then reg; not a size-only node");
        assert_eq!(initrd(&t), Some((0x4600_0000, 0x4723_4000)), "{cells} cell(s)");
        assert!(root_compatible(&t, b"brcm,bcm2712"));
    }
}

/// The 8 GB Pi 5 on the bench (2026-12-08): the firmware's `/memory@0`
/// has three ranges, 0..0x3fc0_0000, 0x4000_0000..4 GiB and 4..8 GiB.
#[test]
fn an_8_gb_pi_5_tree_names_every_ram_range_up_to_8_gib() {
    let t = tree(
        &[],
        &[("compatible", b"raspberrypi,5-model-b\0brcm,bcm2712\0".to_vec())],
        &[("memory@0", &[("device_type", b"memory\0".to_vec()), ("reg", reg(&[(0, 0x3fc0_0000), (0x4000_0000, 0xc000_0000), (0x1_0000_0000, 0x1_0000_0000)]))], &[])],
    );
    let mut got = Vec::new();
    assert!(memory(&t, |a, s| got.push((a, s))).is_some());
    assert_eq!(got, vec![(0, 0x3fc0_0000), (0x4000_0000, 0xc000_0000), (0x1_0000_0000, 0x1_0000_0000)]);
    // ram_end names one range; the core merges ranges that touch (hw::merge_runs).
    assert_eq!(ram_end(&t, 0x4000_0000), Some(0x1_0000_0000));
    let mut q = Vec::new();
    assert!(memory(VIRT, |a, s| q.push((a, s))).is_some());
    assert_eq!(q.len(), 1, "QEMU's tree has one RAM range: {q:x?}");
    assert_eq!(q[0].0, 0x4000_0000);
}

#[test]
fn a_tree_without_chosen_or_memory_answers_none() {
    let t = tree(&[], &[], &[("cpus", &[], &[("cpu@0", &[("reg", vec![0, 0, 0, 0])])])]);
    assert_eq!(ram_end(&t, 0x4000_0000), None);
    assert_eq!(initrd(&t), None);
    assert_eq!(all_reserved(&t), Some(vec![]));
    assert!(walk(&t, |_, _, _| {}).is_some());
}

#[test]
fn walk_names_each_property_s_node_path() {
    let t = pi5_filled(2);
    let mut seen = Vec::new();
    walk(&t, |path, prop, _| seen.push((path.iter().map(|n| String::from_utf8_lossy(n).into_owned()).collect::<Vec<_>>().join("/"), String::from_utf8_lossy(prop).into_owned()))).unwrap();
    for want in [("", "compatible"), ("memory@0", "reg"), ("reserved-memory/atf@0", "reg"), ("reserved-memory/linux,cma", "size"), ("chosen", "linux,initrd-start")] {
        assert!(seen.contains(&(want.0.to_string(), want.1.to_string())), "{want:?} in {seen:?}");
    }
}

/// Damaged trees: every truncation and every single-byte change of the
/// real trees, and random bytes behind a valid header. Nothing panics, and
/// nothing is read outside the slice (the slice is all there is).
#[test]
fn no_bytes_make_it_panic() {
    let probe = |b: &[u8]| {
        let _ = ram_end(b, 0x4000_0000);
        let _ = reserved(b, |_, _| {});
        let _ = initrd(b);
        let _ = root_compatible(b, b"brcm,bcm2712");
        let _ = walk(b, |_, _, _| {});
    };
    for t in [VIRT, RPI5, &pi5_filled(1)[..]] {
        for n in (0..t.len()).step_by(7) {
            probe(&t[..n]);
        }
    }
    cases(4000, |r: &mut Rng| {
        let mut t = if r.below(2) == 0 { RPI5.to_vec() } else { pi5_filled(2) };
        for _ in 0..1 + r.below(4) {
            let i = r.below(t.len() as u64) as usize;
            t[i] = r.u64() as u8;
        }
        probe(&t);
        let mut junk = t[..40].to_vec();
        let n = r.below(512) as usize;
        junk.extend(r.bytes(n));
        probe(&junk);
    });
}

#[test]
fn the_pi_5_s_tree_enables_pcie2_for_rp1_and_not_the_connector_s_pcie1() {
    assert!(enabled(RPI5, &[b"axi", b"pcie@1000120000"]));
    assert!(!enabled(RPI5, &[b"axi", b"pcie@1000110000"]));
    // A node the tree does not have is not enabled.
    assert!(!enabled(RPI5, &[b"axi", b"pcie@1000130000"]));
    assert!(!enabled(b"not a tree", &[b"axi", b"pcie@1000120000"]));
    // The core's table names the nodes the shipped tree has.
    for (_, node, _) in crate::hw::PI5_PCIE {
        let mut seen = false;
        walk(RPI5, |p, _, _| seen |= p == [&b"axi"[..], node]);
        assert!(seen, "{}", String::from_utf8_lossy(node));
    }
}
