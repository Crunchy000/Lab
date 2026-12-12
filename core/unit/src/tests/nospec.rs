//! `nospec.rs`: speculation hardening.
//!
//! Proven: `index(i, len)` is `i` below `len` and 0 otherwise (the select
//! itself is trusted inline assembly). Not proven at all: the table of
//! which Arm core needs which branch-history clearing, and the address
//! clamp for user copies.
//!
//! Added here: the assembly computes what the spec says (on this host's
//! processor: x86-64 or aarch64), the clamp keeps exactly the addresses a
//! checked copy may use, and the core table agrees, entry by entry, with
//! Linux's (`arch/arm64/kernel/proton-pack.c`, `spectre_bhb_loop_affected`
//! and `is_spectre_bhb_safe`), for the cores the core runs on.

use crate::nospec::{bhb, field, loop_len, name, window, Bhb, LOOPS};
use crate::support::Rng;

#[test]
fn index_is_the_index_below_len_and_zero_otherwise() {
    let edges = [0usize, 1, 2, 63, 64, 65, usize::MAX / 2, usize::MAX - 1, usize::MAX];
    for &i in &edges {
        for &len in &edges {
            assert_eq!(crate::nospec::index(i, len), if i < len { i } else { 0 }, "index({i}, {len})");
        }
    }
    let mut r = Rng::new(7);
    for _ in 0..10_000 {
        let (i, len) = (r.u64() as usize, r.u64() as usize >> (r.u64() % 64));
        assert_eq!(crate::nospec::index(i, len), if i < len { i } else { 0 });
    }
}

#[test]
fn the_window_clamp_keeps_exactly_the_addresses_inside_it() {
    let (lo, hi) = (0x4800_0000u64, 0x8000_0000u64);
    let cases = [
        (lo, 0, lo),
        (lo, hi - lo, lo),
        (hi - 1, 1, hi - 1),
        (hi, 0, hi),
        (hi - 1, 2, lo),
        (lo - 1, 1, lo),
        (0, 0, lo),
        (u64::MAX, 1, lo),
        (lo + 8, u64::MAX, lo),
        (0x5000_0000, 4096, 0x5000_0000),
    ];
    for (addr, len, want) in cases {
        assert_eq!(window(addr, len, lo, hi), want, "window({addr:#x}, {len:#x})");
    }
    let mut r = Rng::new(9);
    for _ in 0..10_000 {
        let addr = lo.wrapping_add(r.u64() % (hi - lo + 0x1000)).wrapping_sub(0x800);
        let len = r.u64() % 0x10000;
        let inside = addr >= lo && len <= hi && addr <= hi - len;
        assert_eq!(window(addr, len, lo, hi), if inside { addr } else { lo });
    }
}

fn midr(part: u16) -> u64 {
    0x41 << 24 | 0xf << 16 | (part as u64) << 4
}

#[test]
fn the_cores_the_core_runs_on_get_linuxs_loop() {
    // (part, name, Linux's k) for the cores this runs on: Graviton 2, 3, 4,
    // the Pi 5, and QEMU's -cpu cortex-a57 in CI.
    for (part, nm, k) in [
        (0xd0c, "Neoverse N1", 24),
        (0xd40, "Neoverse V1", 32),
        (0xd4f, "Neoverse V2", 132),
        (0xd0b, "Cortex-A76", 24),
        (0xd07, "Cortex-A57", 8),
        (0xd08, "Cortex-A72", 8),
        (0xd49, "Neoverse N2", 32),
    ] {
        let m = midr(part);
        assert_eq!(name(m), nm);
        assert_eq!(bhb(m, 1 << 56, 0, 0), Bhb::Loop(k), "{nm}");
        assert_eq!(loop_len(Bhb::Loop(k)), Some(k), "{nm}: a table with exactly its loop");
    }
}

#[test]
fn every_loop_in_linuxs_lists_has_a_table_at_least_as_long() {
    for k in [8u8, 11, 24, 32, 38, 132] {
        let n = loop_len(Bhb::Loop(k)).unwrap();
        assert!(n >= k && LOOPS.contains(&n), "k = {k} runs {n}");
    }
    assert_eq!(loop_len(Bhb::Unknown), Some(132));
    assert_eq!(loop_len(Bhb::None), None);
    assert_eq!(loop_len(Bhb::Clear), None);
}

#[test]
fn the_processor_saying_it_is_safe_wins_then_clrbhb() {
    let v2 = midr(0xd4f);
    assert_eq!(bhb(v2, 3 << 56, 0, 0), Bhb::None, "CSV2_3");
    assert_eq!(bhb(v2, 1 << 56, 1 << 60, 0), Bhb::None, "ECBHB");
    assert_eq!(bhb(v2, 1 << 56, 0, 1 << 28), Bhb::Clear, "CLRBHB before the loop");
    assert_eq!(bhb(midr(0xd03), 0, 0, 0), Bhb::None, "Cortex-A53: in order");
    assert_eq!(bhb(midr(0xd05), 0, 0, 0), Bhb::None, "Cortex-A55");
}

#[test]
fn an_unknown_core_gets_the_longest_loop() {
    assert_eq!(bhb(midr(0xabc), 1 << 56, 0, 0), Bhb::Unknown);
    assert_eq!(bhb(0xc0 << 24 | 0xac3 << 4, 1 << 56, 0, 0), Bhb::Unknown, "another implementer");
    assert_eq!(bhb(0, 0, 0, 0), Bhb::Unknown, "a model with no ID that says it is safe");
}

#[test]
fn fields_are_four_bits() {
    assert_eq!(field(0xf << 56 | 0x3 << 60, 56), 0xf);
    assert_eq!(field(0x3 << 60, 60), 3);
    assert_eq!(field(u64::MAX, 4), 0xf);
}
