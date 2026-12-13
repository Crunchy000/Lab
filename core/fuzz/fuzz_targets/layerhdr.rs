//! A saved layer's header (`layerhdr.rs`) against a writer and checks
//! written here from the layout alone. A header written here from random
//! fields reads back as exactly those fields (padding and all); and any
//! bytes at all either are refused or read back as a header that fits the
//! window it is for: permissions at most the one asked, runs non-empty and
//! covering every page, its own pages strictly increasing inside the
//! window, and nothing but zeros after its bitmap.
#![no_main]

use core_fuzz::layerhdr::parse;
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

const MAGIC: &[u8; 8] = b"LABLAYR1";

fn bits(b: &[bool]) -> Vec<u8> {
    let mut v = vec![0u8; b.len().div_ceil(8)];
    for (i, &x) in b.iter().enumerate() {
        if x {
            v[i / 8] |= 1 << (i % 8);
        }
    }
    v
}

/// The layout, written out (store.rs's `header`, independently).
fn write(n: u64, ctx: &[u8], brk: u64, reserved: &[bool], fds: &[u8], runs: &[(u8, u32)], own: &[bool], pad: usize) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(MAGIC);
    v.extend_from_slice(&n.to_le_bytes());
    v.extend_from_slice(&(ctx.len() as u32).to_le_bytes());
    v.extend_from_slice(ctx);
    v.extend_from_slice(&brk.to_le_bytes());
    v.extend_from_slice(&(reserved.len() as u32).to_le_bytes());
    v.extend_from_slice(&bits(reserved));
    v.extend_from_slice(&(fds.len() as u32).to_le_bytes());
    v.extend_from_slice(fds);
    v.extend_from_slice(&(runs.len() as u32).to_le_bytes());
    for &(p, k) in runs {
        v.push(p);
        v.extend_from_slice(&k.to_le_bytes());
    }
    v.extend_from_slice(&bits(own));
    v.resize(v.len() + pad, 0);
    v
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let max_perm = i.u8() % 8;
    let mode = i.u8() % 3;
    if mode < 2 {
        // Any bytes, for a window of any size (or a well-formed header with
        // some bytes changed or cut off): refused, or a header that fits.
        let n = i.below(300) as u64;
        let owned: Vec<u8>;
        let b: &[u8] = if mode == 0 {
            i.rest()
        } else {
            let runs: Vec<(u8, u32)> = if n == 0 { Vec::new() } else { vec![(i.u8() % 8, n as u32)] };
            let own: Vec<bool> = (0..n).map(|_| i.bool()).collect();
            let reserved: Vec<bool> = (0..i.below(20)).map(|_| i.bool()).collect();
            let mut v = write(n, i.some(16), i.u64(), &reserved, i.some(16), &runs, &own, i.below(16));
            for _ in 0..i.below(4) {
                let at = i.below(v.len());
                v[at] = i.u8();
            }
            v.truncate(v.len() - i.below(v.len() + 1).min(v.len()) * (i.u8() % 2) as usize);
            owned = v;
            &owned
        };
        if let Some(h) = parse(b, n, max_perm) {
            assert_eq!(h.n_pages, n);
            assert!(h.perm.iter().all(|&(p, k)| p <= max_perm && k > 0), "a run over max_perm or empty");
            assert_eq!(h.perm.iter().map(|&(_, k)| k as u128).sum::<u128>(), n as u128, "runs do not cover the window");
            assert!(h.own.iter().all(|&p| p < n), "an own page outside the window");
            assert!(h.own.windows(2).all(|w| w[0] < w[1]), "own pages not strictly increasing");
            assert!(b.starts_with(MAGIC), "accepted without the magic");
        }
        return;
    }
    // A header written from random fields reads back as them.
    let n = i.below(200) as u64;
    let ctx = i.some(64).to_vec();
    let brk = i.u64();
    let reserved: Vec<bool> = (0..i.below(40)).map(|_| i.bool()).collect();
    let fds = i.some(64).to_vec();
    let mut runs: Vec<(u8, u32)> = Vec::new();
    let mut left = n;
    while left > 0 {
        let k = (1 + i.below(left as usize) as u64).min(left);
        runs.push((i.u8() % (max_perm + 1), k as u32));
        left -= k;
    }
    let own: Vec<bool> = (0..n).map(|_| i.bool()).collect();
    let pad = i.below(5000);
    let b = write(n, &ctx, brk, &reserved, &fds, &runs, &own, pad);
    let h = parse(&b, n, max_perm).expect("a well-formed header was refused");
    assert_eq!(h.ctx, ctx);
    assert_eq!(h.brk, brk);
    assert_eq!(h.reserved, reserved);
    assert_eq!(h.fds, fds);
    assert_eq!(h.perm, runs.iter().map(|&(p, k)| (p, k as u64)).collect::<Vec<_>>());
    assert_eq!(h.own, own.iter().enumerate().filter(|(_, &x)| x).map(|(p, _)| p as u64).collect::<Vec<_>>());
    // The same bytes for another window, or with a byte after the padding,
    // or a run over the permission, are refused.
    assert!(parse(&b, n + 1, max_perm).is_none(), "accepted for another window");
    let mut tail = b.clone();
    tail.push(1);
    assert!(parse(&tail, n, max_perm).is_none(), "accepted a non-zero byte after the bitmap");
    if max_perm < 7 && !runs.is_empty() {
        let mut hi = runs.clone();
        hi[0].0 = max_perm + 1;
        let b2 = write(n, &ctx, brk, &reserved, &fds, &hi, &own, 0);
        assert!(parse(&b2, n, max_perm).is_none(), "accepted a run over max_perm");
    }
});
