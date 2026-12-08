//! Where each persistent volume lies on the disk (`volume.rs`): `Layout`
//! packs the volumes from sector 0, in order, without overlap, inside the
//! disk, or refuses; `region`, `half` and `room` against plain arithmetic;
//! `decode` accepts exactly a header with the magic, a check (the first 8
//! bytes of SHA-256, from `sha2`, of its first 56 bytes) that matches and a
//! payload that fits; `decode(encode(x)) == x` and `encode` lays the fields
//! out as written.
#![no_main]

use core_fuzz::volume::{self, Layout, HDR_SECTORS, MAGIC, MAX_SECTORS, MAX_VOLS, SECTOR};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use sha2::Digest;

fn size(i: &mut Input, cap: u64) -> u64 {
    match i.below(6) {
        0 => 0,
        1 => i.u16() as u64,
        2 => cap,
        3 => cap / (1 + i.below(8) as u64),
        4 => u64::MAX - i.below(2) as u64,
        _ => i.u64() % cap.saturating_add(2),
    }
}

fn check(b: &[u8]) -> [u8; 8] {
    sha2::Sha256::digest(&b[..56])[..8].try_into().unwrap()
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    match i.u8() % 3 {
        0 => {
            let cap = match i.below(4) {
                0 => 0,
                1 => MAX_SECTORS,
                2 => u64::MAX,
                _ => i.u64() >> (i.u8() % 64),
            };
            let n = if i.below(8) == 0 { MAX_VOLS + 1 + i.below(2) } else { i.below(MAX_VOLS + 1) };
            let sizes: Vec<u64> = (0..n).map(|_| size(&mut i, cap)).collect();
            let mut next = 0u128;
            let mut want = Some(Vec::new());
            if n > MAX_VOLS {
                want = None;
            }
            for &s in &sizes {
                if let Some(v) = want.as_mut() {
                    if next + s as u128 > cap as u128 {
                        want = None;
                    } else {
                        v.push((next as u64, s));
                        next += s as u128;
                    }
                }
            }
            let l = Layout::new(&sizes, cap);
            match (l, want) {
                (None, None) => {}
                (Some(l), Some(v)) => {
                    for k in 0..v.len() + 2 {
                        assert_eq!(l.region(k), v.get(k).copied());
                    }
                    for (k, &(s, n)) in v.iter().enumerate() {
                        let h = (i.u8() % 3) as u8;
                        let w = if n / 2 > HDR_SECTORS && h <= 1 { Some((s + h as u64 * (n / 2), n / 2)) } else { None };
                        assert_eq!(volume::half(s, n, h), w, "half of volume {k}");
                    }
                }
                (l, w) => panic!("Layout::new {:?} for {sizes:?} in {cap}, want {w:?}", l.is_some()),
            }
        }
        1 => {
            // A header from the input, perhaps repaired to pass the check.
            let n = HDR_SECTORS + [0, 1, i.u64() % (MAX_SECTORS - HDR_SECTORS + 1), MAX_SECTORS - HDR_SECTORS][i.below(4)];
            let len = [64, 63, 512, 0][i.below(4)];
            let mut b = vec![0u8; len];
            let r = i.bytes(len);
            b[..r.len()].copy_from_slice(r);
            if b.len() >= 64 {
                if i.below(4) != 0 {
                    b[..8].copy_from_slice(&MAGIC);
                }
                if i.below(3) == 0 {
                    let room = (n - HDR_SECTORS) * SECTOR;
                    let p = [room, room + 1, 0][i.below(3)];
                    b[16..24].copy_from_slice(&p.to_le_bytes());
                }
                if i.below(4) != 0 {
                    let c = check(&b);
                    b[56..64].copy_from_slice(&c);
                }
            }
            let want = if b.len() >= 64 && b[..8] == MAGIC && b[56..64] == check(&b) {
                let plen = u64::from_le_bytes(b[16..24].try_into().unwrap());
                (plen <= (n - HDR_SECTORS) * SECTOR).then(|| (u64::from_le_bytes(b[8..16].try_into().unwrap()), plen, b[24..56].try_into().unwrap()))
            } else {
                None
            };
            assert_eq!(volume::decode(&b, n), want);
            assert_eq!(volume::room(n), (n - HDR_SECTORS) * SECTOR);
            let small = i.below(HDR_SECTORS as usize) as u64;
            assert_eq!(volume::room(small), 0);
        }
        _ => {
            let (seq, plen) = (i.u64(), i.u64());
            let d: [u8; 32] = core::array::from_fn(|_| i.u8());
            let b = volume::encode(seq, plen, &d);
            assert_eq!(b.len(), SECTOR as usize);
            assert_eq!(b[..8], MAGIC);
            assert_eq!(b[8..16], seq.to_le_bytes());
            assert_eq!(b[16..24], plen.to_le_bytes());
            assert_eq!(b[24..56], d);
            assert_eq!(b[56..64], check(&b));
            assert!(b[64..].iter().all(|&x| x == 0));
            let n = (plen / SECTOR + HDR_SECTORS + 1).min(MAX_SECTORS);
            let fits = plen <= (n - HDR_SECTORS) * SECTOR;
            assert_eq!(volume::decode(&b, n), fits.then_some((seq, plen, d)));
        }
    }
});
