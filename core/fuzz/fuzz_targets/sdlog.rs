//! The gate for the core's only writes to a Raspberry Pi 5's SD card
//! (`sdlog.rs`): `parse` (unverified) reads `sdlog=BASE,COUNT,RUN` from any
//! command line exactly as a reader written here does (the first word with
//! the prefix, three plain decimal numbers that fit in 64 bits, nothing
//! more); a `Region` exists only for a sane range, arms only on a header
//! with `MAGIC` and this run (and stays armed), and gives a sector only when
//! armed and only inside the region; `header` lays out what `pi5/report.sh`
//! reads, and arms a region for its own run.
#![no_main]

use core_fuzz::sdlog::{self, Region, DONE, MAGIC};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

fn number(s: &[u8]) -> Option<u64> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(s).ok()?.parse().ok()
}

fn reference(line: &[u8]) -> Option<(u64, u64, u64)> {
    let word = line.split(|&c| c == b' ' || c == b'\n' || c == 0).find(|w| w.starts_with(b"sdlog="))?;
    let f: Vec<&[u8]> = word[6..].split(|&c| c == b',').collect();
    if f.len() != 3 {
        return None;
    }
    Some((number(f[0])?, number(f[1])?, number(f[2])?))
}

fn num(i: &mut Input) -> Vec<u8> {
    match i.below(8) {
        0 => b"0".to_vec(),
        1 => u64::MAX.to_string().into_bytes(),
        2 => b"18446744073709551616".to_vec(),
        3 => b"+1".to_vec(),
        4 => Vec::new(),
        5 => b"007".to_vec(),
        6 => i.some(24).to_vec(),
        _ => i.u64().to_string().into_bytes(),
    }
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    // A command line: words, one or more perhaps `sdlog=...`.
    let mut line = Vec::new();
    for _ in 0..i.below(5) {
        match i.below(5) {
            0 | 1 => {
                line.extend(b"sdlog=");
                for k in 0..[3, 3, 3, 2, 4][i.below(5)] {
                    if k > 0 {
                        line.push(b',');
                    }
                    line.extend(num(&mut i));
                }
            }
            2 => line.extend(b"console=ttyAMA10,115200"),
            3 => line.extend(b"xsdlog=1,2,3"),
            _ => line.extend(i.some(12)),
        }
        line.push([b' ', b'\n', 0, b'\t'][i.below(4)]);
    }
    assert_eq!(sdlog::parse(&line), reference(&line), "{:?}", String::from_utf8_lossy(&line));

    // A region.
    let base = [0, 1, u64::MAX - 1, u64::MAX, i.u64()][i.below(5)];
    let count = [0, 1, 2, 3, u64::MAX, i.u64()][i.below(6)];
    let run = i.u64();
    let Some(mut g) = Region::new(base, count) else {
        assert!(count < 2 || base.checked_add(count).is_none());
        return;
    };
    assert!(count >= 2 && base.checked_add(count).is_some());
    assert_eq!((g.base(), g.count(), g.armed()), (base, count, false));
    let mut armed = false;
    for _ in 0..4 {
        let mut h = sdlog::header(run, i.u64() as u32, i.u64(), i.u64()).to_vec();
        let mut ok = true;
        match i.below(6) {
            0 => {
                let k = i.below(24);
                h[k] ^= 1 << (i.u8() % 8);
                ok = false;
            }
            1 => {
                let k = i.below(24);
                h.truncate(k);
                ok = false;
            }
            2 => {
                let r = run.wrapping_add(1 + i.below(3) as u64);
                h = sdlog::header(r, 0, 0, 0).to_vec();
                ok = false;
            }
            _ => {}
        }
        armed |= ok;
        assert_eq!(g.arm(&h, run), armed);
        assert_eq!(g.armed(), armed);
        for k in [0, 1, count - 1, count, count.saturating_add(1), u64::MAX, i.u64()] {
            assert_eq!(g.lba(k), (armed && k < count).then(|| base + k));
        }
    }

    // The header's layout.
    let (code, len, dropped) = (i.u64() as u32, i.u64(), i.u64());
    let h = sdlog::header(run, code, len, dropped);
    assert_eq!(h[..16], MAGIC);
    assert_eq!(h[16..24], run.to_le_bytes());
    assert_eq!(h[24..28], DONE.to_le_bytes());
    assert_eq!(h[28..32], code.to_le_bytes());
    assert_eq!(h[32..40], len.to_le_bytes());
    assert_eq!(h[40..48], dropped.to_le_bytes());
    assert!(h[48..].iter().all(|&b| b == 0));
});
