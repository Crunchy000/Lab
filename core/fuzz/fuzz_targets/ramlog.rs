//! The layout of the Pi 5's log in RAM (`ramlog.rs`): `parse` (unverified)
//! reads `ramlog=RUN` from any command line exactly as a reader written
//! here does (the first word with the prefix, one plain decimal number that
//! fits in 64 bits, nothing more); `span` keeps the newest bytes that fit
//! and skips the rest; `header` lays out what `pi5/ramlog.py` reads.
#![no_main]

use core_fuzz::ramlog::{self, MAGIC, ROOM};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

fn reference(line: &[u8]) -> Option<u64> {
    let word = line.split(|&c| c == b' ' || c == b'\n' || c == 0).find(|w| w.starts_with(b"ramlog="))?;
    let s = &word[7..];
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(s).ok()?.parse().ok()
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
    // A command line: words, one or more perhaps `ramlog=...`.
    let mut line = Vec::new();
    for _ in 0..i.below(5) {
        match i.below(5) {
            0 | 1 => {
                line.extend(b"ramlog=");
                line.extend(num(&mut i));
            }
            2 => line.extend(b"console=ttyAMA10,115200"),
            3 => line.extend(b"xramlog=1"),
            _ => line.extend(i.some(12)),
        }
        line.push([b' ', b'\n', 0, b'\t'][i.below(4)]);
    }
    assert_eq!(ramlog::parse(&line), reference(&line), "{:?}", String::from_utf8_lossy(&line));

    // How much of a log fits.
    let len = [0, 1, ROOM - 1, ROOM, ROOM + 1, u64::MAX, i.u64()][i.below(7)];
    let (skip, kept) = ramlog::span(len);
    assert_eq!((skip.checked_add(kept), kept), (Some(len), len.min(ROOM)));

    // The header's layout.
    let (run, code, kept, total) = (i.u64(), i.u64(), i.u64(), i.u64());
    let h = ramlog::header(run, code, kept, total);
    assert_eq!(h[..8], MAGIC);
    assert_eq!(h[8..16], run.to_le_bytes());
    assert_eq!(h[16..24], code.to_le_bytes());
    assert_eq!(h[24..32], kept.to_le_bytes());
    assert_eq!(h[32..40], total.to_le_bytes());
    assert!(h[40..].iter().all(|&b| b == 0));
});
