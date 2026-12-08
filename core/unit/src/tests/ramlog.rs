//! The core's log in RAM on a Raspberry Pi 5: its layout (`src/ramlog.rs`)
//! and the exit path's copy into it (`guest/ramlog.rs`).
//!
//! What they promise (`pi5/README.md`): the region holds the newest bytes
//! of the console log that fit after the 64-byte header, oldest of them
//! first, and nothing past its MiB; the header carries the run number from
//! the command line (so `pi5/report.sh` never takes an earlier run's log
//! for this one's), the exit code, and how much was kept of how much, in
//! the layout `pi5/ramlog.py` reads. The command line names a run only when
//! `ramlog=` is followed by a plain decimal number that fits in 64 bits.

use crate::arch;
use crate::ramlog::{self, HDR, MAGIC, ROOM, SIZE};
use crate::ramlog_glue;
use crate::support::Rng;

fn fields(r: &[u8]) -> (u64, u64, u64, u64) {
    let at = |a: usize| u64::from_le_bytes(r[a..a + 8].try_into().unwrap());
    assert_eq!(&r[..8], &MAGIC);
    assert!(r[40..64].iter().all(|&b| b == 0), "the rest of the header is zero");
    (at(8), at(16), at(24), at(32))
}

fn text(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng::new(seed);
    (0..n).map(|i| if i % 61 == 60 { b'\n' } else { b'a' + r.below(26) as u8 }).collect()
}

/// The region after `fill`, with `log` (after `dropped` lost bytes) in the
/// console log; the region starts as `before`.
fn run(log: &[u8], dropped: u64, before: u8, run: u64, code: u64) -> (Vec<u8>, u64) {
    arch::conlog::set(log, dropped);
    let mut region = vec![before; SIZE as usize];
    let kept = ramlog_glue::fill(&mut region, run, code);
    (region, kept)
}

#[test]
fn the_log_follows_the_header_oldest_byte_first() {
    let log = text(5000, 1);
    let (r, kept) = run(&log, 0, 0xee, 0x0123_4567_89ab_cdef, 3);
    assert_eq!(kept, 5000);
    assert_eq!(fields(&r), (0x0123_4567_89ab_cdef, 3, 5000, 5000));
    assert_eq!(&r[64..5064], &log[..]);
    assert!(r[5064..].iter().all(|&b| b == 0xee), "nothing written past the log");
}

#[test]
fn a_long_log_keeps_its_newest_bytes_and_counts_all() {
    // The console keeps 512 KiB on the Pi, so this is more than it can give;
    // the region still never takes more than its room.
    for (len, dropped) in [(ROOM as usize, 0), (ROOM as usize + 1, 0), (ROOM as usize + 12345, 700), (3 << 20, 1 << 30)] {
        let log = text(len, len as u64);
        let (r, kept) = run(&log, dropped, 0xee, 9, 1);
        let want = (len as u64).min(ROOM);
        assert_eq!(kept, want);
        assert_eq!(fields(&r), (9, 1, want, len as u64 + dropped));
        assert_eq!(&r[64..64 + want as usize], &log[len - want as usize..]);
        assert_eq!(r.len(), SIZE as usize);
    }
}

#[test]
fn an_empty_log_still_leaves_a_header() {
    let (r, kept) = run(b"", 0, 0xee, 5, 0);
    assert_eq!(kept, 0);
    assert_eq!(fields(&r), (5, 0, 0, 0));
    assert!(r[64..].iter().all(|&b| b == 0xee));
}

#[test]
fn a_region_shorter_than_a_mib_gets_nothing() {
    arch::conlog::set(b"hello", 0);
    let mut short = vec![0xeeu8; SIZE as usize - 1];
    assert_eq!(ramlog_glue::fill(&mut short, 1, 0), 0);
    assert!(short.iter().all(|&b| b == 0xee));
}

#[test]
fn the_header_layout_is_the_one_ramlog_py_reads() {
    let h = ramlog::header(0x1122_3344_5566_7788, 0xdead_beef, 0x0102_0304_0506, 77);
    let mut want = [0u8; 64];
    want[..8].copy_from_slice(b"LABRAMLG");
    want[8..16].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
    want[16..24].copy_from_slice(&0xdead_beefu64.to_le_bytes());
    want[24..32].copy_from_slice(&0x0102_0304_0506u64.to_le_bytes());
    want[32] = 77;
    assert_eq!(h, want);
    assert_eq!(HDR, 64);
    assert_eq!((ramlog::AT, SIZE), (0x47f0_0000, 0x10_0000));
}

#[test]
fn span_keeps_what_fits_and_skips_the_rest() {
    for len in [0, 1, ROOM - 1, ROOM, ROOM + 1, u64::MAX] {
        let (skip, kept) = ramlog::span(len);
        assert_eq!((skip + kept, kept), (len, len.min(ROOM)));
    }
}

#[test]
fn the_command_line_names_a_run_only_when_well_formed() {
    let p = |s: &str| ramlog::parse(s.as_bytes());
    assert_eq!(p("coherent_pool=1M 8250.nr_uarts=1 ramlog=18446744073709551615"), Some(u64::MAX));
    assert_eq!(p("ramlog=7\n"), Some(7));
    assert_eq!(p("ramlog=7\0"), Some(7));
    assert_eq!(p("ramlog=1 ramlog=2"), Some(1), "the first one");
    for bad in ["", "console=ttyAMA10", "ramlog=", "ramlog=-1", "ramlog=0x10", "ramlog=1,2", "ramlog=7x", "xramlog=7", "ramlog=18446744073709551616", "ramlog=99999999999999999999"] {
        assert_eq!(p(bad), None, "{bad:?}");
    }
}
