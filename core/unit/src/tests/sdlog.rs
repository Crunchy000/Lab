//! The verified gate for the core's writes to a Raspberry Pi 5's SD card
//! (`src/sdlog.rs`): a region gives sectors only once its header has been
//! seen, and only inside; the header the core writes is the layout
//! `pi5/sdlog.py` reads; the command line names a region only when it is
//! well formed. The driver that goes through the gate: `sd.rs`.

use crate::sdlog::{self, Region, MAGIC};

/// The header `pi5/sdlog.py prepare` writes: MAGIC, the run, ARMED.
fn armed(run: u64) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[..16].copy_from_slice(&MAGIC);
    h[16..24].copy_from_slice(&run.to_le_bytes());
    h
}

#[test]
fn the_command_line_names_the_region_only_when_well_formed() {
    let ok = |s: &str| sdlog::parse(s.as_bytes());
    assert_eq!(ok("coherent_pool=1M 8250.nr_uarts=1 sdlog=532480,2048,18446744073709551615"), Some((532480, 2048, u64::MAX)));
    assert_eq!(ok("sdlog=1,2,3\n"), Some((1, 2, 3)));
    assert_eq!(ok("sdlog=1,2,3\0"), Some((1, 2, 3)));
    for bad in ["", "console=ttyAMA10", "sdlog=", "sdlog=1,2", "sdlog=1,2,3,4", "sdlog=1,,3", "sdlog=-1,2,3", "sdlog=0x10,2,3", "sdlog=1,2,3x", "xsdlog=1,2,3", "sdlog=1,2,18446744073709551616", "sdlog=1,2,99999999999999999999"] {
        assert_eq!(ok(bad), None, "{bad:?}");
    }
}

#[test]
fn the_header_layout_is_the_one_sdlog_py_reads() {
    let h = sdlog::header(0x1122_3344_5566_7788, 0xdead_beef, 0x0102_0304_0506, 77);
    let mut want = [0u8; 512];
    want[..16].copy_from_slice(b"LAB-PI5-SDLOG-01");
    want[16..24].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
    want[24] = 1; // DONE
    want[28..32].copy_from_slice(&0xdead_beefu32.to_le_bytes());
    want[32..40].copy_from_slice(&0x0102_0304_0506u64.to_le_bytes());
    want[40] = 77;
    assert_eq!(h, want);
}

#[test]
fn a_region_gives_sectors_only_once_armed_and_only_inside() {
    let mut g = Region::new(1000, 8).unwrap();
    assert!((0..20).all(|i| g.lba(i).is_none()), "not armed");
    assert!(!g.arm(&armed(4)[..23], 4), "too short to hold a header");
    assert!(!g.arm(&armed(5), 4));
    for k in 0..16 {
        let mut h = armed(4);
        h[k] ^= 0x20;
        assert!(!g.arm(&h, 4), "marker byte {k} differs");
    }
    assert!(g.arm(&armed(4), 4));
    assert_eq!((0..20).map(|i| g.lba(i)).collect::<Vec<_>>(), (0..20).map(|i| (i < 8).then_some(1000 + i)).collect::<Vec<_>>());
    assert!(Region::new(5, 1).is_none() && Region::new(u64::MAX - 3, 4).is_none() && Region::new(u64::MAX - 4, 4).is_some());
}
