//! `egress::frame_ok`: a message an app hands the core to send (`0x1005`: a
//! kind byte, 1, then an Ethernet frame) is let out exactly when the
//! reference says it is our own: no longer than one Ethernet frame, from our
//! MAC, and IPv4 from our address or ARP with us as the sender.
#![no_main]

use core_fuzz::{egress, Input};
use libfuzzer_sys::fuzz_target;

const OUR: [u8; 4] = [10, 0, 2, 15];
const MAC: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];

fn frame_ok(m: &[u8]) -> bool {
    if m.len() < 15 || m.len() > 1515 || m[0] != 1 {
        return false;
    }
    let f = &m[1..];
    if f[6..12] != MAC {
        return false;
    }
    match (f[12], f[13]) {
        (8, 0) => f.len() >= 34 && f[26..30] == OUR,
        (8, 6) => f.len() >= 42 && f[22..28] == MAC && f[28..32] == OUR,
        _ => false,
    }
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let mode = i.u8();
    let mut m = i.rest().to_vec();
    if mode & 1 == 1 && m.len() >= 43 {
        m[0] = 1;
        if mode & 2 == 2 { m[7..13].copy_from_slice(&MAC) }
        if mode & 4 == 4 { m[13..15].copy_from_slice(&[8, (mode >> 3) & 6]) }
        if mode & 64 == 64 { m[27..31].copy_from_slice(&OUR) }
        if mode & 128 == 128 { m[23..29].copy_from_slice(&MAC); m[29..33].copy_from_slice(&OUR) }
    }
    assert_eq!(egress::frame_ok(&m, OUR, MAC), frame_ok(&m), "frame decision for {:02x?}", &m[..m.len().min(48)]);
});
