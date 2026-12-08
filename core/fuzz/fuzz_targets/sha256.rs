//! The core's SHA-256 (`sha256.rs`, under every signature check) against
//! an independent one (`sha2`): any message, absorbed in any pieces (bytes,
//! big-endian u16 and u32, slices of any length, empty ones too), has the
//! same digest, at every block boundary and padding case.
#![no_main]

use core_fuzz::sha256::Sha256;
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use sha2::Digest;

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let mut s = Sha256::new();
    let mut r = sha2::Sha256::new();
    while !i.done() {
        match i.u8() % 5 {
            0 => {
                let x = i.u8();
                assert!(s.update_u8(x));
                r.update([x]);
            }
            1 => {
                let x = i.u16();
                assert!(s.update_u16(x));
                r.update(x.to_be_bytes());
            }
            2 => {
                let x = i.u64() as u32;
                assert!(s.update_u32(x));
                r.update(x.to_be_bytes());
            }
            3 => {
                // A run of one byte, long enough to cross several blocks.
                let (n, x) = (i.below(300), i.u8());
                let v = vec![x; n];
                assert!(s.update(&v));
                r.update(&v);
            }
            _ => {
                let n = i.below(130);
                let b = i.bytes(n);
                assert!(s.update(b));
                r.update(b);
            }
        }
    }
    assert_eq!(s.finish(), <[u8; 32]>::from(r.finalize()));
});
