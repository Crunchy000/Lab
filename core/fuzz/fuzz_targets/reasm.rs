//! Fragment reassembly (`ip::Reasm::add`) against a model: blocks of 8 bytes,
//! first fragment to cover a block wins, a rejected fragment changes
//! nothing, and the datagram is complete exactly when its last fragment has
//! been seen and every block up to it is present. Also `frag_at` tiles.
#![no_main]

use core_fuzz::{ip, Input};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let mut r = ip::Reasm::new();
    // Model: which byte came from which fragment (first wins per block).
    let mut have = vec![false; ip::BLOCKS];
    let mut bytes = vec![0u8; ip::MAX_IP_PAYLOAD];
    let mut total = 0usize;
    for n in 0..32u8 {
        if i.done() {
            break;
        }
        let blk = i.below(ip::BLOCKS + 8);
        let off = if i.u8() < 8 { blk * 8 + 3 } else { blk * 8 };
        let more = i.bool();
        let len = match i.u8() % 4 {
            0 => i.below(64) * 8,
            1 => i.below(1500),
            2 => ip::FRAG_PAYLOAD,
            _ => i.below(ip::MAX_IP_PAYLOAD + 16),
        };
        let payload: Vec<u8> = (0..len).map(|k| n.wrapping_mul(31).wrapping_add(k as u8)).collect();
        let before = (r.data.clone(), r.have.clone(), r.total);

        // What the model expects.
        let end = off + len;
        let rejected = len == 0 || off % 8 != 0 || end > ip::MAX_IP_PAYLOAD || (more && len % 8 != 0)
            || (!more && total != 0 && total != end) || (more && total != 0 && end >= total);
        let got = r.add(off, more, &payload);
        if rejected {
            assert!(got == ip::Add::Rejected, "fragment off={off} len={len} more={more} should be rejected");
            assert!((r.data.clone(), r.have.clone(), r.total) == before, "a rejected fragment changed the state");
            continue;
        }
        assert!(got != ip::Add::Rejected, "fragment off={off} len={len} more={more} rejected");
        for b in off / 8..(end + 7) / 8 {
            if !have[b] {
                have[b] = true;
                for k in b * 8..((b + 1) * 8).min(end) {
                    bytes[k] = payload[k - off];
                }
            }
        }
        if !more {
            total = end;
        }
        assert_eq!(r.total, total);
        assert_eq!(r.have, have, "blocks present differ");
        for b in 0..ip::BLOCKS {
            if have[b] {
                assert_eq!(r.data[b * 8..b * 8 + 8], bytes[b * 8..b * 8 + 8], "block {b} holds other bytes than the first fragment to cover it");
            }
        }
        let complete = total > 0 && (0..(total + 7) / 8).all(|b| have[b]);
        assert_eq!(got == ip::Add::Complete, complete, "complete");
    }

    // Fragmenting: pieces at multiples of 8 that tile the payload.
    let t = 1 + i.below(ip::MAX_IP_PAYLOAD);
    let n = ip::frag_count(t);
    let mut at = 0;
    for k in 0..n {
        let (off, len, more) = ip::frag_at(t, k);
        assert!(off == at && off % 8 == 0 && len > 0 && len <= ip::FRAG_PAYLOAD && more == (k + 1 < n));
        at += len;
    }
    assert_eq!(at, t);
});
