//! The admission check for signed bundles (`bundle.rs`) against its
//! specification read plainly (`admissible`: well formed, within the
//! limits, signed by the key), with RFC 8554's verification written here
//! (`core_fuzz::rfc8554`) for the signature. Bundles are built from the
//! input around a header worth testing (fields at and past every limit,
//! ports out of order or out of range), mostly signed for real by a key the
//! target holds, sometimes with the signature broken, cut, misplaced or
//! under another key; or are any bytes at all. `admit` must give the same
//! answer for the same reason, and on success the same manifest.
#![no_main]

use core_fuzz::bundle::{self, Admitted, Limits, Reject, HDR, MAGIC, MAX_PORTS, MAX_SIG};
use core_fuzz::rfc8554::{self, Signer};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;
use std::sync::Mutex;

static SIGNER: Mutex<Option<Signer>> = Mutex::new(None);

/// The deployed core's limits (guest/core.rs BUNDLE_LIMITS), or others.
fn limits(i: &mut Input) -> Limits {
    let deployed = Limits { max_heap_kib: 64 * 1024, max_mem_units: 14, max_payload: 0x400_0000 - 4096, port_lo: 1, port_hi: 65535 };
    match i.below(4) {
        0 | 1 => deployed,
        2 => Limits { max_heap_kib: 0, max_mem_units: 0, max_payload: 0, port_lo: 0, port_hi: 0 },
        _ => Limits {
            max_heap_kib: i.u16() as u32,
            max_mem_units: i.u8() as u16,
            max_payload: i.u16() as u32,
            port_lo: i.u16(),
            port_hi: i.u16(),
        },
    }
}

fn le(b: &[u8], at: usize, n: usize) -> u64 {
    let mut v = [0u8; 8];
    v[..n].copy_from_slice(&b[at..at + n]);
    u64::from_le_bytes(v)
}

#[derive(Debug, PartialEq)]
enum R {
    Ok { version: u64, heap: u32, units: u16, ports: Vec<u16>, at: usize, len: usize },
    Malformed,
    BadSignature,
    OverLimits,
}

fn reference(b: &[u8], key: &[u8; 60], lim: Limits) -> R {
    if b.len() < HDR || b[..8] != MAGIC {
        return R::Malformed;
    }
    let (n, p, s) = (le(b, 20, 2) as usize, le(b, 24, 4) as usize, le(b, 28, 4) as usize);
    if s == 0 || s > MAX_SIG || n > MAX_PORTS {
        return R::Malformed;
    }
    let signed = HDR + 2 * n + p;
    if signed + s > b.len() {
        return R::Malformed;
    }
    if !rfc8554::hss(key, &b[signed..signed + s], &b[..signed]) {
        return R::BadSignature;
    }
    let (heap, units) = (le(b, 16, 4) as u32, le(b, 22, 2) as u16);
    let ports: Vec<u16> = (0..n).map(|k| le(b, HDR + 2 * k, 2) as u16).collect();
    if heap == 0 || heap > lim.max_heap_kib || units > lim.max_mem_units || p == 0 || p > lim.max_payload as usize {
        return R::OverLimits;
    }
    if ports.iter().any(|&q| q < lim.port_lo || q > lim.port_hi) || ports.windows(2).any(|w| w[0] >= w[1]) {
        return R::OverLimits;
    }
    R::Ok { version: le(b, 8, 8), heap, units, ports, at: HDR + 2 * n, len: p }
}

fn of(r: Result<Admitted, Reject>) -> R {
    match r {
        Ok(a) => R::Ok {
            version: a.version,
            heap: a.heap_kib,
            units: a.mem_units,
            ports: a.ports,
            at: a.payload_at,
            len: a.payload_len,
        },
        Err(Reject::Malformed) => R::Malformed,
        Err(Reject::BadSignature) => R::BadSignature,
        Err(Reject::OverLimits) => R::OverLimits,
    }
}

/// A value at or near a limit, or any.
fn near(i: &mut Input, lim: u64, max: u64) -> u64 {
    let v = match i.below(7) {
        0 => 0,
        1 => 1,
        2 => lim,
        3 => lim + 1,
        4 => lim.saturating_sub(1),
        5 => max,
        _ => i.u64() & max,
    };
    v.min(max)
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let lim = limits(&mut i);
    let mut g = SIGNER.lock().unwrap();
    let signer = g.get_or_insert_with(Signer::new);
    let mut key = signer.pk;
    let b: Vec<u8> = if i.below(8) == 0 {
        i.rest().to_vec()
    } else {
        // The manifest.
        let n = match i.below(4) {
            0 => i.below(MAX_PORTS + 1),
            1 => MAX_PORTS + 1 + i.below(4),
            2 => 0,
            _ => 1 + i.below(3),
        };
        let mut ports: Vec<u16> = Vec::new();
        let mut q = lim.port_lo;
        for _ in 0..n {
            q = match i.below(6) {
                0 => q,
                1 => q.wrapping_sub(1),
                2 => lim.port_hi.wrapping_add(i.below(2) as u16),
                3 => lim.port_lo.wrapping_sub(i.below(2) as u16),
                4 => i.u16(),
                _ => q.wrapping_add(1 + i.below(100) as u16),
            };
            ports.push(q);
        }
        let plen = match i.below(4) {
            0 => 0,
            1 => i.below(64),
            2 => lim.max_payload as usize + i.below(2),
            _ => 1 + i.below(4096),
        }
        .min(1 << 16);
        let heap = near(&mut i, lim.max_heap_kib as u64, u32::MAX as u64) as u32;
        let units = near(&mut i, lim.max_mem_units as u64, u16::MAX as u64) as u16;
        let slen_mode = i.below(8);
        let mut b = Vec::new();
        b.extend(MAGIC);
        if i.below(32) == 0 {
            let k = i.below(8);
            b[k] ^= 1 << (i.u8() % 8);
        }
        b.extend(i.u64().to_le_bytes());
        b.extend(heap.to_le_bytes());
        b.extend((ports.len() as u16).to_le_bytes());
        b.extend(units.to_le_bytes());
        let plen_field = if i.below(16) == 0 { i.u64() as u32 } else { plen as u32 };
        b.extend(plen_field.to_le_bytes());
        let slen = match slen_mode {
            0 => 0,
            1 => MAX_SIG as u32 + 1,
            2 => Signer::SIG_LEN as u32 - 1,
            3 => Signer::SIG_LEN as u32 + 1 + i.below(8) as u32,
            4 => i.u64() as u32,
            _ => Signer::SIG_LEN as u32,
        };
        b.extend(slen.to_le_bytes());
        for q in &ports {
            b.extend(q.to_le_bytes());
        }
        let fill = i.u8();
        b.extend((0..plen).map(|k| fill.wrapping_add(k as u8)));
        // The signature over everything so far.
        match i.below(8) {
            0 => {
                let n = i.below(Signer::SIG_LEN + 64);
                b.extend(i.bytes(n));
            }
            m => {
                let mut sig = signer.sign(&b);
                assert_eq!(sig.len(), Signer::SIG_LEN);
                match m {
                    1 => {
                        let k = i.below(sig.len());
                        sig[k] ^= 1 << (i.u8() % 8);
                    }
                    2 => {
                        let k = i.below(sig.len());
                        sig.truncate(k);
                    }
                    3 => key[i.below(60)] ^= 1 << (i.u8() % 8),
                    4 => {
                        // Signed, then the signed bytes changed.
                        let k = i.below(b.len());
                        b[k] ^= 1 << (i.u8() % 8);
                    }
                    _ => {}
                }
                b.extend(sig);
                let n = i.below(4) * 8;
                b.extend(i.bytes(n));
            }
        }
        b
    };
    let want = reference(&b, &key, lim);
    let got = of(bundle::admit(&b, &key, lim));
    assert_eq!(got, want);
    if let R::Ok { at, len, .. } = got {
        assert!(at + len + le(&b, 28, 4) as usize <= b.len());
    }
});
