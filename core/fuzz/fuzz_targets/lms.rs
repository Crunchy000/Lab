//! The HSS/LMS signature check behind every signed bundle (`lms.rs`)
//! against a verifier written here from RFC 8554 (algorithms 4b, 6a and
//! 6), with an independent SHA-256 (`sha2`). The keys and signatures come
//! from a third implementation, `hbs-lms`, which signs (its own verifier
//! panics on some malformed signatures, so it is not the reference). Valid signatures (RFC 8554's own test
//! cases, and keys of every LM-OTS type, heights 5 and 10, one to three
//! levels) are broken one field or bit at a time, cut short, lengthened,
//! swapped between keys or replaced by the input; `hss_verify` must agree
//! with `hbs-lms` on every one, wherever the signature and message sit in
//! their buffers. The proofs cover memory safety and termination; this is
//! the check that it computes RFC 8554's verification.
#![no_main]

use core_fuzz::lms;
use core_fuzz::Input;
use hbs_lms::signature::SignerMut;
use hbs_lms::{HssParameter, LmotsAlgorithm as W, LmsAlgorithm as H, Seed, Sha256_256};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

#[allow(dead_code)]
#[path = "../../tools/bundle/src/rfc8554.rs"]
mod rfc8554;

struct Case {
    pk: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
}

fn hex(lines: &[&str]) -> Vec<u8> {
    let s: String = lines.concat();
    (0..s.len() / 2).map(|k| u8::from_str_radix(&s[2 * k..2 * k + 2], 16).unwrap()).collect()
}

fn cases() -> &'static Vec<Case> {
    static C: OnceLock<Vec<Case>> = OnceLock::new();
    C.get_or_init(|| {
        use rfc8554::*;
        let mut v = vec![
            Case { pk: hex(TC1_PUBLIC_KEY), msg: hex(TC1_MESSAGE), sig: hex(TC1_SIGNATURE) },
            Case { pk: hex(TC2_PUBLIC_KEY), msg: hex(TC2_MESSAGE), sig: hex(TC2_SIGNATURE) },
        ];
        let keys: [&[(W, H)]; 5] = [
            &[(W::LmotsW1, H::LmsH5)],
            &[(W::LmotsW2, H::LmsH5), (W::LmotsW8, H::LmsH5)],
            &[(W::LmotsW4, H::LmsH5), (W::LmotsW1, H::LmsH5), (W::LmotsW2, H::LmsH5)],
            &[(W::LmotsW4, H::LmsH10)],
            &[(W::LmotsW8, H::LmsH5), (W::LmotsW4, H::LmsH5)],
        ];
        for (k, levels) in keys.iter().enumerate() {
            let params: Vec<HssParameter<Sha256_256>> = levels.iter().map(|&(w, h)| HssParameter::new(w, h)).collect();
            let (mut sk, pk) = hbs_lms::keygen::<Sha256_256>(&params, &Seed::from([k as u8 + 1; 32]), None).unwrap();
            for msg in [&b""[..], b"LABPKG01", &[0xa5; 100][..]] {
                let sig = sk.try_sign(msg).unwrap();
                v.push(Case { pk: pk.as_slice().to_vec(), msg: msg.to_vec(), sig: sig.as_ref().to_vec() });
            }
        }
        for c in &v {
            assert!(rfc::hss(&c.pk, &c.sig, &c.msg));
            assert!(lms::hss_verify(&c.pk, &c.sig, 0, c.sig.len(), &c.msg, 0, c.msg.len()));
        }
        v
    })
}

/// A 4-byte big-endian field worth putting somewhere: a type, a level
/// count, a leaf number at a tree's edge, or any.
fn field(i: &mut Input) -> u32 {
    match i.below(6) {
        0 => i.below(11) as u32,
        1 => [31, 32, 1023, 1024, 0x200_0000][i.below(5)],
        2 => u32::MAX - i.below(2) as u32,
        3 => 1 << (i.u8() % 32),
        _ => u32::from_le_bytes([i.u8(), i.u8(), i.u8(), i.u8()]),
    }
}

fn flip(b: &mut [u8], i: &mut Input) {
    if !b.is_empty() {
        let k = i.below(b.len());
        b[k] ^= 1 << (i.u8() % 8);
    }
}

/// RFC 8554's verification, as the RFC writes it: parse, then check.
mod rfc {
    use sha2::{Digest, Sha256};

    fn u32_at(b: &[u8], at: usize) -> Option<u32> {
        Some(u32::from_be_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
    }

    /// LM-OTS (w, p, ls), Table 1.
    fn ots(t: u32) -> Option<(u32, usize, u32)> {
        match t {
            1 => Some((1, 265, 7)),
            2 => Some((2, 133, 6)),
            3 => Some((4, 67, 4)),
            4 => Some((8, 34, 0)),
            _ => None,
        }
    }

    /// LMS h, Table 2.
    fn height(t: u32) -> Option<usize> {
        match t {
            5..=9 => Some(5 * (t as usize - 4)),
            _ => None,
        }
    }

    fn h(parts: &[&[u8]]) -> [u8; 32] {
        let mut s = Sha256::new();
        for p in parts {
            s.update(p);
        }
        s.finalize().into()
    }

    /// coef(S, i, w), section 3.1.3.
    fn coef(s: &[u8], i: usize, w: u32) -> u32 {
        let mask = (1u32 << w) - 1;
        let byte = s[i * w as usize / 8] as u32;
        let shift = 8 - (w * (i as u32 % (8 / w)) + w);
        mask & (byte >> shift)
    }

    /// The length of the LMS signature at the start of `b`, from its own types.
    fn lms_len(b: &[u8]) -> Option<usize> {
        let (_, p, _) = ots(u32_at(b, 4)?)?;
        let lt = u32_at(b, 8 + 32 * (p + 1))?;
        Some(4 + 4 + 32 * (p + 1) + 4 + 32 * height(lt)?)
    }

    /// Algorithm 6a: the LMS signature `sig` (exactly) of `msg` under the
    /// LMS public key `pk` (56 bytes).
    pub fn lms(pk: &[u8], sig: &[u8], msg: &[u8]) -> bool {
        let (Some(lt), Some(ot)) = (u32_at(pk, 0), u32_at(pk, 4)) else { return false };
        let (Some(hh), Some((w, p, ls))) = (height(lt), ots(ot)) else { return false };
        let (id, t1) = (&pk[8..24], &pk[24..56]);
        if sig.len() != 4 + 4 + 32 * (p + 1) + 4 + 32 * hh {
            return false;
        }
        let q = u32_at(sig, 0).unwrap();
        if u32_at(sig, 4) != Some(ot) || u32_at(sig, 8 + 32 * (p + 1)) != Some(lt) || q as u64 >= 1u64 << hh {
            return false;
        }
        // Algorithm 4b: the candidate LM-OTS public key.
        let c = &sig[8..40];
        let qb = q.to_be_bytes();
        let mut qq = h(&[id, &qb, &[0x81, 0x81], c, msg]).to_vec();
        let mut sum: u32 = 0;
        for i in 0..32 * 8 / w as usize {
            sum += (1 << w) - 1 - coef(&qq, i, w);
        }
        qq.extend(((sum << ls) as u16).to_be_bytes());
        let mut z = Vec::new();
        for i in 0..p {
            let mut tmp: [u8; 32] = sig[40 + 32 * i..72 + 32 * i].try_into().unwrap();
            for j in coef(&qq, i, w)..(1 << w) - 1 {
                tmp = h(&[id, &qb, &(i as u16).to_be_bytes(), &[j as u8], &tmp]);
            }
            z.extend(tmp);
        }
        let kc = h(&[id, &qb, &[0x80, 0x80], &z]);
        // The path to the root.
        let path = &sig[8 + 32 * (p + 1) + 4..];
        let mut node = (1u32 << hh) + q;
        let mut tmp = h(&[id, &node.to_be_bytes(), &[0x82, 0x82], &kc]);
        let mut k = 0;
        while node > 1 {
            let sib = &path[32 * k..32 * k + 32];
            let up = (node / 2).to_be_bytes();
            tmp = if node % 2 == 1 { h(&[id, &up, &[0x83, 0x83], sib, &tmp]) } else { h(&[id, &up, &[0x83, 0x83], &tmp, sib]) };
            node /= 2;
            k += 1;
        }
        tmp == t1
    }

    /// Section 6.3: the HSS signature `sig` (exactly) of `msg` under `pk`.
    pub fn hss(pk: &[u8], sig: &[u8], msg: &[u8]) -> bool {
        if pk.len() != 60 {
            return false;
        }
        let (Some(l), Some(nspk)) = (u32_at(pk, 0), u32_at(sig, 0)) else { return false };
        if !(1..=8).contains(&l) || nspk != l - 1 {
            return false;
        }
        let mut key = pk[4..60].to_vec();
        let mut rest = &sig[4..];
        for _ in 0..nspk {
            let Some(n) = lms_len(rest) else { return false };
            if rest.len() < n + 56 {
                return false;
            }
            let (s, next) = (&rest[..n], &rest[n..n + 56]);
            if !lms(&key, s, next) {
                return false;
            }
            key = next.to_vec();
            rest = &rest[n + 56..];
        }
        lms(&key, rest, msg)
    }
}

fuzz_target!(|data: &[u8]| {
    let cs = cases();
    let mut i = Input(data);
    let c = &cs[i.below(cs.len())];
    let (mut pk, mut msg, mut sig) = (c.pk.clone(), c.msg.clone(), c.sig.clone());
    let mut steps = 0;
    while !i.done() && steps < 4 {
        steps += 1;
        match i.u8() % 12 {
            0 | 1 => flip(&mut sig, &mut i),
            2 => flip(&mut pk, &mut i),
            3 => flip(&mut msg, &mut i),
            4 => {
                let k = i.below(sig.len() + 1);
                sig.truncate(k);
            }
            5 => {
                let n = i.below(64);
                sig.extend(i.bytes(n));
            }
            6 | 7 => {
                // A field of the signature: 4-byte aligned, near the start
                // (levels, q, types) or anywhere.
                let at = if i.bool() { i.below(16) * 4 } else { i.below(sig.len() / 4 + 1) * 4 };
                let v = field(&mut i).to_be_bytes();
                if at + 4 <= sig.len() {
                    sig[at..at + 4].copy_from_slice(&v);
                }
            }
            8 => {
                let at = i.below(3) * 4;
                let v = field(&mut i).to_be_bytes();
                pk[at..at + 4].copy_from_slice(&v);
            }
            9 => sig = cs[i.below(cs.len())].sig.clone(),
            10 => pk = cs[i.below(cs.len())].pk.clone(),
            _ => {
                // Anything at all, from here on.
                let n = i.below(80);
                pk = i.bytes(n).to_vec();
                let n = i.below(64);
                msg = i.bytes(n).to_vec();
                sig = i.rest().to_vec();
            }
        }
    }
    let want = rfc::hss(&pk, &sig, &msg);
    // The same signature and message somewhere inside larger buffers.
    let (sp, mp) = (data.len() % 7, data.len() % 5);
    let mut sb = vec![0x5a; sp];
    sb.extend(&sig);
    sb.extend([0xa5; 9]);
    let mut mb = vec![0x3c; mp];
    mb.extend(&msg);
    mb.extend([0xc3; 3]);
    assert_eq!(lms::hss_verify(&pk, &sb, sp, sig.len(), &mb, mp, msg.len()), want);
    assert_eq!(lms::hss_verify(&pk, &sig, 0, sig.len(), &msg, 0, msg.len()), want);
});
