//! RFC 8554's HSS/LMS verification with SHA-256, written from the RFC
//! (algorithms 4b, 6a and section 6.3) as plainly as it reads, on an
//! independent SHA-256 (`sha2`): the reference the `lms` and `bundle`
//! targets check `../src/lms.rs` against. Total: any bytes give an answer.
//! Also a signer (`hbs-lms`, a third implementation) for valid signatures.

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

/// A stateful HSS signer (`hbs-lms`): two levels of height 5 with LM-OTS
/// W1, the fastest to sign. A key signs 1024 times; after that a new key
/// takes its place (so `pk` can change between calls).
pub struct Signer {
    sk: hbs_lms::SigningKey<hbs_lms::Sha256_256>,
    pub pk: [u8; 60],
    seed: u8,
}

impl Default for Signer {
    fn default() -> Self {
        Self::new()
    }
}

impl Signer {
    pub fn new() -> Signer {
        Self::with_seed(1)
    }
    fn with_seed(seed: u8) -> Signer {
        use hbs_lms::{HssParameter, LmotsAlgorithm, LmsAlgorithm, Seed, Sha256_256};
        let p = HssParameter::<Sha256_256>::new(LmotsAlgorithm::LmotsW1, LmsAlgorithm::LmsH5);
        let (sk, pk) = hbs_lms::keygen::<Sha256_256>(&[p, p], &Seed::from([seed; 32]), None).unwrap();
        Signer { sk, pk: pk.as_slice().try_into().unwrap(), seed }
    }
    /// The length of every signature this signer makes.
    pub const SIG_LEN: usize = 4 + 2 * (4 + 4 + 32 * 266 + 4 + 32 * 5) + 56;
    pub fn sign(&mut self, msg: &[u8]) -> Vec<u8> {
        use hbs_lms::signature::SignerMut;
        loop {
            match self.sk.try_sign(msg) {
                Ok(s) => return s.as_ref().to_vec(),
                Err(_) => *self = Self::with_seed(self.seed.wrapping_add(1)),
            }
        }
    }
}
