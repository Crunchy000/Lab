//! Signed task bundles, from the host side.
//!
//!   bundle keygen KEY                 new ML-DSA-87 release key: KEY (secret seed, 32 bytes) and KEY.pub (public key, 2592 bytes)
//!   bundle sign KEY ELF OUT [--version N] [--heap-kib K] [--ports A,B,..]
//!   bundle check PUB FILE             run the core's own `admit` on FILE
//!
//! The signer is an offline tool: keep KEY off the device. The core only
//! ever holds the public half (`CORE_RELEASE_KEY`, see guest/build.rs).

extern crate alloc;

#[path = "../../../src/bundle.rs"]
#[allow(dead_code)]
mod bundle;

use libcrux_ml_dsa::ml_dsa_87::{self, MLDSA87KeyPair, MLDSA87Signature, MLDSA87VerificationKey};
use std::{fs, process::exit};

type SigningKey = MLDSA87KeyPair;

/// The trusted primitive behind `bundle::sig_verify`, exactly as the core
/// links it (guest/core.rs).
pub fn mldsa_verify(pk: &[u8; bundle::KEY], msg: &[u8], sig: &[u8; bundle::SIG]) -> bool {
    let pk = MLDSA87VerificationKey::new(*pk);
    let sig = MLDSA87Signature::new(*sig);
    ml_dsa_87::verify(&pk, msg, bundle::CONTEXT, &sig).is_ok()
}

fn public(k: &SigningKey) -> [u8; bundle::KEY] {
    *k.verification_key.as_ref()
}

/// The key pair from its 32-byte seed (FIPS 204 KeyGen_internal, xi).
fn from_seed(seed: [u8; 32]) -> SigningKey {
    ml_dsa_87::generate_key_pair(seed)
}

fn urandom<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    let mut f = fs::File::open("/dev/urandom").unwrap_or_else(|_| die("no /dev/urandom"));
    std::io::Read::read_exact(&mut f, &mut b).unwrap_or_else(|_| die("short read from /dev/urandom"));
    b
}

/// Sign `msg` under `ctx` (hedged: fresh randomness each time, FIPS 204's default).
fn sign_msg(key: &SigningKey, msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    let sig = ml_dsa_87::sign(&key.signing_key, msg, ctx, urandom()).unwrap_or_else(|_| die("ML-DSA signing failed"));
    sig.as_ref().to_vec()
}

pub const LIMITS: bundle::Limits = bundle::Limits { max_heap_kib: 64 * 1024, max_payload: 4 << 20, port_lo: 1, port_hi: 65535 };

pub struct Manifest {
    pub version: u64,
    pub heap_kib: u32,
    pub ports: Vec<u16>,
}

/// The bytes the release key signs: header, ports, payload.
pub fn unsigned(m: &Manifest, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&bundle::MAGIC);
    b.extend_from_slice(&m.version.to_le_bytes());
    b.extend_from_slice(&m.heap_kib.to_le_bytes());
    b.extend_from_slice(&(m.ports.len() as u16).to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    for p in &m.ports {
        b.extend_from_slice(&p.to_le_bytes());
    }
    b.extend_from_slice(payload);
    b
}

pub fn sign(key: &SigningKey, m: &Manifest, payload: &[u8]) -> Vec<u8> {
    let mut b = unsigned(m, payload);
    let sig = sign_msg(key, &b, bundle::CONTEXT);
    b.extend_from_slice(&sig);
    b
}

fn die(msg: &str) -> ! {
    eprintln!("bundle: {msg}");
    exit(2)
}

fn read_key(path: &str) -> SigningKey {
    let seed: [u8; 32] = fs::read(path).ok().and_then(|v| v.try_into().ok()).unwrap_or_else(|| die("key must be 32 bytes"));
    from_seed(seed)
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    match a.first().map(String::as_str) {
        Some("keygen") if a.len() == 2 => {
            let seed: [u8; 32] = urandom();
            let k = from_seed(seed);
            fs::write(&a[1], seed).unwrap_or_else(|e| die(&e.to_string()));
            fs::write(format!("{}.pub", a[1]), public(&k)).unwrap_or_else(|e| die(&e.to_string()));
        }
        Some("sign") if a.len() >= 4 => {
            let key = read_key(&a[1]);
            let elf = fs::read(&a[2]).unwrap_or_else(|e| die(&e.to_string()));
            let mut m = Manifest { version: 1, heap_kib: 16 * 1024, ports: Vec::new() };
            let mut rest = a[4..].iter();
            while let Some(flag) = rest.next() {
                let v = rest.next().unwrap_or_else(|| die("flag without a value"));
                match flag.as_str() {
                    "--version" => m.version = v.parse().unwrap_or_else(|_| die("bad --version")),
                    "--heap-kib" => m.heap_kib = v.parse().unwrap_or_else(|_| die("bad --heap-kib")),
                    "--ports" => m.ports = v.split(',').map(|p| p.parse().unwrap_or_else(|_| die("bad --ports"))).collect(),
                    _ => die("unknown flag"),
                }
            }
            fs::write(&a[3], sign(&key, &m, &elf)).unwrap_or_else(|e| die(&e.to_string()));
        }
        Some("check") if a.len() == 3 => {
            let pk: [u8; bundle::KEY] = fs::read(&a[1]).ok().and_then(|v| v.try_into().ok()).unwrap_or_else(|| die("public key must be 2592 bytes"));
            let b = fs::read(&a[2]).unwrap_or_else(|e| die(&e.to_string()));
            match bundle::admit(&b, &pk, LIMITS) {
                Ok(ad) => println!("admitted: version {} heap {} KiB ports {:?} payload {} bytes", ad.version, ad.heap_kib, ad.ports, ad.payload_len),
                Err(why) => {
                    println!("refused: {why:?}");
                    exit(1)
                }
            }
        }
        _ => die("usage: bundle keygen KEY | sign KEY ELF OUT [--version N] [--heap-kib K] [--ports A,B] | check PUB FILE"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bundle::{admit, Reject};

    fn key(n: u8) -> SigningKey {
        from_seed([n; 32])
    }

    fn pk(k: &SigningKey) -> [u8; bundle::KEY] {
        public(k)
    }

    fn sample() -> (SigningKey, Vec<u8>, Vec<u8>) {
        let k = key(7);
        let payload: Vec<u8> = (0..97u8).collect();
        let b = sign(&k, &Manifest { version: 42, heap_kib: 2048, ports: vec![80, 443, 8080] }, &payload);
        (k, b, payload)
    }

    #[test]
    fn signed_bundle_is_admitted_with_its_manifest() {
        let (k, b, payload) = sample();
        let a = admit(&b, &pk(&k), LIMITS).expect("admitted");
        assert_eq!((a.version, a.heap_kib, a.ports.as_slice()), (42, 2048, &[80u16, 443, 8080][..]));
        assert_eq!(&b[a.payload_at..a.payload_at + a.payload_len], &payload[..]);
    }

    #[test]
    fn trailing_bytes_are_ignored() {
        let (k, mut b, _) = sample();
        b.extend_from_slice(&[0xAA; 1000]);
        assert!(admit(&b, &pk(&k), LIMITS).is_ok());
    }

    #[test]
    fn every_flipped_bit_is_refused() {
        let (k, b, _) = sample();
        let pk = pk(&k);
        for i in 0..b.len() {
            for bit in 0..8 {
                let mut t = b.clone();
                t[i] ^= 1 << bit;
                assert!(admit(&t, &pk, LIMITS).is_err(), "byte {i} bit {bit} flipped and still admitted");
            }
        }
    }

    #[test]
    fn every_truncation_is_refused() {
        let (k, b, _) = sample();
        for n in 0..b.len() {
            assert!(admit(&b[..n], &pk(&k), LIMITS).is_err(), "truncated to {n} and still admitted");
        }
    }

    #[test]
    fn another_key_is_refused() {
        let (_, b, _) = sample();
        assert!(matches!(admit(&b, &pk(&key(8)), LIMITS), Err(Reject::BadSignature)));
    }

    #[test]
    fn another_context_is_refused() {
        // The release key's signature over the same bytes, for another purpose.
        let k = key(7);
        let mut b = unsigned(&Manifest { version: 1, heap_kib: 1, ports: vec![] }, b"x");
        let sig = sign_msg(&k, &b, b"something else");
        b.extend_from_slice(&sig);
        assert!(matches!(admit(&b, &pk(&k), LIMITS), Err(Reject::BadSignature)));
    }

    #[test]
    fn signed_but_over_limits_is_refused() {
        let k = key(7);
        let over = [
            Manifest { version: 1, heap_kib: LIMITS.max_heap_kib + 1, ports: vec![] },
            Manifest { version: 1, heap_kib: 0, ports: vec![] },
            Manifest { version: 1, heap_kib: 1, ports: vec![0] },
            Manifest { version: 1, heap_kib: 1, ports: vec![80, 80] },
            Manifest { version: 1, heap_kib: 1, ports: vec![443, 80] },
        ];
        for m in over {
            assert!(matches!(admit(&sign(&k, &m, b"x"), &pk(&k), LIMITS), Err(Reject::OverLimits)), "{:?}", m.ports);
        }
        let ports17: Vec<u16> = (1..=17).collect();
        let m = Manifest { version: 1, heap_kib: 1, ports: ports17 };
        assert!(matches!(admit(&sign(&k, &m, b"x"), &pk(&k), LIMITS), Err(Reject::Malformed)));
        assert!(matches!(admit(&sign(&k, &Manifest { version: 1, heap_kib: 1, ports: vec![] }, b""), &pk(&k), LIMITS), Err(Reject::OverLimits)));
    }

    #[test]
    fn lying_lengths_are_refused() {
        let (k, b, _) = sample();
        for (at, v) in [(24usize, u32::MAX), (24, 98), (24, 96), (20, 4), (20, 0xffff)] {
            let mut t = b.clone();
            if at == 20 {
                t[20..22].copy_from_slice(&(v as u16).to_le_bytes());
            } else {
                t[at..at + 4].copy_from_slice(&v.to_le_bytes());
            }
            assert!(admit(&t, &pk(&k), LIMITS).is_err());
        }
    }

    #[test]
    fn random_bytes_are_refused() {
        let pk = pk(&key(7));
        let mut x: u64 = 0x9e3779b97f4a7c15;
        for n in 0..4000usize {
            let mut v = Vec::with_capacity(n % 300);
            for _ in 0..n % 300 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                v.push(x as u8);
            }
            if n % 2 == 0 && v.len() >= 32 {
                v[..8].copy_from_slice(&bundle::MAGIC); // get past the magic
                v[20..32].fill(0);
            }
            assert!(admit(&v, &pk, LIMITS).is_err());
        }
    }

    /// libcrux against an independent implementation (RustCrypto ml-dsa):
    /// the same seed gives the same public key (FIPS 204 KeyGen is
    /// deterministic), and each verifies the other's signatures.
    #[test]
    fn agrees_with_an_independent_implementation() {
        use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Seed, Signature, VerifyingKey};
        for n in 0..4u8 {
            let seed = [n.wrapping_mul(37) ^ 0x5a; 32];
            let ours = from_seed(seed);
            let theirs = ml_dsa::SigningKey::<MlDsa87>::from_seed(&Seed::from(seed));
            let their_pk = theirs.expanded_key().verifying_key().encode();
            assert_eq!(&their_pk[..], &pk(&ours)[..], "public keys differ for seed {n}");
            let msg = unsigned(&Manifest { version: n as u64, heap_kib: 1, ports: vec![] }, b"payload");
            // ours signs, theirs verifies
            let sig = sign_msg(&ours, &msg, bundle::CONTEXT);
            let vk = VerifyingKey::<MlDsa87>::decode(&EncodedVerifyingKey::<MlDsa87>::try_from(&their_pk[..]).unwrap());
            let s = Signature::<MlDsa87>::decode(&EncodedSignature::<MlDsa87>::try_from(&sig[..]).unwrap()).unwrap();
            assert!(vk.verify_with_context(&msg, bundle::CONTEXT, &s));
            // theirs signs, ours verifies (and refuses a flipped bit)
            let mut sig2: [u8; bundle::SIG] = [0; bundle::SIG];
            sig2.copy_from_slice(&theirs.expanded_key().sign_deterministic(&msg, bundle::CONTEXT).unwrap().encode());
            assert!(mldsa_verify(&pk(&ours), &msg, &sig2));
            sig2[100] ^= 1;
            assert!(!mldsa_verify(&pk(&ours), &msg, &sig2));
        }
    }
}
