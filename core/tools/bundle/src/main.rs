//! Signed task bundles, from the host side.
//!
//!   bundle keygen KEY                 new HSS/LMS release key: KEY (secret, stateful) and KEY.pub (public key, 60 bytes)
//!   bundle sign KEY ELF OUT [--version N] [--heap-kib K] [--mem-mib M] [--ports A,B,..]
//!   bundle check PUB FILE             run the core's own `admit` on FILE
//!   bundle update KEY ELF OUT --target P [--version N]
//!                                     a tenant's program update for its control task
//!                                     (guest/linux/control), signed by the tenant's (HSS/LMS) key
//!
//!   bundle deploy KEY ZIP NAME OUT [--version N]
//!                                     a registry tenant's code (a zip with app.py or app.js) for the
//!                                     deploy service (guest/linux/deploy), signed by the tenant's key;
//!                                     the version is the time in milliseconds unless given
//!   bundle rollback KEY SHA256 NAME OUT [--version N]
//!                                     point the tenant back at a zip deployed before
//!
//! The signer is an offline tool: keep KEY off the device. The core only
//! ever holds the public half (`CORE_RELEASE_KEY`, see guest/build.rs).
//!
//! HSS/LMS keys are stateful: each signature uses up one one-time key, and
//! signing twice with the same one breaks the scheme. So `sign` writes the
//! advanced private key back to KEY (and syncs it) *before* it writes the
//! bundle, and a KEY copied, restored from a backup or shared between two
//! signers is unsafe. The default key (2 levels of height 10, Winternitz 4)
//! makes 2^20 (about a million) signatures.

extern crate alloc;

#[path = "../../../src/bundle.rs"]
#[allow(dead_code)]
mod bundle;
#[path = "../../../src/lms.rs"]
#[allow(dead_code)]
mod lms;
#[path = "../../../src/sha256.rs"]
#[allow(dead_code)]
mod sha256;
#[cfg(test)]
mod rfc8554;

use hbs_lms::{signature::SignerMut, HssParameter, LmotsAlgorithm, LmsAlgorithm, Seed, Sha256_256};
use std::{fs, io::Write, process::exit};

type SigningKey = hbs_lms::SigningKey<Sha256_256>;

/// The release key's shape: two levels, each an LMS tree of height 10 with
/// Winternitz parameter 4 (SHA-256, n = 32). Signatures are 5076 bytes.
fn params() -> [HssParameter<Sha256_256>; 2] {
    [HssParameter::new(LmotsAlgorithm::LmotsW4, LmsAlgorithm::LmsH10), HssParameter::new(LmotsAlgorithm::LmotsW4, LmsAlgorithm::LmsH10)]
}

/// A new key pair from a 32-byte seed.
fn keygen(params: &[HssParameter<Sha256_256>], seed: [u8; 32]) -> (SigningKey, Vec<u8>) {
    let (sk, pk) = hbs_lms::keygen::<Sha256_256>(params, &Seed::from(seed), None).unwrap_or_else(|_| die("key generation failed"));
    (sk, pk.as_slice().to_vec())
}

fn urandom<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    let mut f = fs::File::open("/dev/urandom").unwrap_or_else(|_| die("no /dev/urandom"));
    std::io::Read::read_exact(&mut f, &mut b).unwrap_or_else(|_| die("short read from /dev/urandom"));
    b
}

/// Sign `msg`, advancing `key` (it must be saved before the signature is used).
fn sign_msg(key: &mut SigningKey, msg: &[u8]) -> Vec<u8> {
    let sig = key.try_sign(msg).unwrap_or_else(|_| die("signing failed (is the key used up?)"));
    sig.as_ref().to_vec()
}

pub const LIMITS: bundle::Limits = bundle::Limits { max_heap_kib: 64 * 1024, max_mem_units: 14, max_payload: 4 << 20, port_lo: 1, port_hi: 65535 };

pub struct Manifest {
    pub version: u64,
    pub heap_kib: u32,
    /// 64 MiB units of memory (0: the core's default of one).
    pub mem_units: u16,
    pub ports: Vec<u16>,
}

/// The bytes the release key signs (header, ports, payload), for a
/// signature of `sig_len` bytes.
pub fn unsigned(m: &Manifest, payload: &[u8], sig_len: usize) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&bundle::MAGIC);
    b.extend_from_slice(&m.version.to_le_bytes());
    b.extend_from_slice(&m.heap_kib.to_le_bytes());
    b.extend_from_slice(&(m.ports.len() as u16).to_le_bytes());
    b.extend_from_slice(&m.mem_units.to_le_bytes());
    b.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    b.extend_from_slice(&(sig_len as u32).to_le_bytes());
    for p in &m.ports {
        b.extend_from_slice(&p.to_le_bytes());
    }
    b.extend_from_slice(payload);
    b
}

/// The length of every signature `key` makes: an HSS signature's length
/// depends only on the key's parameters.
fn sig_len(key: &SigningKey) -> usize {
    let mut probe = key.clone(); // a throwaway copy: this signature is never used
    sign_msg(&mut probe, b"length probe").len()
}

pub fn sign(key: &mut SigningKey, m: &Manifest, payload: &[u8]) -> Vec<u8> {
    let mut b = unsigned(m, payload, sig_len(key));
    let sig = sign_msg(key, &b);
    assert_eq!(&b[28..32], &(sig.len() as u32).to_le_bytes());
    b.extend_from_slice(&sig);
    b
}

/// A tenant's signed program update (guest/linux/control): load `payload`
/// into process `target`. The signed bytes start with their own magic, so a
/// signature over a bundle ("LABPKG01") is never one over an update.
pub fn update(key: &mut SigningKey, version: u64, target: u32, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(b"LABUPD01");
    b.extend_from_slice(&version.to_le_bytes());
    b.extend_from_slice(&target.to_le_bytes());
    b.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    b.extend_from_slice(payload);
    let sig = sign_msg(key, &b);
    b.extend_from_slice(&sig);
    b
}

/// A tenant's signed request for a process's log (guest/linux/control):
/// the control task's one-time `nonce`, the process, and the byte to start
/// from. Its own magic, so it is never an update or a bundle.
pub fn log_request(key: &mut SigningKey, nonce: &[u8; 16], target: u32, cursor: u64) -> Vec<u8> {
    request(key, b"LABLOG01", nonce, target, cursor)
}

/// A tenant's signed request for its processes' state and counters: the
/// same layout under its own magic, so neither request passes for the other.
pub fn stats_request(key: &mut SigningKey, nonce: &[u8; 16]) -> Vec<u8> {
    request(key, b"LABSTA01", nonce, 0, 0)
}

/// A registry tenant's signed request for its log (`src/logauth.rs`): the
/// nonce the core gave the relaying control task, a cursor, its name.
pub fn tenant_log_request(key: &mut SigningKey, nonce: &[u8; 16], name: &str, cursor: u64) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(b"LABTLG01");
    b.extend_from_slice(nonce);
    b.extend_from_slice(&cursor.to_le_bytes());
    let mut n = [0u8; 64];
    n[..name.len()].copy_from_slice(name.as_bytes());
    b.extend_from_slice(&n);
    let sig = sign_msg(key, &b);
    b.extend_from_slice(&sig);
    b
}

fn request(key: &mut SigningKey, magic: &[u8; 8], nonce: &[u8; 16], target: u32, cursor: u64) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(magic);
    b.extend_from_slice(nonce);
    b.extend_from_slice(&target.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&cursor.to_le_bytes());
    let sig = sign_msg(key, &b);
    b.extend_from_slice(&sig);
    b
}

/// A deploy message (`codezip::msg`): its signed head, the signature over
/// the head, the zip.
fn deploy_msg(key: &mut SigningKey, version: u64, sha: &[u8; 32], zip: &[u8], name: &str) -> Vec<u8> {
    let mut b = codezip::msg::head(version, sha, zip.len() as u64, name);
    let sig = sign_msg(key, &b);
    b.extend_from_slice(&sig);
    b.extend_from_slice(zip);
    b
}

/// `--version N` from the flags after the positional words, or the time in
/// milliseconds (above any version a signer made a moment before).
fn deploy_version(rest: &[String]) -> u64 {
    let mut it = rest.iter();
    let mut version = None;
    while let Some(flag) = it.next() {
        let v = it.next().unwrap_or_else(|| die("flag without a value"));
        match flag.as_str() {
            "--version" => version = Some(v.parse().unwrap_or_else(|_| die("bad --version"))),
            "--unchecked" => {}
            _ => die("unknown flag"),
        }
    }
    version.unwrap_or_else(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(1))
}

fn die(msg: &str) -> ! {
    eprintln!("bundle: {msg}");
    exit(2)
}

/// Write `bytes` to `path` durably: a temporary file, synced, then renamed over it.
fn save(path: &str, bytes: &[u8]) {
    let tmp = format!("{path}.tmp");
    let mut f = fs::File::create(&tmp).unwrap_or_else(|e| die(&e.to_string()));
    f.write_all(bytes).and_then(|_| f.sync_all()).unwrap_or_else(|e| die(&e.to_string()));
    fs::rename(&tmp, path).unwrap_or_else(|e| die(&e.to_string()));
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    match a.first().map(String::as_str) {
        Some("keygen") if a.len() == 2 => {
            let (sk, pk) = keygen(&params(), urandom());
            save(&a[1], sk.as_slice());
            save(&format!("{}.pub", a[1]), &pk);
        }
        Some("sign") if a.len() >= 4 => {
            let bytes = fs::read(&a[1]).unwrap_or_else(|e| die(&e.to_string()));
            let mut key = SigningKey::from_bytes(&bytes).unwrap_or_else(|_| die("not a signing key"));
            let elf = fs::read(&a[2]).unwrap_or_else(|e| die(&e.to_string()));
            let mut m = Manifest { version: 1, heap_kib: 16 * 1024, mem_units: 0, ports: Vec::new() };
            let mut rest = a[4..].iter();
            while let Some(flag) = rest.next() {
                let v = rest.next().unwrap_or_else(|| die("flag without a value"));
                match flag.as_str() {
                    "--version" => m.version = v.parse().unwrap_or_else(|_| die("bad --version")),
                    "--heap-kib" => m.heap_kib = v.parse().unwrap_or_else(|_| die("bad --heap-kib")),
                    "--mem-mib" => m.mem_units = v.parse::<u16>().map(|mib| mib.div_ceil(64)).unwrap_or_else(|_| die("bad --mem-mib")),
                    "--ports" => m.ports = v.split(',').map(|p| p.parse().unwrap_or_else(|_| die("bad --ports"))).collect(),
                    _ => die("unknown flag"),
                }
            }
            let b = sign(&mut key, &m, &elf);
            save(&a[1], key.as_slice()); // the one-time key is spent before the signature leaves
            fs::write(&a[3], b).unwrap_or_else(|e| die(&e.to_string()));
        }
        Some("check") if a.len() == 3 => {
            let pk: [u8; bundle::KEY] = fs::read(&a[1]).ok().and_then(|v| v.try_into().ok()).unwrap_or_else(|| die("public key must be 60 bytes"));
            let b = fs::read(&a[2]).unwrap_or_else(|e| die(&e.to_string()));
            match bundle::admit(&b, &pk, LIMITS) {
                Ok(ad) => println!("admitted: version {} heap {} KiB memory {} units ports {:?} payload {} bytes", ad.version, ad.heap_kib, ad.mem_units, ad.ports, ad.payload_len),
                Err(why) => {
                    println!("refused: {why:?}");
                    exit(1)
                }
            }
        }
        Some("update") if a.len() >= 4 => {
            let bytes = fs::read(&a[1]).unwrap_or_else(|e| die(&e.to_string()));
            let mut key = SigningKey::from_bytes(&bytes).unwrap_or_else(|_| die("not a signing key"));
            let elf = fs::read(&a[2]).unwrap_or_else(|e| die(&e.to_string()));
            let (mut version, mut target) = (1u64, None);
            let mut rest = a[4..].iter();
            while let Some(flag) = rest.next() {
                let v = rest.next().unwrap_or_else(|| die("flag without a value"));
                match flag.as_str() {
                    "--version" => version = v.parse().unwrap_or_else(|_| die("bad --version")),
                    "--target" => target = Some(v.parse().unwrap_or_else(|_| die("bad --target"))),
                    _ => die("unknown flag"),
                }
            }
            let target = target.unwrap_or_else(|| die("update needs --target"));
            let b = update(&mut key, version, target, &elf);
            save(&a[1], key.as_slice()); // the one-time key is spent before the signature leaves
            fs::write(&a[3], b).unwrap_or_else(|e| die(&e.to_string()));
        }
        Some("logreq") if a.len() == 6 => {
            let bytes = fs::read(&a[1]).unwrap_or_else(|e| die(&e.to_string()));
            let mut key = SigningKey::from_bytes(&bytes).unwrap_or_else(|_| die("not a signing key"));
            let nonce: [u8; 16] = (0..16)
                .map(|i| a[2].get(2 * i..2 * i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
                .collect::<Option<Vec<u8>>>()
                .and_then(|v| v.try_into().ok())
                .unwrap_or_else(|| die("the nonce is 32 hex digits"));
            let target = a[3].parse().unwrap_or_else(|_| die("bad target"));
            let cursor = a[4].parse().unwrap_or_else(|_| die("bad cursor"));
            let b = log_request(&mut key, &nonce, target, cursor);
            save(&a[1], key.as_slice()); // the one-time key is spent before the signature leaves
            fs::write(&a[5], b).unwrap_or_else(|e| die(&e.to_string()));
        }
        Some("tlogreq") if a.len() == 6 => {
            let bytes = fs::read(&a[1]).unwrap_or_else(|e| die(&e.to_string()));
            let mut key = SigningKey::from_bytes(&bytes).unwrap_or_else(|_| die("not a signing key"));
            let nonce: [u8; 16] = (0..16)
                .map(|i| a[2].get(2 * i..2 * i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
                .collect::<Option<Vec<u8>>>()
                .and_then(|v| v.try_into().ok())
                .unwrap_or_else(|| die("the nonce is 32 hex digits"));
            let name = &a[3];
            if name.is_empty() || name.len() > 64 || !name.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-') {
                die("a tenant's name is 1 to 64 of a-z, 0-9 and -");
            }
            let cursor = a[4].parse().unwrap_or_else(|_| die("bad cursor"));
            let b = tenant_log_request(&mut key, &nonce, name, cursor);
            save(&a[1], key.as_slice()); // the one-time key is spent before the signature leaves
            fs::write(&a[5], b).unwrap_or_else(|e| die(&e.to_string()));
        }
        Some("statreq") if a.len() == 4 => {
            let bytes = fs::read(&a[1]).unwrap_or_else(|e| die(&e.to_string()));
            let mut key = SigningKey::from_bytes(&bytes).unwrap_or_else(|_| die("not a signing key"));
            let nonce: [u8; 16] = (0..16)
                .map(|i| a[2].get(2 * i..2 * i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
                .collect::<Option<Vec<u8>>>()
                .and_then(|v| v.try_into().ok())
                .unwrap_or_else(|| die("the nonce is 32 hex digits"));
            let b = stats_request(&mut key, &nonce);
            save(&a[1], key.as_slice()); // the one-time key is spent before the signature leaves
            fs::write(&a[3], b).unwrap_or_else(|e| die(&e.to_string()));
        }
        Some(w @ ("deploy" | "rollback")) if a.len() >= 5 => {
            let bytes = fs::read(&a[1]).unwrap_or_else(|e| die(&e.to_string()));
            let mut key = SigningKey::from_bytes(&bytes).unwrap_or_else(|_| die("not a signing key"));
            let name = &a[3];
            if !codezip::msg::is_name(name.as_bytes()) {
                die("a tenant's name is 1 to 64 of a-z, 0-9 and -");
            }
            let (zip, sha) = if w == "deploy" {
                let zip = fs::read(&a[2]).unwrap_or_else(|e| die(&e.to_string()));
                // `--unchecked 1`: sign it anyway (for tests of the
                // service's own check).
                let unchecked = a[5..].windows(2).any(|w| w[0] == "--unchecked" && w[1] == "1");
                if let (false, Err(why)) = (unchecked, codezip::zip::check(&zip, 1 << 30)) {
                    die(&format!("{}: {why}", a[2]));
                }
                let mut h = sha256::Sha256::new();
                let _ = h.update(&zip);
                let sha = h.finish();
                (zip, sha)
            } else {
                (Vec::new(), codezip::msg::unhex32(&a[2]).unwrap_or_else(|| die("SHA256 is 64 hex digits")))
            };
            let version = deploy_version(&a[5..]);
            let b = deploy_msg(&mut key, version, &sha, &zip, name);
            save(&a[1], key.as_slice()); // the one-time key is spent before the signature leaves
            fs::write(&a[4], b).unwrap_or_else(|e| die(&e.to_string()));
            println!("version {version} sha256 {}", codezip::msg::hex(&sha));
        }
        _ => die("usage: bundle keygen KEY | sign KEY ELF OUT [--version N] [--heap-kib K] [--mem-mib M] [--ports A,B] | check PUB FILE | update KEY ELF OUT --target P [--version N] | logreq KEY NONCE_HEX TARGET CURSOR OUT | statreq KEY NONCE_HEX OUT | tlogreq KEY NONCE_HEX NAME CURSOR OUT | deploy KEY ZIP NAME OUT [--version N] | rollback KEY SHA256 NAME OUT [--version N]"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bundle::{admit, Reject};
    use std::sync::{Mutex, OnceLock};

    /// Test keys (key generation builds a whole tree, so each is made once).
    fn key(n: u8) -> &'static Mutex<(SigningKey, [u8; bundle::KEY])> {
        static KEYS: [OnceLock<Mutex<(SigningKey, [u8; bundle::KEY])>>; 2] = [OnceLock::new(), OnceLock::new()];
        KEYS[(n % 2) as usize].get_or_init(|| {
            let (sk, pk) = keygen(&params(), [n; 32]);
            Mutex::new((sk, pk.try_into().unwrap()))
        })
    }

    fn signed(n: u8, m: &Manifest, payload: &[u8]) -> (Vec<u8>, [u8; bundle::KEY]) {
        let mut k = key(n).lock().unwrap();
        let pk = k.1;
        (sign(&mut k.0, m, payload), pk)
    }

    fn sample() -> (Vec<u8>, [u8; bundle::KEY], Vec<u8>) {
        let payload: Vec<u8> = (0..97u8).collect();
        let (b, pk) = signed(7, &Manifest { version: 42, heap_kib: 2048, mem_units: 0, ports: vec![80, 443, 8080] }, &payload);
        (b, pk, payload)
    }

    fn hex(lines: &[&str]) -> Vec<u8> {
        let s: String = lines.concat();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn ours(pk: &[u8], sig: &[u8], msg: &[u8]) -> bool {
        lms::hss_verify(pk, sig, 0, sig.len(), msg, 0, msg.len())
    }

    /// hbs-lms's verdict. It panics on some malformed signatures (an
    /// out-of-range slice while parsing): that counts as a refusal here, and
    /// is one reason the core does not link it.
    fn theirs(pk: &[u8], sig: &[u8], msg: &[u8]) -> bool {
        std::panic::catch_unwind(|| hbs_lms::verify::<Sha256_256>(msg, sig, pk).is_ok()).unwrap_or(false)
    }

    #[test]
    fn signed_bundle_is_admitted_with_its_manifest() {
        let (b, pk, payload) = sample();
        assert_eq!(b.len(), 32 + 6 + 97 + 5076);
        let a = admit(&b, &pk, LIMITS).expect("admitted");
        assert_eq!((a.version, a.heap_kib, a.ports.as_slice()), (42, 2048, &[80u16, 443, 8080][..]));
        assert_eq!(&b[a.payload_at..a.payload_at + a.payload_len], &payload[..]);
    }

    #[test]
    fn trailing_bytes_are_ignored() {
        let (mut b, pk, _) = sample();
        b.extend_from_slice(&[0xAA; 1000]);
        assert!(admit(&b, &pk, LIMITS).is_ok());
    }

    #[test]
    fn every_flipped_bit_is_refused() {
        let (b, pk, _) = sample();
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
        let (b, pk, _) = sample();
        for n in 0..b.len() {
            assert!(admit(&b[..n], &pk, LIMITS).is_err(), "truncated to {n} and still admitted");
        }
    }

    #[test]
    fn another_key_is_refused() {
        let (b, _, _) = sample();
        let other = key(8).lock().unwrap().1;
        assert!(matches!(admit(&b, &other, LIMITS), Err(Reject::BadSignature)));
    }

    #[test]
    fn a_signature_of_another_bundle_is_refused() {
        // Two bundles of the same shape: the release key's signature of one
        // does not admit the other.
        let m = |v| Manifest { version: v, heap_kib: 1, mem_units: 0, ports: vec![] };
        let (a, pk) = signed(7, &m(1), b"x");
        let (b, _) = signed(7, &m(2), b"x");
        let n = a.len() - 5076;
        let mut t = b[..n].to_vec();
        t.extend_from_slice(&a[n..]);
        assert!(admit(&a, &pk, LIMITS).is_ok() && admit(&b, &pk, LIMITS).is_ok());
        assert!(matches!(admit(&t, &pk, LIMITS), Err(Reject::BadSignature)));
    }

    #[test]
    fn signed_but_over_limits_is_refused() {
        let over = [
            Manifest { version: 1, heap_kib: LIMITS.max_heap_kib + 1, mem_units: 0, ports: vec![] },
            Manifest { version: 1, heap_kib: 0, mem_units: 0, ports: vec![] },
            Manifest { version: 1, heap_kib: 1, mem_units: LIMITS.max_mem_units + 1, ports: vec![] },
            Manifest { version: 1, heap_kib: 1, mem_units: 0, ports: vec![0] },
            Manifest { version: 1, heap_kib: 1, mem_units: 0, ports: vec![80, 80] },
            Manifest { version: 1, heap_kib: 1, mem_units: 0, ports: vec![443, 80] },
        ];
        for m in over {
            let (b, pk) = signed(7, &m, b"x");
            assert!(matches!(admit(&b, &pk, LIMITS), Err(Reject::OverLimits)), "{:?}", m.ports);
        }
        let ports17: Vec<u16> = (1..=17).collect();
        let (b, pk) = signed(7, &Manifest { version: 1, heap_kib: 1, mem_units: 0, ports: ports17 }, b"x");
        assert!(matches!(admit(&b, &pk, LIMITS), Err(Reject::Malformed)));
        let (b, pk) = signed(7, &Manifest { version: 1, heap_kib: 1, mem_units: 0, ports: vec![] }, b"");
        assert!(matches!(admit(&b, &pk, LIMITS), Err(Reject::OverLimits)));
    }

    #[test]
    fn lying_lengths_are_refused() {
        let (b, pk, _) = sample();
        let cases: [(usize, u32); 11] = [
            (24, u32::MAX),
            (24, 98),
            (24, 96),
            (20, 4),
            (20, 0xffff),
            (28, 0),
            (28, 5075),
            (28, 5077),
            (28, bundle::MAX_SIG as u32 + 1),
            (28, u32::MAX),
            (28, 1),
        ];
        for (at, v) in cases {
            let mut t = b.clone();
            if at == 20 {
                t[20..22].copy_from_slice(&(v as u16).to_le_bytes());
            } else {
                t[at..at + 4].copy_from_slice(&v.to_le_bytes());
            }
            t.extend_from_slice(&[0; 64]); // so a longer claimed signature still fits
            assert!(admit(&t, &pk, LIMITS).is_err(), "offset {at} = {v} admitted");
        }
    }

    #[test]
    fn random_bytes_are_refused() {
        let pk = key(7).lock().unwrap().1;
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
                v[20..28].fill(0);
                let rest = (v.len() - 32) as u32;
                v[28..32].copy_from_slice(&rest.to_le_bytes());
            }
            assert!(admit(&v, &pk, LIMITS).is_err());
        }
    }

    /// SHA-256 (src/sha256.rs) against FIPS 180-4's examples and the sha2
    /// crate, for every length across the block and padding boundaries.
    #[test]
    fn sha256_is_sha256() {
        use sha2::Digest;
        let one = |m: &[u8]| {
            let mut s = sha256::Sha256::new();
            assert!(s.update(m));
            s.finish()
        };
        let h = |s: &str| -> Vec<u8> { hex(&[s]) };
        assert_eq!(one(b"abc").to_vec(), h("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        assert_eq!(one(b"").to_vec(), h("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
        assert_eq!(
            one(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").to_vec(),
            h("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
        );
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 31 + 7) as u8).collect();
        for n in 0..data.len() {
            assert_eq!(one(&data[..n])[..], sha2::Sha256::digest(&data[..n])[..], "length {n}");
            // and in pieces
            let mut s = sha256::Sha256::new();
            let (a, b) = data[..n].split_at(n / 3);
            assert!(s.update(a) && s.update(b));
            assert_eq!(s.finish()[..], sha2::Sha256::digest(&data[..n])[..], "length {n} in two pieces");
        }
    }

    /// RFC 8554's own test vectors (Appendix F): accepted, and refused with
    /// any one bit of the key or message flipped, a bit of any signature byte
    /// flipped, or the signature cut short or extended.
    #[test]
    fn rfc8554_test_vectors() {
        use rfc8554::*;
        for (pk, msg, sig) in [(TC1_PUBLIC_KEY, TC1_MESSAGE, TC1_SIGNATURE), (TC2_PUBLIC_KEY, TC2_MESSAGE, TC2_SIGNATURE)] {
            let (pk, msg, sig) = (hex(pk), hex(msg), hex(sig));
            assert!(ours(&pk, &sig, &msg));
            for i in 0..pk.len() * 8 {
                let mut t = pk.clone();
                t[i / 8] ^= 1 << (i % 8);
                assert!(!ours(&t, &sig, &msg), "key bit {i}");
            }
            for i in 0..msg.len() * 8 {
                let mut t = msg.clone();
                t[i / 8] ^= 1 << (i % 8);
                assert!(!ours(&pk, &sig, &t), "message bit {i}");
            }
            for i in 0..sig.len() {
                let mut t = sig.clone();
                t[i] ^= 1 << (i % 8);
                assert!(!ours(&pk, &t, &msg), "signature byte {i}");
            }
            for n in 0..sig.len() {
                assert!(!ours(&pk, &sig[..n], &msg), "signature cut to {n}");
            }
            let mut long = sig.clone();
            long.push(0);
            assert!(!ours(&pk, &long, &msg), "a byte after the signature");
        }
    }

    /// A deploy message parses back to what was signed, and the deploy
    /// service's check (the verified HSS/LMS over its 120-byte head)
    /// accepts it; with any byte of the head changed, or another key, it
    /// does not.
    #[test]
    fn deploy_message_verifies_over_its_head() {
        let zip = b"PK-not-checked-here".to_vec();
        let sha = [9u8; 32];
        let (b, pk) = {
            let mut k = key(0).lock().unwrap();
            let pk = k.1;
            (deploy_msg(&mut k.0, 77, &sha, &zip, "alpha"), pk)
        };
        let d = codezip::msg::parse(&b, 1 << 20).unwrap();
        assert_eq!((d.version, d.name, d.zip, d.sha256), (77, "alpha", &zip[..], sha));
        let ok = |pk: &[u8], d: &codezip::msg::Deploy| lms::hss_verify(pk, d.sig, 0, d.sig.len(), d.signed, 0, d.signed.len());
        assert!(ok(&pk, &d));
        for i in 0..codezip::msg::HDR {
            let mut t = b.clone();
            t[i] ^= 1;
            if let Ok(d) = codezip::msg::parse(&t, 1 << 20) {
                assert!(!ok(&pk, &d), "byte {i} of the head changed");
            }
        }
        let other = key(1).lock().unwrap().1;
        assert!(!ok(&other, &d));
    }

    /// Against an independent implementation (hbs-lms): every LM-OTS type
    /// and the two smallest tree heights, at one and two levels. It signs,
    /// ours verifies; and for corrupted signatures both say no.
    #[test]
    fn agrees_with_an_independent_implementation() {
        use LmotsAlgorithm::*;
        use LmsAlgorithm::*;
        let mut n = 0u8;
        for ots in [LmotsW1, LmotsW2, LmotsW4, LmotsW8] {
            for (lms, levels) in [(LmsH5, 1), (LmsH5, 2), (LmsH10, 1)] {
                n += 1;
                let p: Vec<HssParameter<Sha256_256>> = (0..levels).map(|_| HssParameter::new(ots, lms)).collect();
                let (mut sk, pk) = keygen(&p, [n; 32]);
                for k in 0..3u8 {
                    let msg: Vec<u8> = (0..(k as usize * 50)).map(|i| i as u8 ^ n).collect();
                    let sig = sign_msg(&mut sk, &msg);
                    assert!(theirs(&pk, &sig, &msg));
                    assert!(ours(&pk, &sig, &msg), "parameter set {n}, signature {k}");
                    let mut x = (n as usize) * 7919 + k as usize;
                    for _ in 0..40 {
                        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                        let mut t = sig.clone();
                        let i = (x >> 33) % t.len();
                        t[i] ^= 1 << ((x >> 20) % 8);
                        assert_eq!(ours(&pk, &t, &msg), theirs(&pk, &t, &msg), "byte {i}");
                        assert!(!ours(&pk, &t, &msg));
                    }
                }
            }
        }
    }
}
