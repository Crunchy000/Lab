//! The deploy request and the manifest.
//!
//! **Deploy.** A tenant sends its code to the deploy service as one message,
//! signed with the tenant's HSS/LMS key (the key on its line of the
//! registry file, `key=`; `bundle deploy` makes one):
//!
//! ```text
//!   0   8  magic "LABDEP02"
//!   8   8  version  (u64 LE; must be above the version the manifest names)
//!  16  32  SHA-256 of the zip
//!  48   8  zip length (u64 LE; 0: no zip, point back at one stored before)
//!  56  64  the tenant's name (as in the registry, zero-padded)
//! 120   s  HSS/LMS signature over bytes 0..120
//!   .   z  the zip (the last z bytes, z the length at 48)
//! ```
//!
//! The signature comes before the zip, so the service knows who sent a
//! message from its first few KiB: it checks the signature before it
//! reads the zip, or holds anything for the sender (its one deploy at a
//! time). Its length is what is left: the message's length less the head
//! and the zip. (`LABDEP01`, the first layout, had the zip first and the
//! signature last; it is refused.)
//!
//! The signature covers the zip through its hash, so the service hashes
//! what it was sent and compares. The version stops a replay: a message is
//! taken once, as the manifest then names its version, and no lower one is
//! taken after it. A message with no zip is a rollback: the manifest is
//! pointed at a zip stored before, under a new version. The signed bytes
//! start with their own magic, so a tenant-key signature over anything
//! else (an update, `LABUPD01`; a log request, `LABTLG01`) is never a
//! deploy.
//!
//! **Signed record.** The head and the signature, without the zip, are
//! stored next to the zip for each version (`sig_key`): the tenant's own
//! word for which bytes that version is. A node's code loader checks it
//! against the tenant's key before it runs a zip, so the store (and
//! whoever can write it, the deploy service included) cannot make a node
//! run code the tenant never signed.
//!
//! **Objects.** In the bucket (under its prefix):
//!
//! ```text
//! tenant/NAME/HASH.zip   the zip, named by its SHA-256 (hex); never changed once written
//! tenant/NAME/V.sig      version V's signed record: its head and signature (no zip)
//! tenant/NAME/manifest   which one is current
//! ```
//!
//! The manifest is text:
//!
//! ```text
//! LABMAN01
//! version V
//! sha256 HASH
//! size BYTES
//! ```

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub const MAGIC: &[u8; 8] = b"LABDEP02";
/// The first layout's magic (the zip before the signature): refused.
const MAGIC_01: &[u8; 8] = b"LABDEP01";
/// The signed head of a deploy message.
pub const HDR: usize = 120;
pub const NAME_AT: usize = 56;
pub const NAME_MAX: usize = 64;
const MAN_MAGIC: &str = "LABMAN01";

/// A deploy message's signed head, parsed (not yet checked against any key).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Head<'a> {
    pub version: u64,
    pub sha256: [u8; 32],
    /// The zip's length (0: a rollback).
    pub zip_len: u64,
    pub name: &'a str,
}

/// A deploy message, parsed (not yet checked against any key).
#[derive(Debug, PartialEq, Eq)]
pub struct Deploy<'a> {
    pub version: u64,
    pub sha256: [u8; 32],
    pub name: &'a str,
    /// Empty for a rollback.
    pub zip: &'a [u8],
    /// The signed bytes: `HDR` of them.
    pub signed: &'a [u8],
    pub sig: &'a [u8],
}

/// Is `n` a tenant name: 1 to 64 of `a-z`, `0-9` and `-` (a Host's first
/// label, as the registry takes them)?
pub fn is_name(n: &[u8]) -> bool {
    !n.is_empty() && n.len() <= NAME_MAX && n.iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

/// Parse the signed head: the first `HDR` bytes of `b`, with a zip of at
/// most `max_zip` bytes. Every field is checked before it is used.
pub fn parse_head(b: &[u8], max_zip: u64) -> Result<Head<'_>, &'static str> {
    if b.len() < HDR {
        return Err("shorter than a deploy message");
    }
    if b.get(..8) == Some(&MAGIC_01[..]) {
        return Err("a deploy message of the first layout (LABDEP01, the signature last): make it again with this bundle tool");
    }
    if b.get(..8) != Some(&MAGIC[..]) {
        return Err("not a deploy message (magic)");
    }
    let version = u64_at(b, 8).ok_or("short")?;
    let sha256: [u8; 32] = b.get(16..48).and_then(|h| h.try_into().ok()).ok_or("short")?;
    let zip_len = u64_at(b, 48).ok_or("short")?;
    if zip_len > max_zip {
        return Err("the zip is over the size limit");
    }
    let raw = b.get(NAME_AT..NAME_AT + NAME_MAX).ok_or("short")?;
    let n = raw.iter().position(|&c| c == 0).unwrap_or(NAME_MAX);
    if raw[n..].iter().any(|&c| c != 0) || !is_name(&raw[..n]) {
        return Err("not a tenant name (1 to 64 of a-z, 0-9, -, zero-padded)");
    }
    let name = core::str::from_utf8(&raw[..n]).map_err(|_| "not a tenant name")?;
    Ok(Head { version, sha256, zip_len, name })
}

/// How long the signature of a message of `total` bytes with head `h` is:
/// what is left after the head and the zip (at least one byte).
pub fn sig_len(h: &Head, total: u64) -> Result<u64, &'static str> {
    match total.checked_sub(HDR as u64).and_then(|r| r.checked_sub(h.zip_len)) {
        Some(0) | None => Err("no signature before the zip"),
        Some(n) => Ok(n),
    }
}

/// Parse a deploy message of at most `max_zip` bytes of zip. Every length is
/// checked against the message before it is used.
pub fn parse(b: &[u8], max_zip: u64) -> Result<Deploy<'_>, &'static str> {
    let h = parse_head(b, max_zip)?;
    let s = usize::try_from(sig_len(&h, b.len() as u64)?).map_err(|_| "too long")?;
    let zat = HDR.checked_add(s).ok_or("too long")?;
    Ok(Deploy { version: h.version, sha256: h.sha256, name: h.name, zip: &b[zat..], signed: &b[..HDR], sig: &b[HDR..zat] })
}

/// A signed record (`sig_key`): the head, then the signature (no zip,
/// whatever length the head names). The head, the signed bytes and the
/// signature.
pub fn parse_signed(b: &[u8], max_zip: u64) -> Result<(Head<'_>, &[u8], &[u8]), &'static str> {
    let h = parse_head(b, max_zip)?;
    if b.len() == HDR {
        return Err("no signature after the head");
    }
    Ok((h, &b[..HDR], &b[HDR..]))
}

/// The signed head of a deploy message (the bundle tool signs it, then
/// appends the signature and the zip).
pub fn head(version: u64, sha256: &[u8; 32], zip_len: u64, name: &str) -> Vec<u8> {
    let mut b = Vec::with_capacity(HDR);
    b.extend_from_slice(MAGIC);
    b.extend_from_slice(&version.to_le_bytes());
    b.extend_from_slice(sha256);
    b.extend_from_slice(&zip_len.to_le_bytes());
    let mut nm = [0u8; NAME_MAX];
    for (d, &c) in nm.iter_mut().zip(name.as_bytes()) {
        *d = c;
    }
    b.extend_from_slice(&nm);
    b
}

pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// Tenant `name`'s public key from the registry file's text: the hex of
/// the `key=` word on its line (the first word of a line is the tenant's
/// name; `#` starts a comment line). `None`: no such tenant, no `key=`,
/// or not `N` bytes of lower- or upper-case hex. The deploy service and
/// every node's code loader read the same file this way.
pub fn registry_key<const N: usize>(text: &[u8], name: &str) -> Option<[u8; N]> {
    let text = core::str::from_utf8(text).ok()?;
    let line = text.lines().map(str::trim).filter(|l| !l.starts_with('#')).find(|l| l.split_whitespace().next() == Some(name))?;
    let hex = line.split_whitespace().find_map(|w| w.strip_prefix("key="))?;
    let b = hex.as_bytes();
    if b.len() != 2 * N || !b.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut k = [0u8; N];
    for (i, d) in k.iter_mut().enumerate() {
        *d = u8::from_str_radix(core::str::from_utf8(b.get(2 * i..2 * i + 2)?).ok()?, 16).ok()?;
    }
    Some(k)
}

pub fn unhex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    // Hex digits only: `from_str_radix` alone also takes a sign (`+f`).
    if b.len() != 64 || !b.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut o = [0u8; 32];
    for (i, d) in o.iter_mut().enumerate() {
        *d = u8::from_str_radix(core::str::from_utf8(b.get(2 * i..2 * i + 2)?).ok()?, 16).ok()?;
    }
    Some(o)
}

/// Where tenant `name`'s zip with hash `h` is stored.
pub fn zip_key(name: &str, h: &[u8; 32]) -> String {
    format!("tenant/{name}/{}.zip", hex(h))
}

/// Where tenant `name`'s signed record for `version` is stored: the head
/// and signature of the message that made it (`parse_signed`).
pub fn sig_key(name: &str, version: u64) -> String {
    format!("tenant/{name}/{version}.sig")
}

/// Where tenant `name`'s manifest is stored.
pub fn manifest_key(name: &str) -> String {
    format!("tenant/{name}/manifest")
}

/// What a manifest names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub version: u64,
    pub sha256: [u8; 32],
    pub size: u64,
}

impl Manifest {
    pub fn text(&self) -> String {
        format!("{MAN_MAGIC}\nversion {}\nsha256 {}\nsize {}\n", self.version, hex(&self.sha256), self.size)
    }

    /// A manifest in exactly the form `text` writes, or None. One spelling
    /// only: no sign, leading zero, upper-case digit, `\r`, repeated or
    /// reordered line is taken (Rust's own number parsers take `+7`, so
    /// without this a manifest could name the same values in many ways).
    pub fn parse(b: &[u8]) -> Option<Manifest> {
        let s = core::str::from_utf8(b).ok()?;
        let mut lines = s.lines();
        if lines.next()? != MAN_MAGIC {
            return None;
        }
        let (mut version, mut sha256, mut size) = (None, None, None);
        for l in lines {
            match l.split_once(' ')? {
                ("version", v) => version = Some(v.parse().ok()?),
                ("sha256", v) => sha256 = Some(unhex32(v)?),
                ("size", v) => size = Some(v.parse().ok()?),
                _ => return None,
            }
        }
        let m = Manifest { version: version?, sha256: sha256?, size: size? };
        (m.text().as_bytes() == b).then_some(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(version: u64, name: &str, zip: &[u8], sig: &[u8]) -> Vec<u8> {
        let mut b = head(version, &[7; 32], zip.len() as u64, name);
        b.extend_from_slice(sig);
        b.extend_from_slice(zip);
        b
    }

    #[test]
    fn round_trip() {
        let b = msg(9, "alpha", b"PK..", b"sig");
        let d = parse(&b, 100).unwrap();
        assert_eq!((d.version, d.name, d.zip, d.sig, d.sha256), (9, "alpha", &b"PK.."[..], &b"sig"[..], [7; 32]));
        assert_eq!(d.signed, &b[..HDR]);
        let r = msg(10, "alpha", b"", b"s");
        assert!(parse(&r, 100).unwrap().zip.is_empty());
        // The head alone says how long the signature is, given the length.
        let h = parse_head(&b[..HDR], 100).unwrap();
        assert_eq!((h.version, h.zip_len, h.name), (9, 4, "alpha"));
        assert_eq!(sig_len(&h, b.len() as u64), Ok(3));
        // The signed record: the head and the signature, no zip.
        let rec = [d.signed, d.sig].concat();
        assert_eq!(parse_signed(&rec, 100), Ok((h, d.signed, d.sig)));
        assert!(parse_signed(&b[..HDR], 100).is_err(), "a record with no signature");
        assert_eq!(sig_key("alpha", 9), "tenant/alpha/9.sig");
    }

    #[test]
    fn refusals() {
        let good = msg(1, "a-1", b"zz", b"s");
        assert!(parse(&good[..HDR], 100).is_err());
        assert!(parse(&msg(1, "a-1", b"zz", b""), 100).is_err(), "no signature");
        assert!(parse(&good, 1).is_err(), "over the limit");
        for bad in ["", "Alpha", "a.b", "a/b", "a b"] {
            assert!(parse(&msg(1, bad, b"z", b"s"), 100).is_err(), "{bad}");
        }
        let mut b = good.clone();
        b[0] = b'X';
        assert!(parse(&b, 100).is_err());
        // The first layout's magic, refused with its own reason.
        let mut b = good.clone();
        b[..8].copy_from_slice(b"LABDEP01");
        assert!(parse(&b, 100).unwrap_err().contains("LABDEP01"));
        // A name with bytes after its zero.
        let mut b = good.clone();
        b[NAME_AT + 10] = b'x';
        assert!(parse(&b, 100).is_err());
        // A zip length past the message, or huge, or leaving no signature.
        for zl in [u64::MAX, 1 << 40, 4, 3] {
            let mut b = good.clone();
            b[48..56].copy_from_slice(&zl.to_le_bytes());
            assert!(parse(&b, u64::MAX).is_err(), "{zl}");
            if let Ok(h) = parse_head(&b, u64::MAX) {
                assert!(sig_len(&h, b.len() as u64).is_err(), "{zl}");
            }
        }
        // Every truncation.
        for n in 0..good.len() - 1 {
            let _ = parse(&good[..n], 100);
            let _ = parse_signed(&good[..n], 100);
        }
    }

    #[test]
    fn registry_keys() {
        let t = b"# a comment\nalpha tenant=40 key=0a0B dispatch alpha\n  beta tenant=41 dispatch beta\nalphabet key=ffff\ngamma key=+a00\n";
        assert_eq!(registry_key::<2>(t, "alpha"), Some([0x0a, 0x0b]));
        assert_eq!(registry_key::<2>(t, "alphabet"), Some([0xff, 0xff]));
        assert_eq!(registry_key::<3>(t, "alpha"), None, "the wrong length");
        assert_eq!(registry_key::<2>(t, "beta"), None, "no key=");
        assert_eq!(registry_key::<2>(t, "gamma"), None, "a sign is not hex");
        assert_eq!(registry_key::<2>(t, "delta"), None, "no such tenant");
        assert_eq!(registry_key::<2>(t, "#"), None);
        assert_eq!(registry_key::<2>(b"\xff\xfe", "alpha"), None);
    }

    #[test]
    fn manifest() {
        let m = Manifest { version: 3, sha256: [0xab; 32], size: 77 };
        assert_eq!(Manifest::parse(m.text().as_bytes()), Some(m));
        assert!(Manifest::parse(b"LABMAN01\nversion 3\n").is_none());
        assert!(Manifest::parse(b"nope").is_none());
        // One spelling: found by the codezip fuzz target.
        let t = m.text();
        for (from, to) in [("version 3", "version +3"), ("version 3", "version 03"), ("size 77", "size +77"), ("abab", "+bab"), ("abab", "ABAB"), ("\nsize", "\r\nsize")] {
            assert!(Manifest::parse(t.replacen(from, to, 1).as_bytes()).is_none(), "{to}");
        }
        let reordered = format!("LABMAN01\nsize 77\nversion 3\nsha256 {}\n", hex(&[0xab; 32]));
        assert!(Manifest::parse(reordered.as_bytes()).is_none());
        assert!(unhex32(&"+f".repeat(32)).is_none());
        assert_eq!(zip_key("a", &[0; 32]), format!("tenant/a/{}.zip", "0".repeat(64)));
    }
}
