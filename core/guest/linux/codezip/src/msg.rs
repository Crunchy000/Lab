//! The deploy request and the manifest.
//!
//! **Deploy.** A tenant sends its code to the deploy service as one message,
//! signed with the tenant's HSS/LMS key (the key on its line of the
//! registry file, `key=`; `bundle deploy` makes one):
//!
//! ```text
//!   0   8  magic "LABDEP01"
//!   8   8  version  (u64 LE; must be above the version the manifest names)
//!  16  32  SHA-256 of the zip
//!  48   8  zip length (u64 LE; 0: no zip, point back at one stored before)
//!  56  64  the tenant's name (as in the registry, zero-padded)
//! 120   z  the zip
//!   .   .  HSS/LMS signature over bytes 0..120
//! ```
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
//! **Objects.** In the bucket (under its prefix):
//!
//! ```text
//! tenant/NAME/HASH.zip   the zip, named by its SHA-256 (hex); never changed once written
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

pub const MAGIC: &[u8; 8] = b"LABDEP01";
/// The signed head of a deploy message.
pub const HDR: usize = 120;
pub const NAME_AT: usize = 56;
pub const NAME_MAX: usize = 64;
const MAN_MAGIC: &str = "LABMAN01";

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

/// Parse a deploy message of at most `max_zip` bytes of zip. Every length is
/// checked against the message before it is used.
pub fn parse(b: &[u8], max_zip: u64) -> Result<Deploy<'_>, &'static str> {
    if b.len() <= HDR {
        return Err("shorter than a deploy message");
    }
    if b.get(..8) != Some(&MAGIC[..]) {
        return Err("not a deploy message (magic)");
    }
    let version = u64_at(b, 8).ok_or("short")?;
    let sha256: [u8; 32] = b.get(16..48).and_then(|h| h.try_into().ok()).ok_or("short")?;
    let zlen = u64_at(b, 48).ok_or("short")?;
    if zlen > max_zip {
        return Err("the zip is over the size limit");
    }
    let raw = b.get(NAME_AT..NAME_AT + NAME_MAX).ok_or("short")?;
    let n = raw.iter().position(|&c| c == 0).unwrap_or(NAME_MAX);
    if raw[n..].iter().any(|&c| c != 0) || !is_name(&raw[..n]) {
        return Err("not a tenant name (1 to 64 of a-z, 0-9, -, zero-padded)");
    }
    let name = core::str::from_utf8(&raw[..n]).map_err(|_| "not a tenant name")?;
    let zend = HDR.checked_add(usize::try_from(zlen).map_err(|_| "too long")?).ok_or("too long")?;
    if zend >= b.len() {
        return Err("no signature after the zip");
    }
    Ok(Deploy { version, sha256, name, zip: &b[HDR..zend], signed: &b[..HDR], sig: &b[zend..] })
}

/// The signed head of a deploy message (the bundle tool signs it, then
/// appends the zip and the signature).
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
        b.extend_from_slice(zip);
        b.extend_from_slice(sig);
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
        // A name with bytes after its zero.
        let mut b = good.clone();
        b[NAME_AT + 10] = b'x';
        assert!(parse(&b, 100).is_err());
        // A zip length past the message, or huge.
        for zl in [u64::MAX, 1 << 40, 3] {
            let mut b = good.clone();
            b[48..56].copy_from_slice(&zl.to_le_bytes());
            assert!(parse(&b, u64::MAX).is_err(), "{zl}");
        }
        // Every truncation.
        for n in 0..good.len() - 1 {
            let _ = parse(&good[..n], 100);
        }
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
