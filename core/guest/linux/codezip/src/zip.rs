//! The zip check: what a tenant's code may be, read from the zip's central
//! directory without trusting any of it.
//!
//! A zip is taken only if:
//!
//! * it is one zip with nothing after it: its end record (no comment) is
//!   its last 22 bytes, on one disk, with no zip64 fields;
//! * it has 1 to `MAX_ENTRIES` entries, each stored (method 0) or
//!   deflated (8), not encrypted, its local header where the central
//!   directory says, with the same name, and its data inside the file;
//! * every name is a relative path of `a-z A-Z 0-9 . _ - /`, at most 255
//!   bytes, with no empty, `.` or `..` part (a directory entry ends in
//!   `/`), none twice, and none both a file and a directory;
//! * its files unpack to at most `max_unpacked` bytes in all, each at most
//!   `MAX_FILE` (as their headers say; the loader checks the bytes as it
//!   inflates them, and each file's CRC-32);
//! * it holds the handler: `app.py` or `app.js` at its top.

use alloc::string::String;
use alloc::vec::Vec;

pub const MAX_ENTRIES: usize = 4096;
pub const MAX_NAME: usize = 255;
/// The largest file a zip may hold, unpacked (the core reads a file beneath
/// a granted directory 1 MiB a call; this is the most a layer may load).
pub const MAX_FILE: u64 = 32 << 20;

const EOCD: u32 = 0x0605_4b50;
const CEN: u32 = 0x0201_4b50;
const LOC: u32 = 0x0403_4b50;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub dir: bool,
    /// 0 stored, 8 deflated.
    pub method: u16,
    pub crc32: u32,
    /// Where its data starts in the zip, and how many bytes.
    pub data_at: usize,
    pub packed: usize,
    pub size: u64,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

/// Is `n` a name a tenant's file may have?
fn good_name(n: &[u8]) -> bool {
    if n.is_empty() || n.len() > MAX_NAME || n[0] == b'/' {
        return false;
    }
    if !n.iter().all(|&c| c.is_ascii_alphanumeric() || b"._-/".contains(&c)) {
        return false;
    }
    let body = n.strip_suffix(b"/").unwrap_or(n);
    !body.is_empty() && body.split(|&c| c == b'/').all(|p| !p.is_empty() && p != b"." && p != b"..")
}

/// Check `z` and list its entries, or say why it is refused.
pub fn check(z: &[u8], max_unpacked: u64) -> Result<Vec<Entry>, &'static str> {
    let e = z.len().checked_sub(22).ok_or("not a zip (too short)")?;
    // The end record's last field is its comment's length: 0, or the
    // record is not the last 22 bytes (found by the codezip fuzz target).
    if u32_at(z, e) != Some(EOCD) || u16_at(z, e + 20) != Some(0) {
        return Err("not a zip, or one with a comment or bytes after it (no end record in its last 22 bytes)");
    }
    let (disk, cd_disk) = (u16_at(z, e + 4).ok_or("short")?, u16_at(z, e + 6).ok_or("short")?);
    let (here, total) = (u16_at(z, e + 8).ok_or("short")?, u16_at(z, e + 10).ok_or("short")?);
    let cd_len = u32_at(z, e + 12).ok_or("short")? as usize;
    let cd_at = u32_at(z, e + 16).ok_or("short")? as usize;
    if disk != 0 || cd_disk != 0 || here != total {
        return Err("a zip over several disks");
    }
    if total == 0xffff || cd_len == 0xffff_ffff || cd_at == 0xffff_ffff {
        return Err("a zip64 zip");
    }
    let n = total as usize;
    if n == 0 || n > MAX_ENTRIES {
        return Err("no entries, or more than 4096");
    }
    if cd_at.checked_add(cd_len) != Some(e) {
        return Err("its central directory is not just before its end record");
    }
    let mut out: Vec<Entry> = Vec::with_capacity(n);
    let mut at = cd_at;
    let mut sum: u64 = 0;
    for _ in 0..n {
        if u32_at(z, at) != Some(CEN) || at.checked_add(46).is_none_or(|x| x > e) {
            return Err("a malformed central directory");
        }
        let flags = u16_at(z, at + 8).ok_or("short")?;
        let method = u16_at(z, at + 10).ok_or("short")?;
        let crc32 = u32_at(z, at + 16).ok_or("short")?;
        let packed = u32_at(z, at + 20).ok_or("short")? as usize;
        let size = u32_at(z, at + 24).ok_or("short")? as u64;
        let nlen = u16_at(z, at + 28).ok_or("short")? as usize;
        let xlen = u16_at(z, at + 30).ok_or("short")? as usize;
        let clen = u16_at(z, at + 32).ok_or("short")? as usize;
        let start_disk = u16_at(z, at + 34).ok_or("short")?;
        let loc = u32_at(z, at + 42).ok_or("short")? as usize;
        let name_at = at + 46;
        let next = name_at.checked_add(nlen).and_then(|x| x.checked_add(xlen)).and_then(|x| x.checked_add(clen)).ok_or("short")?;
        if next > e {
            return Err("a malformed central directory");
        }
        let name = &z[name_at..name_at + nlen];
        if flags & 1 != 0 || flags & 0x40 != 0 {
            return Err("an encrypted entry");
        }
        if method != 0 && method != 8 {
            return Err("an entry neither stored nor deflated");
        }
        if packed == 0xffff_ffff || size == 0xffff_ffff || loc == 0xffff_ffff || start_disk != 0 {
            return Err("a zip64 entry");
        }
        if !good_name(name) {
            return Err("a file name that is not a relative path of a-z A-Z 0-9 . _ - / (no . or .. parts)");
        }
        let dir = name.ends_with(b"/");
        if dir && (size != 0 || packed > 2) {
            return Err("a directory entry with data");
        }
        if size > MAX_FILE {
            return Err("a file over 32 MiB");
        }
        sum = sum.saturating_add(size);
        if sum > max_unpacked {
            return Err("its files are over the unpacked size limit");
        }
        if method == 0 && packed as u64 != size {
            return Err("a stored entry whose sizes differ");
        }
        // Its local header: where it says, with the same name.
        if u32_at(z, loc) != Some(LOC) {
            return Err("an entry whose local header is not where the directory says");
        }
        let lnlen = u16_at(z, loc + 26).ok_or("short")? as usize;
        let lxlen = u16_at(z, loc + 28).ok_or("short")? as usize;
        let lname_at = loc.checked_add(30).ok_or("short")?;
        if z.get(lname_at..lname_at.checked_add(lnlen).ok_or("short")?) != Some(name) {
            return Err("an entry whose local name differs from its central one");
        }
        let data_at = lname_at.checked_add(lnlen).and_then(|x| x.checked_add(lxlen)).ok_or("short")?;
        if data_at.checked_add(packed).is_none_or(|x| x > cd_at) {
            return Err("an entry whose data is outside the zip");
        }
        let name = String::from(core::str::from_utf8(name).map_err(|_| "a name not UTF-8")?);
        out.push(Entry { name, dir, method, crc32, data_at, packed, size });
        at = next;
    }
    if at != e {
        return Err("a malformed central directory");
    }
    // None twice; none both a file and a directory (`a` and `a/`, or `a`
    // and `a/b`).
    let mut names: Vec<&str> = out.iter().map(|e| e.name.trim_end_matches('/')).collect();
    names.sort_unstable();
    for w in names.windows(2) {
        if w[0] == w[1] {
            return Err("a name twice");
        }
    }
    for f in out.iter().filter(|e| !e.dir) {
        let p = f.name.as_str();
        if out.iter().any(|o| o.name.len() > p.len() && o.name.starts_with(p) && o.name.as_bytes()[p.len()] == b'/') {
            return Err("a name both a file and a directory");
        }
    }
    if !out.iter().any(|e| e.name == "app.py" || e.name == "app.js") {
        return Err("no app.py or app.js at its top");
    }
    Ok(out)
}

/// CRC-32 (ISO-HDLC, as zip uses), a byte at a time from a table made
/// for the call.
pub fn crc32(b: &[u8]) -> u32 {
    let mut t = [0u32; 256];
    for (i, x) in t.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xedb8_8320 } else { c >> 1 };
        }
        *x = c;
    }
    let mut c = !0u32;
    for &x in b {
        c = t[((c ^ x as u32) & 0xff) as usize] ^ (c >> 8);
    }
    !c
}

/// Unpack the files of checked zip `z` (`entries`, from `check`) into the
/// records `core_code` takes: each a name's length (u16 LE), the name, the
/// file's length (u32 LE), its bytes. `inflate(data, size)` decodes a
/// deflated entry of `size` bytes (`None`: it does not decode to at most
/// that). Each file must be exactly its header's size, with its CRC-32,
/// and all of them at most `max_unpacked` bytes.
pub fn unpack(z: &[u8], entries: &[Entry], max_unpacked: u64, inflate: impl Fn(&[u8], usize) -> Option<Vec<u8>>) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    let mut sum: u64 = 0;
    for e in entries.iter().filter(|e| !e.dir) {
        let data = z.get(e.data_at..e.data_at.checked_add(e.packed).ok_or("short")?).ok_or("an entry outside the zip")?;
        let size = usize::try_from(e.size).map_err(|_| "a file too large")?;
        sum = sum.saturating_add(e.size);
        if sum > max_unpacked {
            return Err("its files are over the unpacked size limit");
        }
        let bytes: Vec<u8> = match e.method {
            0 => data.to_vec(),
            8 => inflate(data, size).ok_or("an entry that does not inflate to its size")?,
            _ => return Err("an entry neither stored nor deflated"),
        };
        if bytes.len() != size {
            return Err("an entry whose bytes are not its size");
        }
        if crc32(&bytes) != e.crc32 {
            return Err("an entry whose CRC-32 is wrong");
        }
        let n = u16::try_from(e.name.len()).map_err(|_| "a name too long")?;
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(e.name.as_bytes());
        out.extend_from_slice(&u32::try_from(size).map_err(|_| "a file too large")?.to_le_bytes());
        out.extend_from_slice(&bytes);
    }
    Ok(out)
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A zip of stored files (a name ending in `/` is a directory).
    pub fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut z = Vec::new();
        let mut cd = Vec::new();
        for (name, data) in files {
            let loc = z.len() as u32;
            let crc = crc32(data);
            z.extend_from_slice(&LOC.to_le_bytes());
            z.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            z.extend_from_slice(&crc.to_le_bytes());
            z.extend_from_slice(&(data.len() as u32).to_le_bytes());
            z.extend_from_slice(&(data.len() as u32).to_le_bytes());
            z.extend_from_slice(&(name.len() as u16).to_le_bytes());
            z.extend_from_slice(&0u16.to_le_bytes());
            z.extend_from_slice(name.as_bytes());
            z.extend_from_slice(data);
            cd.extend_from_slice(&CEN.to_le_bytes());
            cd.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&[0; 12]);
            cd.extend_from_slice(&loc.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_at = z.len() as u32;
        z.extend_from_slice(&cd);
        z.extend_from_slice(&EOCD.to_le_bytes());
        z.extend_from_slice(&[0, 0, 0, 0]);
        z.extend_from_slice(&(files.len() as u16).to_le_bytes());
        z.extend_from_slice(&(files.len() as u16).to_le_bytes());
        z.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        z.extend_from_slice(&cd_at.to_le_bytes());
        z.extend_from_slice(&0u16.to_le_bytes());
        z
    }

    #[test]
    fn unpacks() {
        let z = zip(&[("app.py", b"print(1)"), ("lib/", b""), ("lib/u.py", b"x=1")]);
        let e = check(&z, 1 << 20).unwrap();
        let r = unpack(&z, &e, 1 << 20, |_, _| None).unwrap();
        let mut want = Vec::new();
        for (n, d) in [("app.py", &b"print(1)"[..]), ("lib/u.py", b"x=1")] {
            want.extend_from_slice(&(n.len() as u16).to_le_bytes());
            want.extend_from_slice(n.as_bytes());
            want.extend_from_slice(&(d.len() as u32).to_le_bytes());
            want.extend_from_slice(d);
        }
        assert_eq!(r, want);
        assert!(unpack(&z, &e, 5, |_, _| None).is_err(), "over the limit");
        // A wrong CRC.
        let mut m = z.clone();
        let i = e[0].data_at;
        m[i] ^= 1;
        assert!(unpack(&m, &e, 1 << 20, |_, _| None).is_err());
    }

    #[test]
    fn crc() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn good() {
        let z = zip(&[("app.py", b"print(1)"), ("lib/", b""), ("lib/util.py", b"x=1")]);
        let e = check(&z, 1 << 20).unwrap();
        assert_eq!(e.len(), 3);
        assert_eq!(&z[e[0].data_at..e[0].data_at + e[0].packed], b"print(1)");
        assert!(e[1].dir);
        assert!(check(&zip(&[("app.js", b"export default {}")]), 1 << 20).is_ok());
    }

    #[test]
    fn refused() {
        let bad: &[&[(&str, &[u8])]] = &[
            &[("lib.py", b"x")],
            &[("app.py", b"x"), ("../evil", b"x")],
            &[("app.py", b"x"), ("/etc/x", b"x")],
            &[("app.py", b"x"), ("a/./b", b"x")],
            &[("app.py", b"x"), ("a//b", b"x")],
            &[("app.py", b"x"), ("a\\b", b"x")],
            &[("app.py", b"x"), ("a b", b"x")],
            &[("app.py", b"x"), ("app.py", b"y")],
            &[("app.py", b"x"), ("a", b"x"), ("a/b", b"y")],
            &[("app.py", b"x"), ("a", b"x"), ("a/", b"")],
        ];
        for files in bad {
            assert!(check(&zip(files), 1 << 20).is_err(), "{files:?}");
        }
        let long = "a".repeat(256);
        assert!(check(&zip(&[("app.py", b"x"), (&long, b"x")]), 1 << 20).is_err());
        assert!(check(&zip(&[("app.py", &[0u8; 100])]), 99).is_err(), "over the limit");
        let mut z = zip(&[("app.py", b"x")]);
        z.push(0);
        assert!(check(&z, 1 << 20).is_err(), "bytes after the end");
        // An end record that says a comment follows it, with none there.
        let mut z = zip(&[("app.py", b"x")]);
        let n = z.len();
        z[n - 2] = 5;
        assert!(check(&z, 1 << 20).is_err(), "a comment length with no comment");
        assert!(check(b"", 1 << 20).is_err());
    }

    /// Any change to any byte, and any truncation, is refused or parsed in
    /// bounds; never a panic.
    #[test]
    fn mutations() {
        let z = zip(&[("app.py", b"print(1)"), ("lib/", b""), ("lib/u.py", b"x=1")]);
        for i in 0..z.len() {
            for v in [0u8, 1, 0x7f, 0x80, 0xff] {
                let mut m = z.clone();
                m[i] = v;
                if let Ok(es) = check(&m, 1 << 20) {
                    for e in es {
                        assert!(e.data_at + e.packed <= m.len());
                    }
                }
            }
            let _ = check(&z[..i], 1 << 20);
        }
    }
}
