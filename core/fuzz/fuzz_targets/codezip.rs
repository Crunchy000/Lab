//! A tenant's uploaded code (`guest/linux/codezip`), the input the deploy
//! service and the code loader take from anyone: the zip check (`check`),
//! the unpacking into the records `core_code` takes (`unpack`, with the
//! loader's own inflate), the deploy message (`msg::parse`) and the
//! manifest (`Manifest::parse`).
//!
//! The zip check is compared with a reader written here from PKWARE's
//! APPNOTE.TXT (4.3.7 the local header, 4.3.12 the central directory,
//! 4.3.16 the end record) and the rules `zip.rs` states: on any bytes, and
//! on zips built here from random entries (stored or deflated, good names
//! and bad, directories, the handler there or not) and then changed in one
//! field, one byte, cut short or grown, both must take the same zips and
//! read the same entries from them. A zip taken unpacks, with the
//! loader's inflate (`miniz_oxide`, at most the header's size), to exactly
//! its files' bytes, in order, or is refused when a file's bytes are not
//! what its header says (size, CRC-32), never anything else; the records
//! read back as the entries, and the core's own parse of them
//! (`vfs::Tree::parse`, what `core_code` runs) takes them.
//!
//! The deploy message: `parse` takes a message exactly when its layout
//! (written out here) says it is one, with the fields at their offsets,
//! a tenant name the registry takes, the zip within the limit and a
//! signature after it; a message built with `head` reads back as built.
//! The manifest: `text` reads back as written, and `parse` takes only
//! text of the documented form (four lines, decimal numbers, 64 hex
//! digits), so a manifest has one spelling.
#![no_main]

use codezip::msg::{self, Manifest};
use codezip::zip::{self, Entry};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

// ------------------------------------------------------------ reference --

fn le16(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at.checked_add(2)?).map(|x| u16::from_le_bytes([x[0], x[1]]) as u64)
}

fn le32(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at.checked_add(4)?).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]) as u64)
}

/// A name `zip.rs` allows: a relative path of `a-z A-Z 0-9 . _ -`, parts
/// split by single `/`, none `.` or `..`, at most 255 bytes, a directory
/// ending in one `/`.
fn ref_name(n: &[u8]) -> bool {
    if n.is_empty() || n.len() > 255 {
        return false;
    }
    let body = if n.last() == Some(&b'/') { &n[..n.len() - 1] } else { n };
    !body.is_empty()
        && body.split(|&c| c == b'/').all(|p| {
            !p.is_empty() && p != b"." && p != b".." && p.iter().all(|c| matches!(c, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
        })
}

/// The zip as APPNOTE lays it out and `zip.rs`'s rules take it, or None.
fn ref_check(z: &[u8], max_unpacked: u64) -> Option<Vec<Entry>> {
    // 4.3.16: the end record, with no comment, is the last 22 bytes.
    if z.len() < 22 {
        return None;
    }
    let e = z.len() - 22;
    if le32(z, e)? != 0x0605_4b50 || le16(z, e + 20)? != 0 {
        return None;
    }
    let (disk, cd_disk, here, total) = (le16(z, e + 4)?, le16(z, e + 6)?, le16(z, e + 8)?, le16(z, e + 10)?);
    let (cd_len, cd_at) = (le32(z, e + 12)?, le32(z, e + 16)?);
    if disk != 0 || cd_disk != 0 || here != total || total == 0xffff || cd_len == 0xffff_ffff || cd_at == 0xffff_ffff {
        return None;
    }
    if total == 0 || total > zip::MAX_ENTRIES as u64 || cd_at + cd_len != e as u64 {
        return None;
    }
    let cd_at = cd_at as usize;
    let mut out = Vec::new();
    let mut at = cd_at;
    let mut sum = 0u64;
    for _ in 0..total {
        // 4.3.12: 46 bytes of fixed fields, then the name, extra and comment.
        if at + 46 > e || le32(z, at)? != 0x0201_4b50 {
            return None;
        }
        let flags = le16(z, at + 8)?;
        let method = le16(z, at + 10)?;
        let crc32 = le32(z, at + 16)? as u32;
        let packed = le32(z, at + 20)?;
        let size = le32(z, at + 24)?;
        let (nlen, xlen, clen) = (le16(z, at + 28)? as usize, le16(z, at + 30)? as usize, le16(z, at + 32)? as usize);
        let start_disk = le16(z, at + 34)?;
        let loc = le32(z, at + 42)?;
        let next = at + 46 + nlen + xlen + clen;
        if next > e {
            return None;
        }
        let name = &z[at + 46..at + 46 + nlen];
        // Bit 0: encrypted; bit 6: strong encryption.
        if flags & 0x41 != 0 || (method != 0 && method != 8) {
            return None;
        }
        if packed == 0xffff_ffff || size == 0xffff_ffff || loc == 0xffff_ffff || start_disk != 0 {
            return None;
        }
        if !ref_name(name) {
            return None;
        }
        let dir = name.last() == Some(&b'/');
        if dir && (size != 0 || packed > 2) {
            return None;
        }
        if size > zip::MAX_FILE {
            return None;
        }
        sum += size;
        if sum > max_unpacked || (method == 0 && packed != size) {
            return None;
        }
        // 4.3.7: the local header, 30 bytes then its name and extra field.
        let loc = loc as usize;
        if le32(z, loc)? != 0x0403_4b50 {
            return None;
        }
        let (lnlen, lxlen) = (le16(z, loc + 26)? as usize, le16(z, loc + 28)? as usize);
        if z.get(loc + 30..loc + 30 + lnlen)? != name {
            return None;
        }
        let data_at = loc + 30 + lnlen + lxlen;
        if data_at as u64 + packed > cd_at as u64 {
            return None;
        }
        out.push(Entry { name: String::from_utf8(name.to_vec()).ok()?, dir, method: method as u16, crc32, data_at, packed: packed as usize, size });
        at = next;
    }
    if at != e {
        return None;
    }
    let names: Vec<&str> = out.iter().map(|e| e.name.trim_end_matches('/')).collect();
    for (i, a) in names.iter().enumerate() {
        for b in &names[i + 1..] {
            if a == b {
                return None;
            }
        }
    }
    for f in out.iter().filter(|e| !e.dir) {
        let under = format!("{}/", f.name);
        if out.iter().any(|o| o.name.starts_with(&under)) {
            return None;
        }
    }
    out.iter().any(|e| !e.dir && (e.name == "app.py" || e.name == "app.js")).then_some(out)
}

/// The loader's inflate (`loader/src/main.rs`).
fn inflate(d: &[u8], n: usize) -> Option<Vec<u8>> {
    miniz_oxide::inflate::decompress_to_vec_with_limit(d, n).ok()
}

/// CRC-32 (ISO-HDLC), bit by bit.
fn ref_crc(b: &[u8]) -> u32 {
    let mut c = !0u32;
    for &x in b {
        c ^= x as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xedb8_8320 } else { c >> 1 };
        }
    }
    !c
}

/// The records `unpack` makes, read back: (name, bytes).
fn records(mut r: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    while !r.is_empty() {
        let n = u16::from_le_bytes([r[0], r[1]]) as usize;
        let name = String::from_utf8(r[2..2 + n].to_vec()).unwrap();
        let at = 2 + n;
        let len = u32::from_le_bytes(r[at..at + 4].try_into().unwrap()) as usize;
        out.push((name, r[at + 4..at + 4 + len].to_vec()));
        r = &r[at + 4 + len..];
    }
    out
}

// -------------------------------------------------------------- builder --

struct File {
    name: Vec<u8>,
    data: Vec<u8>,
    deflate: bool,
}

/// A name: mostly good ones (the handler, a library, a directory), some
/// that climb, are absolute, empty, repeated, or have a byte no name may.
fn name(i: &mut Input) -> Vec<u8> {
    const GOOD: [&[u8]; 8] = [b"app.py", b"app.js", b"lib/", b"lib/u.py", b"lib/__init__.py", b"a/b/c.js", b"node_modules/x/index.js", b"data.json"];
    if i.bool() {
        return GOOD[i.below(GOOD.len())].to_vec();
    }
    const PARTS: [&[u8]; 16] = [b"app.py", b"app.js", b"lib", b"u.py", b"a", b"b.js", b"..", b".", b"", b"x y", b"A-Z_0.9", b"\\", b"%2e", b"\xc3\xa9", b"app.py/", b"node_modules"];
    let mut n = Vec::new();
    if i.u8() % 16 == 0 {
        n.push(b'/');
    }
    for k in 0..1 + i.below(3) {
        if k > 0 {
            n.push(b'/');
        }
        n.extend_from_slice(PARTS[i.below(PARTS.len())]);
    }
    if i.u8() % 8 == 0 {
        n.push(b'/');
    }
    if i.u8() % 64 == 0 {
        n.resize(250 + i.below(10), b'a');
    }
    n
}

/// A zip of `files`, as a zip tool writes one.
fn build(files: &[File]) -> Vec<u8> {
    let mut z = Vec::new();
    let mut cd = Vec::new();
    for f in files {
        let loc = z.len() as u32;
        let crc = ref_crc(&f.data);
        let (method, body) = if f.deflate { (8u16, miniz_oxide::deflate::compress_to_vec(&f.data, 6)) } else { (0, f.data.clone()) };
        let fixed = |sig: u32, out: &mut Vec<u8>| {
            out.extend_from_slice(&sig.to_le_bytes());
            out.extend_from_slice(&[20, 0]); // version needed
            out.extend_from_slice(&[0, 0]); // flags
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&[0, 0, 0x21, 0]); // time, date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&(f.data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(f.name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra
        };
        fixed(0x0403_4b50, &mut z);
        z.extend_from_slice(&f.name);
        z.extend_from_slice(&body);
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&[20, 3]); // version made by
        let mut rest = Vec::new();
        fixed(0, &mut rest);
        cd.extend_from_slice(&rest[4..]);
        cd.extend_from_slice(&[0; 10]); // comment length, disk, internal and external attributes
        cd.extend_from_slice(&loc.to_le_bytes());
        cd.extend_from_slice(&f.name);
    }
    let cd_at = z.len() as u32;
    z.extend_from_slice(&cd);
    z.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    z.extend_from_slice(&[0, 0, 0, 0]);
    z.extend_from_slice(&(files.len() as u16).to_le_bytes());
    z.extend_from_slice(&(files.len() as u16).to_le_bytes());
    z.extend_from_slice(&(cd.len() as u32).to_le_bytes());
    z.extend_from_slice(&cd_at.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z
}

/// Change the zip in one place: a field of a header, a byte, its length.
fn mutate(i: &mut Input, z: &mut Vec<u8>) {
    if z.is_empty() {
        return;
    }
    match i.u8() % 6 {
        0 => {
            let at = i.below(z.len());
            z[at] = i.u8();
        }
        1 => {
            let n = i.below(z.len());
            z.truncate(n);
        }
        2 => {
            let extra = i.some(16).to_vec();
            z.extend_from_slice(&extra);
        }
        3 => {
            // A 16- or 32-bit field at a header's offset: a size, an offset,
            // a count, a flag, a method, a length, set to an edge value.
            let sigs: Vec<usize> = (0..z.len().saturating_sub(3)).filter(|&k| z[k] == b'P' && z[k + 1] == b'K').collect();
            if sigs.is_empty() {
                return;
            }
            // Often the end record's own fields (the last signature).
            let base = if i.bool() { *sigs.last().unwrap() } else { sigs[i.below(sigs.len())] };
            let at = base + [4, 6, 8, 10, 12, 14, 16, 20, 24, 26, 28, 30, 32, 34, 42][i.below(15)];
            let v: u32 = [0, 1, 2, 0xffff, 0xffff_ffff, 1 << 25, i.u64() as u32][i.below(7)];
            let w = if i.bool() { 2 } else { 4 };
            for (k, b) in v.to_le_bytes()[..w].iter().enumerate() {
                if let Some(x) = z.get_mut(at + k) {
                    *x = *b;
                }
            }
        }
        4 => {
            let at = i.below(z.len());
            let bit = i.below(8);
            z[at] ^= 1 << bit;
        }
        _ => {}
    }
}

fn check_zip(z: &[u8], max: u64, built: Option<&[File]>) {
    let got = zip::check(z, max);
    let want = ref_check(z, max);
    match (&got, &want) {
        (Ok(a), Some(b)) => assert_eq!(a, b, "the same entries"),
        (Err(why), None) => {
            let _ = why;
            return;
        }
        (Ok(a), None) => panic!("zip::check took a zip the rules refuse: {a:?}"),
        (Err(why), Some(b)) => panic!("zip::check refused a zip the rules take ({why}): {b:?}"),
    }
    let entries = got.unwrap();
    for e in &entries {
        assert!(e.data_at + e.packed <= z.len(), "{e:?} outside the zip");
    }
    // Unpacked with the loader's inflate.
    let r = zip::unpack(z, &entries, max, inflate);
    // What each file truly holds, read here.
    let mut want_files = Vec::new();
    let mut bad = false;
    for e in entries.iter().filter(|e| !e.dir) {
        let data = &z[e.data_at..e.data_at + e.packed];
        let bytes = if e.method == 0 { Some(data.to_vec()) } else { inflate(data, e.size as usize) };
        match bytes {
            Some(b) if b.len() as u64 == e.size && ref_crc(&b) == e.crc32 => want_files.push((e.name.clone(), b)),
            _ => bad = true,
        }
    }
    match r {
        Ok(rec) => {
            assert!(!bad, "unpack took a file whose bytes are not its header's size and CRC-32");
            assert_eq!(records(&rec), want_files, "unpacked records");
            // What the loader hands over (`core_code`) the core takes: a
            // zip the deploy service and the loader pass is never one the
            // core refuses, so a tenant's code is never stored and then
            // silently unusable.
            let tree = core_fuzz::vfs::Tree::parse(&rec).expect("the core's own parse (vfs::Tree) refused what the loader unpacked");
            assert_eq!(tree.size(), want_files.iter().map(|f| f.1.len() as u64).sum::<u64>());
            if let Some(files) = built {
                let honest: Vec<(String, Vec<u8>)> = files
                    .iter()
                    .filter(|f| f.name.last() != Some(&b'/'))
                    .map(|f| (String::from_utf8(f.name.clone()).unwrap(), f.data.clone()))
                    .collect();
                assert_eq!(records(&rec), honest, "the files as zipped");
            }
        }
        Err(_) => assert!(bad, "unpack refused a zip whose files are all their headers say"),
    }
}

// ------------------------------------------------------------- messages --

/// The deploy message's layout (`msg.rs`), read here: the head, the
/// signature (at least a byte), the zip (the length the head names, last).
fn ref_parse(b: &[u8], max_zip: u64) -> Option<(u64, [u8; 32], String, usize)> {
    if b.len() <= 120 || &b[..8] != b"LABDEP02" {
        return None;
    }
    let version = u64::from_le_bytes(b[8..16].try_into().unwrap());
    let sha: [u8; 32] = b[16..48].try_into().unwrap();
    let zlen = u64::from_le_bytes(b[48..56].try_into().unwrap());
    let raw = &b[56..120];
    let n = raw.iter().position(|&c| c == 0).unwrap_or(64);
    if n == 0 || raw[n..].iter().any(|&c| c != 0) || !raw[..n].iter().all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-')) {
        return None;
    }
    if zlen > max_zip || 120 + zlen as u128 >= b.len() as u128 {
        return None;
    }
    Some((version, sha, String::from_utf8(raw[..n].to_vec()).unwrap(), zlen as usize))
}

/// The manifest as documented: `LABMAN01`, then `version V`, `sha256 H`,
/// `size S` (decimal with no sign or leading zero, 64 lower-case hex
/// digits), each line ending in a newline, in that order.
fn ref_manifest(b: &[u8]) -> Option<Manifest> {
    let s = std::str::from_utf8(b).ok()?;
    let rest = s.strip_prefix("LABMAN01\n")?;
    let mut lines = rest.split_terminator('\n');
    let dec = |v: &str| {
        let canonical = v == "0" || (!v.starts_with('0') && !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()));
        canonical.then(|| v.parse::<u64>().ok()).flatten()
    };
    let version = dec(lines.next()?.strip_prefix("version ")?)?;
    let h = lines.next()?.strip_prefix("sha256 ")?;
    if h.len() != 64 || !h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut sha256 = [0u8; 32];
    for (k, d) in sha256.iter_mut().enumerate() {
        *d = u8::from_str_radix(&h[2 * k..2 * k + 2], 16).ok()?;
    }
    let size = dec(lines.next()?.strip_prefix("size ")?)?;
    if lines.next().is_some() || !rest.ends_with('\n') {
        return None;
    }
    Some(Manifest { version, sha256, size })
}

fn messages(i: &mut Input) {
    match i.u8() % 4 {
        0 => {
            // Any bytes.
            let max = [0, 1, 64, 1 << 20, u64::MAX][i.below(5)];
            let b = i.rest();
            let got = msg::parse(b, max).ok().map(|d| (d.version, d.sha256, d.name.to_string(), d.zip.len()));
            assert_eq!(got, ref_parse(b, max), "msg::parse");
        }
        1 => {
            // A message built with `head`, then changed in one byte or cut.
            let version = i.u64();
            let mut sha = [0u8; 32];
            sha.copy_from_slice(&{
                let mut v = i.bytes(32).to_vec();
                v.resize(32, 0);
                v
            });
            let nm: String = (0..1 + i.below(70)).map(|_| b"abz09-_A."[i.below(9)] as char).collect();
            let zip_bytes = i.some(64).to_vec();
            let sig = i.some(32).to_vec();
            let mut b = msg::head(version, &sha, zip_bytes.len() as u64, &nm);
            b.extend_from_slice(&sig);
            b.extend_from_slice(&zip_bytes);
            if i.bool() && !b.is_empty() {
                let at = i.below(b.len());
                if i.bool() {
                    b[at] = i.u8();
                } else {
                    b.truncate(at);
                }
            }
            let max = [0, 63, 64, 1 << 20][i.below(4)];
            let got = msg::parse(&b, max);
            let want = ref_parse(&b, max);
            assert_eq!(got.as_ref().ok().map(|d| (d.version, d.sha256, d.name.to_string(), d.zip.len())), want, "msg::parse of a built message");
            if let Ok(d) = got {
                assert_eq!(d.signed, &b[..msg::HDR]);
                assert_eq!(d.sig, &b[msg::HDR..b.len() - d.zip.len()]);
                assert_eq!(d.zip, &b[b.len() - d.zip.len()..]);
                // The head alone, with the whole length, says where the
                // signature ends (what the deploy service reads before the
                // zip); the signed record is the head and the signature.
                let h = msg::parse_head(&b[..msg::HDR], max).unwrap();
                assert_eq!(msg::sig_len(&h, b.len() as u64), Ok(d.sig.len() as u64));
                let rec = [d.signed, d.sig].concat();
                let (rh, rs, rg) = msg::parse_signed(&rec, max).unwrap();
                assert_eq!((rh.version, rh.sha256, rh.name, rs, rg), (d.version, d.sha256, d.name, d.signed, d.sig));
            }
        }
        2 => {
            // A manifest written, then read.
            let mut sha = [0u8; 32];
            for d in sha.iter_mut() {
                *d = i.u8();
            }
            let m = Manifest { version: i.u64(), sha256: sha, size: i.u64() };
            assert_eq!(Manifest::parse(m.text().as_bytes()), Some(m));
            assert_eq!(ref_manifest(m.text().as_bytes()), Some(m));
            assert_eq!(msg::unhex32(&msg::hex(&sha)), Some(sha));
        }
        _ => {
            // Any text as a manifest, often near the form.
            let b: Vec<u8> = if i.bool() {
                i.rest().to_vec()
            } else {
                let mut s = String::from("LABMAN01\n");
                for k in ["version ", "sha256 ", "size "] {
                    s.push_str(k);
                    for _ in 0..i.below(70) {
                        const C: &[u8] = b"0123456789abcdefABCDEF+- \r\n\tx";
                        s.push(C[i.below(C.len())] as char);
                    }
                    s.push('\n');
                }
                s.into_bytes()
            };
            assert_eq!(Manifest::parse(&b), ref_manifest(&b), "Manifest::parse");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let max = [0, 1, 100, 1 << 20, 64 << 20, u64::MAX][i.below(6)];
    match i.u8() % 4 {
        0 => {
            let z = i.rest();
            check_zip(z, max, None);
        }
        1 | 2 => {
            let n = 1 + i.below(6);
            let mut files = Vec::new();
            if i.bool() {
                files.push(File { name: [&b"app.py"[..], b"app.js"][i.below(2)].to_vec(), data: i.some(64).to_vec(), deflate: i.bool() });
            }
            for _ in 0..n {
                let name = name(&mut i);
                let dir = name.last() == Some(&b'/');
                let data = if dir { Vec::new() } else if i.u8() % 8 == 0 { vec![b'a'; i.below(5000)] } else { i.some(128).to_vec() };
                files.push(File { name, data, deflate: i.bool() });
            }
            let mut z = build(&files);
            let honest = i.bool();
            if honest {
                check_zip(&z, max, Some(&files));
            } else {
                mutate(&mut i, &mut z);
                check_zip(&z, max, None);
            }
        }
        _ => messages(&mut i),
    }
});
