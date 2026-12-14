//! A tenant's code records (`codetree.rs`, what `core_code` hands the core)
//! against a reader written here from the layout alone. Records written
//! here from random names and files read back as exactly those; and any
//! bytes at all are read the same way by both, or refused by both.
#![no_main]

use core_fuzz::codetree::{records, MAX_FILES, MAX_NAME};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

const NAME: &[u8] = b"abcXYZ019._-/";

/// The layout, read plainly: (name, file) slices, or `None`.
fn plain(b: &[u8]) -> Option<Vec<(&[u8], &[u8])>> {
    let mut v = Vec::new();
    let mut at = 0usize;
    while at < b.len() {
        if v.len() >= MAX_FILES {
            return None;
        }
        let n = u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?) as usize;
        let name = b.get(at + 2..at + 2 + n)?;
        let s = at + 2 + n;
        let d = u32::from_le_bytes(b.get(s..s + 4)?.try_into().ok()?) as usize;
        let data = b.get(s + 4..s + 4 + d)?;
        if n == 0 || n > MAX_NAME || !name.iter().all(|c| c.is_ascii_alphanumeric() || b"._-/".contains(c)) {
            return None;
        }
        v.push((name, data));
        at = s + 4 + d;
    }
    Some(v)
}

fn read(b: &[u8]) -> Option<Vec<(&[u8], &[u8])>> {
    records(b).map(|v| v.iter().map(|r| (&b[r.name..r.name + r.nlen], &b[r.data..r.data + r.dlen])).collect())
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    if i.below(64) == 0 {
        // The most files: MAX_FILES one-byte names are taken, one more is not.
        let one: [u8; 7] = [1, 0, b'a', 0, 0, 0, 0];
        let n = MAX_FILES + i.below(2);
        let b: Vec<u8> = one.iter().copied().cycle().take(one.len() * n).collect();
        assert_eq!(read(&b).is_some(), n == MAX_FILES, "{n} files");
        return;
    }
    if i.bool() {
        // Written from random fields: read back as exactly those.
        let mut files: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut b = Vec::new();
        for _ in 0..i.below(12) {
            let n = 1 + i.below(MAX_NAME);
            let name: Vec<u8> = (0..n).map(|_| NAME[i.below(NAME.len())]).collect();
            let file = i.some(300).to_vec();
            b.extend_from_slice(&(name.len() as u16).to_le_bytes());
            b.extend_from_slice(&name);
            b.extend_from_slice(&(file.len() as u32).to_le_bytes());
            b.extend_from_slice(&file);
            files.push((name, file));
        }
        let got = read(&b).expect("well-formed records were refused");
        assert_eq!(got.len(), files.len());
        for (g, f) in got.iter().zip(&files) {
            assert_eq!((g.0, g.1), (&f.0[..], &f.1[..]));
        }
        // Cut anywhere short of the end, or with a stray byte after: refused.
        if !b.is_empty() {
            let cut = i.below(b.len());
            if plain(&b[..cut]).is_none() {
                assert!(read(&b[..cut]).is_none(), "a cut record was taken");
            }
            let mut more = b.clone();
            more.push(i.u8());
            assert!(read(&more).is_none(), "a stray byte after the last record was taken");
        }
    } else {
        // Any bytes: the same answer as the plain reader.
        let b = i.rest();
        assert_eq!(read(b), plain(b));
    }
});
