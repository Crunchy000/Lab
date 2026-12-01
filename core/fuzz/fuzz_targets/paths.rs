//! `policy::normalize` against a plain reference resolver. The proof shows
//! the result is canonical (absolute, no `.`, `..` or empty component); it
//! does not say the result is the *same path*. Here it must be: `.` dropped,
//! `..` going up one level (and staying at the root), empty components
//! dropped. Also idempotent.
#![no_main]

use core_fuzz::policy;
use libfuzzer_sys::fuzz_target;

fn reference(p: &[u8]) -> Vec<u8> {
    let mut parts: Vec<&[u8]> = Vec::new();
    for c in p.split(|&b| b == b'/') {
        match c {
            b"" | b"." => {}
            b".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    if parts.is_empty() {
        return b"/".to_vec();
    }
    let mut out = Vec::new();
    for c in parts {
        out.push(b'/');
        out.extend_from_slice(c);
    }
    out
}

fuzz_target!(|data: &[u8]| {
    // Mostly path-like bytes: '/', '.', 'a', and the rest as they come.
    let p: Vec<u8> = data.iter().map(|&b| match b % 8 { 0 | 1 => b'/', 2 | 3 => b'.', 4 => b'a', _ => b }).collect();
    let n = policy::normalize(&p);
    assert_eq!(n, reference(&p), "normalize({:?})", String::from_utf8_lossy(&p));
    assert_eq!(policy::normalize(&n), n, "not idempotent");
});
