//! `logauth.rs`: the nonces behind registry tenants' signed log requests,
//! and the request's parse.
//!
//! Proven (ASSURANCE.md): `take` answers true exactly when the caller was
//! given the nonce less than `TTL_US` before, and afterwards nobody holds
//! it; `authorize` spends the request's own nonce before it checks the
//! signature.
//!
//! Added here: those promises read off the answers alone, over many
//! sequences of gives and takes, against a plain list of what was given.

use crate::logauth::*;
use crate::support::{cases, Rng};

/// A request's 96 signed bytes and a stand-in signature.
fn request(nonce: u128, name: &[u8], cursor: u64) -> Vec<u8> {
    let mut b = b"LABTLG01".to_vec();
    b.extend_from_slice(&nonce.to_le_bytes());
    b.extend_from_slice(&cursor.to_le_bytes());
    let mut n = [0u8; 64];
    n[..name.len()].copy_from_slice(name);
    b.extend_from_slice(&n);
    b.extend_from_slice(&[0u8; 8]);
    b
}

#[test]
fn a_nonce_works_once_for_whom_it_was_given() {
    let mut n = Nonces::new();
    n.give(5, 77, 1_000);
    assert!(!n.take(6, 77, 1_001), "another caller");
    assert!(!n.take(5, 77, 1_002), "and the other caller's try spent it");
    n.give(5, 78, 2_000);
    assert!(n.take(5, 78, 2_001));
    assert!(!n.take(5, 78, 2_002), "a replay");
    assert!(!n.take(5, 79, 2_003), "a nonce never given");
}

#[test]
fn a_nonce_expires() {
    let mut n = Nonces::new();
    n.give(1, 9, 0);
    assert!(!n.take(1, 9, TTL_US), "at TTL_US after it was given");
    n.give(1, 10, 100);
    assert!(n.take(1, 10, 100 + TTL_US - 1), "just before");
    n.give(1, 11, 500);
    assert!(!n.take(1, 11, 499), "a time before it was given");
}

#[test]
fn the_oldest_nonce_makes_room() {
    let mut n = Nonces::new();
    for i in 0..SLOTS as u128 + 1 {
        n.give(1, i, 0);
    }
    assert!(!n.take(1, 0, 1), "the first, pushed out by the last");
    for i in 1..SLOTS as u128 + 1 {
        assert!(n.take(1, i, 1), "nonce {i}");
    }
}

/// Against a plain list: a take is true exactly when the caller holds the
/// nonce, fresh; after it nobody does.
#[test]
fn takes_follow_the_rule() {
    cases(2000, |r: &mut Rng| {
        let mut n = Nonces::new();
        let mut given: Vec<(u128, u8, u64)> = Vec::new();
        let mut now = 0u64;
        for _ in 0..80 {
            now += r.below(TTL_US / 8);
            let (nonce, caller) = (r.below(12) as u128, r.below(3) as u8);
            if r.chance(1, 2) {
                n.give(caller, nonce, now);
                given.push((nonce, caller, now));
                if given.len() > SLOTS {
                    given.remove(0);
                }
            } else {
                let want = given.iter().any(|&(g, c, at)| g == nonce && c == caller && now - at < TTL_US);
                assert_eq!(n.take(caller, nonce, now), want, "take {nonce} by {caller} at {now}");
                given.retain(|&(g, _, _)| g != nonce);
                assert!(!n.take(caller, nonce, now), "a second take of {nonce}");
            }
        }
    });
}

#[test]
fn a_request_parses_only_when_well_formed() {
    assert_eq!(parse(&request(1, b"alpha", 0)), Some(5));
    assert_eq!(parse(&request(1, b"a-1", 0)), Some(3));
    assert_eq!(parse(&request(1, &[b'a'; 64], 0)), Some(64));
    assert_eq!(parse(&request(1, b"", 0)), None, "no name");
    assert_eq!(parse(&request(1, b"Alpha", 0)), None, "a capital");
    let mut b = request(1, b"alpha", 0);
    b[NAME_AT + 7] = b'x';
    assert_eq!(parse(&b), None, "bytes after the padding");
    let mut b = request(1, b"alpha", 0);
    b[0] = b'X';
    assert_eq!(parse(&b), None, "another magic");
    assert_eq!(parse(&request(1, b"alpha", 0)[..HDR]), None, "no signature");
}

#[test]
fn authorize_spends_the_requests_nonce_even_for_a_bad_signature() {
    let mut n = Nonces::new();
    let nonce = 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10u128;
    n.give(3, nonce, 10);
    let b = request(nonce, b"alpha", 0);
    assert!(!authorize(&mut n, 3, &b, &[0u8; 60], 11), "no real signature");
    assert!(!n.take(3, nonce, 12), "the nonce is spent");
}

/// A request tenant `alpha` signed (`bundle tlogreq`, HSS/LMS, two levels)
/// over nonce 01 02 .. 10, and its public key.
const SIGNED: &[u8] = include_bytes!("data/tlog-request.bin");
const SIGNED_KEY: &[u8] = include_bytes!("data/tlog-key.pub");

/// A request with a good signature is taken only with its nonce: given to
/// this caller, not spent, not expired. (A planted bug that checked the
/// signature alone survived every test until December 2026: no test had a
/// real signature.)
#[test]
fn a_well_signed_request_is_taken_only_with_a_nonce_given_to_its_caller() {
    let nonce = u128::from_le_bytes(SIGNED[8..24].try_into().unwrap());
    assert_eq!(parse(SIGNED), Some(5), "a request from alpha");
    let mut n = Nonces::new();
    assert!(!authorize(&mut n, 3, SIGNED, SIGNED_KEY, 10), "a nonce never given");
    n.give(4, nonce, 10);
    assert!(!authorize(&mut n, 3, SIGNED, SIGNED_KEY, 11), "a nonce given to another caller");
    n.give(3, nonce, 20);
    assert!(!authorize(&mut n, 3, SIGNED, SIGNED_KEY, 20 + TTL_US), "an expired nonce");
    n.give(3, nonce, 30);
    assert!(authorize(&mut n, 3, SIGNED, SIGNED_KEY, 31), "its nonce, given to it, in time");
    assert!(!authorize(&mut n, 3, SIGNED, SIGNED_KEY, 32), "a replay");
    let mut other = SIGNED_KEY.to_vec();
    other[59] ^= 1;
    n.give(3, nonce, 40);
    assert!(!authorize(&mut n, 3, SIGNED, &other, 41), "another key");
}
