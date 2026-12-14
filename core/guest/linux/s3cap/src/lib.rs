//! An S3 client for capability tasks (`s3.rs`), and the verified SHA-256
//! it signs with, for the tasks that use it to hash what they store.

#![no_std]

extern crate alloc;

#[path = "../../../../src/sha256.rs"]
#[allow(dead_code, unused_imports, unused_variables)]
pub mod sha256;
pub mod s3;

/// SHA-256 of the parts, one after the other (verified: `src/sha256.rs`).
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = sha256::Sha256::new();
    for p in parts {
        // Only past 2^61 bytes is anything refused.
        let _ = h.update(p);
    }
    h.finish()
}
