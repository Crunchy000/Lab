//! The bytes of one overlay file, held in 4 KiB pieces rather than one
//! contiguous block (`files.rs` stores every file as one of these).
//!
//! Why: the core's heap is shared, and a file held as one `Vec<u8>` needs a
//! block as large as the file (up to 4 MiB), reallocated, and so copied, as
//! it grows. In pieces, no allocation for a file is ever over 4 KiB, a write
//! allocates only the pieces it touches, and nothing is copied when a file
//! grows. A piece of zeros takes no memory at all, so growing a file (a
//! `truncate` up, or a write past its end) allocates almost nothing. That
//! keeps what one system call can allocate small, which the heap budget
//! (`heap.rs`) depends on.
//!
//! Trusted (`external_body`): the type is plain Rust, specified as the
//! sequence of bytes it holds (`view`). Each operation is a few lines of
//! index arithmetic; `fuzz/fuzz_targets/files.rs` compares the store built on
//! it against a plain model.

#![allow(unused_imports)]

use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// Bytes per piece.
pub const PIECE: usize = 4096;

#[verifier::external_body]
pub struct Pages {
    /// Piece `i` holds bytes `[i * PIECE, (i + 1) * PIECE)`; `None` is a
    /// piece of zeros that takes no memory. A present piece is exactly
    /// `PIECE` long, and its bytes at or past `n` are zero.
    p: Vec<Option<Vec<u8>>>,
    n: usize,
}

/// The bytes a `Pages` holds.
pub uninterp spec fn pages_view(p: &Pages) -> Seq<u8>;

impl View for Pages {
    type V = Seq<u8>;

    closed spec fn view(&self) -> Seq<u8> {
        pages_view(self)
    }
}

impl Pages {
    #[verifier::external_body]
    pub fn new() -> (r: Pages)
        ensures
            r@ == Seq::<u8>::empty(),
    {
        Pages { p: Vec::new(), n: 0 }
    }

    #[verifier::external_body]
    pub fn from_slice(data: &[u8]) -> (r: Pages)
        ensures
            r@ == data@,
    {
        let mut p = Vec::new();
        for c in data.chunks(PIECE) {
            if c.iter().all(|&b| b == 0) {
                p.push(None);
            } else {
                let mut v = alloc::vec![0u8; PIECE];
                for (d, s) in v.iter_mut().zip(c) {
                    *d = *s;
                }
                p.push(Some(v));
            }
        }
        Pages { p, n: data.len() }
    }

    #[verifier::external_body]
    pub fn len(&self) -> (r: usize)
        ensures
            r == self@.len(),
    {
        self.n
    }

    #[verifier::external_body]
    pub fn get(&self, i: usize) -> (r: u8)
        requires
            i < self@.len(),
        ensures
            r == self@[i as int],
    {
        match self.p.get(i / PIECE) {
            Some(Some(c)) => c.get(i % PIECE).copied().unwrap_or(0),
            _ => 0,
        }
    }

    #[verifier::external_body]
    pub fn set(&mut self, i: usize, b: u8)
        requires
            i < old(self)@.len(),
        ensures
            final(self)@ == old(self)@.update(i as int, b),
    {
        let Some(slot) = self.p.get_mut(i / PIECE) else { return };
        if slot.is_none() {
            if b == 0 {
                return;
            }
            *slot = Some(alloc::vec![0u8; PIECE]);
        }
        if let Some(x) = slot.as_mut().and_then(|c| c.get_mut(i % PIECE)) {
            *x = b;
        }
    }

    #[verifier::external_body]
    pub fn push(&mut self, b: u8)
        ensures
            final(self)@ == old(self)@.push(b),
    {
        let i = self.n;
        if i % PIECE == 0 {
            // A new piece: a hole until something non-zero goes in.
            self.p.push(None);
        }
        self.n = self.n.saturating_add(1);
        if b != 0 {
            self.set(i, b);
        }
    }

    /// Keep the first `n` bytes (all of them if there are fewer); pieces
    /// past the end are freed, and the rest of the last one is zeroed.
    #[verifier::external_body]
    pub fn truncate(&mut self, n: usize)
        ensures
            final(self)@ == if n < old(self)@.len() { old(self)@.subrange(0, n as int) } else { old(self)@ },
    {
        if n >= self.n {
            return;
        }
        let part = n % PIECE;
        self.p.truncate(n / PIECE + if part == 0 { 0 } else { 1 });
        if part != 0 {
            if let Some(Some(c)) = self.p.last_mut() {
                for x in c.iter_mut().skip(part) {
                    *x = 0;
                }
            }
        }
        self.n = n;
    }
}

} // verus!
