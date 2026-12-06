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
use core::sync::atomic::{AtomicPtr, Ordering};
use vstd::prelude::*;

/// Where a piece's 4 KiB can live instead of the heap: the isolation core
/// keeps a process's file data in that process's own memory (its scratch
/// region), so a large scratch disk does not use the core's heap.
///
/// The memory is the process's own and it can write to it, so nothing here
/// trusts what a block holds: a block is only ever read and written as file
/// bytes, and which blocks are in use is the provider's own record, kept
/// elsewhere. A block is reachable only while its owner's address space is
/// the active one; `live` says so, and a piece that is not live reads as
/// zeros and drops writes rather than touch another process's memory.
pub struct Backing {
    /// A zeroed block of `PIECE` bytes for the process running now, and
    /// that process's number. `None`: there is none; use the heap.
    pub alloc: fn() -> Option<(*mut u8, u8)>,
    /// May `owner`'s blocks be touched now?
    pub live: fn(u8) -> bool,
    /// Give a block back. Never touches the block (any process may be active).
    pub free: fn(*mut u8, u8),
}

static BACKING: AtomicPtr<Backing> = AtomicPtr::new(core::ptr::null_mut());

/// Take pieces from `b` from now on, when it has any (set once, at boot).
pub fn set_backing(b: &'static Backing) {
    BACKING.store(b as *const Backing as *mut Backing, Ordering::Release);
}

fn backing() -> Option<&'static Backing> {
    // SAFETY: null, or the `&'static Backing` `set_backing` stored.
    unsafe { BACKING.load(Ordering::Acquire).as_ref() }
}

/// One piece: `PIECE` bytes on the heap, or in a block from the `Backing`.
enum Piece {
    Heap(Vec<u8>),
    Ext { at: *mut u8, owner: u8 },
}

// SAFETY: an `Ext` block is plain bytes owned by this piece alone (the
// provider hands each block out once until it is freed), touched only
// through `get`/`set`/`zero_from`, which check `live` first.
unsafe impl Send for Piece {}
unsafe impl Sync for Piece {}

impl Piece {
    /// A piece of zeros.
    fn new() -> Piece {
        if let Some((at, owner)) = backing().and_then(|b| (b.alloc)()) {
            if !at.is_null() {
                return Piece::Ext { at, owner };
            }
        }
        Piece::Heap(alloc::vec![0u8; PIECE])
    }

    fn get(&self, j: usize) -> u8 {
        match self {
            Piece::Heap(v) => v.get(j).copied().unwrap_or(0),
            Piece::Ext { at, owner } => {
                if j < PIECE && backing().is_some_and(|b| (b.live)(*owner)) {
                    // SAFETY: the block is `PIECE` bytes, mapped while its owner is live.
                    unsafe { at.add(j).read_volatile() }
                } else {
                    0
                }
            }
        }
    }

    fn set(&mut self, j: usize, x: u8) {
        match self {
            Piece::Heap(v) => {
                if let Some(d) = v.get_mut(j) {
                    *d = x;
                }
            }
            Piece::Ext { at, owner } => {
                if j < PIECE && backing().is_some_and(|b| (b.live)(*owner)) {
                    // SAFETY: as in `get`.
                    unsafe { at.add(j).write_volatile(x) }
                }
            }
        }
    }

    /// Zero bytes `[from, PIECE)`.
    fn zero_from(&mut self, from: usize) {
        for j in from..PIECE {
            self.set(j, 0);
        }
    }
}

impl Drop for Piece {
    fn drop(&mut self) {
        if let Piece::Ext { at, owner } = self {
            if let Some(b) = backing() {
                (b.free)(*at, *owner);
            }
        }
    }
}

verus! {

/// Bytes per piece.
pub const PIECE: usize = 4096;

#[verifier::external_body]
pub struct Pages {
    /// Piece `i` holds bytes `[i * PIECE, (i + 1) * PIECE)`; `None` is a
    /// piece of zeros that takes no memory. A present piece is exactly
    /// `PIECE` long, and its bytes at or past `n` are zero.
    p: Vec<Option<Piece>>,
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
                let mut v = Piece::new();
                for j in 0..c.len().min(PIECE) {
                    if let Some(s) = c.get(j) {
                        v.set(j, *s);
                    }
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
            Some(Some(c)) => c.get(i % PIECE),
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
            *slot = Some(Piece::new());
        }
        if let Some(c) = slot.as_mut() {
            c.set(i % PIECE, b);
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

    /// Grow to `n` bytes with zeros, a piece at a time: the new pieces are
    /// holes, so this takes time and memory for the piece table only, not
    /// for the bytes (a file grown to 1 GiB is a quarter of a million
    /// entries, not a thousand million pushes).
    #[verifier::external_body]
    pub fn grow(&mut self, n: usize)
        requires
            old(self)@.len() <= n,
        ensures
            final(self)@.len() == n,
            final(self)@.subrange(0, old(self)@.len() as int) == old(self)@,
            forall|i: int| old(self)@.len() <= i < n ==> final(self)@[i] == 0u8,
    {
        if n <= self.n {
            return;
        }
        // The rest of the last piece is zero already (the type's invariant).
        let want = n / PIECE + if n % PIECE == 0 { 0 } else { 1 };
        while self.p.len() < want {
            self.p.push(None);
        }
        self.n = n;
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
                c.zero_from(part);
            }
        }
        self.n = n;
    }
}

} // verus!
