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
//! The table that says which piece is where is in pieces too: leaves of at
//! most `LEAF` entries (12 KiB), each covering 2 MiB of the file, under a
//! top table with one slot per leaf. A leaf is made, and grows, only when a
//! piece in it is written, so a file of holes is a top table and nothing
//! else. However long a file is (up to 1 GiB in a store with a scratch
//! region), growing it allocates at most the top table (12 KiB) and a write
//! at most a leaf and the pieces it touches. One flat table per file was
//! 24 bytes per 4 KiB of length in a single block: 1.5 MiB for a file over
//! 128 MiB, more than a reserve segment, which let a process with a large
//! scratch disk stop the machine by growing files of holes
//! (`guest/hostile.sh`).
//!
//! Trusted (`external_body`): the type is plain Rust, specified as the
//! sequence of bytes it holds (`view`). Each operation is a few lines of
//! index arithmetic; `fuzz/fuzz_targets/files.rs` compares the store built on
//! it against a plain model, across piece and leaf edges.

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

/// Pieces per leaf of a file's table: a leaf covers `LEAF * PIECE` bytes
/// (2 MiB) and is at most `LEAF` entries (12 KiB).
const LEAF: usize = 512;

/// Bytes of a file one leaf covers (2 MiB).
pub const LEAF_BYTES: usize = LEAF * PIECE;

/// A leaf: entry `j` is piece `leaf * LEAF + j`; `None`, or past the leaf's
/// end, is a piece of zeros. As long as its last written piece needs, never
/// more than `LEAF`.
type Leaf = Vec<Option<Piece>>;

/// How many pieces hold `n` bytes.
fn pieces_for(n: usize) -> usize {
    n / PIECE + if n % PIECE == 0 { 0 } else { 1 }
}

/// How many leaves hold `pieces` pieces.
fn leaves_for(pieces: usize) -> usize {
    pieces / LEAF + if pieces % LEAF == 0 { 0 } else { 1 }
}

/// Piece `i` of the table `t`, if it is there (not a hole).
fn piece_at(t: &[Leaf], i: usize) -> Option<&Piece> {
    t.get(i / LEAF)?.get(i % LEAF)?.as_ref()
}

/// Piece `i` of the table `t`, if it is there (not a hole), to change.
fn piece_at_mut(t: &mut [Leaf], i: usize) -> Option<&mut Piece> {
    t.get_mut(i / LEAF)?.get_mut(i % LEAF)?.as_mut()
}

/// Piece `i` of the table `t`, made (of zeros) if it was a hole. `None` only
/// if the table has no slot for its leaf: `i` is past the file's end.
fn piece_made(t: &mut [Leaf], i: usize) -> Option<&mut Piece> {
    let leaf = t.get_mut(i / LEAF)?;
    let j = i % LEAF;
    if leaf.len() <= j {
        // To a power of two, at most `LEAF`: a small file keeps a small
        // table, and no step is over a leaf.
        let want = j.saturating_add(1).checked_next_power_of_two().unwrap_or(LEAF).min(LEAF);
        leaf.reserve_exact(want.saturating_sub(leaf.len()));
        leaf.resize_with(j.saturating_add(1), || None);
    }
    let slot = leaf.get_mut(j)?;
    if slot.is_none() {
        *slot = Some(Piece::new());
    }
    slot.as_mut()
}

verus! {

/// Bytes per piece.
pub const PIECE: usize = 4096;

#[verifier::external_body]
pub struct Pages {
    /// Piece `i` holds bytes `[i * PIECE, (i + 1) * PIECE)` and is entry
    /// `i % LEAF` of leaf `i / LEAF`; a `None` entry, or one past its leaf's
    /// end, is a piece of zeros that takes no memory. A present piece is
    /// exactly `PIECE` long, and its bytes at or past `n` are zero. There
    /// is one leaf slot per `LEAF` pieces of the length (an empty leaf
    /// takes no memory either), and no piece at or past the length.
    p: Vec<Leaf>,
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
        let mut p: Vec<Leaf> = Vec::new();
        p.resize_with(leaves_for(pieces_for(data.len())), Vec::new);
        let mut i: usize = 0;
        for c in data.chunks(PIECE) {
            if !c.iter().all(|&b| b == 0) {
                if let Some(v) = piece_made(&mut p, i) {
                    for j in 0..c.len().min(PIECE) {
                        if let Some(s) = c.get(j) {
                            v.set(j, *s);
                        }
                    }
                }
            }
            i = i.saturating_add(1);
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
        match piece_at(&self.p, i / PIECE) {
            Some(c) => c.get(i % PIECE),
            None => 0,
        }
    }

    #[verifier::external_body]
    pub fn set(&mut self, i: usize, b: u8)
        requires
            i < old(self)@.len(),
        ensures
            final(self)@ == old(self)@.update(i as int, b),
    {
        // A zero into a hole leaves the hole.
        let c = if b == 0 { piece_at_mut(&mut self.p, i / PIECE) } else { piece_made(&mut self.p, i / PIECE) };
        if let Some(c) = c {
            c.set(i % PIECE, b);
        }
    }

    #[verifier::external_body]
    pub fn push(&mut self, b: u8)
        ensures
            final(self)@ == old(self)@.push(b),
    {
        let i = self.n;
        if i % LEAF_BYTES == 0 {
            // The first byte of a new leaf: empty (all holes) until
            // something non-zero goes in.
            self.p.push(Vec::new());
        }
        self.n = self.n.saturating_add(1);
        if b != 0 {
            self.set(i, b);
        }
    }

    /// Grow to `n` bytes with zeros: the new pieces are holes, and so are
    /// the new leaves, so this takes time and memory for the top table
    /// only (a file grown to 1 GiB is 512 empty leaf slots, 12 KiB; not a
    /// thousand million pushes, and not a quarter of a million entries in
    /// one block).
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
        let want = leaves_for(pieces_for(n));
        while self.p.len() < want {
            self.p.push(Vec::new());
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
        let pieces = pieces_for(n);
        self.p.truncate(leaves_for(pieces));
        // In the last leaf kept, the pieces past the end go too.
        if let Some(leaf) = self.p.last_mut() {
            leaf.truncate(if pieces % LEAF == 0 { LEAF } else { pieces % LEAF });
        }
        if part != 0 {
            if let Some(c) = piece_at_mut(&mut self.p, pieces.saturating_sub(1)) {
                c.zero_from(part);
            }
        }
        self.n = n;
    }
}

} // verus!
