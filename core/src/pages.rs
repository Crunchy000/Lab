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
//! it against a plain model, across piece and leaf edges, and
//! `unit/src/tests/pages.rs` tests the type itself. `read` and `write`,
//! which copy a range of the file a piece at a time, are verified: which
//! bytes go to which piece is proven, and only the copy inside one piece
//! (`read_piece`, `write_piece`) is trusted.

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
// through `get`/`set`/`read_into`/`write_from`/`zero_from`, which check
// `live` first.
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

    /// Copy bytes `[j, j + out.len())` of the piece into `out`, in one go.
    /// `out` is left as it was if the range is not inside the piece, or the
    /// piece is a block whose owner is not live (the callers pass zeros, as
    /// `get` answers then).
    fn read_into(&self, j: usize, out: &mut [u8]) {
        let Some(end) = j.checked_add(out.len()) else { return };
        match self {
            Piece::Heap(v) => {
                if let Some(s) = v.get(j..end) {
                    for (d, s) in out.iter_mut().zip(s) {
                        *d = *s;
                    }
                }
            }
            Piece::Ext { at, owner } => {
                if end <= PIECE && backing().is_some_and(|b| (b.live)(*owner)) {
                    // SAFETY: the block is `PIECE` bytes, mapped while its
                    // owner is live, and `[j, end)` is inside it; `out` is
                    // the core's own memory, so the two do not overlap.
                    unsafe { core::ptr::copy_nonoverlapping(at.add(j) as *const u8, out.as_mut_ptr(), out.len()) }
                }
            }
        }
    }

    /// Copy `data` over bytes `[j, j + data.len())` of the piece, in one go
    /// (nothing if the range is not inside the piece, or the piece is a
    /// block whose owner is not live, as `set` does nothing then).
    fn write_from(&mut self, j: usize, data: &[u8]) {
        let Some(end) = j.checked_add(data.len()) else { return };
        match self {
            Piece::Heap(v) => {
                if let Some(d) = v.get_mut(j..end) {
                    for (d, s) in d.iter_mut().zip(data) {
                        *d = *s;
                    }
                }
            }
            Piece::Ext { at, owner } => {
                if end <= PIECE && backing().is_some_and(|b| (b.live)(*owner)) {
                    // SAFETY: as in `read_into`; `data` is the core's own memory.
                    unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), at.add(j), data.len()) }
                }
            }
        }
    }

    /// Zero bytes `[from, PIECE)`.
    fn zero_from(&mut self, from: usize) {
        match self {
            Piece::Heap(v) => {
                if let Some(d) = v.get_mut(from..) {
                    d.fill(0);
                }
            }
            Piece::Ext { at, owner } => {
                if from < PIECE && backing().is_some_and(|b| (b.live)(*owner)) {
                    // SAFETY: as in `read_into`: `[from, PIECE)` is inside the block.
                    unsafe { core::ptr::write_bytes(at.add(from), 0, PIECE - from) }
                }
            }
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
                    v.write_from(0, c);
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

    /// Append bytes `[at, at + n)`, which lie inside one piece, to `out` (a
    /// hole reads as zeros). Never inlined: a trusted body merged into a
    /// verified caller would blur which source line each of the caller's
    /// proven checks belongs to (the panic audits go by line).
    #[verifier::external_body]
    #[inline(never)]
    fn read_piece(&self, at: usize, n: usize, out: &mut Vec<u8>)
        requires
            at + n <= self@.len(),
            at % PIECE + n <= PIECE,
        ensures
            final(out)@ == old(out)@ + self@.subrange(at as int, at + n),
    {
        let j = at % PIECE;
        let len = out.len();
        match piece_at(&self.p, at / PIECE) {
            Some(Piece::Heap(v)) => match v.get(j..j.saturating_add(n)) {
                Some(s) => out.extend_from_slice(s),
                None => out.resize(len.saturating_add(n), 0),
            },
            Some(c) => {
                out.resize(len.saturating_add(n), 0);
                if let Some(d) = out.get_mut(len..) {
                    c.read_into(j, d);
                }
            }
            None => out.resize(len.saturating_add(n), 0),
        }
    }

    /// Write `data[from..from + n]` over bytes `[at, at + n)`, which lie
    /// inside one piece. A piece that is a hole stays one when only zeros
    /// are written to it. Never inlined, as `read_piece`.
    #[verifier::external_body]
    #[inline(never)]
    fn write_piece(&mut self, at: usize, data: &[u8], from: usize, n: usize)
        requires
            at + n <= old(self)@.len(),
            at % PIECE + n <= PIECE,
            from + n <= data@.len(),
        ensures
            final(self)@.len() == old(self)@.len(),
            forall|i: int| 0 <= i < final(self)@.len() ==> final(self)@[i] == (if at <= i < at + n { data@[from + i - at] } else { old(self)@[i] }),
    {
        // The preconditions, kept here too: nothing is ever written at or
        // past the end (those bytes of the last piece stay zero).
        if at.checked_add(n).is_none_or(|e| e > self.n) {
            return;
        }
        let Some(src) = data.get(from..from.saturating_add(n)) else { return };
        let i = at / PIECE;
        // Zeros into a hole leave the hole.
        if piece_at(&self.p, i).is_none() && src.iter().all(|&b| b == 0) {
            return;
        }
        if let Some(c) = piece_made(&mut self.p, i) {
            c.write_from(at % PIECE, src);
        }
    }

    /// Bytes `[a, b)`, copied a piece at a time. Verified: only the copy
    /// inside one piece (`read_piece`) is trusted.
    pub fn read(&self, a: usize, b: usize) -> (r: Vec<u8>)
        requires
            a <= b <= self@.len(),
        ensures
            r@ == self@.subrange(a as int, b as int),
    {
        let mut out: Vec<u8> = Vec::with_capacity(b - a);
        let mut at = a;
        while at < b
            invariant
                a <= at <= b <= self@.len(),
                out@ == self@.subrange(a as int, at as int),
            decreases b - at,
        {
            // The part of this piece that is asked for: at least one byte.
            let j = at % PIECE;
            let n = if PIECE - j < b - at { PIECE - j } else { b - at };
            self.read_piece(at, n, &mut out);
            proof {
                assert(self@.subrange(a as int, at as int) + self@.subrange(at as int, at + n) =~= self@.subrange(a as int, at + n));
            }
            at = at + n;
        }
        out
    }

    /// Write `data` over bytes `[at, at + data.len())`, a piece at a time.
    /// The file is already that long (`grow` first to write past its end).
    /// Verified: only the copy inside one piece (`write_piece`) is trusted.
    pub fn write(&mut self, at: usize, data: &[u8])
        requires
            at + data@.len() <= old(self)@.len(),
        ensures
            final(self)@.len() == old(self)@.len(),
            forall|i: int| 0 <= i < final(self)@.len() ==> final(self)@[i] == (if at <= i < at + data@.len() { data@[i - at] } else { old(self)@[i] }),
    {
        // The length is a `usize`, so no position in the file overflows.
        let _len = self.len();
        let ghost before = self@;
        let mut done: usize = 0;
        while done < data.len()
            invariant
                done <= data@.len(),
                at + data@.len() <= before.len() == _len,
                self@.len() == before.len(),
                forall|i: int| 0 <= i < self@.len() ==> self@[i] == (if at <= i < at + done { data@[i - at] } else { before[i] }),
            decreases data@.len() - done,
        {
            // The part of `data` that goes into this piece: at least one byte.
            let pos = at + done;
            let j = pos % PIECE;
            let n = if PIECE - j < data.len() - done { PIECE - j } else { data.len() - done };
            self.write_piece(pos, data, done, n);
            done = done + n;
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
