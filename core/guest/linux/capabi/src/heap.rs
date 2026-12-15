//! The two pieces of a Rust capability task that Rust only allows as
//! `unsafe`, kept here beside the raw calls so that the crates above
//! (`caprt`, the gateway, smoltcp) can `forbid(unsafe_code)`:
//!
//! * [`Global`]: a value a task's one thread keeps in a `static`. Rust
//!   requires statics to be `Sync`; a task on this runtime has one thread
//!   (nothing above calls `thread_spawn`), so a `RefCell` is enough, and a
//!   second borrow while one is held panics.
//! * [`Alloc`]: the heap. Small blocks come from free lists, one per power
//!   of two from 16 bytes to 64 KiB, carved from 256 KiB pieces of
//!   `mem_map`; anything larger is its own mapping, unmapped when freed.
//!   A program names it with `#[global_allocator]`.
//!
//! No allocation here: `GlobalAlloc` is `core`'s.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::RefCell;

use crate::nr;

/// A value the task's one thread uses; a second borrow while one is held is
/// a bug, and panics.
pub struct Global<T>(RefCell<T>);

// SAFETY: a task built on this has one thread: nothing in `caprt` or the
// programs on it calls `thread_spawn`, so no two threads ever reach a
// `Global`. The `RefCell` catches re-entry on that one thread.
unsafe impl<T> Sync for Global<T> {}

impl<T> Global<T> {
    pub const fn new(v: T) -> Global<T> {
        Global(RefCell::new(v))
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        f(&mut self.0.borrow_mut())
    }
}

const MIN_SHIFT: u32 = 4;
const MAX_SHIFT: u32 = 16;
const CLASSES: usize = (MAX_SHIFT - MIN_SHIFT + 1) as usize;
const PIECE: usize = 256 * 1024;
const PAGE: usize = 4096;

/// The size class of `l`: blocks of `1 << (class + MIN_SHIFT)` bytes, at
/// least `l`'s size and alignment; `None` past 64 KiB.
fn class(l: Layout) -> Option<usize> {
    let size = l.size().max(l.align()).max(1 << MIN_SHIFT);
    if size > 1 << MAX_SHIFT {
        return None;
    }
    Some((size.next_power_of_two().trailing_zeros() - MIN_SHIFT) as usize)
}

/// The heap: the head of each class's free list (0: empty). A free block's
/// first word is the next free block of its class.
pub struct Alloc(Global<[usize; CLASSES]>);

impl Alloc {
    pub const fn new() -> Alloc {
        Alloc(Global::new([0; CLASSES]))
    }
}

impl Default for Alloc {
    fn default() -> Alloc {
        Alloc::new()
    }
}

// SAFETY: every block handed out is a whole block of its class, which is at
// least the layout's size and alignment: pieces are page aligned and a
// block of size 2^k (k <= 16) starts at a multiple of 2^k from its piece,
// so it is aligned to min(2^k, 4096) >= the layout's alignment (at most a
// page: larger alignments are refused). A block is on at most one free
// list, and only while not handed out (`dealloc` gets back only what
// `alloc` gave, with its layout, so its class). Large blocks are their own
// mappings, page aligned, unmapped with the length they were mapped with.
unsafe impl GlobalAlloc for Alloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.align() > PAGE {
            return core::ptr::null_mut();
        }
        let Some(c) = class(l) else {
            return crate::mem_map(l.size().next_multiple_of(PAGE) as u64, nr::PROT_READ | nr::PROT_WRITE).unwrap_or(core::ptr::null_mut());
        };
        self.0.with(|free| {
            if free[c] == 0 {
                // A new piece, cut into blocks of this class.
                let size = 1usize << (c as u32 + MIN_SHIFT);
                let Ok(p) = crate::mem_map(PIECE as u64, nr::PROT_READ | nr::PROT_WRITE) else { return core::ptr::null_mut() };
                let mut at = PIECE;
                while at >= size {
                    at -= size;
                    let b = p.add(at) as *mut usize;
                    *b = free[c];
                    free[c] = b as usize;
                }
            }
            let b = free[c] as *mut usize;
            free[c] = *b;
            b as *mut u8
        })
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        match class(l) {
            Some(c) => self.0.with(|free| {
                *(p as *mut usize) = free[c];
                free[c] = p as usize;
            }),
            None => {
                let _ = crate::mem_unmap(p, l.size().next_multiple_of(PAGE) as u64);
            }
        }
    }
}
