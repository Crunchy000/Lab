//! Unverified guest runtime shared by the guest programs: heap, console,
//! panic handler, and the one spinlock the isolation core uses on several
//! cores. No interrupt handler ever runs Rust code in the core, so a lock is
//! never taken re-entrantly on one CPU.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering};

use crate::arch;

// ------------------------------------------------------------------ lock ----

/// A test-and-set spinlock with backoff (trusted: not proved; it relies on
/// Arm's acquire/release semantics for `ldaxr`/`stlr`). Not a ticket lock on
/// purpose: when the host deschedules a waiting vCPU, a ticket lock would
/// hand the lock to that sleeping vCPU and stall every other core behind it.
pub struct SpinLock {
    held: AtomicU32,
}

impl SpinLock {
    pub const fn new() -> SpinLock {
        SpinLock { held: AtomicU32::new(0) }
    }
    pub fn lock(&self) {
        let mut spins = 1u32;
        loop {
            if self.held.load(Ordering::Relaxed) == 0
                && self.held.compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed).is_ok()
            {
                return;
            }
            for _ in 0..spins {
                core::hint::spin_loop();
            }
            spins = spins.saturating_mul(2).min(1024);
        }
    }
    pub fn unlock(&self) {
        self.held.store(0, Ordering::Release);
    }
}

/// A value that can only be reached while its lock is held. The only way to
/// a `&mut T` is through a `Guard`, which borrows the lock for as long as the
/// reference lives and unlocks when dropped; `Guard::unlocked` is the only way
/// to run code without the lock, and it keeps the guard mutably borrowed, so
/// nothing derived from it can be used meanwhile. "Every access to the shared
/// state holds the lock, and the lock is not held at EL0" is therefore checked
/// by the compiler. What stays trusted is `SpinLock` itself and the two
/// `unsafe` lines in this type.
pub struct Locked<T> {
    lock: SpinLock,
    value: UnsafeCell<Option<T>>,
}

// SAFETY: `value` is only reached through a `Guard`, i.e. under `lock`.
unsafe impl<T: Send> Sync for Locked<T> {}

impl<T> Locked<T> {
    pub const fn new() -> Locked<T> {
        Locked { lock: SpinLock::new(), value: UnsafeCell::new(None) }
    }

    /// Set the value (once, before any other core is released).
    pub fn set(&self, v: T) {
        self.lock.lock();
        // SAFETY: the lock is held.
        unsafe { *self.value.get() = Some(v) };
        self.lock.unlock();
    }

    /// Take the lock. `None` (lock released again) if the value was never set.
    pub fn lock(&self) -> Option<Guard<'_, T>> {
        self.lock.lock();
        // SAFETY: the lock is held, and no `Guard` exists (it would hold it).
        match unsafe { (*self.value.get()).as_mut() } {
            Some(v) => Some(Guard { l: self, v: v as *mut T }),
            None => {
                self.lock.unlock();
                None
            }
        }
    }
}

pub struct Guard<'a, T> {
    l: &'a Locked<T>,
    /// The value: set before the lock is taken, never unset.
    v: *mut T,
}

impl<'a, T> Guard<'a, T> {
    /// Run `f` with the lock released, then take it again. `f` cannot touch
    /// the value: this guard stays mutably borrowed for the duration.
    pub fn unlocked<R>(&mut self, f: impl FnOnce() -> R) -> R {
        self.l.lock.unlock();
        let r = f();
        self.l.lock.lock();
        r
    }
}

impl<T> core::ops::Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: a `Guard` exists only while `l.lock` is held, `v` points
        // into `l.value`, which is `Some` and never changes while a guard
        // exists, and `&self` forbids a concurrent `&mut`.
        unsafe { &*self.v }
    }
}

impl<T> core::ops::DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as in `deref`, and `&mut self` is unique.
        unsafe { &mut *self.v }
    }
}

impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        self.l.lock.unlock();
    }
}

// ------------------------------------------------------------------ heap ----

/// The verified reserve (`src/heap.rs`): which container's segment a spilled
/// block comes from, and that segments never overlap.
#[path = "../src/heap.rs"]
#[allow(dead_code)]
mod heap;

/// The verified stack of blocks freed by CPUs that do not own them
/// (`src/rfree.rs`).
#[path = "../src/rfree.rs"]
#[allow(dead_code)]
mod rfree;

/// The global allocator over `arch::HEAP`.
///
/// Until `partition` is called (only the isolation core calls it, first
/// thing at boot) the whole heap is one arena, the pool, and every
/// allocation takes the heap's lock. After it, the heap is one arena per
/// container, the core's pool, and the verified reserve (`src/heap.rs`), and
/// the common paths take no lock:
///
/// * **A container's arena belongs to its home core** (`set_home`, from
///   boot's placement): only that core allocates from it (a container's
///   calls and its starts run there) and frees into it. A block freed on
///   another core goes on the arena's list of remote frees (a lock-free
///   stack: a compare-and-swap to push, a swap to take the whole list), and
///   its home core takes them back on its next allocation.
/// * **The core's own allocations** (`as_core`) come from a cache per CPU:
///   64 KiB chunks taken from the pool under the lock, then carved by that
///   CPU alone. Which CPU owns each chunk is kept in `CHUNK_OWNER`; a block
///   freed by another CPU goes on the owner's list of remote frees.
/// * **Under the lock** only: the pool (boot's allocations, chunks, blocks
///   of 64 KiB and more for the core), the reserve, and boot's set-up.
///
/// Inside an arena: blocks of 16 B .. 64 KiB are recycled through one free
/// list per power-of-two class. Anything larger is a whole number of 64 KiB
/// units: freed ones go on an address-ordered list where neighbours merge,
/// and a free block at the top gives its space back to the bump pointer.
///
/// Trusted, not proven: the ownership discipline above (each arena and
/// cache reached without the lock only by its owner), the remote-free
/// stacks' ordering (release on push, acquire on take), and that a block is
/// big enough for the two words a remote free writes into it (16 B, the
/// smallest class).
pub struct Heap {
    lock: SpinLock,
    inner: UnsafeCell<HeapInner>,
}

struct Arena {
    lo: usize,
    hi: usize,
    next: usize,
    free: [usize; CLASSES],
    /// First free large block (0: none); each starts with `[size, next]`.
    large: usize,
    /// Bytes handed out from this arena and not yet freed.
    live: usize,
}

/// Contexts: 0..CORE are the containers, CORE is the core itself.
pub const ARENAS: usize = heap::SEGS;
pub const CORE: usize = ARENAS - 1;
/// Bytes per reserve segment: the most one call may take from it.
pub const HEAP_SEG: usize = heap::SEG;
/// Per-CPU context slots (at least the core's `MAX_CORES`).
const CPUS: usize = 64;

/// What only the lock reaches.
struct HeapInner {
    /// The core's pool (before `partition`, the whole heap).
    pool: Arena,
    reserve: heap::Reserve,
    /// Where the reserve starts (0 until `partition`).
    rbase: usize,
}

/// A value on cache lines of its own, so one owner's writes do not evict
/// another's.
#[repr(align(128))]
struct Line<T>(T);

/// An arena (or a CPU's cache) reached without the lock by its owner only,
/// and its list of blocks freed by others.
struct Owned {
    arena: UnsafeCell<Arena>,
    /// Blocks freed by other CPUs: each holds `[next, size | align log2 << 56]`.
    remote: rfree::Stack,
    /// The bump pointer's offset, for others to read (`arena_use`).
    used: AtomicUsize,
}

impl Owned {
    const fn new() -> Owned {
        Owned { arena: UnsafeCell::new(Arena::new(0, 0)), remote: rfree::Stack::new(), used: AtomicUsize::new(0) }
    }

    /// Hand back a block freed by a CPU that does not own it.
    ///
    /// Trusted: the block's permission is made here. The allocator's
    /// bookkeeping is what says the caller was the block's last user.
    unsafe fn push_remote(&self, p: usize, l: &Layout) {
        let tag = l.size() | ((l.align().trailing_zeros() as usize) << 56);
        self.remote.push(p, tag, vstd::prelude::Tracked::assume_new());
    }

    /// The owner takes back every block others freed.
    unsafe fn take_remote(&self) {
        if self.remote.is_empty() {
            return;
        }
        let mut t = self.remote.take_all();
        let a = &mut *self.arena.get();
        while let Some((p, tag)) = t.next() {
            let size = tag & ((1usize << 56) - 1);
            let align = 1usize << ((tag >> 56) & 63);
            if let Ok(l) = Layout::from_size_align(size, align) {
                a.dealloc(p, l);
                a.live = a.live.saturating_sub(size);
            }
        }
    }
}

/// The containers' arenas.
static ARENA: [Line<Owned>; CORE] = [const { Line(Owned::new()) }; CORE];
/// Each CPU's cache of the core's memory.
static CACHE: [Line<Owned>; CPUS] = [const { Line(Owned::new()) }; CPUS];
/// Each container's home CPU, owner of its arena (boot's CPU until `set_home`).
static HOME: [AtomicUsize; CORE] = [const { AtomicUsize::new(0) }; CORE];
/// Which CPU's cache owns each 64 KiB chunk of the heap (`NO_CPU`: the pool).
const UNITS: usize = (arch::HEAP.1 - arch::HEAP.0) / LARGE;
static CHUNK_OWNER: [AtomicU8; UNITS] = [const { AtomicU8::new(NO_CPU) }; UNITS];
const NO_CPU: u8 = 0xff;
/// What each CPU allocates for (a container, or `CORE`), set by that CPU.
static CTX: [AtomicUsize; CPUS] = [const { AtomicUsize::new(CORE) }; CPUS];
/// Which CPU is asking (0 until `partition`: everything goes to the pool).
static WHO: AtomicUsize = AtomicUsize::new(0);
/// Each container's spill into the reserve (`op_end`).
static SPILLED: [AtomicBool; ARENAS] = [const { AtomicBool::new(false) }; ARENAS];
/// Each container's allocations from its own arena alone, never its reserve
/// segment (`arena_only`).
static ARENA_ONLY: [AtomicBool; ARENAS] = [const { AtomicBool::new(false) }; ARENAS];
/// Bytes allocated in each context's current call, and the most any call took.
static OP: [AtomicUsize; ARENAS] = [const { AtomicUsize::new(0) }; ARENAS];
static PEAK: AtomicUsize = AtomicUsize::new(0);
/// Allocations for a container on a CPU that is not its home (never expected).
static FOREIGN: AtomicUsize = AtomicUsize::new(0);

/// How many allocations were made for a container away from its home.
pub fn foreign() -> usize {
    FOREIGN.load(Ordering::Relaxed)
}

/// This CPU's number, once the heap is split (`None` before).
fn cpu() -> Option<usize> {
    match WHO.load(Ordering::Acquire) {
        0 => None,
        // SAFETY: `WHO` holds only a `fn() -> usize` (`partition`).
        f => Some(unsafe { core::mem::transmute::<usize, fn() -> usize>(f) }() % CPUS),
    }
}

/// Large blocks are multiples of this, aligned to it.
const LARGE: usize = 64 * 1024;

const MIN_SHIFT: u32 = 4;
const CLASSES: usize = 13; // 16 B .. 64 KiB

// SAFETY: `inner` is reached only under `lock`; each `Owned` arena only by
// its owner (above).
unsafe impl Sync for Heap {}
unsafe impl Sync for Owned {}

/// The size class of `l`, if it has one: `16 << c` is at least its size and
/// its alignment.
fn class(l: &Layout) -> Option<usize> {
    let size = l.size().max(l.align());
    (0..CLASSES).find(|&c| size <= (1usize << MIN_SHIFT) << c)
}

/// `size` rounded up to whole large units.
fn large_size(size: usize) -> Option<usize> {
    Some(size.checked_add(LARGE - 1)? & !(LARGE - 1)).filter(|&n| n > 0)
}

fn round_up(x: usize, a: usize) -> Option<usize> {
    Some(x.checked_add(a - 1)? & !(a - 1))
}

/// Count `size` bytes against context `a`'s current call.
fn count_op(a: usize, size: usize) {
    if a < CORE {
        if let Some(o) = OP.get(a) {
            let n = o.load(Ordering::Relaxed).saturating_add(size);
            o.store(n, Ordering::Relaxed);
            PEAK.fetch_max(n, Ordering::Relaxed);
        }
    }
}

impl Heap {
    /// Under the lock: the pool, or the reserve segment of context `a`.
    unsafe fn alloc_locked(&self, a: usize, l: Layout) -> *mut u8 {
        self.lock.lock();
        let h = &mut *self.inner.get();
        let mut p = if a == CORE {
            let p = h.pool.alloc(l);
            if !p.is_null() {
                h.pool.live = h.pool.live.saturating_add(l.size());
            }
            p
        } else {
            core::ptr::null_mut()
        };
        if p.is_null() && h.rbase != 0 && l.align() <= heap::SEG {
            // The verified reserve: this context's own segment.
            if let Some(off) = h.reserve.alloc(a, l.size().max(1), l.align()) {
                p = heap::seg_addr(h.rbase, a, off, l.size().max(1)) as *mut u8;
                if let Some(s) = SPILLED.get(a) {
                    s.store(true, Ordering::Relaxed);
                }
            }
        }
        self.lock.unlock();
        p
    }

    /// A new 64 KiB chunk for CPU `c`'s cache, from the pool.
    unsafe fn new_chunk(&self, c: usize) -> Option<(usize, usize)> {
        self.lock.lock();
        let h = &mut *self.inner.get();
        let p = Layout::from_size_align(LARGE, LARGE).ok().map_or(core::ptr::null_mut(), |l| h.pool.alloc(l)) as usize;
        self.lock.unlock();
        if p == 0 {
            return None;
        }
        let u = p.checked_sub(arch::HEAP.0)? / LARGE;
        CHUNK_OWNER.get(u)?.store(c as u8, Ordering::Release);
        Some((p, p.checked_add(LARGE)?))
    }

    /// CPU `c` allocates for the core from its cache.
    unsafe fn alloc_cached(&self, c: usize, l: Layout) -> *mut u8 {
        let Some(own) = CACHE.get(c) else { return self.alloc_locked(CORE, l) };
        let own = &own.0;
        own.take_remote();
        let a = &mut *own.arena.get();
        let mut p = a.alloc(l);
        if p.is_null() {
            // The chunk is used up: a new one (the rest of the old one is
            // left; its freed blocks still come back through the classes).
            if let Some((lo, hi)) = self.new_chunk(c) {
                a.lo = lo;
                a.hi = hi;
                a.next = lo;
                p = a.alloc(l);
            }
        }
        if p.is_null() {
            return self.alloc_locked(CORE, l);
        }
        a.live = a.live.saturating_add(l.size());
        p
    }
}

unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let Some(c) = cpu() else { return self.alloc_locked(CORE, l) };
        let a = CTX.get(c).map_or(CORE, |x| x.load(Ordering::Relaxed)).min(CORE);
        if a == CORE {
            // The core's own: small blocks from this CPU's cache, the rest
            // from the pool.
            return if class(&l).is_some() { self.alloc_cached(c, l) } else { self.alloc_locked(CORE, l) };
        }
        let (Some(own), Some(home)) = (ARENA.get(a), HOME.get(a)) else { return self.alloc_locked(CORE, l) };
        if home.load(Ordering::Acquire) != c {
            // Not its home: never touch the arena from here. Counted as a
            // spill, so the container is restarted (it should never happen:
            // a container's calls and starts run on its home).
            FOREIGN.fetch_add(1, Ordering::Relaxed);
            return self.alloc_locked(a, l);
        }
        let only = ARENA_ONLY.get(a).is_some_and(|x| x.load(Ordering::Relaxed));
        let own = &own.0;
        own.take_remote();
        let ar = &mut *own.arena.get();
        let mut p = ar.alloc(l);
        if p.is_null() {
            if !only {
                p = self.alloc_locked(a, l);
            }
        } else {
            ar.live = ar.live.saturating_add(l.size());
            own.used.store(ar.next.saturating_sub(ar.lo), Ordering::Relaxed);
        }
        // From the arena alone, it cannot use up the reserve the rest of
        // the call relies on: not counted against the call.
        if !p.is_null() && !only {
            count_op(a, l.size());
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let x = p as usize;
        let me = cpu();
        // The reserve: under the lock.
        let rbase = if me.is_some() { (*self.inner.get()).rbase } else { 0 };
        if rbase != 0 {
            if let Some(s) = heap::seg_of(rbase, x) {
                self.lock.lock();
                (*self.inner.get()).reserve.free(s);
                self.lock.unlock();
                return;
            }
        }
        if let Some(c) = me {
            // A container's arena: its home frees it, others hand it back.
            for (k, own) in ARENA.iter().enumerate() {
                let (lo, hi) = (LO.get(k).map_or(0, |v| v.load(Ordering::Relaxed)), HI.get(k).map_or(0, |v| v.load(Ordering::Relaxed)));
                if lo <= x && x < hi {
                    if HOME.get(k).map_or(0, |h| h.load(Ordering::Acquire)) == c {
                        let ar = &mut *own.0.arena.get();
                        ar.dealloc(x, l);
                        ar.live = ar.live.saturating_sub(l.size());
                    } else {
                        own.0.push_remote(x, &l);
                    }
                    return;
                }
            }
            // A CPU's chunk: its owner frees it, others hand it back.
            if class(&l).is_some() {
                let owner = x.checked_sub(arch::HEAP.0).and_then(|o| CHUNK_OWNER.get(o / LARGE)).map_or(NO_CPU, |o| o.load(Ordering::Acquire));
                if let Some(own) = (owner != NO_CPU).then(|| CACHE.get(owner as usize)).flatten() {
                    if owner as usize == c {
                        let ar = &mut *own.0.arena.get();
                        ar.dealloc(x, l);
                        ar.live = ar.live.saturating_sub(l.size());
                    } else {
                        own.0.push_remote(x, &l);
                    }
                    return;
                }
            }
        }
        // The pool.
        self.lock.lock();
        let h = &mut *self.inner.get();
        if h.pool.lo <= x && x < h.pool.hi {
            h.pool.dealloc(x, l);
            h.pool.live = h.pool.live.saturating_sub(l.size());
        }
        self.lock.unlock();
    }
}

impl Arena {
    const fn new(lo: usize, hi: usize) -> Arena {
        Arena { lo, hi, next: lo, free: [0; CLASSES], large: 0, live: 0 }
    }

    unsafe fn alloc(&mut self, l: Layout) -> *mut u8 {
        let (size, align) = match class(&l) {
            Some(c) => {
                if self.free[c] != 0 {
                    let p = self.free[c];
                    self.free[c] = *(p as *const usize);
                    return p as *mut u8;
                }
                // Class blocks are naturally aligned to their size.
                let b = (1usize << MIN_SHIFT) << (c % CLASSES);
                (b, b)
            }
            None if l.align() <= LARGE => {
                let Some(n) = large_size(l.size()) else { return core::ptr::null_mut() };
                if let Some(p) = self.take_large(n) {
                    return p as *mut u8;
                }
                (n, LARGE)
            }
            None => (l.size(), l.align()),
        };
        // `align` is a power of two (`Layout` guarantees it).
        let Some(start) = round_up(self.next, align) else { return core::ptr::null_mut() };
        match start.checked_add(size) {
            Some(end) if end <= self.hi => {
                self.next = end;
                start as *mut u8
            }
            _ => core::ptr::null_mut(),
        }
    }

    unsafe fn dealloc(&mut self, p: usize, l: Layout) {
        match class(&l) {
            Some(c) => {
                *(p as *mut usize) = self.free[c];
                self.free[c] = p;
            }
            None if l.align() <= LARGE => {
                if let Some(n) = large_size(l.size()) {
                    self.free_large(p, n);
                }
            }
            None => {} // over-aligned: never made by the core
        }
    }

    /// First fit from the free large blocks; the rest of a bigger block stays free.
    unsafe fn take_large(&mut self, n: usize) -> Option<usize> {
        let mut prev: *mut usize = &mut self.large;
        let mut cur = self.large;
        while cur != 0 {
            let size = *(cur as *const usize);
            let next = *(cur as *const usize).add(1);
            if size >= n {
                if size == n {
                    *prev = next;
                } else {
                    // size > n, both multiples of LARGE: the rest is a block.
                    let rest = cur.wrapping_add(n);
                    *(rest as *mut usize) = size.wrapping_sub(n);
                    *(rest as *mut usize).add(1) = next;
                    *prev = rest;
                }
                return Some(cur);
            }
            prev = (cur as *mut usize).add(1);
            cur = next;
        }
        None
    }

    /// Put `[p, p + n)` back: kept in address order, merged with free
    /// neighbours, and given back to the bump pointer if it ends there.
    unsafe fn free_large(&mut self, p: usize, n: usize) {
        let mut prev: *mut usize = &mut self.large;
        let mut before = 0usize;
        let mut cur = self.large;
        while cur != 0 && cur < p {
            before = cur;
            prev = (cur as *mut usize).add(1);
            cur = *(cur as *const usize).add(1);
        }
        let (mut start, mut size, mut next) = (p, n, cur);
        if cur != 0 && p.checked_add(n) == Some(cur) {
            size = size.saturating_add(*(cur as *const usize));
            next = *(cur as *const usize).add(1);
        }
        if before != 0 && before.checked_add(*(before as *const usize)) == Some(p) {
            start = before;
            size = size.saturating_add(*(before as *const usize));
            // `before`'s link slot is `prev`; it is replaced below.
            prev = self.link_to(before);
        }
        if start.checked_add(size) == Some(self.next) && next == 0 {
            *prev = 0;
            self.next = start;
            return;
        }
        *(start as *mut usize) = size;
        *(start as *mut usize).add(1) = next;
        *prev = start;
    }

    /// The link that points at free block `b` (the list head or its predecessor's next).
    unsafe fn link_to(&mut self, b: usize) -> *mut usize {
        let mut link: *mut usize = &mut self.large;
        while *link != 0 && *link != b {
            link = (*link as *mut usize).add(1);
        }
        link
    }
}

#[global_allocator]
static HEAP: Heap = Heap {
    lock: SpinLock::new(),
    inner: UnsafeCell::new(HeapInner { pool: Arena::new(arch::HEAP.0, arch::HEAP.1), reserve: heap::Reserve::new(), rbase: 0 }),
};

/// The containers' arenas' bounds, for any CPU to find a block's arena
/// (set at boot, before the other CPUs allocate).
static LO: [AtomicUsize; CORE] = [const { AtomicUsize::new(0) }; CORE];
static HI: [AtomicUsize; CORE] = [const { AtomicUsize::new(0) }; CORE];

fn with_heap<R>(f: impl FnOnce(&mut HeapInner) -> R) -> R {
    HEAP.lock.lock();
    // SAFETY: under the heap's lock.
    let r = f(unsafe { &mut *HEAP.inner.get() });
    HEAP.lock.unlock();
    r
}

/// Container `a`'s arena, reached by its owner only (or at boot).
///
/// # Safety
/// Only on `a`'s home CPU, or at boot before other CPUs allocate.
unsafe fn arena_mut(a: usize) -> Option<&'static mut Arena> {
    ARENA.get(a).map(|o| &mut *o.0.arena.get())
}

/// Split the heap (isolation core only, at boot): the core keeps what it has
/// used plus `core_bytes`, then the reserve, then the rest in equal arenas,
/// one per container that is running (`n`; the others get none). `who` says
/// which CPU is running. False (nothing changed) if it does not fit.
pub fn partition(core_bytes: usize, n: usize, who: fn() -> usize) -> bool {
    let ok = with_heap(|h| {
        let c = &h.pool;
        let Some(core_end) = round_up(c.next, LARGE).and_then(|e| e.checked_add(core_bytes)) else { return false };
        let Some(rend) = (heap::SEGS * heap::SEG).checked_add(core_end) else { return false };
        let Some(first) = round_up(rend, LARGE) else { return false };
        if first >= arch::HEAP.1 {
            return false;
        }
        let n = n.clamp(1, CORE);
        let each = ((arch::HEAP.1 - first) / n) & !(LARGE - 1);
        if each == 0 {
            return false;
        }
        h.pool.hi = core_end;
        for k in 0..CORE {
            let lo = first + k.min(n) * each;
            let hi = if k < n { lo + each } else { lo };
            // SAFETY: boot: no other CPU allocates yet (`WHO` is not set).
            if let Some(a) = unsafe { arena_mut(k) } {
                *a = Arena::new(lo, hi);
            }
            if let (Some(l), Some(x)) = (LO.get(k), HI.get(k)) {
                l.store(lo, Ordering::Relaxed);
                x.store(hi, Ordering::Relaxed);
            }
        }
        h.rbase = core_end;
        true
    });
    if ok {
        // Published last: a CPU that sees `WHO` sees the arenas above.
        WHO.store(who as usize, Ordering::Release);
    }
    ok
}

/// Container `a`'s home CPU, owner of its arena from now on (boot, after
/// placing the processes and before the other CPUs run them).
pub fn set_home(a: usize, cpu: usize) {
    if let Some(h) = HOME.get(a) {
        h.store(cpu % CPUS, Ordering::Release);
    }
}

/// Shrink container `a`'s arena to at most `bytes` (its command line's
/// `heap=`, in KiB): the rest of its share goes unused. False if it has
/// already used more. Boot only.
pub fn limit(a: usize, bytes: usize) -> bool {
    if a >= CORE {
        return false;
    }
    // SAFETY: boot, on the boot CPU, before the other CPUs allocate.
    let Some(ar) = (unsafe { arena_mut(a) }) else { return false };
    let Some(hi) = round_up(bytes, LARGE).and_then(|b| ar.lo.checked_add(b)) else { return false };
    if hi < ar.next || hi > ar.hi {
        return false;
    }
    ar.hi = hi;
    if let Some(x) = HI.get(a) {
        x.store(hi, Ordering::Relaxed);
    }
    true
}

/// Start a call on behalf of context `a` (a container, or `CORE`): this
/// CPU's allocations go to its arena until `op_end`. Returns the previous
/// context, for `op_end`. Each CPU writes only its own slot.
pub fn op_begin(a: usize) -> usize {
    let a = a.min(CORE);
    let c = cpu().unwrap_or(0);
    let prev = CTX.get(c).map_or(CORE, |x| x.swap(a, Ordering::Relaxed));
    if let Some(o) = OP.get(a) {
        o.store(0, Ordering::Relaxed);
    }
    prev
}

/// End the call: back to context `prev`. True if the call's context took
/// memory from the reserve (its arena ran out): the core then restarts it.
pub fn op_end(prev: usize) -> bool {
    let c = cpu().unwrap_or(0);
    let a = CTX.get(c).map_or(CORE, |x| x.swap(prev.min(CORE), Ordering::Relaxed));
    SPILLED.get(a).is_some_and(|s| s.load(Ordering::Relaxed))
}

/// Container `a`'s segment of the reserve is empty again: it may start
/// afresh (`heap::Reserve::is_empty`), and its spill mark is cleared.
pub fn reserve_clear(a: usize) -> bool {
    with_heap(|h| {
        if a >= ARENAS || !h.reserve.is_empty(a) {
            return false;
        }
        if let Some(s) = SPILLED.get(a) {
            s.store(false, Ordering::Relaxed);
        }
        true
    })
}

/// Run `f` as the core's own work: what it allocates comes from the core's
/// arena, not from the container whose system call is running. The network
/// stack's state (frames, connection tables) belongs to the core and outlives
/// the call, so it must not sit in a container's arena, which is reset when
/// the container restarts.
pub fn as_core<R>(f: impl FnOnce() -> R) -> R {
    let prev = op_begin(CORE);
    let r = f();
    op_end(prev);
    r
}

/// Container `a` has nothing left in its arena (everything it was handed is
/// freed): forget how the arena was carved up, so the next run starts with
/// the whole share as one block. Without this the arena stays divided into
/// the size classes the last runs happened to use (blocks are recycled only
/// within their class), and after enough restarts a start can find no block
/// of the class it needs although the arena is empty. False (nothing
/// changed) if anything of the arena is still live, or this is not its home.
pub fn arena_reset_if_idle(a: usize) -> bool {
    let (Some(own), Some(home)) = (ARENA.get(a), HOME.get(a)) else { return false };
    if a >= CORE || cpu().is_some_and(|c| c != home.load(Ordering::Acquire)) {
        return false;
    }
    // SAFETY: on its home CPU (checked), its owner.
    unsafe {
        own.0.take_remote();
        let ar = &mut *own.0.arena.get();
        if ar.live != 0 {
            return false;
        }
        *ar = Arena::new(ar.lo, ar.hi);
    }
    own.0.used.store(0, Ordering::Relaxed);
    true
}

/// `f`, with the calling container's allocations from its own arena alone:
/// one that does not fit there fails instead of reaching its reserve
/// segment, and is not counted against the call (`op_peak`). For a
/// fallible allocation (`try_reserve`) bigger than a call may take of the
/// reserve (LOAD's image, `core.rs`): from the reserve, it could leave too
/// little of the segment for the rest of the call, whose allocations
/// cannot fail. The core's own allocations (no container) are unchanged.
pub fn arena_only<R>(f: impl FnOnce() -> R) -> R {
    let a = cpu().and_then(|c| CTX.get(c)).map_or(CORE, |x| x.load(Ordering::Relaxed)).min(CORE);
    let flag = if a < CORE { ARENA_ONLY.get(a) } else { None };
    if let Some(x) = flag {
        x.store(true, Ordering::Relaxed);
    }
    let r = f();
    if let Some(x) = flag {
        x.store(false, Ordering::Relaxed);
    }
    r
}

/// Bytes allocated so far in context `a`'s current call.
pub fn op_bytes(a: usize) -> usize {
    OP.get(a).map_or(0, |o| o.load(Ordering::Relaxed))
}

/// The most any single call of a container has allocated so far, in bytes
/// (counting every allocation, not net of frees).
pub fn op_peak() -> usize {
    PEAK.load(Ordering::Relaxed)
}

/// The size of container `a`'s share of the heap, in bytes (0 for the
/// core's own, or none).
pub fn arena_size(a: usize) -> usize {
    HI.get(a).map_or(0, |v| v.load(Ordering::Relaxed)).saturating_sub(LO.get(a).map_or(0, |v| v.load(Ordering::Relaxed)))
}

/// Bytes in use (bump) and size of each arena (the core's: its pool).
pub fn arena_use() -> [(usize, usize); ARENAS] {
    let mut r = [(0, 0); ARENAS];
    for (k, x) in r.iter_mut().enumerate().take(CORE) {
        let size = HI.get(k).map_or(0, |v| v.load(Ordering::Relaxed)).saturating_sub(LO.get(k).map_or(0, |v| v.load(Ordering::Relaxed)));
        *x = (ARENA.get(k).map_or(0, |o| o.0.used.load(Ordering::Relaxed)), size);
    }
    if let Some(x) = r.get_mut(CORE) {
        *x = with_heap(|h| (h.pool.next.saturating_sub(h.pool.lo), h.pool.hi.saturating_sub(h.pool.lo)));
    }
    r
}

// ------------------------------------------------------------ console -----

pub struct Uart;

/// The serial console, one writer at a time. The core's cores print under
/// different locks (`BKL`, `SCHED`) or none, and a line written a byte at a
/// time by two cores at once came out interleaved, mixed into a program's
/// own output. A leaf lock: nothing else is taken while it is held.
static CONSOLE: SpinLock = SpinLock::new();

/// Run `f`, which writes to the console, as one piece of its output.
pub fn console<R>(f: impl FnOnce() -> R) -> R {
    CONSOLE.lock();
    let r = f();
    CONSOLE.unlock();
    r
}

impl Write for Uart {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        s.bytes().for_each(arch::putc);
        Ok(())
    }
}

#[macro_export]
macro_rules! println {
    ($($t:tt)*) => {{
        use core::fmt::Write as _;
        $crate::rt::console(|| {
            let _ = writeln!($crate::rt::Uart, $($t)*);
        });
    }};
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    if arch::WHO == "app" {
        // Contained by the core, which restarts the app.
        let _ = writeln!(Uart, "app: panic: {info}");
    } else {
        let _ = writeln!(Uart, "FAIL  {} panicked: {info}", arch::WHO);
    }
    arch::exit(1)
}
