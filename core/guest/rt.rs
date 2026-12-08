//! Unverified guest runtime shared by the guest programs: heap, console,
//! panic handler, and the one spinlock the isolation core uses on several
//! cores. No interrupt handler ever runs Rust code in the core, so a lock is
//! never taken re-entrantly on one CPU.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::fmt::Write;
use core::sync::atomic::{AtomicU32, Ordering};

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

/// The global allocator over `arch::HEAP`.
///
/// Until `partition` is called (only the isolation core calls it, first
/// thing at boot) the whole heap is one arena. After it, the heap is one
/// arena per container, one for the core, and the verified reserve
/// (`src/heap.rs`). Each allocation comes from the arena of whoever the core
/// is working for on this CPU (`op_begin`); if that arena cannot serve it,
/// from that container's segment of the reserve, and the container is marked
/// as having spilled (`op_end` tells the core, which restarts it).
///
/// Inside an arena: blocks of 16 B .. 64 KiB are recycled through one free
/// list per power-of-two class. Anything larger is a whole number of 64 KiB
/// units: freed ones go on an address-ordered list where neighbours merge,
/// and a free block at the top gives its space back to the bump pointer.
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

struct HeapInner {
    arenas: [Arena; ARENAS],
    reserve: heap::Reserve,
    /// Where the reserve starts (0 until `partition`).
    rbase: usize,
    /// Which CPU is asking (set by `partition`; until then everything is the core's).
    who: Option<fn() -> usize>,
    ctx: [usize; CPUS],
    spilled: [bool; ARENAS],
    /// Bytes allocated in each context's current call, and the most any call took.
    op: [usize; ARENAS],
    peak: usize,
}

/// Large blocks are multiples of this, aligned to it.
const LARGE: usize = 64 * 1024;

const MIN_SHIFT: u32 = 4;
const CLASSES: usize = 13; // 16 B .. 64 KiB

// SAFETY: every access to `inner` holds `lock`.
unsafe impl Sync for Heap {}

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

unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        self.lock.lock();
        let h = &mut *self.inner.get();
        let a = h.current();
        let mut p = h.arenas[a].alloc(l);
        if !p.is_null() {
            let ar = &mut h.arenas[a];
            ar.live = ar.live.saturating_add(l.size());
        }
        if p.is_null() && h.rbase != 0 && l.align() <= heap::SEG {
            // The verified reserve: this context's own segment.
            if let Some(off) = h.reserve.alloc(a, l.size().max(1), l.align()) {
                p = heap::seg_addr(h.rbase, a, off, l.size().max(1)) as *mut u8;
                h.spilled[a] = true;
            }
        }
        if !p.is_null() && a < CORE {
            h.op[a] = h.op[a].saturating_add(l.size());
            h.peak = h.peak.max(h.op[a]);
        }
        self.lock.unlock();
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        self.lock.lock();
        let h = &mut *self.inner.get();
        let a = p as usize;
        match (h.rbase != 0).then(|| heap::seg_of(h.rbase, a)).flatten() {
            Some(s) => h.reserve.free(s),
            None => {
                if let Some(ar) = h.arenas.iter_mut().find(|ar| ar.lo <= a && a < ar.hi) {
                    ar.dealloc(a, l);
                    ar.live = ar.live.saturating_sub(l.size());
                }
            }
        }
        self.lock.unlock();
    }
}

impl HeapInner {
    /// Whose arena this CPU allocates from.
    fn current(&self) -> usize {
        match self.who {
            Some(f) => self.ctx.get(f() % CPUS).copied().unwrap_or(CORE).min(CORE),
            None => CORE,
        }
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
    inner: UnsafeCell::new(HeapInner {
        arenas: {
            // The containers' arenas are empty until `partition`; the core's is the whole heap.
            let mut a = [const { Arena::new(0, 0) }; ARENAS];
            a[CORE] = Arena::new(arch::HEAP.0, arch::HEAP.1);
            a
        },
        reserve: heap::Reserve::new(),
        rbase: 0,
        who: None,
        ctx: [CORE; CPUS],
        spilled: [false; ARENAS],
        op: [0; ARENAS],
        peak: 0,
    }),
};

fn with_heap<R>(f: impl FnOnce(&mut HeapInner) -> R) -> R {
    HEAP.lock.lock();
    // SAFETY: under the heap's lock.
    let r = f(unsafe { &mut *HEAP.inner.get() });
    HEAP.lock.unlock();
    r
}

/// Split the heap (isolation core only, at boot): the core keeps what it has
/// used plus `core_bytes`, then the reserve, then the rest in equal arenas,
/// one per container that is running (`n`; the others get none). `who` says
/// which CPU is running. False (nothing changed) if it does not fit.
pub fn partition(core_bytes: usize, n: usize, who: fn() -> usize) -> bool {
    with_heap(|h| {
        let c = &h.arenas[CORE];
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
        h.arenas[CORE].hi = core_end;
        for k in 0..CORE {
            let lo = first + k.min(n) * each;
            h.arenas[k] = Arena::new(lo, if k < n { lo + each } else { lo });
        }
        h.rbase = core_end;
        h.who = Some(who);
        true
    })
}

/// Shrink container `a`'s arena to at most `bytes` (its command line's
/// `heap=`, in KiB): the rest of its share goes unused. False if it has
/// already used more.
pub fn limit(a: usize, bytes: usize) -> bool {
    with_heap(|h| {
        let Some(ar) = h.arenas.get_mut(a) else { return false };
        let Some(hi) = round_up(bytes, LARGE).and_then(|b| ar.lo.checked_add(b)) else { return false };
        if a >= CORE || hi < ar.next || hi > ar.hi {
            return false;
        }
        ar.hi = hi;
        true
    })
}

/// Start a call on behalf of context `a` (a container, or `CORE`): this
/// CPU's allocations go to its arena until `op_end`. Returns the previous
/// context, for `op_end`.
pub fn op_begin(a: usize) -> usize {
    with_heap(|h| {
        let a = a.min(CORE);
        let cpu = h.who.map_or(0, |f| f() % CPUS);
        let prev = h.ctx.get(cpu).copied().unwrap_or(CORE);
        if let Some(x) = h.ctx.get_mut(cpu) {
            *x = a;
        }
        if let Some(o) = h.op.get_mut(a) {
            *o = 0;
        }
        prev
    })
}

/// End the call: back to context `prev`. True if the call's context took
/// memory from the reserve (its arena ran out): the core then restarts it.
pub fn op_end(prev: usize) -> bool {
    with_heap(|h| {
        let cpu = h.who.map_or(0, |f| f() % CPUS);
        let a = h.ctx.get(cpu).copied().unwrap_or(CORE);
        if let Some(x) = h.ctx.get_mut(cpu) {
            *x = prev.min(CORE);
        }
        h.spilled.get(a).copied().unwrap_or(false)
    })
}

/// Container `a`'s segment of the reserve is empty again: it may start
/// afresh (`heap::Reserve::is_empty`), and its spill mark is cleared.
pub fn reserve_clear(a: usize) -> bool {
    with_heap(|h| {
        if a >= ARENAS || !h.reserve.is_empty(a) {
            return false;
        }
        if let Some(s) = h.spilled.get_mut(a) {
            *s = false;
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
/// changed) if anything of the arena is still live.
pub fn arena_reset_if_idle(a: usize) -> bool {
    with_heap(|h| match h.arenas.get_mut(a) {
        Some(ar) if a < CORE && ar.live == 0 => {
            *ar = Arena::new(ar.lo, ar.hi);
            true
        }
        _ => false,
    })
}

/// Bytes allocated so far in context `a`'s current call.
pub fn op_bytes(a: usize) -> usize {
    with_heap(|h| h.op.get(a).copied().unwrap_or(0))
}

/// The most any single call of a container has allocated so far, in bytes
/// (counting every allocation, not net of frees).
pub fn op_peak() -> usize {
    with_heap(|h| h.peak)
}

/// Bytes in use (bump) and size of each arena.
pub fn arena_use() -> [(usize, usize); ARENAS] {
    with_heap(|h| {
        let mut r = [(0, 0); ARENAS];
        for (x, a) in r.iter_mut().zip(h.arenas.iter()) {
            *x = (a.next.saturating_sub(a.lo), a.hi.saturating_sub(a.lo));
        }
        r
    })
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
