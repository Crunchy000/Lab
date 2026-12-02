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

/// Size-class allocator over `arch::HEAP`: blocks of 16 B .. 64 KiB are
/// recycled through one free list per power-of-two class. Anything larger
/// (an overlay file's bytes, a process image) is a whole number of 64 KiB
/// units: freed ones go on an address-ordered list where neighbours merge,
/// and a free block at the top gives its space back to the bump pointer, so
/// growing, shrinking and deleting large blocks does not leak.
pub struct Heap {
    lock: SpinLock,
    inner: UnsafeCell<HeapInner>,
}

struct HeapInner {
    next: usize,
    free: [usize; CLASSES],
    /// First free large block (0: none); each starts with `[size, next]`.
    large: usize,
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

unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        self.lock.lock();
        let p = self.alloc_locked(l);
        self.lock.unlock();
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        self.lock.lock();
        let h = &mut *self.inner.get();
        match class(&l) {
            Some(c) => {
                *(p as *mut usize) = h.free[c];
                h.free[c] = p as usize;
            }
            None if l.align() <= LARGE => {
                if let Some(n) = large_size(l.size()) {
                    h.free_large(p as usize, n);
                }
            }
            None => {} // over-aligned: never made by the core
        }
        self.lock.unlock();
    }
}

impl Heap {
    unsafe fn alloc_locked(&self, l: Layout) -> *mut u8 {
        let h = &mut *self.inner.get();
        if h.next == 0 {
            h.next = arch::HEAP.0;
        }
        let (size, align) = match class(&l) {
            Some(c) => {
                if h.free[c] != 0 {
                    let p = h.free[c];
                    h.free[c] = *(p as *const usize);
                    return p as *mut u8;
                }
                // Class blocks are naturally aligned to their size.
                let b = (1usize << MIN_SHIFT) << (c % CLASSES);
                (b, b)
            }
            None if l.align() <= LARGE => {
                let Some(n) = large_size(l.size()) else { return core::ptr::null_mut() };
                if let Some(p) = h.take_large(n) {
                    return p as *mut u8;
                }
                (n, LARGE)
            }
            None => (l.size(), l.align()),
        };
        // `align` is a power of two (`Layout` guarantees it).
        let mask = align.wrapping_sub(1);
        let Some(start) = h.next.checked_add(mask).map(|a| a & !mask) else {
            return core::ptr::null_mut();
        };
        match start.checked_add(size) {
            Some(end) if end <= arch::HEAP.1 => {
                h.next = end;
                start as *mut u8
            }
            _ => core::ptr::null_mut(),
        }
    }
}

/// `size` rounded up to whole large units.
fn large_size(size: usize) -> Option<usize> {
    Some(size.checked_add(LARGE - 1)? & !(LARGE - 1)).filter(|&n| n > 0)
}

impl HeapInner {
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
static HEAP: Heap = Heap { lock: SpinLock::new(), inner: UnsafeCell::new(HeapInner { next: 0, free: [0; CLASSES], large: 0 }) };

// ------------------------------------------------------------ console -----

pub struct Uart;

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
        let _ = writeln!($crate::rt::Uart, $($t)*);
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
