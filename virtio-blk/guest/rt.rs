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
            spins = (spins * 2).min(1024);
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
        let mut g = self.lock();
        *g.slot() = Some(v);
    }

    pub fn lock(&self) -> Guard<'_, T> {
        self.lock.lock();
        Guard { l: self }
    }
}

pub struct Guard<'a, T> {
    l: &'a Locked<T>,
}

impl<'a, T> Guard<'a, T> {
    fn slot(&mut self) -> &mut Option<T> {
        // SAFETY: a `Guard` exists only while `l.lock` is held, and `&mut self` is unique.
        unsafe { &mut *self.l.value.get() }
    }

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
        // SAFETY: as in `slot`, and `&self` forbids a concurrent `&mut`.
        unsafe { (*self.l.value.get()).as_ref().expect("shared state not set") }
    }
}

impl<T> core::ops::DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.slot().as_mut().expect("shared state not set")
    }
}

impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        self.l.lock.unlock();
    }
}

// ------------------------------------------------------------------ heap ----

/// Size-class allocator over `arch::HEAP`: blocks of 16 B .. 64 KiB are
/// recycled through one free list per power-of-two class; anything larger is
/// carved from the top and never reused (only made at startup here).
pub struct Heap {
    lock: SpinLock,
    inner: UnsafeCell<HeapInner>,
}

struct HeapInner {
    next: usize,
    free: [usize; CLASSES],
}

const MIN_SHIFT: u32 = 4;
const CLASSES: usize = 13; // 16 B .. 64 KiB

// SAFETY: every access to `inner` holds `lock`.
unsafe impl Sync for Heap {}

fn class(l: &Layout) -> Option<usize> {
    let size = l.size().max(l.align()).max(1 << MIN_SHIFT);
    let c = (size.next_power_of_two().trailing_zeros() - MIN_SHIFT) as usize;
    (c < CLASSES).then_some(c)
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
        if let Some(c) = class(&l) {
            *(p as *mut usize) = h.free[c];
            h.free[c] = p as usize;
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
                (1usize << (c as u32 + MIN_SHIFT), 1usize << (c as u32 + MIN_SHIFT))
            }
            None => (l.size(), l.align()),
        };
        let start = (h.next + align - 1) & !(align - 1);
        if start + size > arch::HEAP.1 {
            return core::ptr::null_mut();
        }
        h.next = start + size;
        start as *mut u8
    }
}

#[global_allocator]
static HEAP: Heap = Heap { lock: SpinLock::new(), inner: UnsafeCell::new(HeapInner { next: 0, free: [0; CLASSES] }) };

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
