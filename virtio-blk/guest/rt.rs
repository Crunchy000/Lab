//! Unverified guest runtime shared by both guest programs: heap, console,
//! panic handler. Single CPU, no interrupts, so no locking is needed.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::fmt::Write;

use crate::arch;

// ------------------------------------------------------------------ heap ----

/// Size-class allocator over `arch::HEAP`: blocks of 16 B .. 64 KiB are
/// recycled through one free list per power-of-two class; anything larger is
/// carved from the top and never reused (only made at startup here).
pub struct Heap {
    inner: UnsafeCell<HeapInner>,
}

struct HeapInner {
    next: usize,
    free: [usize; CLASSES],
}

const MIN_SHIFT: u32 = 4;
const CLASSES: usize = 13; // 16 B .. 64 KiB

// SAFETY: one CPU, no interrupt handlers, so never accessed concurrently.
unsafe impl Sync for Heap {}

fn class(l: &Layout) -> Option<usize> {
    let size = l.size().max(l.align()).max(1 << MIN_SHIFT);
    let c = (size.next_power_of_two().trailing_zeros() - MIN_SHIFT) as usize;
    (c < CLASSES).then_some(c)
}

unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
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

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let h = &mut *self.inner.get();
        if let Some(c) = class(&l) {
            *(p as *mut usize) = h.free[c];
            h.free[c] = p as usize;
        }
    }
}

#[global_allocator]
static HEAP: Heap = Heap { inner: UnsafeCell::new(HeapInner { next: 0, free: [0; CLASSES] }) };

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
