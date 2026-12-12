//! What every program of this crate needs: the heap (wasi-libc's malloc)
//! and the panic handler.
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::c_void;

use crate::libc;

/// The heap: wasi-libc's malloc (dlmalloc over the core's mem_map).
struct Malloc;

unsafe impl GlobalAlloc for Malloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.align() <= 16 {
            libc::malloc(l.size()) as *mut u8
        } else {
            libc::aligned_alloc(l.align(), l.size().next_multiple_of(l.align())) as *mut u8
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, _: Layout) {
        libc::free(p as *mut c_void)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        if l.align() <= 16 {
            return libc::realloc(p as *mut c_void, n) as *mut u8;
        }
        let q = self.alloc(Layout::from_size_align_unchecked(n, l.align()));
        if !q.is_null() {
            core::ptr::copy_nonoverlapping(p, q, l.size().min(n));
            self.dealloc(p, l);
        }
        q
    }
}

#[global_allocator]
static HEAP: Malloc = Malloc;

/// A panic is a crash: say why, then trap (the core restarts the task if
/// its `restarts=` allows).
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    libc::print(alloc::format!("{}: panic: {}\n", crate::NAME, info.message()).as_bytes());
    unsafe { libc::abort() }
}

