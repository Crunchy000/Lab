//! What the gateway needs from the machine, all of it through the
//! capability ABI (`capabi`): its start, a heap over `mem_map`, the console,
//! the monotonic clock, and its arguments. No libc.

use alloc::string::String;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::RefCell;

use capabi::nr;

// The start: the core enters at `_start` with the stack set up and nothing
// else; there are no constructors and no thread-local storage to set up.
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(".globl _start", "_start:", "bl gw_start", "1: b 1b");

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(".globl _start", "_start:", "and rsp, -16", "call gw_start", "ud2");

#[no_mangle]
extern "C" fn gw_start() -> ! {
    crate::main();
    capabi::proc_exit(0)
}

/// A value the one thread of the gateway uses; a second borrow while one is
/// held is a bug, and panics.
pub struct Global<T>(RefCell<T>);

// SAFETY: the gateway has one thread (it never calls `thread_spawn`).
unsafe impl<T> Sync for Global<T> {}

impl<T> Global<T> {
    pub const fn new(v: T) -> Global<T> {
        Global(RefCell::new(v))
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        f(&mut self.0.borrow_mut())
    }
}

// --------------------------------------------------------------- heap --

/// Small blocks come from free lists, one per power of two from 16 bytes to
/// 64 KiB, carved from 256 KiB pieces of `mem_map`; anything larger is its
/// own mapping, unmapped when freed.
struct Heap {
    free: [usize; CLASSES],
}

const MIN_SHIFT: u32 = 4;
const MAX_SHIFT: u32 = 16;
const CLASSES: usize = (MAX_SHIFT - MIN_SHIFT + 1) as usize;
const PIECE: usize = 256 * 1024;
const PAGE: usize = 4096;

fn class(l: Layout) -> Option<usize> {
    let size = l.size().max(l.align()).max(1 << MIN_SHIFT);
    if size > 1 << MAX_SHIFT {
        return None;
    }
    Some((size.next_power_of_two().trailing_zeros() - MIN_SHIFT) as usize)
}

struct Alloc(Global<Heap>);

unsafe impl GlobalAlloc for Alloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.align() > PAGE {
            return core::ptr::null_mut();
        }
        let Some(c) = class(l) else {
            return capabi::mem_map(l.size().next_multiple_of(PAGE) as u64, nr::PROT_READ | nr::PROT_WRITE).unwrap_or(core::ptr::null_mut());
        };
        self.0.with(|h| {
            if h.free[c] == 0 {
                // A new piece, cut into blocks of this class.
                let size = 1usize << (c as u32 + MIN_SHIFT);
                let Ok(p) = capabi::mem_map(PIECE as u64, nr::PROT_READ | nr::PROT_WRITE) else { return core::ptr::null_mut() };
                let mut at = PIECE;
                while at >= size {
                    at -= size;
                    let b = p.add(at) as *mut usize;
                    *b = h.free[c];
                    h.free[c] = b as usize;
                }
            }
            let b = h.free[c] as *mut usize;
            h.free[c] = *b;
            b as *mut u8
        })
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        match class(l) {
            Some(c) => self.0.with(|h| {
                *(p as *mut usize) = h.free[c];
                h.free[c] = p as usize;
            }),
            None => {
                let _ = capabi::mem_unmap(p, l.size().next_multiple_of(PAGE) as u64);
            }
        }
    }
}

#[global_allocator]
static HEAP: Alloc = Alloc(Global::new(Heap { free: [0; CLASSES] }));

/// A panic is a crash: say why, then end (the core restarts the task if
/// its `restarts=` allows).
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    print(alloc::format!("relay: panic: {}\n", info.message()).as_bytes());
    capabi::proc_exit(101)
}

// ------------------------------------------------------------ console --

/// All of `b` to stdout (the console).
pub fn print(b: &[u8]) {
    let mut b = b;
    while !b.is_empty() {
        match capabi::fd_write(nr::STDOUT, b) {
            Ok(n) if n > 0 => b = &b[n.min(b.len())..],
            _ => return,
        }
    }
}

#[macro_export]
macro_rules! say {
    ($($t:tt)*) => {{
        let mut s = alloc::format!($($t)*);
        s.push('\n');
        $crate::rt::print(s.as_bytes());
    }};
}

// -------------------------------------------------------------- clock --

/// The monotonic clock, in microseconds.
pub fn now_us() -> u64 {
    capabi::clock_time_get(nr::CLOCK_MONOTONIC).unwrap_or(0) / 1000
}

// ---------------------------------------------------------- arguments --

/// The command line, as the core gives it (its own words left out).
pub fn args() -> Vec<String> {
    let Ok((n, bytes)) = capabi::args_sizes() else { return Vec::new() };
    let mut ptrs = alloc::vec![0u64; n];
    let mut buf = alloc::vec![0u8; bytes];
    if capabi::args_get(&mut ptrs, &mut buf).is_err() {
        return Vec::new();
    }
    let base = buf.as_ptr() as u64;
    ptrs.iter()
        .filter_map(|&p| {
            let from = usize::try_from(p.checked_sub(base)?).ok()?;
            let s = buf.get(from..)?;
            let end = s.iter().position(|&c| c == 0)?;
            core::str::from_utf8(&s[..end]).ok().map(String::from)
        })
        .collect()
}

/// A WASI errno's name, for the log.
pub fn errno_name(e: u64) -> &'static str {
    match e {
        nr::EAGAIN => "resource temporarily unavailable (EAGAIN)",
        nr::EBADF => "bad descriptor (EBADF)",
        nr::ECONNREFUSED => "connection refused (ECONNREFUSED)",
        nr::EPIPE => "broken pipe (EPIPE)",
        nr::ENOTCAPABLE => "not granted (ENOTCAPABLE)",
        nr::EMFILE => "too many descriptors (EMFILE)",
        nr::EFAULT => "bad address (EFAULT)",
        nr::EINVAL => "invalid argument (EINVAL)",
        _ => "error",
    }
}
