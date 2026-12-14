//! What a capability task needs from the machine, all of it through the
//! capability ABI (`capabi`): a heap over `mem_map`, the console, the
//! clocks, its arguments and environment. No libc. (Its start and panic
//! are the program's own: `entry!`.)

use alloc::string::String;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::RefCell;

use capabi::nr;

/// A value the task's one thread uses; a second borrow while one is held is
/// a bug, and panics.
pub struct Global<T>(RefCell<T>);

// SAFETY: a task on this runtime has one thread (nothing here calls
// `thread_spawn`, and a program on it must not).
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

/// The wall clock, in microseconds since the Unix epoch.
pub fn wall_us() -> u64 {
    capabi::clock_time_get(nr::CLOCK_REALTIME).unwrap_or(0) / 1000
}

/// Wait `ms` milliseconds (the whole task: for a program with no
/// executor, `exec::sleep_until` otherwise).
pub fn sleep_ms(ms: u64) {
    let sub = [capabi::Subscription::clock(0, ms.saturating_mul(1_000_000), false)];
    let mut ev = [capabi::Event::default()];
    let _ = capabi::poll_oneoff(&sub, &mut ev);
}

// ---------------------------------------------------------- arguments --

/// The command line, as the core gives it (its own words left out).
pub fn args() -> Vec<String> {
    strings(capabi::args_sizes(), capabi::args_get)
}

/// The environment (`KEY=VALUE` each: its `env=` files).
pub fn environ() -> Vec<String> {
    strings(capabi::environ_sizes(), capabi::environ_get)
}

/// The variable `key` of the environment.
pub fn env(key: &str) -> Option<String> {
    environ().into_iter().find_map(|kv| kv.strip_prefix(key)?.strip_prefix('=').map(String::from))
}

fn strings(sizes: Result<(usize, usize), u64>, get: fn(&mut [u64], &mut [u8]) -> Result<(), u64>) -> Vec<String> {
    let Ok((n, bytes)) = sizes else { return Vec::new() };
    let mut ptrs = alloc::vec![0u64; n];
    let mut buf = alloc::vec![0u8; bytes];
    if get(&mut ptrs, &mut buf).is_err() {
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
        nr::EPERM => "not permitted (EPERM)",
        nr::ENOENT => "no such entry (ENOENT)",
        nr::ENOMEM => "out of memory (ENOMEM)",
        nr::EADDRINUSE => "address in use (EADDRINUSE)",
        nr::EADDRNOTAVAIL => "no local ports left (EADDRNOTAVAIL)",
        nr::EACCES => "not allowed (EACCES)",
        nr::E2BIG => "too big (E2BIG)",
        nr::ENOEXEC => "not a program this core loads (ENOEXEC)",
        nr::ETIMEDOUT => "timed out (ETIMEDOUT)",
        _ => "error",
    }
}
