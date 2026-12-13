//! The parts of wasi-libc the runtime calls (its C API; the WASI calls
//! underneath are the only system calls the task makes).
#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_int, c_void};

pub type size_t = usize;
pub type ssize_t = isize;

#[repr(C)]
pub struct pollfd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
pub struct timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

/// wasi-libc's `struct sockaddr` (accept4 fills one in, always).
#[repr(C)]
pub struct sockaddr {
    pub sa_family: u16,
    pub sa_data: [u8; 14],
}

pub const POLLIN: i16 = 0x1;
pub const POLLOUT: i16 = 0x2;
pub const POLLHUP: i16 = 0x2000;
pub const POLLNVAL: i16 = 0x4000;
pub const F_GETFL: c_int = 3;
pub const F_SETFL: c_int = 4;
pub const O_NONBLOCK: c_int = 4;
pub const SOCK_NONBLOCK: c_int = 0x4000;
pub const SHUT_WR: c_int = 2;
/// WASI's errno numbers.
pub const EAGAIN: c_int = 6;
pub const EINTR: c_int = 27;

extern "C" {
    pub fn malloc(n: size_t) -> *mut c_void;
    pub fn aligned_alloc(align: size_t, n: size_t) -> *mut c_void;
    pub fn realloc(p: *mut c_void, n: size_t) -> *mut c_void;
    pub fn free(p: *mut c_void);
    pub fn read(fd: c_int, buf: *mut c_void, n: size_t) -> ssize_t;
    pub fn write(fd: c_int, buf: *const c_void, n: size_t) -> ssize_t;
    pub fn close(fd: c_int) -> c_int;
    pub fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    pub fn shutdown(fd: c_int, how: c_int) -> c_int;
    pub fn accept4(fd: c_int, addr: *mut sockaddr, len: *mut u32, flags: c_int) -> c_int;
    pub fn poll(fds: *mut pollfd, n: size_t, timeout_ms: c_int) -> c_int;
    pub fn clock_gettime(clock: *const c_void, ts: *mut timespec) -> c_int;
    pub fn __errno_location() -> *mut c_int;
    pub fn abort() -> !;
    pub fn exit(code: c_int) -> !;
    /// WASI's own calls, under wasi-libc's names: the arguments and the
    /// environment as the core gives them now. A layer of a shared base
    /// (`clone_of=` a `shared=1` template) gets its own, where wasi-libc's
    /// `environ` and `main`'s arguments are still the base's.
    pub fn __wasi_args_sizes_get(argc: *mut size_t, bytes: *mut size_t) -> u16;
    pub fn __wasi_args_get(argv: *mut *mut u8, buf: *mut u8) -> u16;
    pub fn __wasi_environ_sizes_get(n: *mut size_t, bytes: *mut size_t) -> u16;
    pub fn __wasi_environ_get(env: *mut *mut u8, buf: *mut u8) -> u16;
    /// The task's environment (its `env=` files), `NAME=value` strings.
    pub static environ: *const *const c_char;
    /// wasi-libc's clocks are pointers to these (`CLOCK_MONOTONIC` is
    /// `&_CLOCK_MONOTONIC`).
    pub static _CLOCK_MONOTONIC: u8;
}

pub fn errno() -> c_int {
    unsafe { *__errno_location() }
}

/// The monotonic clock, in nanoseconds.
pub fn now_ns() -> u64 {
    let mut ts = timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { clock_gettime(&_CLOCK_MONOTONIC as *const u8 as *const c_void, &mut ts) };
    (ts.tv_sec as u64).saturating_mul(1_000_000_000).saturating_add(ts.tv_nsec as u64)
}

/// The monotonic clock, in milliseconds.
pub fn now_ms() -> u64 {
    now_ns() / 1_000_000
}

/// Write all of `b` to `fd` (1 or 2: the console).
pub fn write_all(fd: c_int, b: &[u8]) {
    let mut b = b;
    while !b.is_empty() {
        let n = unsafe { write(fd, b.as_ptr() as *const c_void, b.len()) };
        if n <= 0 {
            return;
        }
        b = &b[n as usize..];
    }
}

/// Strings from a WASI sizes/get pair (arguments or environment).
fn wasi_strings(
    sizes: unsafe extern "C" fn(*mut size_t, *mut size_t) -> u16,
    get: unsafe extern "C" fn(*mut *mut u8, *mut u8) -> u16,
) -> alloc::vec::Vec<alloc::string::String> {
    let (mut n, mut bytes) = (0usize, 0usize);
    if unsafe { sizes(&mut n, &mut bytes) } != 0 {
        return alloc::vec::Vec::new();
    }
    let mut ptrs = alloc::vec![core::ptr::null_mut::<u8>(); n];
    let mut buf = alloc::vec![0u8; bytes];
    if unsafe { get(ptrs.as_mut_ptr(), buf.as_mut_ptr()) } != 0 {
        return alloc::vec::Vec::new();
    }
    ptrs.iter()
        .filter(|p| !p.is_null())
        .map(|&p| alloc::string::String::from_utf8_lossy(unsafe { core::ffi::CStr::from_ptr(p as *const c_char) }.to_bytes()).into_owned())
        .collect()
}

/// The arguments as the core gives them now (a layer's own).
pub fn args_now() -> alloc::vec::Vec<alloc::string::String> {
    wasi_strings(__wasi_args_sizes_get, __wasi_args_get)
}

/// The environment as the core gives it now (a layer's own env= files on
/// top of its base's), as (name, value) pairs.
pub fn env_now() -> alloc::vec::Vec<(alloc::string::String, alloc::string::String)> {
    wasi_strings(__wasi_environ_sizes_get, __wasi_environ_get)
        .into_iter()
        .filter_map(|s| s.split_once('=').map(|(k, v)| (alloc::string::String::from(k), alloc::string::String::from(v))))
        .collect()
}

/// The environment as (name, value) pairs.
pub fn env() -> alloc::vec::Vec<(alloc::string::String, alloc::string::String)> {
    let mut v = alloc::vec::Vec::new();
    unsafe {
        let mut p = environ;
        while !p.is_null() && !(*p).is_null() {
            let s = core::ffi::CStr::from_ptr(*p).to_bytes();
            if let Some(i) = s.iter().position(|&c| c == b'=') {
                v.push((
                    alloc::string::String::from_utf8_lossy(&s[..i]).into_owned(),
                    alloc::string::String::from_utf8_lossy(&s[i + 1..]).into_owned(),
                ));
            }
            p = p.add(1);
        }
    }
    v
}

/// The capability ABI's `task_freeze` (capabi/src/nr.rs TASK_FREEZE, 72;
/// wasilibc/native/cap.h). In a template (`template=NAME`) it doesn't
/// return: the task is frozen there, and each clone resumes from it with
/// 0. Any other task gets INVAL (28), or BUSY (10) with other threads
/// running, and carries on.
pub fn task_freeze() -> u64 {
    let r: u64;
    // SAFETY: a system call with no arguments that touches none of our
    // memory: the core either stops the task here or returns in x0.
    unsafe {
        core::arch::asm!("svc #2", inout("x0") 0u64 => r, in("x8") 72u64, options(nostack));
    }
    r
}
