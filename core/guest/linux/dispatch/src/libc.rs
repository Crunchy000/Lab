//! The parts of wasi-libc the dispatcher calls (its C API; the WASI calls
//! underneath are the only system calls it makes).
#![allow(non_camel_case_types, dead_code)]

use core::ffi::{c_int, c_void};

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
pub const POLLERR: i16 = 0x1000;
pub const POLLHUP: i16 = 0x2000;
pub const POLLNVAL: i16 = 0x4000;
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
    pub fn getentropy(buf: *mut c_void, n: size_t) -> c_int;
    pub fn __errno_location() -> *mut c_int;
    /// WASI's own calls, under wasi-libc's names: the arguments again (a
    /// layer's are its own, not its template's, `main`).
    pub fn __wasi_args_sizes_get(argc: *mut size_t, bytes: *mut size_t) -> u16;
    pub fn __wasi_args_get(argv: *mut *mut u8, buf: *mut u8) -> u16;
    pub fn __wasi_environ_sizes_get(n: *mut size_t, bytes: *mut size_t) -> u16;
    pub fn __wasi_environ_get(env: *mut *mut u8, buf: *mut u8) -> u16;
    pub fn __wasi_clock_time_get(id: u32, precision: u64, out: *mut u64) -> u16;
    pub fn abort() -> !;
    pub fn exit(code: c_int) -> !;
    /// wasi-libc's clocks are pointers to these (`CLOCK_MONOTONIC` is
    /// `&_CLOCK_MONOTONIC`).
    pub static _CLOCK_MONOTONIC: u8;
}

/// The program's arguments as the core says now (`args_get`), the first
/// after the program's name: a layer's own (`main`).
pub fn arg1_now() -> Option<alloc::string::String> {
    let (mut n, mut bytes) = (0usize, 0usize);
    if unsafe { __wasi_args_sizes_get(&mut n, &mut bytes) } != 0 || n < 2 {
        return None;
    }
    let mut ptrs = alloc::vec![core::ptr::null_mut::<u8>(); n];
    let mut buf = alloc::vec![0u8; bytes];
    if unsafe { __wasi_args_get(ptrs.as_mut_ptr(), buf.as_mut_ptr()) } != 0 {
        return None;
    }
    let s = unsafe { core::ffi::CStr::from_ptr(*ptrs.get(1)? as *const core::ffi::c_char) };
    s.to_str().ok().map(alloc::string::String::from)
}

/// The value of environment variable `name` as the core says now
/// (`environ_get`): a layer's own environment files are on top (`main`).
pub fn env_now(name: &str) -> Option<alloc::string::String> {
    let (mut n, mut bytes) = (0usize, 0usize);
    if unsafe { __wasi_environ_sizes_get(&mut n, &mut bytes) } != 0 {
        return None;
    }
    let mut ptrs = alloc::vec![core::ptr::null_mut::<u8>(); n];
    let mut buf = alloc::vec![0u8; bytes];
    if unsafe { __wasi_environ_get(ptrs.as_mut_ptr(), buf.as_mut_ptr()) } != 0 {
        return None;
    }
    ptrs.iter().find_map(|&p| {
        let s = unsafe { core::ffi::CStr::from_ptr(p as *const core::ffi::c_char) }.to_str().ok()?;
        let (k, v) = s.split_once('=')?;
        (k == name).then(|| alloc::string::String::from(v))
    })
}

pub fn errno() -> c_int {
    unsafe { *__errno_location() }
}

/// The monotonic clock, in milliseconds.
pub fn now_ms() -> u64 {
    let mut ts = timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { clock_gettime(&_CLOCK_MONOTONIC as *const u8 as *const c_void, &mut ts) };
    (ts.tv_sec as u64).saturating_mul(1000).saturating_add(ts.tv_nsec as u64 / 1_000_000)
}

/// This run's CPU time (WASI's process CPU clock), in milliseconds.
pub fn cpu_ms() -> u64 {
    let mut ns = 0u64;
    unsafe { __wasi_clock_time_get(2, 1, &mut ns) };
    ns / 1_000_000
}

/// Write all of `b` to stdout (the console).
pub fn print(b: &[u8]) {
    let mut b = b;
    while !b.is_empty() {
        let n = unsafe { write(1, b.as_ptr() as *const c_void, b.len()) };
        if n <= 0 {
            return;
        }
        b = &b[n as usize..];
    }
}
