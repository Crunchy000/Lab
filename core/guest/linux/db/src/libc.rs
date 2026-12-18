//! The C functions SQLite calls, for the core, where there is no libc:
//! its heap on Rust's (caprt's, over `mem_map`), and the string functions.
//! `memcpy`, `memmove`, `memset` and `memcmp` come from Rust's
//! `compiler_builtins`, as for every `-none` target. On the host the
//! system's libc gives all of them, and this module is not built.

use alloc::alloc::{alloc, dealloc, realloc as re, Layout};
use core::ffi::{c_char, c_int, c_void};

/// Each block carries its size in front, for `free` and `realloc`.
const HEAD: usize = 16;

fn layout(n: usize) -> Option<Layout> {
    Layout::from_size_align(n.checked_add(HEAD)?, HEAD).ok()
}

#[no_mangle]
pub unsafe extern "C" fn malloc(n: usize) -> *mut c_void {
    let Some(l) = layout(n) else { return core::ptr::null_mut() };
    let p = alloc(l);
    if p.is_null() {
        return p as *mut c_void;
    }
    (p as *mut usize).write(n);
    p.add(HEAD) as *mut c_void
}

#[no_mangle]
pub unsafe extern "C" fn free(p: *mut c_void) {
    if p.is_null() {
        return;
    }
    let b = (p as *mut u8).sub(HEAD);
    let n = (b as *mut usize).read();
    dealloc(b, layout(n).unwrap());
}

#[no_mangle]
pub unsafe extern "C" fn realloc(p: *mut c_void, n: usize) -> *mut c_void {
    if p.is_null() {
        return malloc(n);
    }
    let Some(nl) = layout(n) else { return core::ptr::null_mut() };
    let b = (p as *mut u8).sub(HEAD);
    let old = (b as *mut usize).read();
    let q = re(b, layout(old).unwrap(), nl.size());
    if q.is_null() {
        return q as *mut c_void;
    }
    (q as *mut usize).write(n);
    q.add(HEAD) as *mut c_void
}

#[no_mangle]
pub unsafe extern "C" fn strlen(s: *const c_char) -> usize {
    let mut n = 0;
    while *s.add(n) != 0 {
        n += 1;
    }
    n
}

#[no_mangle]
pub unsafe extern "C" fn strncmp(a: *const c_char, b: *const c_char, n: usize) -> c_int {
    for i in 0..n {
        let (x, y) = (*a.add(i) as u8, *b.add(i) as u8);
        if x != y || x == 0 {
            return x as c_int - y as c_int;
        }
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn strcmp(a: *const c_char, b: *const c_char) -> c_int {
    strncmp(a, b, usize::MAX)
}

#[no_mangle]
pub unsafe extern "C" fn strchr(s: *const c_char, c: c_int) -> *mut c_char {
    let c = c as u8;
    let mut p = s;
    loop {
        if *p as u8 == c {
            return p as *mut c_char;
        }
        if *p == 0 {
            return core::ptr::null_mut();
        }
        p = p.add(1);
    }
}

#[no_mangle]
pub unsafe extern "C" fn strrchr(s: *const c_char, c: c_int) -> *mut c_char {
    let c = c as u8;
    let mut last = core::ptr::null_mut();
    let mut p = s;
    loop {
        if *p as u8 == c {
            last = p as *mut c_char;
        }
        if *p == 0 {
            return last;
        }
        p = p.add(1);
    }
}

#[no_mangle]
pub unsafe extern "C" fn memchr(s: *const c_void, c: c_int, n: usize) -> *mut c_void {
    let s = s as *const u8;
    for i in 0..n {
        if *s.add(i) == c as u8 {
            return s.add(i) as *mut c_void;
        }
    }
    core::ptr::null_mut()
}

unsafe fn in_set(set: *const c_char, c: c_char) -> bool {
    let mut p = set;
    while *p != 0 {
        if *p == c {
            return true;
        }
        p = p.add(1);
    }
    false
}

#[no_mangle]
pub unsafe extern "C" fn strspn(s: *const c_char, set: *const c_char) -> usize {
    let mut n = 0;
    while *s.add(n) != 0 && in_set(set, *s.add(n)) {
        n += 1;
    }
    n
}

#[no_mangle]
pub unsafe extern "C" fn strcspn(s: *const c_char, set: *const c_char) -> usize {
    let mut n = 0;
    while *s.add(n) != 0 && !in_set(set, *s.add(n)) {
        n += 1;
    }
    n
}

#[no_mangle]
pub extern "C" fn fabs(x: f64) -> f64 {
    f64::from_bits(x.to_bits() & !(1 << 63))
}
