//! The core's calls for an app that runs its own TCP (`guest/linux.rs`,
//! `own_call`), and the plain Linux calls this library makes itself. Every
//! call goes through `syscall`, never through the libc functions this
//! library replaces.

use libc::{c_long, c_void};

pub const TAKE: c_long = 0x1004;
pub const SEND: c_long = 0x1005;
pub const OWN_FD: c_long = 0x1006;
pub const CLAIM: c_long = 0x1002;
pub const RELEASE: c_long = 0x1003;
pub const BLOCK: c_long = 0x1007;
pub const INFO: c_long = 0x1008;

/// A system call, its raw result: the value, or the negated errno (libc's
/// `syscall` would turn that into -1 and errno).
#[inline]
pub fn sc(n: c_long, a: c_long, b: c_long, c: c_long, d: c_long, e: c_long, f: c_long) -> c_long {
    let r: c_long;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("svc #0", in("x8") n, inlateout("x0") a => r, in("x1") b, in("x2") c, in("x3") d, in("x4") e,
            in("x5") f, options(nostack));
    }
    // x86-64: the number in rax, and `syscall` leaves its return address
    // and flags in rcx and r11.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("syscall", inlateout("rax") n => r, in("rdi") a, in("rsi") b, in("rdx") c, in("r10") d, in("r8") e,
            in("r9") f, lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    r
}

/// The negated errno of a call's result, as libc returns it: -1 and errno.
pub fn ret(r: c_long) -> c_long {
    if r < 0 && r > -4096 {
        set_errno((-r) as i32);
        -1
    } else {
        r
    }
}

pub fn set_errno(e: i32) {
    unsafe { *libc::__errno_location() = e };
}

pub fn err<T: From<i8>>(e: i32) -> T {
    set_errno(e);
    T::from(-1)
}

/// Take the messages waiting (frames), into `buf`: the bytes written.
pub fn take(buf: &mut [u8]) -> isize {
    sc(TAKE, buf.as_mut_ptr() as c_long, buf.len() as c_long, 0, 0, 0, 0) as isize
}

/// Send the frames in `buf` (each a two-byte length and a kind-1 message).
pub fn send(buf: &[u8]) -> isize {
    sc(SEND, buf.as_ptr() as c_long, buf.len() as c_long, 0, 0, 0, 0) as isize
}

pub fn own_fd() -> c_long {
    sc(OWN_FD, 0, 0, 0, 0, 0, 0)
}

pub fn claim(port: u16) -> c_long {
    sc(CLAIM, port as c_long, 0, 0, 0, 0, 0)
}

pub fn release(port: u16) {
    sc(RELEASE, port as c_long, 0, 0, 0, 0, 0);
}

/// Hold UDP port `port` (0: an ephemeral one the core picks): the port, or
/// the negated errno.
pub fn claim_udp(port: u16) -> c_long {
    sc(CLAIM, port as c_long, libc::IPPROTO_UDP as c_long, 0, 0, 0, 0)
}

pub fn release_udp(port: u16) {
    sc(RELEASE, port as c_long, libc::IPPROTO_UDP as c_long, 0, 0, 0, 0);
}

pub fn block() -> c_long {
    sc(BLOCK, 0, 0, 0, 0, 0, 0)
}

/// Our address, prefix, gateway and MAC.
pub fn info() -> Option<([u8; 4], u8, [u8; 4], [u8; 6])> {
    let mut b = [0u8; 16];
    if sc(INFO, b.as_mut_ptr() as c_long, 0, 0, 0, 0, 0) != 0 {
        return None;
    }
    Some(([b[0], b[1], b[2], b[3]], b[4], [b[6], b[7], b[8], b[9]], [b[10], b[11], b[12], b[13], b[14], b[15]]))
}

// ---------------------------------------------------- plain Linux calls --

pub fn eventfd(flags: i32) -> c_long {
    sc(libc::SYS_eventfd2, 0, flags as c_long, 0, 0, 0, 0)
}

pub fn epoll_create(flags: i32) -> c_long {
    sc(libc::SYS_epoll_create1, flags as c_long, 0, 0, 0, 0, 0)
}

pub fn epoll_ctl(ep: i32, op: i32, fd: i32, ev: *mut libc::epoll_event) -> c_long {
    sc(libc::SYS_epoll_ctl, ep as c_long, op as c_long, fd as c_long, ev as c_long, 0, 0)
}

pub fn epoll_wait(ep: i32, ev: *mut libc::epoll_event, n: i32, ms: i32) -> c_long {
    sc(libc::SYS_epoll_pwait, ep as c_long, ev as c_long, n as c_long, ms as c_long, 0, 8)
}

pub fn epoll_pwait(ep: i32, ev: *mut libc::epoll_event, n: i32, ms: i32, sig: *const libc::sigset_t) -> c_long {
    sc(libc::SYS_epoll_pwait, ep as c_long, ev as c_long, n as c_long, ms as c_long, sig as c_long, 8)
}

pub fn close(fd: i32) -> c_long {
    sc(libc::SYS_close, fd as c_long, 0, 0, 0, 0, 0)
}

pub fn read(fd: i32, p: *mut c_void, n: usize) -> c_long {
    sc(libc::SYS_read, fd as c_long, p as c_long, n as c_long, 0, 0, 0)
}

pub fn write(fd: i32, p: *const c_void, n: usize) -> c_long {
    sc(libc::SYS_write, fd as c_long, p as c_long, n as c_long, 0, 0, 0)
}

/// Wake whoever waits on the eventfd `fd`.
pub fn kick(fd: i32) {
    let one: u64 = 1;
    write(fd, &one as *const u64 as *const c_void, 8);
}

/// Empty the eventfd `fd` (it is non-blocking).
pub fn unkick(fd: i32) {
    let mut v: u64 = 0;
    read(fd, &mut v as *mut u64 as *mut c_void, 8);
}
