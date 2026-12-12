//! The libc socket calls, answered in the app for its TCP and UDP sockets.
//!
//! Each function here replaces musl's of the same name (a static link takes
//! the first definition it finds, and the app's crates come before libc).
//! A call on one of our descriptors runs the TCP stack (`stack.rs`); any
//! other goes to the core unchanged, by its system call. A process the core
//! did not start with `tcp=own` (the core refuses `0x1006`) has none of our
//! descriptors, and every call goes straight to the core.
//!
//! Our sockets are real descriptors in the core (eventfds kept only for
//! their number), so they never collide with the app's other descriptors;
//! which numbers are ours is a bitmap read with no lock.

use std::ffi::c_int;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant as StdInstant;

use libc::{c_long, c_void, iovec, msghdr, size_t, sockaddr, socklen_t, ssize_t};
use smoltcp::socket::tcp::State;
use smoltcp::wire::{IpAddress, IpEndpoint, Ipv4Address};

use crate::stack::*;
use crate::sys::{self, sc};

/// 0: not decided yet; 1: this process runs its own TCP; 2: it does not.
static MODE: AtomicU8 = AtomicU8::new(0);
static STACK: Mutex<Option<Stack>> = Mutex::new(None);
const MAX_FD: usize = 4096;
/// Our descriptors, and the app's epoll sets that watch any of them.
static MARKS: [AtomicU64; MAX_FD / 64] = [const { AtomicU64::new(0) }; MAX_FD / 64];
static EPMARKS: [AtomicU64; MAX_FD / 64] = [const { AtomicU64::new(0) }; MAX_FD / 64];

/// Copies of descriptors (dup, F_DUPFD): the descriptor each copies, plus
/// one (0: none). Kept for every descriptor from the start, before we know
/// whether this process runs its own TCP: mio watches its epoll set
/// through a copy (its registry) and waits on the original.
static ALIAS: [std::sync::atomic::AtomicI32; MAX_FD] = [const { std::sync::atomic::AtomicI32::new(0) }; MAX_FD];

const EAGAIN: i32 = libc::EAGAIN;

/// The descriptor `fd` is a copy of (itself if it is none's).
fn canon(fd: c_int) -> c_int {
    if fd < 0 || fd as usize >= MAX_FD {
        return fd;
    }
    match ALIAS[fd as usize].load(Ordering::Acquire) {
        0 => fd,
        a => a - 1,
    }
}

/// `new` is a copy of `old` (a dup that succeeded), or no one's (`old` < 0).
fn alias(new: c_long, old: c_int) {
    if new < 0 || new as usize >= MAX_FD {
        return;
    }
    let v = if old < 0 { 0 } else { canon(old) + 1 };
    ALIAS[new as usize].store(v, Ordering::Release);
}

fn set_bit(m: &[AtomicU64], fd: i32, on: bool) {
    if fd < 0 || fd as usize >= MAX_FD {
        return;
    }
    let (w, b) = (fd as usize / 64, 1u64 << (fd as usize % 64));
    if on {
        m[w].fetch_or(b, Ordering::Release);
    } else {
        m[w].fetch_and(!b, Ordering::Release);
    }
}

fn bit(m: &[AtomicU64], fd: i32) -> bool {
    fd >= 0 && (fd as usize) < MAX_FD && m[fd as usize / 64].load(Ordering::Acquire) & (1u64 << (fd as usize % 64)) != 0
}

pub fn mark(fd: i32, on: bool) {
    set_bit(&MARKS, fd, on);
}

/// Is `fd` one of our sockets?
#[inline]
fn ours(fd: c_int) -> bool {
    MODE.load(Ordering::Relaxed) == 1 && bit(&MARKS, fd)
}

fn lock() -> MutexGuard<'static, Option<Stack>> {
    STACK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Does this process run its own TCP and UDP? Decided on its first socket.
fn on() -> bool {
    match MODE.load(Ordering::Acquire) {
        1 => return true,
        2 => return false,
        _ => {}
    }
    let mut g = lock();
    match MODE.load(Ordering::Acquire) {
        1 => return true,
        2 => return false,
        _ => {}
    }
    let own = sys::own_fd();
    if own < 0 {
        MODE.store(2, Ordering::Release);
        return false;
    }
    match Stack::new(own as i32) {
        Some(s) => {
            *g = Some(s);
            MODE.store(1, Ordering::Release);
            true
        }
        None => {
            sys::close(own as i32);
            MODE.store(2, Ordering::Release);
            false
        }
    }
}

/// A descriptor number for a new socket of ours.
fn placeholder(cloexec: bool) -> Result<i32, i32> {
    let fd = sys::eventfd(libc::EFD_NONBLOCK | if cloexec { libc::EFD_CLOEXEC } else { 0 });
    if fd < 0 {
        return Err(-fd as i32);
    }
    if fd as usize >= MAX_FD {
        sys::close(fd as i32);
        return Err(libc::EMFILE);
    }
    Ok(fd as i32)
}

/// Run `f` on the stack and descriptor `fd`'s object, or fail with `EBADF`.
fn with<R>(fd: c_int, f: impl FnOnce(&mut Stack, u32) -> Result<R, i32>) -> Result<R, i32> {
    let mut g = lock();
    let st = g.as_mut().ok_or(libc::EBADF)?;
    let id = st.obj_id(fd).ok_or(libc::EBADF)?;
    f(st, id)
}

/// Wait until `f` has an answer (`Ok(Some)`) or fails, driving the stack
/// between looks; `Ok(None)` once `deadline` passes.
fn wait<R>(deadline: Option<StdInstant>, mut f: impl FnMut(&mut Stack) -> Result<Option<R>, i32>) -> Result<Option<R>, i32> {
    loop {
        let mut g = lock();
        let st = g.as_mut().ok_or(libc::EBADF)?;
        st.drive(true);
        if let Some(r) = f(st)? {
            return Ok(Some(r));
        }
        let mut ms = st.delay_ms();
        if let Some(d) = deadline {
            let now = StdInstant::now();
            if now >= d {
                return Ok(None);
            }
            ms = ms.min((d - now).as_micros().div_ceil(1000) as i32);
        }
        let (kick, wep) = my_wait(st.own_fd).ok_or(libc::ENOMEM)?;
        st.waiters.push(kick);
        drop(g);
        let mut ev = [libc::epoll_event { events: 0, u64: 0 }; 4];
        let k = sys::epoll_wait(wep, ev.as_mut_ptr(), 4, ms);
        if let Some(st) = lock().as_mut() {
            st.waiters.retain(|&w| w != kick);
        }
        if k > 0 && ev[..k as usize].iter().any(|e| e.u64 == MAGIC_KICK) {
            sys::unkick(kick);
        }
    }
}

fn deadline_ms(ms: c_int) -> Option<StdInstant> {
    (ms >= 0).then(|| StdInstant::now() + std::time::Duration::from_millis(ms as u64))
}

fn out<T: From<i8>>(r: Result<T, i32>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => sys::err(e),
    }
}

// ------------------------------------------------------------ addresses --

unsafe fn read_sin(addr: *const sockaddr, len: socklen_t) -> Result<([u8; 4], u16), i32> {
    if addr.is_null() || (len as usize) < std::mem::size_of::<libc::sockaddr_in>() {
        return Err(libc::EINVAL);
    }
    let a = &*(addr as *const libc::sockaddr_in);
    if a.sin_family as c_int != libc::AF_INET {
        return Err(libc::EAFNOSUPPORT);
    }
    Ok((a.sin_addr.s_addr.to_ne_bytes(), u16::from_be(a.sin_port)))
}

unsafe fn write_sin(addr: *mut sockaddr, len: *mut socklen_t, ip: [u8; 4], port: u16) {
    if addr.is_null() || len.is_null() {
        return;
    }
    let mut a: libc::sockaddr_in = std::mem::zeroed();
    a.sin_family = libc::AF_INET as libc::sa_family_t;
    a.sin_port = port.to_be();
    a.sin_addr.s_addr = u32::from_ne_bytes(ip);
    let n = (*len as usize).min(std::mem::size_of::<libc::sockaddr_in>());
    std::ptr::copy_nonoverlapping(&a as *const _ as *const u8, addr as *mut u8, n);
    *len = std::mem::size_of::<libc::sockaddr_in>() as socklen_t;
}

fn ip4(e: IpEndpoint) -> ([u8; 4], u16) {
    match e.addr {
        IpAddress::Ipv4(a) => (a.octets(), e.port),
    }
}

// --------------------------------------------------------------- socket --

#[no_mangle]
pub unsafe extern "C" fn socket(domain: c_int, ty: c_int, proto: c_int) -> c_int {
    if domain == libc::AF_INET && ty & 0xf == libc::SOCK_STREAM && (proto == 0 || proto == libc::IPPROTO_TCP) && on() {
        let fd = match placeholder(ty & libc::SOCK_CLOEXEC != 0) {
            Ok(fd) => fd,
            Err(e) => return sys::err(e),
        };
        if let Some(st) = lock().as_mut() {
            st.add_obj(fd, Sock::Unbound { port: 0 }, ty & libc::SOCK_NONBLOCK != 0);
        }
        return fd;
    }
    if domain == libc::AF_INET && ty & 0xf == libc::SOCK_DGRAM && (proto == 0 || proto == libc::IPPROTO_UDP) && on() {
        let fd = match placeholder(ty & libc::SOCK_CLOEXEC != 0) {
            Ok(fd) => fd,
            Err(e) => return sys::err(e),
        };
        if let Some(st) = lock().as_mut() {
            st.add_obj(fd, Sock::Dgram(Dgram { h: None, port: 0, peer: None }), ty & libc::SOCK_NONBLOCK != 0);
        }
        return fd;
    }
    sys::ret(sc(libc::SYS_socket, domain as c_long, ty as c_long, proto as c_long, 0, 0, 0)) as c_int
}

#[no_mangle]
pub unsafe extern "C" fn bind(fd: c_int, addr: *const sockaddr, len: socklen_t) -> c_int {
    if !ours(fd) {
        return sys::ret(sc(libc::SYS_bind, fd as c_long, addr as c_long, len as c_long, 0, 0, 0)) as c_int;
    }
    out(read_sin(addr, len).and_then(|(ip, port)| {
        with(fd, |st, id| {
            if ip != [0; 4] && ip != st.our_ip.octets() && ip[0] != 127 {
                return Err(libc::EADDRNOTAVAIL);
            }
            let o = st.objs.get_mut(&id).ok_or(libc::EBADF)?;
            match &mut o.sock {
                Sock::Unbound { port: p } if *p == 0 => {
                    if port != 0 {
                        let r = sys::claim(port);
                        if r < 0 {
                            return Err(-r as i32);
                        }
                        *p = port;
                    }
                    Ok(0)
                }
                Sock::Dgram(_) => st.dgram_bind(id, port).map(|_| 0),
                _ => Err(libc::EINVAL),
            }
        })
    }))
}

#[no_mangle]
pub unsafe extern "C" fn listen(fd: c_int, backlog: c_int) -> c_int {
    if !ours(fd) {
        return sys::ret(sc(libc::SYS_listen, fd as c_long, backlog as c_long, 0, 0, 0, 0)) as c_int;
    }
    let backlog = if backlog <= 0 { 128 } else { (backlog as usize).min(MAX_BACKLOG) };
    out(with(fd, |st, id| {
        let o = st.objs.get_mut(&id).ok_or(libc::EBADF)?;
        match &mut o.sock {
            Sock::Listener { backlog: b, .. } => {
                *b = backlog;
                Ok(0)
            }
            Sock::Unbound { port } => {
                let mut port = *port;
                if port == 0 {
                    port = st.eph_port().ok_or(libc::EADDRINUSE)?;
                    let r = sys::claim(port);
                    if r < 0 {
                        return Err(-r as i32);
                    }
                }
                st.listen_on(id, port, backlog);
                Ok(0)
            }
            Sock::Stream(_) => Err(libc::EINVAL),
            Sock::Dgram(_) => Err(libc::EOPNOTSUPP),
        }
    }))
}

#[no_mangle]
pub unsafe extern "C" fn accept(fd: c_int, addr: *mut sockaddr, len: *mut socklen_t) -> c_int {
    accept4(fd, addr, len, 0)
}

#[no_mangle]
pub unsafe extern "C" fn accept4(fd: c_int, addr: *mut sockaddr, len: *mut socklen_t, flags: c_int) -> c_int {
    if !ours(fd) {
        return sys::ret(sc(libc::SYS_accept4, fd as c_long, addr as c_long, len as c_long, flags as c_long, 0, 0)) as c_int;
    }
    let take = |st: &mut Stack, id: u32| -> Result<Option<(i32, [u8; 4], u16)>, i32> {
        let Some((h, port)) = st.take_ready(id) else { return Ok(None) };
        let nfd = match placeholder(flags & libc::SOCK_CLOEXEC != 0) {
            Ok(f) => f,
            Err(e) => {
                st.tcp(h).abort();
                return Err(e);
            }
        };
        let (ip, rport) = st.tcp(h).remote_endpoint().map(ip4).unwrap_or(([0; 4], 0));
        let s = Stream { h, lport: port, eph: false, rd_shut: false, wr_shut: false, connecting: false, failed: None };
        st.add_obj(nfd, Sock::Stream(s), flags & libc::SOCK_NONBLOCK != 0);
        Ok(Some((nfd, ip, rport)))
    };
    let r = (|| {
        let (nb, id) = {
            let mut g = lock();
            let st = g.as_mut().ok_or(libc::EBADF)?;
            let id = st.obj_id(fd).ok_or(libc::EBADF)?;
            if !matches!(st.objs.get(&id).map(|o| &o.sock), Some(Sock::Listener { .. })) {
                return Err(libc::EINVAL);
            }
            if let Some(r) = take(st, id)? {
                return Ok(r);
            }
            st.drive(true);
            if let Some(r) = take(st, id)? {
                return Ok(r);
            }
            (st.objs.get(&id).is_some_and(|o| o.nonblock), id)
        };
        if nb {
            return Err(EAGAIN);
        }
        wait(None, |st| take(st, id)).map(|r| r.unwrap_or((-1, [0; 4], 0)))
    })();
    if let Some(st) = lock().as_mut() {
        st.consumed(fd);
    }
    match r {
        Ok((nfd, ip, port)) => {
            write_sin(addr, len, ip, port);
            nfd
        }
        Err(e) => sys::err(e),
    }
}

/// An outgoing connection that has finished being set up (or failed).
fn settle(st: &mut Stack, id: u32) {
    let Some(Obj { sock: Sock::Stream(s), .. }) = st.objs.get(&id) else { return };
    if !s.connecting {
        return;
    }
    let state = st.sockets.get::<smoltcp::socket::tcp::Socket>(s.h).state();
    let failed = match state {
        State::SynSent | State::SynReceived => return,
        State::Closed | State::TimeWait => Some(libc::ECONNREFUSED),
        _ => None,
    };
    if let Some(Obj { sock: Sock::Stream(s), .. }) = st.objs.get_mut(&id) {
        s.connecting = false;
        s.failed = failed;
    }
}

#[no_mangle]
pub unsafe extern "C" fn connect(fd: c_int, addr: *const sockaddr, len: socklen_t) -> c_int {
    if !ours(fd) {
        return sys::ret(sc(libc::SYS_connect, fd as c_long, addr as c_long, len as c_long, 0, 0, 0)) as c_int;
    }
    if is_dgram(fd) {
        return out(dgram_connect(fd, addr, len));
    }
    let (ip, port) = match read_sin(addr, len) {
        Ok(v) => v,
        Err(e) => return sys::err(e),
    };
    let r = with(fd, |st, id| {
        let o = st.objs.get(&id).ok_or(libc::EBADF)?;
        let nb = o.nonblock;
        let bound = match &o.sock {
            Sock::Unbound { port } => *port,
            Sock::Stream(s) if s.connecting => return Err(libc::EALREADY),
            Sock::Stream(_) => return Err(libc::EISCONN),
            Sock::Listener { .. } => return Err(libc::EINVAL),
            Sock::Dgram(_) => return Err(libc::EINVAL),
        };
        if ip[0] == 127 || ip == [0; 4] || ip == st.our_ip.octets() || port == 0 {
            return Err(libc::ECONNREFUSED); // no loopback on the core
        }
        let (lport, eph) = if bound != 0 { (bound, false) } else { (st.eph_port().ok_or(libc::EADDRNOTAVAIL)?, true) };
        let h = st.new_tcp();
        let nodelay = st.objs.get(&id).is_none_or(|o| o.nodelay);
        st.tcp(h).set_nagle_enabled(!nodelay);
        let remote = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(ip[0], ip[1], ip[2], ip[3])), port);
        let cx = st.iface.context();
        if st.sockets.get_mut::<smoltcp::socket::tcp::Socket>(h).connect(cx, remote, lport).is_err() {
            st.sockets.remove(h);
            return Err(libc::EINVAL);
        }
        if let Some(o) = st.objs.get_mut(&id) {
            o.sock = Sock::Stream(Stream { h, lport, eph, rd_shut: false, wr_shut: false, connecting: true, failed: None });
        }
        st.drive(false);
        Ok((nb, id))
    });
    let (nb, id) = match r {
        Ok(v) => v,
        Err(e) => return sys::err(e),
    };
    if nb {
        return sys::err(libc::EINPROGRESS);
    }
    let r = wait(None, |st| {
        settle(st, id);
        match st.objs.get_mut(&id) {
            Some(Obj { sock: Sock::Stream(s), .. }) if !s.connecting => Ok(Some(match s.failed.take() {
                Some(e) => Err(e),
                None => Ok(0),
            })),
            Some(_) => Ok(None),
            None => Err(libc::EBADF),
        }
    });
    match r {
        Ok(Some(Ok(v))) => v,
        Ok(Some(Err(e))) | Err(e) => sys::err(e),
        Ok(None) => sys::err(libc::ETIMEDOUT),
    }
}

// ------------------------------------------------------------- reading --

/// Read into `bufs` (or look, with `peek`): the bytes, 0 at the end of the
/// stream, or `EAGAIN` with nothing there yet.
fn recv_now(st: &mut Stack, id: u32, bufs: &mut [&mut [u8]], peek: bool) -> Result<usize, i32> {
    settle(st, id);
    let Some(Obj { sock, .. }) = st.objs.get(&id) else { return Err(libc::EBADF) };
    let (h, rd_shut, failed) = match sock {
        Sock::Stream(s) => (s.h, s.rd_shut, s.failed),
        _ => return Err(libc::ENOTCONN),
    };
    if let Some(e) = failed {
        return Err(e);
    }
    if rd_shut {
        return Ok(0);
    }
    let t = st.tcp(h);
    let rq = t.recv_queue();
    if rq > 0 {
        let cap = t.recv_capacity();
        let mut n = 0;
        for b in bufs.iter_mut() {
            if b.is_empty() {
                continue;
            }
            let k = if peek {
                // Peeking past the first buffer would see the same bytes again.
                if n > 0 {
                    break;
                }
                t.peek_slice(b).unwrap_or(0)
            } else {
                t.recv_slice(b).unwrap_or(0)
            };
            n += k;
            if k < b.len() {
                break;
            }
        }
        // A window that was nearly closed: tell the peer it opened.
        if !peek && rq * 2 >= cap {
            st.drive(false);
        }
        return Ok(n);
    }
    let state = t.state();
    if !t.may_recv() && !matches!(state, State::SynSent | State::SynReceived) {
        return Ok(0);
    }
    Err(EAGAIN)
}

fn recv_any(fd: c_int, bufs: &mut [&mut [u8]], flags: c_int) -> Result<usize, i32> {
    let r = recv_wait(fd, bufs, flags);
    if flags & libc::MSG_PEEK == 0 {
        if let Some(st) = lock().as_mut() {
            st.consumed(fd);
        }
    }
    r
}

fn recv_wait(fd: c_int, bufs: &mut [&mut [u8]], flags: c_int) -> Result<usize, i32> {
    let peek = flags & libc::MSG_PEEK != 0;
    let dontwait = flags & libc::MSG_DONTWAIT != 0;
    if bufs.iter().all(|b| b.is_empty()) {
        return Ok(0);
    }
    let (nb, id, timeo) = {
        let mut g = lock();
        let st = g.as_mut().ok_or(libc::EBADF)?;
        let id = st.obj_id(fd).ok_or(libc::EBADF)?;
        match recv_now(st, id, bufs, peek) {
            Err(EAGAIN) => {}
            r => return r,
        }
        st.drive(true);
        match recv_now(st, id, bufs, peek) {
            Err(EAGAIN) => {}
            r => return r,
        }
        let o = st.objs.get(&id);
        (dontwait || o.is_some_and(|o| o.nonblock), id, o.and_then(|o| o.rcvtimeo))
    };
    if nb {
        return Err(EAGAIN);
    }
    // SO_RCVTIMEO: EAGAIN once it has passed with nothing to read.
    wait(timeo.map(|t| StdInstant::now() + t), |st| match recv_now(st, id, bufs, peek) {
        Err(EAGAIN) => Ok(None),
        Ok(n) => Ok(Some(n)),
        Err(e) => Err(e),
    })?
    .ok_or(EAGAIN)
}

unsafe fn iov_mut<'a>(iov: *const iovec, n: c_int) -> Vec<&'a mut [u8]> {
    if iov.is_null() || n <= 0 {
        return Vec::new();
    }
    std::slice::from_raw_parts(iov, n as usize)
        .iter()
        .filter(|v| !v.iov_base.is_null())
        .map(|v| std::slice::from_raw_parts_mut(v.iov_base as *mut u8, v.iov_len))
        .collect()
}

unsafe fn iov<'a>(iov: *const iovec, n: c_int) -> Vec<&'a [u8]> {
    if iov.is_null() || n <= 0 {
        return Vec::new();
    }
    std::slice::from_raw_parts(iov, n as usize)
        .iter()
        .filter(|v| !v.iov_base.is_null())
        .map(|v| std::slice::from_raw_parts(v.iov_base as *const u8, v.iov_len))
        .collect()
}

fn res(r: Result<usize, i32>) -> ssize_t {
    match r {
        Ok(n) => n as ssize_t,
        Err(e) => sys::err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn read(fd: c_int, buf: *mut c_void, n: size_t) -> ssize_t {
    if !ours(fd) {
        return sys::ret(sc(libc::SYS_read, fd as c_long, buf as c_long, n as c_long, 0, 0, 0)) as ssize_t;
    }
    if buf.is_null() {
        return sys::err(libc::EFAULT);
    }
    if is_dgram(fd) {
        return res(dgram_recv(fd, &mut [std::slice::from_raw_parts_mut(buf as *mut u8, n)], 0).map(|r| r.0));
    }
    res(recv_any(fd, &mut [std::slice::from_raw_parts_mut(buf as *mut u8, n)], 0))
}

#[no_mangle]
pub unsafe extern "C" fn readv(fd: c_int, v: *const iovec, n: c_int) -> ssize_t {
    if !ours(fd) {
        return sys::ret(sc(libc::SYS_readv, fd as c_long, v as c_long, n as c_long, 0, 0, 0)) as ssize_t;
    }
    if is_dgram(fd) {
        return res(dgram_recv(fd, &mut iov_mut(v, n), 0).map(|r| r.0));
    }
    res(recv_any(fd, &mut iov_mut(v, n), 0))
}

#[no_mangle]
pub unsafe extern "C" fn recv(fd: c_int, buf: *mut c_void, n: size_t, flags: c_int) -> ssize_t {
    recvfrom(fd, buf, n, flags, std::ptr::null_mut(), std::ptr::null_mut())
}

#[no_mangle]
pub unsafe extern "C" fn recvfrom(fd: c_int, buf: *mut c_void, n: size_t, flags: c_int, addr: *mut sockaddr, alen: *mut socklen_t) -> ssize_t {
    if !ours(fd) {
        return sys::ret(sc(libc::SYS_recvfrom, fd as c_long, buf as c_long, n as c_long, flags as c_long, addr as c_long, alen as c_long)) as ssize_t;
    }
    if buf.is_null() && n > 0 {
        return sys::err(libc::EFAULT);
    }
    if is_dgram(fd) {
        let r = dgram_recv(fd, &mut [std::slice::from_raw_parts_mut(buf as *mut u8, n)], flags);
        return res(r.map(|(k, from, full)| {
            write_sin(addr, alen, from.0, from.1);
            if flags & libc::MSG_TRUNC != 0 { full } else { k }
        }));
    }
    let r = recv_any(fd, &mut [std::slice::from_raw_parts_mut(buf as *mut u8, n)], flags);
    if r.is_ok() && !addr.is_null() {
        peer_into(fd, addr, alen);
    }
    res(r)
}

unsafe fn peer_into(fd: c_int, addr: *mut sockaddr, alen: *mut socklen_t) {
    let p = with(fd, |st, id| match st.objs.get(&id).map(|o| &o.sock) {
        Some(Sock::Stream(s)) => {
            let h = s.h;
            Ok(st.tcp(h).remote_endpoint().map(ip4).unwrap_or(([0; 4], 0)))
        }
        _ => Err(libc::ENOTCONN),
    });
    if let Ok((ip, port)) = p {
        write_sin(addr, alen, ip, port);
    }
}

#[no_mangle]
pub unsafe extern "C" fn recvmsg(fd: c_int, m: *mut msghdr, flags: c_int) -> ssize_t {
    if !ours(fd) {
        return sys::ret(sc(libc::SYS_recvmsg, fd as c_long, m as c_long, flags as c_long, 0, 0, 0)) as ssize_t;
    }
    if m.is_null() {
        return sys::err(libc::EFAULT);
    }
    if is_dgram(fd) {
        let r = dgram_recv(fd, &mut iov_mut((*m).msg_iov, (*m).msg_iovlen as c_int), flags);
        return res(r.map(|(k, from, full)| {
            if !(*m).msg_name.is_null() {
                write_sin((*m).msg_name as *mut sockaddr, &mut (*m).msg_namelen, from.0, from.1);
            }
            (*m).msg_controllen = 0;
            (*m).msg_flags = if full > k { libc::MSG_TRUNC } else { 0 };
            if flags & libc::MSG_TRUNC != 0 { full } else { k }
        }));
    }
    let r = recv_any(fd, &mut iov_mut((*m).msg_iov, (*m).msg_iovlen as c_int), flags);
    if r.is_ok() {
        if !(*m).msg_name.is_null() {
            peer_into(fd, (*m).msg_name as *mut sockaddr, &mut (*m).msg_namelen);
        }
        (*m).msg_controllen = 0;
        (*m).msg_flags = 0;
    }
    res(r)
}

// ------------------------------------------------------------- writing --

fn send_now(st: &mut Stack, id: u32, bufs: &[&[u8]]) -> Result<usize, i32> {
    settle(st, id);
    let Some(Obj { sock, .. }) = st.objs.get(&id) else { return Err(libc::EBADF) };
    let (h, wr_shut, failed, connecting) = match sock {
        Sock::Stream(s) => (s.h, s.wr_shut, s.failed, s.connecting),
        _ => return Err(libc::ENOTCONN),
    };
    if let Some(e) = failed {
        return Err(e);
    }
    if wr_shut {
        return Err(libc::EPIPE);
    }
    if connecting {
        return Err(EAGAIN);
    }
    let t = st.tcp(h);
    if !t.may_send() {
        return Err(if t.state() == State::Closed { libc::ECONNRESET } else { libc::EPIPE });
    }
    let mut n = 0;
    for b in bufs {
        if b.is_empty() {
            continue;
        }
        let k = t.send_slice(b).unwrap_or(0);
        n += k;
        if k < b.len() {
            break;
        }
    }
    if n == 0 {
        return Err(EAGAIN);
    }
    st.drive(false);
    Ok(n)
}

fn send_any(fd: c_int, bufs: &[&[u8]], flags: c_int) -> Result<usize, i32> {
    if bufs.iter().all(|b| b.is_empty()) {
        return Ok(0);
    }
    // A short write tells an edge-triggered app (tokio, as on Linux) that
    // the buffer is full: it waits for a writability report before writing
    // again, so arm one, as for `EAGAIN` (found by a gateway response over
    // the 32 KiB send buffer that stopped after one short write).
    let total: usize = bufs.iter().map(|b| b.len()).sum();
    let (nb, id, timeo) = {
        let mut g = lock();
        let st = g.as_mut().ok_or(libc::EBADF)?;
        let id = st.obj_id(fd).ok_or(libc::EBADF)?;
        match send_now(st, id, bufs) {
            Err(EAGAIN) => {}
            Ok(n) if n < total => {
                st.arm_out(fd);
                return Ok(n);
            }
            r => return r,
        }
        st.drive(true);
        match send_now(st, id, bufs) {
            Err(EAGAIN) => {}
            Ok(n) if n < total => {
                st.arm_out(fd);
                return Ok(n);
            }
            r => return r,
        }
        st.arm_out(fd);
        let o = st.objs.get(&id);
        (flags & libc::MSG_DONTWAIT != 0 || o.is_some_and(|o| o.nonblock), id, o.and_then(|o| o.sndtimeo))
    };
    if nb {
        return Err(EAGAIN);
    }
    // SO_SNDTIMEO: EAGAIN once it has passed with no room to send.
    wait(timeo.map(|t| StdInstant::now() + t), |st| match send_now(st, id, bufs) {
        Err(EAGAIN) => Ok(None),
        Ok(n) => Ok(Some(n)),
        Err(e) => Err(e),
    })?
    .ok_or(EAGAIN)
}

#[no_mangle]
pub unsafe extern "C" fn write(fd: c_int, buf: *const c_void, n: size_t) -> ssize_t {
    if !ours(fd) {
        return sys::ret(sc(libc::SYS_write, fd as c_long, buf as c_long, n as c_long, 0, 0, 0)) as ssize_t;
    }
    if buf.is_null() && n > 0 {
        return sys::err(libc::EFAULT);
    }
    if is_dgram(fd) {
        return res(dgram_send(fd, &[std::slice::from_raw_parts(buf as *const u8, n)], None, 0));
    }
    res(send_any(fd, &[std::slice::from_raw_parts(buf as *const u8, n)], 0))
}

#[no_mangle]
pub unsafe extern "C" fn writev(fd: c_int, v: *const iovec, n: c_int) -> ssize_t {
    if !ours(fd) {
        return sys::ret(sc(libc::SYS_writev, fd as c_long, v as c_long, n as c_long, 0, 0, 0)) as ssize_t;
    }
    if is_dgram(fd) {
        return res(dgram_send(fd, &iov(v, n), None, 0));
    }
    res(send_any(fd, &iov(v, n), 0))
}

#[no_mangle]
pub unsafe extern "C" fn send(fd: c_int, buf: *const c_void, n: size_t, flags: c_int) -> ssize_t {
    sendto(fd, buf, n, flags, std::ptr::null(), 0)
}

#[no_mangle]
pub unsafe extern "C" fn sendto(fd: c_int, buf: *const c_void, n: size_t, flags: c_int, addr: *const sockaddr, alen: socklen_t) -> ssize_t {
    if !ours(fd) {
        return sys::ret(sc(libc::SYS_sendto, fd as c_long, buf as c_long, n as c_long, flags as c_long, addr as c_long, alen as c_long)) as ssize_t;
    }
    if buf.is_null() && n > 0 {
        return sys::err(libc::EFAULT);
    }
    if is_dgram(fd) {
        let to = if addr.is_null() {
            None
        } else {
            match read_sin(addr, alen) {
                Ok(a) => Some(a),
                Err(e) => return sys::err(e),
            }
        };
        return res(dgram_send(fd, &[std::slice::from_raw_parts(buf as *const u8, n)], to, flags));
    }
    res(send_any(fd, &[std::slice::from_raw_parts(buf as *const u8, n)], flags))
}

#[no_mangle]
pub unsafe extern "C" fn sendmsg(fd: c_int, m: *const msghdr, flags: c_int) -> ssize_t {
    if !ours(fd) {
        return sys::ret(sc(libc::SYS_sendmsg, fd as c_long, m as c_long, flags as c_long, 0, 0, 0)) as ssize_t;
    }
    if m.is_null() {
        return sys::err(libc::EFAULT);
    }
    if is_dgram(fd) {
        let to = if (*m).msg_name.is_null() {
            None
        } else {
            match read_sin((*m).msg_name as *const sockaddr, (*m).msg_namelen) {
                Ok(a) => Some(a),
                Err(e) => return sys::err(e),
            }
        };
        return res(dgram_send(fd, &iov((*m).msg_iov, (*m).msg_iovlen as c_int), to, flags));
    }
    res(send_any(fd, &iov((*m).msg_iov, (*m).msg_iovlen as c_int), flags))
}

// ------------------------------------------------------------------ UDP --

/// Is `fd` (one of ours) a UDP socket?
fn is_dgram(fd: c_int) -> bool {
    let g = lock();
    let Some(st) = g.as_ref() else { return false };
    st.obj_id(fd).and_then(|id| st.objs.get(&id)).is_some_and(|o| matches!(o.sock, Sock::Dgram(_)))
}

/// `connect` on a UDP socket: its peer (`AF_UNSPEC`: none), and a port for
/// it if it has none.
unsafe fn dgram_connect(fd: c_int, addr: *const sockaddr, len: socklen_t) -> Result<c_int, i32> {
    let unspec = !addr.is_null() && len as usize >= 2 && (*addr).sa_family as c_int == libc::AF_UNSPEC;
    let peer = if unspec { None } else { Some(read_sin(addr, len)?) };
    with(fd, |st, id| {
        if let Some((ip, port)) = peer {
            if port == 0 || ip == [0; 4] {
                return Err(libc::EINVAL);
            }
            st.dgram_sock(id)?;
        }
        if let Some(Obj { sock: Sock::Dgram(d), .. }) = st.objs.get_mut(&id) {
            d.peer = peer;
        }
        Ok(0)
    })
}

/// Queue one datagram (the bytes of `bufs`) on UDP socket `id` for `to`, or
/// its peer: `EAGAIN` while its send buffer is full.
fn dgram_send_now(st: &mut Stack, id: u32, data: &[u8], to: Option<([u8; 4], u16)>) -> Result<usize, i32> {
    let peer = match st.objs.get(&id).map(|o| &o.sock) {
        Some(Sock::Dgram(d)) => d.peer,
        _ => return Err(libc::EBADF),
    };
    let (ip, port) = to.or(peer).ok_or(libc::EDESTADDRREQ)?;
    if port == 0 {
        return Err(libc::EINVAL);
    }
    if ip == [0; 4] || ip[0] == 127 || ip == st.our_ip.octets() {
        return Err(libc::ENETUNREACH); // no loopback on the core
    }
    let h = st.dgram_sock(id)?;
    let remote = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(ip[0], ip[1], ip[2], ip[3])), port);
    match st.udp(h).send_slice(data, remote) {
        Ok(()) => {
            st.drive(false);
            Ok(data.len())
        }
        Err(smoltcp::socket::udp::SendError::BufferFull) => Err(EAGAIN),
        Err(_) => Err(libc::EINVAL),
    }
}

fn dgram_send(fd: c_int, bufs: &[&[u8]], to: Option<([u8; 4], u16)>, flags: c_int) -> Result<usize, i32> {
    let data: Vec<u8> = if bufs.len() == 1 { bufs[0].to_vec() } else { bufs.concat() };
    if data.len() > MAX_DGRAM {
        return Err(libc::EMSGSIZE);
    }
    let (nb, id) = {
        let mut g = lock();
        let st = g.as_mut().ok_or(libc::EBADF)?;
        let id = st.obj_id(fd).ok_or(libc::EBADF)?;
        match dgram_send_now(st, id, &data, to) {
            Err(EAGAIN) => {}
            r => return r,
        }
        st.drive(true);
        match dgram_send_now(st, id, &data, to) {
            Err(EAGAIN) => {}
            r => return r,
        }
        st.arm_out(fd);
        (flags & libc::MSG_DONTWAIT != 0 || st.objs.get(&id).is_some_and(|o| o.nonblock), id)
    };
    if nb {
        return Err(EAGAIN);
    }
    wait(None, |st| match dgram_send_now(st, id, &data, to) {
        Err(EAGAIN) => Ok(None),
        Ok(n) => Ok(Some(n)),
        Err(e) => Err(e),
    })
    .map(|r| r.unwrap_or(0))
}

/// Take (or look at, with `peek`) the next datagram of UDP socket `id` into
/// `bufs`: the bytes copied (a longer datagram is cut, as in Linux), its
/// source, and its whole length. `EAGAIN` with none there yet.
fn dgram_recv_now(st: &mut Stack, id: u32, bufs: &mut [&mut [u8]], peek: bool) -> Result<(usize, ([u8; 4], u16), usize), i32> {
    let h = match st.objs.get(&id).map(|o| &o.sock) {
        Some(Sock::Dgram(Dgram { h: Some(h), .. })) => *h,
        // No port yet: nothing can come.
        Some(Sock::Dgram(_)) => return Err(EAGAIN),
        _ => return Err(libc::EBADF),
    };
    let u = st.udp(h);
    let copy = |data: &[u8], bufs: &mut [&mut [u8]]| {
        let mut n = 0;
        for b in bufs.iter_mut() {
            if n >= data.len() {
                break;
            }
            let k = b.len().min(data.len() - n);
            b[..k].copy_from_slice(&data[n..n + k]);
            n += k;
        }
        n
    };
    if peek {
        let (data, meta) = u.peek().map_err(|_| EAGAIN)?;
        let from = ip4(meta.endpoint);
        return Ok((copy(data, bufs), from, data.len()));
    }
    let (data, meta) = u.recv().map_err(|_| EAGAIN)?;
    Ok((copy(data, bufs), ip4(meta.endpoint), data.len()))
}

fn dgram_recv(fd: c_int, bufs: &mut [&mut [u8]], flags: c_int) -> Result<(usize, ([u8; 4], u16), usize), i32> {
    let peek = flags & libc::MSG_PEEK != 0;
    let r = (|| {
        let (nb, id) = {
            let mut g = lock();
            let st = g.as_mut().ok_or(libc::EBADF)?;
            let id = st.obj_id(fd).ok_or(libc::EBADF)?;
            match dgram_recv_now(st, id, bufs, peek) {
                Err(EAGAIN) => {}
                r => return r,
            }
            st.drive(true);
            match dgram_recv_now(st, id, bufs, peek) {
                Err(EAGAIN) => {}
                r => return r,
            }
            (flags & libc::MSG_DONTWAIT != 0 || st.objs.get(&id).is_some_and(|o| o.nonblock), id)
        };
        if nb {
            return Err(EAGAIN);
        }
        wait(None, |st| match dgram_recv_now(st, id, bufs, peek) {
            Err(EAGAIN) => Ok(None),
            Ok(r) => Ok(Some(r)),
            Err(e) => Err(e),
        })
        .map(|r| r.unwrap_or((0, ([0; 4], 0), 0)))
    })();
    if !peek {
        if let Some(st) = lock().as_mut() {
            st.consumed(fd);
        }
    }
    r
}

// --------------------------------------------------------------- close --

/// Forget descriptor `fd` of ours (its number is closed by the caller).
fn drop_fd(st: &mut Stack, fd: c_int) {
    mark(fd, false);
    for s in st.eps.values_mut() {
        s.ints.remove(&fd);
    }
    let Some(id) = st.fds.remove(&fd) else { return };
    let last = match st.objs.get_mut(&id) {
        Some(o) => {
            o.refs = o.refs.saturating_sub(1);
            o.refs == 0
        }
        None => false,
    };
    if last {
        st.release_obj(id);
    }
}

#[no_mangle]
pub unsafe extern "C" fn close(fd: c_int) -> c_int {
    alias(fd as c_long, -1);
    if MODE.load(Ordering::Relaxed) == 1 && (bit(&MARKS, fd) || bit(&EPMARKS, fd)) {
        let mut g = lock();
        if let Some(st) = g.as_mut() {
            if bit(&MARKS, fd) {
                drop_fd(st, fd);
            }
            if bit(&EPMARKS, fd) {
                set_bit(&EPMARKS, fd, false);
                st.eps.remove(&fd);
            }
        }
    }
    sys::ret(sys::close(fd)) as c_int
}

#[no_mangle]
pub unsafe extern "C" fn shutdown(fd: c_int, how: c_int) -> c_int {
    if !ours(fd) {
        return sys::ret(sc(libc::SYS_shutdown, fd as c_long, how as c_long, 0, 0, 0, 0)) as c_int;
    }
    out(with(fd, |st, id| {
        if let Some(Obj { sock: Sock::Dgram(d), .. }) = st.objs.get(&id) {
            return if d.peer.is_some() { Ok(0) } else { Err(libc::ENOTCONN) };
        }
        let Some(Obj { sock: Sock::Stream(s), .. }) = st.objs.get_mut(&id) else { return Err(libc::ENOTCONN) };
        let h = s.h;
        if how == libc::SHUT_RD || how == libc::SHUT_RDWR {
            s.rd_shut = true;
        }
        if how == libc::SHUT_WR || how == libc::SHUT_RDWR {
            if !s.wr_shut {
                s.wr_shut = true;
                st.tcp(h).close();
                st.drive(false);
            }
        }
        Ok(0)
    }))
}

// ------------------------------------------------------- names, options --

#[no_mangle]
pub unsafe extern "C" fn getsockname(fd: c_int, addr: *mut sockaddr, len: *mut socklen_t) -> c_int {
    if !ours(fd) {
        return sys::ret(sc(libc::SYS_getsockname, fd as c_long, addr as c_long, len as c_long, 0, 0, 0)) as c_int;
    }
    match with(fd, |st, id| {
        let ip = st.our_ip.octets();
        Ok(match st.objs.get(&id).map(|o| &o.sock) {
            Some(Sock::Stream(s)) => (ip, s.lport),
            Some(Sock::Listener { port, .. }) => ([0; 4], *port),
            Some(Sock::Unbound { port }) => ([0; 4], *port),
            Some(Sock::Dgram(d)) => ([0; 4], d.port),
            None => return Err(libc::EBADF),
        })
    }) {
        Ok((ip, port)) => {
            write_sin(addr, len, ip, port);
            0
        }
        Err(e) => sys::err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn getpeername(fd: c_int, addr: *mut sockaddr, len: *mut socklen_t) -> c_int {
    if !ours(fd) {
        return sys::ret(sc(libc::SYS_getpeername, fd as c_long, addr as c_long, len as c_long, 0, 0, 0)) as c_int;
    }
    match with(fd, |st, id| match st.objs.get(&id).map(|o| &o.sock) {
        Some(Sock::Stream(s)) if !s.connecting => {
            let h = s.h;
            st.tcp(h).remote_endpoint().map(ip4).ok_or(libc::ENOTCONN)
        }
        Some(Sock::Dgram(d)) => d.peer.ok_or(libc::ENOTCONN),
        _ => Err(libc::ENOTCONN),
    }) {
        Ok((ip, port)) => {
            write_sin(addr, len, ip, port);
            0
        }
        Err(e) => sys::err(e),
    }
}

unsafe fn put_int(val: *mut c_void, len: *mut socklen_t, v: c_int) -> c_int {
    if val.is_null() || len.is_null() || (*len as usize) < 4 {
        return sys::err(libc::EINVAL);
    }
    *(val as *mut c_int) = v;
    *len = 4;
    0
}

#[no_mangle]
pub unsafe extern "C" fn getsockopt(fd: c_int, level: c_int, name: c_int, val: *mut c_void, len: *mut socklen_t) -> c_int {
    if !ours(fd) {
        return sys::ret(sc(libc::SYS_getsockopt, fd as c_long, level as c_long, name as c_long, val as c_long, len as c_long, 0)) as c_int;
    }
    let v = with(fd, |st, id| {
        settle(st, id);
        let (rx, tx) = (st.rx, st.tx);
        let o = st.objs.get_mut(&id).ok_or(libc::EBADF)?;
        let dgram = matches!(o.sock, Sock::Dgram(_));
        Ok(match (level, name) {
            (libc::SOL_SOCKET, libc::SO_ERROR) => match &mut o.sock {
                Sock::Stream(s) => s.failed.take().unwrap_or(0),
                _ => 0,
            },
            (libc::SOL_SOCKET, libc::SO_TYPE) => if dgram { libc::SOCK_DGRAM } else { libc::SOCK_STREAM },
            (libc::SOL_SOCKET, libc::SO_DOMAIN) => libc::AF_INET,
            (libc::SOL_SOCKET, libc::SO_PROTOCOL) => if dgram { libc::IPPROTO_UDP } else { libc::IPPROTO_TCP },
            (libc::SOL_SOCKET, libc::SO_RCVBUF) => if dgram { udp_rx() as c_int } else { rx as c_int },
            (libc::SOL_SOCKET, libc::SO_SNDBUF) => if dgram { udp_tx() as c_int } else { tx as c_int },
            (libc::SOL_SOCKET, libc::SO_KEEPALIVE) => o.keepalive as c_int,
            (libc::SOL_SOCKET, libc::SO_REUSEADDR) => o.reuse as c_int,
            (libc::SOL_SOCKET, libc::SO_ACCEPTCONN) => matches!(o.sock, Sock::Listener { .. }) as c_int,
            (libc::IPPROTO_TCP, libc::TCP_NODELAY) => o.nodelay as c_int,
            _ => 0,
        })
    });
    match v {
        Ok(v) => put_int(val, len, v),
        Err(e) => sys::err(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn setsockopt(fd: c_int, level: c_int, name: c_int, val: *const c_void, len: socklen_t) -> c_int {
    if !ours(fd) {
        return sys::ret(sc(libc::SYS_setsockopt, fd as c_long, level as c_long, name as c_long, val as c_long, len as c_long, 0)) as c_int;
    }
    let v = if !val.is_null() && len as usize >= 4 { *(val as *const c_int) } else { 0 };
    out(with(fd, |st, id| {
        let o = st.objs.get_mut(&id).ok_or(libc::EBADF)?;
        let h = match &o.sock {
            Sock::Stream(s) => Some(s.h),
            _ => None,
        };
        match (level, name) {
            (libc::IPPROTO_TCP, libc::TCP_NODELAY) => {
                o.nodelay = v != 0;
                if let Some(h) = h {
                    st.tcp(h).set_nagle_enabled(v == 0);
                }
            }
            (libc::SOL_SOCKET, libc::SO_KEEPALIVE) => {
                o.keepalive = v != 0;
                if let Some(h) = h {
                    st.tcp(h).set_keep_alive((v != 0).then(|| smoltcp::time::Duration::from_secs(75)));
                }
            }
            (libc::SOL_SOCKET, libc::SO_REUSEADDR) => o.reuse = v != 0,
            (libc::SOL_SOCKET, libc::SO_RCVTIMEO | libc::SO_SNDTIMEO) => {
                if val.is_null() || (len as usize) < std::mem::size_of::<libc::timeval>() {
                    return Err(libc::EINVAL);
                }
                let tv = *(val as *const libc::timeval);
                if tv.tv_sec < 0 || !(0..1_000_000).contains(&tv.tv_usec) {
                    return Err(libc::EDOM);
                }
                let d = std::time::Duration::from_secs(tv.tv_sec as u64) + std::time::Duration::from_micros(tv.tv_usec as u64);
                let d = (!d.is_zero()).then_some(d);
                if name == libc::SO_RCVTIMEO {
                    o.rcvtimeo = d;
                } else {
                    o.sndtimeo = d;
                }
            }
            _ => {}
        }
        Ok(0)
    }))
}

// -------------------------------------------------- fcntl, ioctl, dup --

#[no_mangle]
pub unsafe extern "C" fn fcntl(fd: c_int, cmd: c_int, arg: c_long) -> c_int {
    if ours(fd) {
        match cmd {
            libc::F_GETFL => {
                return out(with(fd, |st, id| Ok(libc::O_RDWR | if st.objs.get(&id).is_some_and(|o| o.nonblock) { libc::O_NONBLOCK } else { 0 })));
            }
            libc::F_SETFL => {
                return out(with(fd, |st, id| {
                    if let Some(o) = st.objs.get_mut(&id) {
                        o.nonblock = arg as c_int & libc::O_NONBLOCK != 0;
                    }
                    Ok(0)
                }));
            }
            libc::F_DUPFD | libc::F_DUPFD_CLOEXEC => {
                let r = sc(libc::SYS_fcntl, fd as c_long, cmd as c_long, arg, 0, 0, 0);
                return dup_as(fd, r);
            }
            _ => {}
        }
    }
    let r = sc(libc::SYS_fcntl, fd as c_long, cmd as c_long, arg, 0, 0, 0);
    if cmd == libc::F_DUPFD || cmd == libc::F_DUPFD_CLOEXEC {
        alias(r, fd);
    }
    sys::ret(r) as c_int
}

#[no_mangle]
pub unsafe extern "C" fn ioctl(fd: c_int, req: c_int, arg: *mut c_void) -> c_int {
    if ours(fd) {
        match req as c_long as libc::Ioctl {
            libc::FIONBIO => {
                let on = !arg.is_null() && *(arg as *const c_int) != 0;
                return out(with(fd, |st, id| {
                    if let Some(o) = st.objs.get_mut(&id) {
                        o.nonblock = on;
                    }
                    Ok(0)
                }));
            }
            libc::FIONREAD => {
                let n = with(fd, |st, id| match st.objs.get(&id).map(|o| &o.sock) {
                    Some(Sock::Stream(s)) => {
                        let h = s.h;
                        Ok(st.tcp(h).recv_queue() as c_int)
                    }
                    // The size of the next datagram, as Linux says for UDP.
                    Some(Sock::Dgram(Dgram { h: Some(h), .. })) => {
                        let h = *h;
                        Ok(st.udp(h).peek().map_or(0, |(b, _)| b.len()) as c_int)
                    }
                    _ => Ok(0),
                });
                return match n {
                    Ok(n) if !arg.is_null() => {
                        *(arg as *mut c_int) = n;
                        0
                    }
                    Ok(_) => sys::err(libc::EFAULT),
                    Err(e) => sys::err(e),
                };
            }
            libc::FIOCLEX | libc::FIONCLEX => {}
            _ => return sys::err(libc::ENOTTY),
        }
    }
    sys::ret(sc(libc::SYS_ioctl, fd as c_long, req as c_long, arg as c_long, 0, 0, 0)) as c_int
}

/// `r` is a new descriptor the core made as a copy of our `fd`: it names
/// the same socket.
fn dup_as(fd: c_int, r: c_long) -> c_int {
    if r < 0 {
        return sys::ret(r) as c_int;
    }
    let nfd = r as c_int;
    if nfd as usize >= MAX_FD {
        sys::close(nfd);
        return sys::err(libc::EMFILE);
    }
    let mut g = lock();
    if let Some(st) = g.as_mut() {
        if bit(&MARKS, nfd) {
            drop_fd(st, nfd);
        }
        if let Some(id) = st.obj_id(fd) {
            if let Some(o) = st.objs.get_mut(&id) {
                o.refs += 1;
            }
            st.fds.insert(nfd, id);
            mark(nfd, true);
        }
    }
    nfd
}

#[no_mangle]
pub unsafe extern "C" fn dup(fd: c_int) -> c_int {
    let r = sc(libc::SYS_dup, fd as c_long, 0, 0, 0, 0, 0);
    if ours(fd) {
        return dup_as(fd, r);
    }
    alias(r, fd);
    sys::ret(r) as c_int
}

#[no_mangle]
pub unsafe extern "C" fn dup3(old: c_int, new: c_int, flags: c_int) -> c_int {
    if old == new {
        return sys::err(libc::EINVAL);
    }
    if ours(new) {
        if let Some(st) = lock().as_mut() {
            drop_fd(st, new);
        }
    }
    let r = sc(libc::SYS_dup3, old as c_long, new as c_long, flags as c_long, 0, 0, 0);
    if ours(old) {
        return dup_as(old, r);
    }
    alias(r, old);
    sys::ret(r) as c_int
}

#[no_mangle]
pub unsafe extern "C" fn dup2(old: c_int, new: c_int) -> c_int {
    if old == new {
        let r = sc(libc::SYS_fcntl, old as c_long, libc::F_GETFD as c_long, 0, 0, 0, 0);
        return if r < 0 { sys::ret(r) as c_int } else { new };
    }
    dup3(old, new, 0)
}

// ----------------------------------------------------------------- epoll --

#[no_mangle]
pub unsafe extern "C" fn epoll_create(size: c_int) -> c_int {
    if size <= 0 {
        return sys::err(libc::EINVAL);
    }
    sys::ret(sys::epoll_create(0)) as c_int
}

#[no_mangle]
pub unsafe extern "C" fn epoll_create1(flags: c_int) -> c_int {
    sys::ret(sys::epoll_create(flags)) as c_int
}

#[no_mangle]
pub unsafe extern "C" fn epoll_ctl(ep: c_int, op: c_int, fd: c_int, ev: *mut libc::epoll_event) -> c_int {
    if !ours(fd) {
        return sys::ret(sys::epoll_ctl(ep, op, fd, ev)) as c_int;
    }
    if op != libc::EPOLL_CTL_DEL && ev.is_null() {
        return sys::err(libc::EFAULT);
    }
    let (events, data) = if ev.is_null() { (0, 0) } else { ((*ev).events, (*ev).u64) };
    let key = canon(ep);
    let mut g = lock();
    let Some(st) = g.as_mut() else { return sys::err(libc::EBADF) };
    let own = st.own_fd;
    let set = st.eps.entry(key).or_default();
    if !set.own_added {
        let mut e = libc::epoll_event { events: EPOLLIN, u64: MAGIC_OWN };
        let r = sys::epoll_ctl(ep, libc::EPOLL_CTL_ADD, own, &mut e);
        if r < 0 && r != -(libc::EEXIST as c_long) {
            st.eps.remove(&key);
            return sys::ret(r) as c_int;
        }
        set.own_added = true;
        set_bit(&EPMARKS, key, true);
    }
    match op {
        libc::EPOLL_CTL_ADD => {
            if set.ints.contains_key(&fd) {
                return sys::err(libc::EEXIST);
            }
            set.ints.insert(fd, Interest::new(events, data));
        }
        libc::EPOLL_CTL_MOD => match set.ints.get_mut(&fd) {
            Some(it) => *it = Interest::new(events, data),
            None => return sys::err(libc::ENOENT),
        },
        libc::EPOLL_CTL_DEL => {
            if set.ints.remove(&fd).is_none() {
                return sys::err(libc::ENOENT);
            }
        }
        _ => return sys::err(libc::EINVAL),
    }
    0
}

/// Drop our own entries (`MAGIC_*`) from `n` events the core returned; the
/// count left, and whether this thread's wake-up was among them.
unsafe fn strip(ev: *mut libc::epoll_event, n: usize) -> (usize, bool) {
    let mut k = 0;
    let mut kicked = false;
    for i in 0..n {
        let e = *ev.add(i);
        if e.u64 == MAGIC_OWN {
            continue;
        }
        if e.u64 == MAGIC_KICK {
            kicked = true;
            continue;
        }
        *ev.add(k) = e;
        k += 1;
    }
    (k, kicked)
}

#[no_mangle]
pub unsafe extern "C" fn epoll_wait(ep: c_int, ev: *mut libc::epoll_event, max: c_int, timeout: c_int) -> c_int {
    epoll_pwait(ep, ev, max, timeout, std::ptr::null())
}

#[no_mangle]
pub unsafe extern "C" fn epoll_pwait(ep: c_int, ev: *mut libc::epoll_event, max: c_int, timeout: c_int, sig: *const libc::sigset_t) -> c_int {
    let key = canon(ep);
    if !(MODE.load(Ordering::Relaxed) == 1 && bit(&EPMARKS, key)) {
        // A set with none of our sockets: the core's epoll alone. But another
        // thread may add one of ours while this one waits, and with it our
        // own entries (`MAGIC_*`): never hand those to the app (tokio takes
        // an event's data for a pointer). If they were all there was, wait
        // again, now through our own path below.
        let deadline = deadline_ms(timeout);
        let k = sys::epoll_pwait(ep, ev, max, timeout, sig);
        if k <= 0 {
            return sys::ret(k) as c_int;
        }
        let (n, _) = strip(ev, k as usize);
        if n > 0 {
            return n as c_int;
        }
        let left = match deadline {
            None => -1,
            Some(d) => {
                let now = StdInstant::now();
                if now >= d {
                    return 0;
                }
                (d - now).as_micros().div_ceil(1000) as c_int
            }
        };
        return epoll_pwait(ep, ev, max, left, sig);
    }
    if max <= 0 || ev.is_null() {
        return sys::err(libc::EINVAL);
    }
    let deadline = deadline_ms(timeout);
    loop {
        let mut g = lock();
        let Some(st) = g.as_mut() else { return sys::err(libc::EBADF) };
        st.drive(true);
        let mut n = 0usize;
        if let Some(mut set) = st.eps.remove(&key) {
            for (&fd, it) in set.ints.iter_mut() {
                if n >= max as usize {
                    break;
                }
                let m = st.report(fd, it);
                if m != 0 {
                    *ev.add(n) = libc::epoll_event { events: m, u64: it.data };
                    n += 1;
                }
            }
            st.eps.insert(key, set);
        }
        if n > 0 || timeout == 0 {
            drop(g);
            // The app's other descriptors in the set, without waiting.
            let room = max as usize - n;
            if room > 0 {
                let k = sys::epoll_pwait(ep, ev.add(n), room as c_int, 0, sig);
                if k > 0 {
                    let (k, kicked) = strip(ev.add(n), k as usize);
                    if kicked {
                        if let Some((kick, _)) = my_wait(-1) {
                            sys::unkick(kick);
                        }
                    }
                    n += k;
                }
            }
            return n as c_int;
        }
        let mut ms = st.delay_ms();
        if let Some(d) = deadline {
            let now = StdInstant::now();
            if now >= d {
                return 0;
            }
            ms = ms.min((d - now).as_micros().div_ceil(1000) as i32);
        }
        let own = st.own_fd;
        let Some((kick, _)) = my_wait(own) else { return sys::err(libc::ENOMEM) };
        if let Some(set) = st.eps.get_mut(&key) {
            if set.kicks.insert(kick) {
                let mut e = libc::epoll_event { events: EPOLLIN, u64: MAGIC_KICK };
                sys::epoll_ctl(ep, libc::EPOLL_CTL_ADD, kick, &mut e);
            }
        }
        st.waiters.push(kick);
        drop(g);
        let k = sys::epoll_pwait(ep, ev, max, ms, sig);
        if let Some(st) = lock().as_mut() {
            st.waiters.retain(|&w| w != kick);
        }
        if k < 0 {
            return sys::ret(k) as c_int;
        }
        let (k, kicked) = strip(ev, k as usize);
        if kicked {
            sys::unkick(kick);
        }
        if k > 0 {
            return k as c_int;
        }
    }
}

// ------------------------------------------------------- poll, select --

/// poll(2) over our descriptors and the app's: ours from the stack, the
/// app's through a short-lived epoll set in the core (which has no poll).
unsafe fn poll_ms(fds: *mut libc::pollfd, n: usize, timeout: c_int) -> c_int {
    let p = std::slice::from_raw_parts_mut(fds, n);
    let deadline = deadline_ms(timeout);
    // The app's own descriptors, in a set of their own.
    let mut tmp: Option<i32> = None;
    let theirs: Vec<usize> = (0..n).filter(|&i| p[i].fd >= 0 && !ours(p[i].fd)).collect();
    for x in p.iter_mut() {
        x.revents = 0;
    }
    if !theirs.is_empty() {
        let ep = sys::epoll_create(libc::EPOLL_CLOEXEC);
        if ep < 0 {
            return sys::ret(ep) as c_int;
        }
        let ep = ep as i32;
        tmp = Some(ep);
        for &i in &theirs {
            let mut e = libc::epoll_event { events: p[i].events as u32 & !EPOLLET, u64: i as u64 };
            let r = sys::epoll_ctl(ep, libc::EPOLL_CTL_ADD, p[i].fd, &mut e);
            if r == -(libc::EBADF as c_long) {
                p[i].revents = libc::POLLNVAL;
            } else if r < 0 {
                // Not something epoll watches (a regular file): always ready.
                p[i].revents = p[i].events & (libc::POLLIN | libc::POLLOUT);
            }
        }
        let own = lock().as_ref().map_or(-1, |st| st.own_fd);
        let mut e = libc::epoll_event { events: EPOLLIN, u64: MAGIC_OWN };
        sys::epoll_ctl(ep, libc::EPOLL_CTL_ADD, own, &mut e);
        if let Some((kick, _)) = my_wait(own) {
            let mut e = libc::epoll_event { events: EPOLLIN, u64: MAGIC_KICK };
            sys::epoll_ctl(ep, libc::EPOLL_CTL_ADD, kick, &mut e);
        }
    }
    let fixed: Vec<i16> = p.iter().map(|x| x.revents).collect();
    let r = loop {
        let mut g = lock();
        let Some(st) = g.as_mut() else { break sys::err(libc::EBADF) };
        st.drive(true);
        let mut ready = 0;
        for (i, x) in p.iter_mut().enumerate() {
            x.revents = fixed[i];
            if x.fd >= 0 && ours(x.fd) {
                let mut it = Interest::new(x.events as u32, 0);
                x.revents = st.report(x.fd, &mut it) as i16;
            }
            if x.revents != 0 {
                ready += 1;
            }
        }
        let mut ms = st.delay_ms();
        let own = st.own_fd;
        let Some((kick, wep)) = my_wait(own) else { break sys::err(libc::ENOMEM) };
        let now_ready = ready > 0 || timeout == 0;
        if !now_ready {
            if let Some(d) = deadline {
                let now = StdInstant::now();
                if now >= d {
                    break 0;
                }
                ms = ms.min((d - now).as_micros().div_ceil(1000) as i32);
            }
            st.waiters.push(kick);
        }
        drop(g);
        let wait_ms = if now_ready { 0 } else { ms };
        let mut ev = vec![libc::epoll_event { events: 0, u64: 0 }; n + 2];
        let k = sys::epoll_wait(tmp.unwrap_or(wep), ev.as_mut_ptr(), ev.len() as c_int, wait_ms);
        if !now_ready {
            if let Some(st) = lock().as_mut() {
                st.waiters.retain(|&w| w != kick);
            }
        }
        let mut more = 0;
        for e in ev.iter().take(k.max(0) as usize) {
            match e.u64 {
                MAGIC_OWN => {}
                MAGIC_KICK => sys::unkick(kick),
                i => {
                    if let Some(x) = p.get_mut(i as usize) {
                        if x.revents == 0 {
                            more += 1;
                        }
                        x.revents |= e.events as i16;
                    }
                }
            }
        }
        if ready + more > 0 {
            break ready + more;
        }
        if timeout == 0 {
            break 0;
        }
    };
    if let Some(ep) = tmp {
        sys::close(ep);
    }
    r
}

fn any_ours(fds: *const libc::pollfd, n: usize) -> bool {
    MODE.load(Ordering::Relaxed) == 1 && !fds.is_null() && unsafe { std::slice::from_raw_parts(fds, n) }.iter().any(|x| ours(x.fd))
}

#[no_mangle]
pub unsafe extern "C" fn poll(fds: *mut libc::pollfd, n: libc::nfds_t, timeout: c_int) -> c_int {
    if !any_ours(fds, n as usize) {
        let ts = (timeout >= 0).then(|| libc::timespec { tv_sec: (timeout / 1000) as _, tv_nsec: ((timeout % 1000) * 1_000_000) as _ });
        let tp = ts.as_ref().map_or(std::ptr::null(), |t| t as *const libc::timespec);
        return sys::ret(sc(libc::SYS_ppoll, fds as c_long, n as c_long, tp as c_long, 0, 8, 0)) as c_int;
    }
    poll_ms(fds, n as usize, timeout)
}

fn ts_ms(ts: *const libc::timespec) -> c_int {
    if ts.is_null() {
        return -1;
    }
    let t = unsafe { &*ts };
    (t.tv_sec as i64 * 1000 + ((t.tv_nsec as i64).max(0) + 999_999) / 1_000_000).min(i32::MAX as i64) as c_int
}

#[no_mangle]
pub unsafe extern "C" fn ppoll(fds: *mut libc::pollfd, n: libc::nfds_t, ts: *const libc::timespec, sig: *const libc::sigset_t) -> c_int {
    if !any_ours(fds, n as usize) {
        return sys::ret(sc(libc::SYS_ppoll, fds as c_long, n as c_long, ts as c_long, sig as c_long, 8, 0)) as c_int;
    }
    poll_ms(fds, n as usize, ts_ms(ts))
}

unsafe fn fd_isset(s: *const libc::fd_set, fd: i32) -> bool {
    !s.is_null() && libc::FD_ISSET(fd, s)
}

unsafe fn select_ms(nfds: c_int, r: *mut libc::fd_set, w: *mut libc::fd_set, e: *mut libc::fd_set, ms: c_int) -> c_int {
    let mut p: Vec<libc::pollfd> = Vec::new();
    for fd in 0..nfds.clamp(0, libc::FD_SETSIZE as c_int) {
        let mut ev = 0;
        if fd_isset(r, fd) {
            ev |= libc::POLLIN;
        }
        if fd_isset(w, fd) {
            ev |= libc::POLLOUT;
        }
        if fd_isset(e, fd) {
            ev |= libc::POLLPRI;
        }
        if ev != 0 {
            p.push(libc::pollfd { fd, events: ev, revents: 0 });
        }
    }
    let k = poll_ms(p.as_mut_ptr(), p.len(), ms);
    if k < 0 {
        return k;
    }
    for s in [r, w, e] {
        if !s.is_null() {
            libc::FD_ZERO(s);
        }
    }
    let mut n = 0;
    for x in &p {
        if !r.is_null() && x.events & libc::POLLIN != 0 && x.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            libc::FD_SET(x.fd, r);
            n += 1;
        }
        if !w.is_null() && x.events & libc::POLLOUT != 0 && x.revents & (libc::POLLOUT | libc::POLLERR) != 0 {
            libc::FD_SET(x.fd, w);
            n += 1;
        }
        if !e.is_null() && x.events & libc::POLLPRI != 0 && x.revents & libc::POLLPRI != 0 {
            libc::FD_SET(x.fd, e);
            n += 1;
        }
    }
    n
}

unsafe fn sets_ours(nfds: c_int, r: *const libc::fd_set, w: *const libc::fd_set, e: *const libc::fd_set) -> bool {
    MODE.load(Ordering::Relaxed) == 1 && (0..nfds.clamp(0, libc::FD_SETSIZE as c_int)).any(|fd| ours(fd) && (fd_isset(r, fd) || fd_isset(w, fd) || fd_isset(e, fd)))
}

#[no_mangle]
pub unsafe extern "C" fn select(nfds: c_int, r: *mut libc::fd_set, w: *mut libc::fd_set, e: *mut libc::fd_set, tv: *mut libc::timeval) -> c_int {
    let ms = if tv.is_null() { -1 } else { ((*tv).tv_sec as i64 * 1000 + (((*tv).tv_usec as i64).max(0) + 999) / 1000).min(i32::MAX as i64) as c_int };
    if !sets_ours(nfds, r, w, e) {
        let ts = (!tv.is_null()).then(|| libc::timespec { tv_sec: (*tv).tv_sec, tv_nsec: ((*tv).tv_usec * 1000) as _ });
        let tp = ts.as_ref().map_or(std::ptr::null(), |t| t as *const libc::timespec);
        let sig: [c_long; 2] = [0, 8];
        return sys::ret(sc(libc::SYS_pselect6, nfds as c_long, r as c_long, w as c_long, e as c_long, tp as c_long, sig.as_ptr() as c_long)) as c_int;
    }
    select_ms(nfds, r, w, e, ms)
}

#[no_mangle]
pub unsafe extern "C" fn pselect(nfds: c_int, r: *mut libc::fd_set, w: *mut libc::fd_set, e: *mut libc::fd_set, ts: *const libc::timespec, sig: *const libc::sigset_t) -> c_int {
    if !sets_ours(nfds, r, w, e) {
        let s: [c_long; 2] = [sig as c_long, 8];
        return sys::ret(sc(libc::SYS_pselect6, nfds as c_long, r as c_long, w as c_long, e as c_long, ts as c_long, s.as_ptr() as c_long)) as c_int;
    }
    select_ms(nfds, r, w, e, ts_ms(ts))
}
