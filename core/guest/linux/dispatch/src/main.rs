//! The HTTP dispatcher (Cargo.toml). One thread, one poll loop: accept the
//! connections the relay opens to this task's listener (fd 3, the one
//! descriptor the core grants it beside stdio), parse HTTP/1.1 requests
//! (httparse), answer each, keep the connection for the next. Pipelined
//! requests are answered in order.
//!
//! Limits: 120 connections at once (the poll covers each with at most two
//! subscriptions, and the core takes 256), a request head of 16 KiB, a
//! body of 1 MiB (413), Content-Length only (chunked bodies get 501), a
//! connection idle for 30 s is closed.
//!
//! Routes: `GET /` (who answers), `GET /health`, `POST /echo` (the body
//! back), `GET /info` (JSON: requests served, connections, uptime, random
//! bytes), `GET /big` (64 KiB), `GET /crash` (panics: the core restarts the
//! task), `GET /quit` (answers, then exits). Anything else: 404.
#![no_std]
#![no_main]

extern crate alloc;

mod http;
mod libc;

use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::{c_char, c_int, c_void};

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
    libc::print(alloc::format!("dispatch: panic: {}\n", info.message()).as_bytes());
    unsafe { libc::abort() }
}

/// The listener the core grants (`listen=NAME`): the first descriptor
/// after stdio.
const LISTENER: c_int = 3;
const MAX_CONNS: usize = 120;
const DEBUG: bool = false;
const IDLE_MS: u64 = 30_000;

struct Conn {
    fd: c_int,
    inb: Vec<u8>,
    out: Vec<u8>,
    sent: usize,
    /// No more requests: close once `out` is sent.
    closing: bool,
    /// The peer closed its side.
    eof: bool,
    last: u64,
}

#[no_mangle]
pub extern "C" fn main(_argc: c_int, _argv: *const *const c_char) -> c_int {
    let mut st = http::State { served: 0, conns: 0, started: libc::now_ms(), quit: false };
    let mut conns: Vec<Conn> = Vec::new();
    let mut fds: Vec<libc::pollfd> = Vec::new();
    let mut buf = alloc::vec![0u8; 16 * 1024];
    // Accept until there is nothing waiting, never blocking there.
    if unsafe { libc::fcntl(LISTENER, libc::F_SETFL, libc::O_NONBLOCK) } != 0 {
        panic!("no listener on fd 3 (listen=NAME): errno {}", libc::errno());
    }
    libc::print(b"dispatch: serving HTTP/1.1 on the connections of fd 3 (wasi-libc, WASI preview 1 only)\n");
    loop {
        fds.clear();
        let room = conns.len() < MAX_CONNS && !st.quit;
        fds.push(libc::pollfd { fd: LISTENER, events: if room { libc::POLLIN } else { 0 }, revents: 0 });
        for c in &conns {
            let mut ev = 0;
            if !c.eof && !c.closing && c.inb.len() <= http::MAX_HEAD + http::MAX_BODY {
                ev |= libc::POLLIN;
            }
            if c.sent < c.out.len() {
                ev |= libc::POLLOUT;
            }
            // poll needs one of the two; an idle connection waiting only
            // to be closed watches for reading.
            fds.push(libc::pollfd { fd: c.fd, events: if ev == 0 { libc::POLLIN } else { ev }, revents: 0 });
        }
        // The listener without room: leave it out (wasi-libc's poll wants
        // an event on each entry).
        let skip = usize::from(!room);
        let now = libc::now_ms();
        let wait = conns.iter().map(|c| (c.last + IDLE_MS).saturating_sub(now)).min().unwrap_or(IDLE_MS);
        if DEBUG { libc::print(alloc::format!("dbg: poll {} fds, wait {}\n", fds.len() - skip, wait).as_bytes()); }
        let n = unsafe { libc::poll(fds.as_mut_ptr().add(skip), fds.len() - skip, wait.min(i32::MAX as u64) as c_int) };
        if n < 0 && libc::errno() != libc::EINTR {
            panic!("poll failed: errno {}", libc::errno());
        }
        let now = libc::now_ms();
        if DEBUG { libc::print(alloc::format!("dbg: poll -> {n} errno {} revents {:?}\n", libc::errno(), fds.iter().map(|p| p.revents).collect::<Vec<_>>()).as_bytes()); }

        // New connections.
        if room && fds[0].revents & libc::POLLIN != 0 {
            while conns.len() < MAX_CONNS {
                let mut sa = libc::sockaddr { sa_family: 0, sa_data: [0; 14] };
                let mut len = core::mem::size_of::<libc::sockaddr>() as u32;
                let fd = unsafe { libc::accept4(LISTENER, &mut sa, &mut len, libc::SOCK_NONBLOCK) };
                if DEBUG { libc::print(alloc::format!("dbg: accept -> {fd} errno {}\n", libc::errno()).as_bytes()); }
                if fd < 0 {
                    break;
                }
                st.conns += 1;
                conns.push(Conn { fd, inb: Vec::new(), out: Vec::new(), sent: 0, closing: false, eof: false, last: now });
            }
        }

        // Each connection: read what came, answer whole requests, send.
        for (c, p) in conns.iter_mut().zip(fds[1..].iter()) {
            let r = p.revents;
            if r & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 && !c.eof && !c.closing {
                loop {
                    let k = unsafe { libc::read(c.fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
                    if k > 0 {
                        c.inb.extend_from_slice(&buf[..k as usize]);
                        c.last = now;
                        if c.inb.len() > http::MAX_HEAD + http::MAX_BODY {
                            break;
                        }
                    } else {
                        if k == 0 || libc::errno() != libc::EAGAIN {
                            c.eof = true;
                        }
                        break;
                    }
                }
                while !c.closing {
                    match http::next(&c.inb, &mut st) {
                        http::Next::More => break,
                        http::Next::Answer { used, reply, close } => {
                            c.inb.drain(..used);
                            c.out.extend_from_slice(&reply);
                            c.closing |= close;
                        }
                    }
                }
                if c.eof && !c.inb.is_empty() && !c.closing {
                    // Half a request, and the peer is gone.
                    c.closing = true;
                }
            }
            if r & libc::POLLNVAL != 0 {
                c.eof = true;
                c.closing = true;
                c.sent = c.out.len();
            }
            while c.sent < c.out.len() {
                let rest = &c.out[c.sent..];
                let k = unsafe { libc::write(c.fd, rest.as_ptr() as *const c_void, rest.len()) };
                if k > 0 {
                    c.sent += k as usize;
                    c.last = now;
                } else {
                    if libc::errno() != libc::EAGAIN {
                        // The peer is gone: nothing more to send.
                        c.sent = c.out.len();
                        c.closing = true;
                    }
                    break;
                }
            }
            if c.sent == c.out.len() {
                c.out.clear();
                c.sent = 0;
                if c.closing {
                    unsafe { libc::shutdown(c.fd, libc::SHUT_WR) };
                }
            }
        }

        // Close the finished ones, and the idle.
        conns.retain(|c| {
            let done = c.out.is_empty() && (c.closing || c.eof);
            let idle = now.saturating_sub(c.last) >= IDLE_MS;
            if done || idle {
                unsafe { libc::close(c.fd) };
                false
            } else {
                true
            }
        });
        if st.quit && conns.is_empty() {
            libc::print(alloc::format!("dispatch: served {} requests on {} connections; quitting\n", st.served, st.conns).as_bytes());
            unsafe { libc::exit(0) }
        }
    }
}
