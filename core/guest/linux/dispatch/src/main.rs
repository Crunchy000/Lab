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
//! task), `GET /quit` (answers, then exits), `GET /ws` (a WebSocket echo,
//! `http::ws`). Anything else: 404.
#![no_std]
#![no_main]

extern crate alloc;

mod http;
mod libc;
mod rt;

use alloc::vec::Vec;
use core::ffi::{c_char, c_int, c_void};

pub const NAME: &str = "dispatch";

/// The listener the core grants (`listen=NAME`): the first descriptor
/// after stdio.
const LISTENER: c_int = 3;
const MAX_CONNS: usize = 120;
const DEBUG: bool = false;
const IDLE_MS: u64 = 30_000;
/// A clone with no connection for this long ends, and its slot is free
/// for another run.
const CLONE_IDLE_MS: u64 = 1_000;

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
    /// A WebSocket: the connection carries the gateway's records.
    ws: bool,
}

#[no_mangle]
pub extern "C" fn main(argc: c_int, argv: *const *const c_char) -> c_int {
    // `dispatch TENANT`: the name it says it answers for.
    let mut tenant = alloc::string::String::from(if argc > 1 { unsafe { core::ffi::CStr::from_ptr(*argv.add(1)) }.to_str().unwrap_or("?") } else { "" });
    // Accept until there is nothing waiting, never blocking there.
    if unsafe { libc::fcntl(LISTENER, libc::F_SETFL, libc::O_NONBLOCK) } != 0 {
        // No listener: a shared runtime's template (`shared=1`). It freezes
        // here, set up for no tenant; each layer (`clone_of=` it,
        // `template=`, `listen=`) resumes here with its own arguments and
        // listener, sets up as its tenant, and freezes again below.
        if task_freeze() != 0 {
            panic!("no listener on fd 3 (listen=NAME): errno {}", libc::errno());
        }
        tenant = libc::arg1_now().unwrap_or_default();
        // For guest/registry.sh: a tenant whose setup fails.
        if tenant == "boom" {
            panic!("tenant boom fails its setup, as asked");
        }
        let greeting = libc::env_now("LAYER_GREETING").unwrap_or_default();
        libc::print(alloc::format!("dispatch: a layer of the shared runtime, for {tenant} (LAYER_GREETING={greeting})\n").as_bytes());
        if unsafe { libc::fcntl(LISTENER, libc::F_SETFL, libc::O_NONBLOCK) } != 0 {
            panic!("a layer with no listener on fd 3 (listen=NAME): errno {}", libc::errno());
        }
    }
    let mut st = http::State { served: 0, conns: 0, started: libc::now_ms(), quit: false, tenant };
    let mut conns: Vec<Conn> = Vec::new();
    let mut fds: Vec<libc::pollfd> = Vec::new();
    let mut buf = alloc::vec![0u8; 16 * 1024];
    libc::print(b"dispatch: serving HTTP/1.1 on the connections of fd 3 (wasi-libc, WASI preview 1 only)\n");
    // A template (`template=NAME`) freezes here, set up and listening; each
    // clone resumes here (SUCCESS) and serves the connections the core
    // gives its run: one with `reuse=1` (a fresh clone per request), up to
    // N with `reuse=N`. It exits once the core says the listener will give
    // no more (hang-up) and its connections are done, or after
    // CLONE_IDLE_MS with none. Any other task is told INVAL and serves on
    // as before.
    let clone = task_freeze() == 0;
    let mut spent = false;
    let mut busy_at = libc::now_ms();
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
        let mut wait = conns.iter().filter(|c| !c.ws).map(|c| (c.last + IDLE_MS).saturating_sub(now)).min().unwrap_or(IDLE_MS);
        if clone && conns.is_empty() {
            wait = wait.min((busy_at + CLONE_IDLE_MS).saturating_sub(now));
        }
        if DEBUG { libc::print(alloc::format!("dbg: poll {} fds, wait {}\n", fds.len() - skip, wait).as_bytes()); }
        let n = unsafe { libc::poll(fds.as_mut_ptr().add(skip), fds.len() - skip, wait.min(i32::MAX as u64) as c_int) };
        if n < 0 && libc::errno() != libc::EINTR {
            panic!("poll failed: errno {}", libc::errno());
        }
        let now = libc::now_ms();
        if DEBUG { libc::print(alloc::format!("dbg: poll -> {n} errno {} revents {:?}\n", libc::errno(), fds.iter().map(|p| p.revents).collect::<Vec<_>>()).as_bytes()); }

        // New connections.
        if room && fds[0].revents & libc::POLLHUP != 0 {
            spent = true;
        }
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
                conns.push(Conn { fd, inb: Vec::new(), out: Vec::new(), sent: 0, closing: false, eof: false, last: now, ws: false });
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
                    if c.ws {
                        match http::ws(&c.inb, &st) {
                            http::Ws::More => break,
                            http::Ws::Answer { used, reply, close } => {
                                c.inb.drain(..used);
                                c.out.extend_from_slice(&reply);
                                c.closing |= close;
                            }
                        }
                        continue;
                    }
                    match http::next(&c.inb, &mut st) {
                        http::Next::More => break,
                        http::Next::Answer { used, reply, close } => {
                            c.inb.drain(..used);
                            c.out.extend_from_slice(&reply);
                            c.closing |= close;
                        }
                        http::Next::Upgrade { used, reply } => {
                            c.inb.drain(..used);
                            c.out.extend_from_slice(&reply);
                            c.ws = true;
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
            let idle = !c.ws && now.saturating_sub(c.last) >= IDLE_MS;
            if done || idle {
                unsafe { libc::close(c.fd) };
                false
            } else {
                true
            }
        });
        if !conns.is_empty() {
            busy_at = now;
        }
        if clone && conns.is_empty() && (spent || now.saturating_sub(busy_at) >= CLONE_IDLE_MS) {
            unsafe { libc::exit(0) }
        }
        if st.quit && conns.is_empty() {
            libc::print(alloc::format!("dispatch: served {} requests on {} connections; quitting\n", st.served, st.conns).as_bytes());
            unsafe { libc::exit(0) }
        }
    }
}

/// The capability ABI's `task_freeze` (`capabi/src/nr.rs` TASK_FREEZE):
/// wasi-libc has no wrapper for it, so the call itself.
fn task_freeze() -> u64 {
    let r: u64;
    // SAFETY: a system call that takes no arguments and touches no memory
    // of ours (the core either stops this task or returns in x0).
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("svc #2", inout("x0") 0u64 => r, in("x8") 72u64, options(nostack));
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("syscall", inout("rax") 72u64 | (1u64 << 62) => r, out("rcx") _, out("r11") _, options(nostack));
    }
    r
}
