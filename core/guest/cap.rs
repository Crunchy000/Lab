//! The capability ABI (`svc #2`): WASI preview 1's calls, made as system
//! calls by native code, for tasks that may use nothing else (`abi=cap` on
//! their command line; the verified gate is `src/capgate.rs`). See
//! `CAPABI.md`; the numbers are `linux/capabi/src/nr.rs`, shared with the
//! task-side library.
//!
//! A task reaches only what it holds: descriptors in its own table (the
//! verified `slots.rs`), granted by its command line. At its start that is
//! stdin (at its end), stdout and stderr. There is no path a task can name
//! outside a directory it holds, no socket, no signal, no process. Its
//! memory, threads and futexes are the core's verified ones (`vmem.rs`,
//! `threads.rs`), reached through the same code the Linux calls use.
//!
//! Unverified dispatch over verified checks, as in `linux.rs`: every
//! pointer is read or written through `sys.rs` or `abi.rs`, which refuse
//! anything outside the task's memory. Panic-free (no indexing, no
//! unchecked arithmetic): `tools/panic_audit.py` checks the binary.

use alloc::vec::Vec;

use super::{Cur, Proc, YIELD};
use crate::slots::Slots;
use crate::{abi, arch, sys, TNext};

#[path = "linux/capabi/src/nr.rs"]
pub mod nr;

/// What a descriptor is.
pub enum Fd {
    /// Standard input: always at its end.
    Stdin,
    /// Standard output and error: the task's log.
    Stdout,
    Stderr,
}

/// A task's descriptors: the only things it can name.
pub struct Caps {
    fds: Slots<Fd>,
}

impl Caps {
    /// A task's table at its start: its three standard streams.
    pub fn new() -> Caps {
        let mut fds = Slots::new(nr::MAX_FDS);
        let _ = fds.insert(Fd::Stdin);
        let _ = fds.insert(Fd::Stdout);
        let _ = fds.insert(Fd::Stderr);
        Caps { fds }
    }

    /// Nothing at all (a task between runs).
    pub fn none() -> Caps {
        Caps { fds: Slots::new(0) }
    }

    fn get(&self, fd: u64) -> Option<&Fd> {
        self.fds.get(usize::try_from(fd).ok()?)
    }
}

fn ret(e: u64) -> TNext {
    TNext::Ret(e)
}

/// A Linux error number (negative, from the code shared with the Linux
/// calls) as WASI's.
fn from_linux(r: i64) -> u64 {
    match r.wrapping_neg() {
        0 => nr::SUCCESS,
        1 => nr::EPERM,
        2 => nr::ENOENT,
        5 => nr::EIO,
        9 => nr::EBADF,
        11 => nr::EAGAIN,
        12 => nr::ENOMEM,
        13 => nr::EACCES,
        14 => nr::EFAULT,
        17 => nr::EEXIST,
        20 => nr::ENOTDIR,
        21 => nr::EISDIR,
        22 => nr::EINVAL,
        28 => nr::ENOSPC,
        38 => nr::ENOSYS,
        39 => nr::ENOTEMPTY,
        110 => nr::ETIMEDOUT,
        _ => nr::EIO,
    }
}

/// What a thread of a capability task gets back when its futex wait times
/// out (the scheduler puts it in place; a Linux task gets -ETIMEDOUT).
pub fn timed_out() -> u64 {
    nr::ETIMEDOUT
}

fn put_u64(addr: u64, v: u64) -> u64 {
    if abi::write_u64(crate::cur_pm(), addr, v) { nr::SUCCESS } else { nr::EFAULT }
}

/// ns, from the core's µs.
fn ns(us: u64) -> u64 {
    us.saturating_mul(1000)
}

/// A monotonic deadline in ns as the core's µs (rounded up, so a wait is
/// never cut short); `NEVER` stays never.
fn deadline_us(ns: u64) -> u64 {
    if ns == nr::NEVER { u64::MAX } else { ns.div_ceil(1000) }
}

/// Call `n` of thread `i` of task `k`, on its core `c`. What it did, and
/// when a call that has to wait must be tried again (`u64::MAX`: when
/// anything moves).
pub fn call(big: &mut crate::Big, i: usize, c: usize, k: usize, n: u64, a: [u64; 6]) -> (TNext, u64) {
    let Ok(k8) = u8::try_from(k) else { return (ret(nr::ENOSYS), u64::MAX) };
    let r = match n {
        nr::PROC_EXIT => TNext::ExitGroup(a[0]),
        nr::THREAD_EXIT => TNext::ExitThread(0),
        nr::SCHED_YIELD => TNext::Yield(nr::SUCCESS),
        nr::THREAD_SPAWN => spawn(i, k8, a),
        nr::FUTEX_WAIT => futex_wait(i, c, a[0], a[1], a[2]),
        nr::FUTEX_WAKE => futex_wake(k8, a[0], a[1], a[2]),
        nr::POLL_ONEOFF => poll(i, c, k, a),
        _ => {
            let held = if n == nr::RANDOM_GET { big.held() } else { None };
            let Some(mut p) = crate::proc_mut(k) else { return (ret(nr::ENOSYS), u64::MAX) };
            if let Some(t) = crate::PROC_CPU.get(k) {
                p.cpu_us = t.load(core::sync::atomic::Ordering::Relaxed);
            }
            match p.cap_call(held, k, n, a) {
                Some(e) => ret(e),
                None => return (TNext::Retry, p.wait_deadline()),
            }
        }
    };
    (r, u64::MAX)
}

// ------------------------------------------------------------- threads --

/// `thread_spawn(entry, sp, tls, arg, done, *tid)`.
fn spawn(i: usize, k: u8, a: [u64; 6]) -> TNext {
    let (entry, sp, tls, arg, done, ptid) = (a[0], a[1], a[2], a[3], a[4], a[5]);
    if sp == 0 || sp % 16 != 0 {
        return ret(nr::EINVAL);
    }
    if (done != 0 && (done % 4 != 0 || !crate::user_can(done, 4, true))) || !crate::user_can(ptid, 4, true) {
        return ret(nr::EFAULT);
    }
    // x86-64 enters a function with its stack 8 below a multiple of 16, as
    // after a `call`: the core pushes a return address of 0 (a thread whose
    // function returns faults; it ends with `thread_exit`).
    #[cfg(target_arch = "x86_64")]
    let sp = {
        let at = sp.wrapping_sub(8);
        if !abi::write_u64(crate::cur_pm(), at, 0) {
            return ret(nr::EFAULT);
        }
        at
    };
    let Some(mut s) = crate::LOCAL.mine() else { return ret(nr::EAGAIN) };
    let Some(j) = s.threads.spawn_in(k) else {
        crate::slots_full_report(&s, k);
        return ret(nr::EAGAIN);
    };
    // Ready as soon as `spawn_in` returns: its registers and its record are
    // in place before this core chooses again.
    let mut child = crate::user::Ctx::start(entry, sp);
    child.set_tls(tls);
    child.set_arg0(arg);
    *crate::ctx(j) = child;
    if let Some(t) = s.tinfo.get_mut(j) {
        *t = crate::Tinfo { clear_tid: done, ..crate::TINFO0 };
    }
    drop(s);
    if crate::write_u32(ptid, crate::tid(j) as u32) { ret(nr::SUCCESS) } else { ret(nr::EFAULT) }
}

/// `futex_wait(addr, expected, deadline)`: read and block in one go, on
/// this core, where every thread that could wake it runs.
fn futex_wait(i: usize, c: usize, addr: u64, expected: u64, deadline: u64) -> TNext {
    if addr % 4 != 0 {
        return ret(nr::EINVAL);
    }
    match crate::read_u32(addr) {
        None => ret(nr::EFAULT),
        Some(v) if u64::from(v) != expected => ret(nr::EAGAIN),
        Some(_) => crate::block(i, c, addr, deadline_us(deadline), false),
    }
}

/// `futex_wake(addr, n, *woken)`.
fn futex_wake(k: u8, addr: u64, n: u64, pwoken: u64) -> TNext {
    if addr % 4 != 0 {
        return ret(nr::EINVAL);
    }
    if !crate::user_can(pwoken, 4, true) {
        return ret(nr::EFAULT);
    }
    let n = usize::try_from(n.min(u64::from(u32::MAX))).unwrap_or(0);
    let w = crate::LOCAL.mine().map_or(0, |mut s| s.threads.wake(k, addr, n));
    if crate::write_u32(pwoken, w as u32) { ret(nr::SUCCESS) } else { ret(nr::EFAULT) }
}

// ---------------------------------------------------------------- poll --

fn le_u64(b: &[u8], at: usize) -> u64 {
    b.get(at..at.saturating_add(8)).and_then(|s| <[u8; 8]>::try_from(s).ok()).map_or(0, u64::from_le_bytes)
}

fn le_u32(b: &[u8], at: usize) -> u32 {
    b.get(at..at.saturating_add(4)).and_then(|s| <[u8; 4]>::try_from(s).ok()).map_or(0, u32::from_le_bytes)
}

fn le_u16(b: &[u8], at: usize) -> u16 {
    b.get(at..at.saturating_add(2)).and_then(|s| <[u8; 2]>::try_from(s).ok()).map_or(0, u16::from_le_bytes)
}

/// One `event` (32 bytes).
fn event(out: &mut Vec<u8>, userdata: u64, error: u64, kind: u8, flags: u16) {
    let mut e = [0u8; nr::EVENT_SIZE as usize];
    for (d, s) in e.iter_mut().zip(userdata.to_le_bytes()) {
        *d = s;
    }
    for (d, s) in e.iter_mut().skip(8).zip((error as u16).to_le_bytes()) {
        *d = s;
    }
    if let Some(t) = e.get_mut(10) {
        *t = kind;
    }
    for (d, s) in e.iter_mut().skip(24).zip(flags.to_le_bytes()) {
        *d = s;
    }
    out.extend_from_slice(&e);
}

/// `poll_oneoff(in, out, n, *nevents)`. Every descriptor a task can hold
/// today is ready at once or never (stdin at its end; stdout and stderr;
/// the wrong direction of either), so the only wait is for a clock: the
/// earliest clock's event is written first and the thread sleeps until its
/// deadline. (Descriptors that become ready later, with the channels of
/// `CAPABI.md`, wait the way an epoll wait does: tried again when anything
/// moves.)
fn poll(i: usize, c: usize, k: usize, a: [u64; 6]) -> TNext {
    let (sin, sout, n, pnev) = (a[0], a[1], a[2], a[3]);
    if n == 0 || n > nr::MAX_POLL {
        return ret(nr::EINVAL);
    }
    let pm = crate::cur_pm();
    let Some(subs) = sys::read_user(pm, sin, n.saturating_mul(nr::SUBSCRIPTION_SIZE)) else { return ret(nr::EFAULT) };
    if !crate::user_can(sout, n.saturating_mul(nr::EVENT_SIZE), true) || !crate::user_can(pnev, 8, true) {
        return ret(nr::EFAULT);
    }
    let now = arch::now_us();
    let mut out: Vec<u8> = Vec::new();
    // The earliest clock not yet due: (its deadline, its userdata).
    let mut first: Option<(u64, u64)> = None;
    {
        let Some(p) = crate::proc_mut(k) else { return ret(nr::ENOSYS) };
        for s in subs.chunks_exact(nr::SUBSCRIPTION_SIZE as usize) {
            let userdata = le_u64(s, 0);
            let tag = s.get(8).copied().unwrap_or(u8::MAX);
            match tag {
                nr::EVENTTYPE_CLOCK => {
                    let (id, timeout, flags) = (u64::from(le_u32(s, 16)), le_u64(s, 24), le_u16(s, 40));
                    let abs = flags & nr::SUBSCRIPTION_CLOCK_ABSTIME != 0;
                    let due = match id {
                        nr::CLOCK_MONOTONIC if abs => timeout.div_ceil(1000),
                        nr::CLOCK_REALTIME if abs => now.saturating_add(timeout.div_ceil(1000).saturating_sub(arch::wall_us())),
                        nr::CLOCK_MONOTONIC | nr::CLOCK_REALTIME => now.saturating_add(timeout.div_ceil(1000)),
                        _ => {
                            event(&mut out, userdata, nr::EINVAL, tag, 0);
                            continue;
                        }
                    };
                    if due <= now {
                        event(&mut out, userdata, nr::SUCCESS, tag, 0);
                    } else if first.is_none_or(|(d, _)| due < d) {
                        first = Some((due, userdata));
                    }
                }
                nr::EVENTTYPE_FD_READ | nr::EVENTTYPE_FD_WRITE => match (p.cap.get(u64::from(le_u32(s, 16))), tag) {
                    (None, _) => event(&mut out, userdata, nr::EBADF, tag, 0),
                    (Some(Fd::Stdin), nr::EVENTTYPE_FD_READ) => event(&mut out, userdata, nr::SUCCESS, tag, nr::EVENT_FD_READWRITE_HANGUP),
                    (Some(Fd::Stdout | Fd::Stderr), nr::EVENTTYPE_FD_WRITE) => event(&mut out, userdata, nr::SUCCESS, tag, 0),
                    _ => {} // never ready
                },
                _ => event(&mut out, userdata, nr::EINVAL, tag, 0),
            }
        }
    }
    let wait = out.is_empty();
    if wait {
        if let Some((_, userdata)) = first {
            event(&mut out, userdata, nr::SUCCESS, nr::EVENTTYPE_CLOCK, 0);
        }
    }
    let count = out.len() as u64 / nr::EVENT_SIZE;
    if !sys::write_user(pm, sout, out.len() as u64, &out) || !abi::write_u64(pm, pnev, count) {
        return ret(nr::EFAULT);
    }
    if wait {
        // Until the clock's deadline, or for ever if nothing can be ready.
        return crate::block(i, c, crate::SLEEP, first.map_or(u64::MAX, |(d, _)| d), true);
    }
    ret(nr::SUCCESS)
}

// ------------------------------------------------- the task's own state --

impl Proc {
    /// A call that touches only this task's record. `None`: it has to wait
    /// (the entropy device), and is made again.
    fn cap_call(&mut self, held: Option<crate::Held>, k: usize, n: u64, a: [u64; 6]) -> Option<u64> {
        let pm = crate::cur_pm();
        Some(match n {
            nr::ARGS_SIZES_GET => sizes(&self.args, a[0], a[1]),
            nr::ARGS_GET => strings(&self.args, a[0], a[1]),
            nr::ENVIRON_SIZES_GET => sizes(&self.env, a[0], a[1]),
            nr::ENVIRON_GET => strings(&self.env, a[0], a[1]),
            nr::CLOCK_RES_GET if a[0] > nr::CLOCK_THREAD_CPUTIME => nr::EINVAL,
            nr::CLOCK_RES_GET => put_u64(a[1], ns(crate::clock_res(k).max(1))),
            nr::CLOCK_TIME_GET => {
                let us = match a[0] {
                    nr::CLOCK_REALTIME => arch::wall_us(),
                    nr::CLOCK_MONOTONIC => arch::now_us(),
                    nr::CLOCK_PROCESS_CPUTIME | nr::CLOCK_THREAD_CPUTIME => self.cpu_us,
                    _ => return Some(nr::EINVAL),
                };
                put_u64(a[2], ns(crate::coarse(us, crate::clock_res(k))))
            }
            nr::RANDOM_GET => {
                let Some(h) = held else { return Some(nr::EIO) };
                if !crate::user_can(a[0], a[1], true) {
                    return Some(nr::EFAULT);
                }
                // In pieces the device fills; a piece it is not ready for
                // makes the whole call wait and start again.
                let mut at = 0u64;
                while at < a[1] {
                    let len = a[1].saturating_sub(at).min(crate::entropy::MAX_FILL as u64);
                    let r = self.getrandom(h, a[0].saturating_add(at), len, 0);
                    if r == YIELD {
                        return None;
                    }
                    if r <= 0 {
                        return Some(from_linux(r.min(-5)));
                    }
                    at = at.saturating_add(r as u64);
                }
                nr::SUCCESS
            }
            nr::FD_WRITE => {
                let fd = match self.cap.get(a[0]) {
                    Some(Fd::Stdout) => 1,
                    Some(Fd::Stderr) => 2,
                    _ => return Some(nr::EBADF),
                };
                if !crate::user_can(a[3], 8, true) {
                    return Some(nr::EFAULT);
                }
                let v = match abi::read_iovecs(pm, a[1], a[2], 1024) {
                    Ok(v) => v,
                    Err(e) => return Some(from_linux(e.wrapping_neg())),
                };
                let mut total = 0i64;
                for (base, len) in v {
                    let r = self.write(fd, base, len);
                    if r < 0 {
                        if total == 0 {
                            return Some(from_linux(r));
                        }
                        break;
                    }
                    total = abi::add_total(total, r);
                }
                put_u64(a[3], total as u64)
            }
            nr::FD_READ => match self.cap.get(a[0]) {
                Some(Fd::Stdin) if abi::read_iovecs(pm, a[1], a[2], 1024).is_err() => nr::EFAULT,
                Some(Fd::Stdin) => put_u64(a[3], 0),
                _ => nr::EBADF,
            },
            nr::FD_CLOSE => match usize::try_from(a[0]).ok().and_then(|i| self.cap.fds.remove(i)) {
                Some(_) => nr::SUCCESS,
                None => nr::EBADF,
            },
            nr::FD_FDSTAT_GET => {
                let rights = match self.cap.get(a[0]) {
                    Some(Fd::Stdin) => nr::RIGHT_FD_READ | nr::RIGHT_POLL_FD_READWRITE,
                    Some(Fd::Stdout | Fd::Stderr) => nr::RIGHT_FD_WRITE | nr::RIGHT_POLL_FD_READWRITE,
                    None => return Some(nr::EBADF),
                };
                let mut b = [0u8; nr::FDSTAT_SIZE as usize];
                if let Some(t) = b.get_mut(0) {
                    *t = nr::FILETYPE_CHARACTER_DEVICE;
                }
                for (d, s) in b.iter_mut().skip(8).zip(rights.to_le_bytes()) {
                    *d = s;
                }
                if sys::write_user(pm, a[1], nr::FDSTAT_SIZE, &b) { nr::SUCCESS } else { nr::EFAULT }
            }
            // No descriptor is a preopened directory yet.
            nr::FD_PRESTAT_GET | nr::FD_PRESTAT_DIR_NAME => nr::EBADF,
            nr::MEM_MAP => {
                if a[1] & !(nr::PROT_READ | nr::PROT_WRITE | nr::PROT_EXEC) != 0 || a[1] & (nr::PROT_WRITE | nr::PROT_EXEC) == nr::PROT_WRITE | nr::PROT_EXEC {
                    return Some(nr::EINVAL);
                }
                if !crate::user_can(a[2], 8, true) {
                    return Some(nr::EFAULT);
                }
                // Private and anonymous: the only kind there is.
                let r = self.mm.mmap(&mut Cur, a[0], a[1], 0x22, u64::MAX);
                if r < 0 { from_linux(r) } else { put_u64(a[2], r as u64) }
            }
            nr::MEM_UNMAP => from_linux(self.mm.munmap(&mut Cur, a[0], a[1])),
            nr::MEM_PROTECT if a[2] & (nr::PROT_WRITE | nr::PROT_EXEC) == nr::PROT_WRITE | nr::PROT_EXEC => nr::EINVAL,
            nr::MEM_PROTECT => from_linux(self.mm.mprotect(&mut Cur, a[0], a[1], a[2])),
            _ => nr::ENOSYS,
        })
    }
}

/// `args_sizes_get` / `environ_sizes_get`: how many strings, and their
/// bytes with a NUL each.
fn sizes(v: &[alloc::string::String], pcount: u64, pbytes: u64) -> u64 {
    let bytes = v.iter().fold(0u64, |t, s| t.saturating_add(s.len() as u64).saturating_add(1));
    match put_u64(pcount, v.len() as u64) {
        nr::SUCCESS => put_u64(pbytes, bytes),
        e => e,
    }
}

/// `args_get` / `environ_get`: a pointer to each string at `ptrs`, the
/// strings (NUL-terminated, one after another) at `buf`.
fn strings(v: &[alloc::string::String], ptrs: u64, buf: u64) -> u64 {
    let pm = crate::cur_pm();
    let mut at = buf;
    for (k, s) in v.iter().enumerate() {
        let mut b = s.clone().into_bytes();
        b.push(0);
        let slot = ptrs.saturating_add((k as u64).saturating_mul(8));
        if !abi::write_u64(pm, slot, at) || !sys::write_user(pm, at, b.len() as u64, &b) {
            return nr::EFAULT;
        }
        at = at.saturating_add(b.len() as u64);
    }
    nr::SUCCESS
}
