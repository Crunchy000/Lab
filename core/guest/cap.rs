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

use alloc::string::String;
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
    /// A listener it takes connections from (`listen=NAME`; `links.rs`):
    /// the listener's number.
    Listener { li: usize, nonblock: bool },
    /// The accepting end of a connection (a link).
    Link { id: usize, nonblock: bool },
    /// A directory, read-only: one the operator granted
    /// (`dir=HOST::GUEST:ro`, `name` its GUEST for `fd_prestat_dir_name`),
    /// or one opened beneath it. `path` is where it is in the task's view
    /// of the filesystem (`vfs.rs`).
    Dir { path: String, name: Option<String> },
    /// A file opened beneath a granted directory, read-only, and where its
    /// next `fd_read` starts.
    File { path: String, pos: u64 },
}

/// A task's descriptors: the only things it can name.
pub struct Caps {
    fds: Slots<Fd>,
    /// The threads waiting in `poll_oneoff`, and when each began: a
    /// relative clock counts from there, however often the call is tried.
    polls: Vec<(usize, u64)>,
}

impl Caps {
    /// A task's table at its start: its three standard streams.
    pub fn new() -> Caps {
        let mut fds = Slots::new(nr::MAX_FDS);
        let _ = fds.insert(Fd::Stdin);
        let _ = fds.insert(Fd::Stdout);
        let _ = fds.insert(Fd::Stderr);
        Caps { fds, polls: Vec::new() }
    }

    /// A clone's table (`linux::Proc::for_clone`): the template's where it
    /// froze, descriptor for descriptor, each listener replaced by the
    /// clone's own copy of it (`listener`: `links::copy_of`). Anything
    /// else is dropped: a link end is the template's connection (a template
    /// freezes holding none), and a listener with no copy is not the
    /// clone's to accept on.
    pub fn for_clone(&self, listener: impl Fn(usize) -> Option<usize>) -> Caps {
        // The same room as any task's table (`new`): `len` is only the
        // template's slots in use, and a table that full would refuse the
        // clone's own connection (EMFILE at its accept).
        let n = self.fds.len();
        let mut fds = Slots::new(nr::MAX_FDS);
        let mut holes: Vec<usize> = Vec::new();
        for i in 0..n {
            let fd = match self.fds.get(i) {
                Some(Fd::Stdin) => Some(Fd::Stdin),
                Some(Fd::Stdout) => Some(Fd::Stdout),
                Some(Fd::Stderr) => Some(Fd::Stderr),
                Some(&Fd::Listener { li, nonblock }) => listener(li).map(|li| Fd::Listener { li, nonblock }),
                // Read-only views of files: the template's, as it held them.
                Some(Fd::Dir { path, name }) => Some(Fd::Dir { path: path.clone(), name: name.clone() }),
                Some(Fd::File { path, pos }) => Some(Fd::File { path: path.clone(), pos: *pos }),
                Some(Fd::Link { .. }) | None => None,
            };
            // The same numbers: a slot left empty is held by a placeholder
            // until the table is filled, then freed.
            let hole = fd.is_none();
            let held = fds.insert(fd.unwrap_or(Fd::Stdin)).is_ok();
            if hole && held {
                holes.push(i);
            }
        }
        for i in holes {
            let _ = fds.remove(i);
        }
        Caps { fds, polls: Vec::new() }
    }

    /// The table as a saved layer keeps it (the layer store, `core.rs`):
    /// slot by slot, each listener as its place in `listeners` (the
    /// layer's own, whose numbers change between loads). None if it holds
    /// what cannot be saved: a connection, a poll under way, a listener
    /// not among `listeners`.
    pub fn saved(&self, listeners: &[usize]) -> Option<Vec<u8>> {
        if !self.polls.is_empty() {
            return None;
        }
        let n = self.fds.len();
        let mut v = Vec::new();
        v.extend_from_slice(&u16::try_from(n).ok()?.to_le_bytes());
        let str = |v: &mut Vec<u8>, s: &str| -> Option<()> {
            v.extend_from_slice(&u16::try_from(s.len()).ok()?.to_le_bytes());
            v.extend_from_slice(s.as_bytes());
            Some(())
        };
        for i in 0..n {
            match self.fds.get(i) {
                None => v.push(0),
                Some(Fd::Stdin) => v.push(1),
                Some(Fd::Stdout) => v.push(2),
                Some(Fd::Stderr) => v.push(3),
                Some(&Fd::Listener { li, nonblock }) => {
                    let ord = listeners.iter().position(|&l| l == li)?;
                    v.extend_from_slice(&[4, u8::try_from(ord).ok()?, nonblock as u8]);
                }
                Some(Fd::Dir { path, name }) => {
                    v.push(5);
                    str(&mut v, path)?;
                    match name {
                        Some(nm) => {
                            v.push(1);
                            str(&mut v, nm)?;
                        }
                        None => v.push(0),
                    }
                }
                Some(Fd::File { path, pos }) => {
                    v.push(6);
                    str(&mut v, path)?;
                    v.extend_from_slice(&pos.to_le_bytes());
                }
                Some(Fd::Link { .. }) => return None,
            }
        }
        Some(v)
    }

    /// A table from `saved` bytes, its listeners `listeners` (the
    /// layer's own now). None if the bytes are not one.
    pub fn from_saved(b: &[u8], listeners: &[usize]) -> Option<Caps> {
        let mut r = Reader { b, at: 0 };
        let n = r.u16()? as usize;
        if n > nr::MAX_FDS {
            return None;
        }
        let mut fds = Slots::new(nr::MAX_FDS);
        let mut holes: Vec<usize> = Vec::new();
        for i in 0..n {
            let fd = match r.u8()? {
                0 => None,
                1 => Some(Fd::Stdin),
                2 => Some(Fd::Stdout),
                3 => Some(Fd::Stderr),
                4 => {
                    let li = *listeners.get(r.u8()? as usize)?;
                    Some(Fd::Listener { li, nonblock: r.u8()? != 0 })
                }
                5 => {
                    let path = r.text()?;
                    let name = if r.u8()? != 0 { Some(r.text()?) } else { None };
                    Some(Fd::Dir { path, name })
                }
                6 => {
                    let path = r.text()?;
                    let pos = u64::from_le_bytes(r.take(8)?.try_into().ok()?);
                    Some(Fd::File { path, pos })
                }
                _ => return None,
            };
            let hole = fd.is_none();
            if fds.insert(fd.unwrap_or(Fd::Stdin)).is_err() {
                return None;
            }
            if hole {
                holes.push(i);
            }
        }
        if r.at != b.len() {
            return None;
        }
        for i in holes {
            let _ = fds.remove(i);
        }
        Some(Caps { fds, polls: Vec::new() })
    }

    /// Nothing at all (a task between runs).
    pub fn none() -> Caps {
        Caps { fds: Slots::new(0), polls: Vec::new() }
    }

    fn get(&self, fd: u64) -> Option<&Fd> {
        self.fds.get(usize::try_from(fd).ok()?)
    }

    /// When thread `i`'s poll began (now, if this is its first try).
    fn poll_began(&mut self, i: usize, now: u64) -> u64 {
        match self.polls.iter().find(|(t, _)| *t == i) {
            Some(&(_, at)) => at,
            None => {
                self.polls.push((i, now));
                now
            }
        }
    }

    fn poll_done(&mut self, i: usize) {
        self.polls.retain(|(t, _)| *t != i);
    }
}

impl Proc {
    /// Its descriptors as a saved layer keeps them (`Caps::saved`).
    pub fn saved_fds(&self, listeners: &[usize]) -> Option<Vec<u8>> {
        self.cap.saved(listeners)
    }

    /// Its descriptors from a saved layer's (`Caps::from_saved`); false,
    /// and nothing changed, if the bytes are not a table.
    pub fn restore_fds(&mut self, b: &[u8], listeners: &[usize]) -> bool {
        match Caps::from_saved(b, listeners) {
            Some(c) => {
                self.cap = c;
                true
            }
            None => false,
        }
    }

    /// Would `restore_fds` take these bytes?
    pub fn fds_fit(b: &[u8], listeners: &[usize]) -> bool {
        Caps::from_saved(b, listeners).is_some()
    }

    /// Its listeners (`listen=`), as descriptors 3, 4, ... in order.
    pub fn grant_listeners(&mut self, ls: Vec<usize>) {
        for li in ls {
            let _ = self.cap.fds.insert(Fd::Listener { li, nonblock: false });
        }
    }

    /// Its directories (`dir=HOST::GUEST:ro`), read-only, as the next
    /// descriptors in order (after its listeners): `(HOST, GUEST)`, HOST
    /// already normalized and checked to be a directory in its view.
    pub fn grant_dirs(&mut self, dirs: Vec<(String, String)>) {
        for (path, name) in dirs {
            let _ = self.cap.fds.insert(Fd::Dir { path, name: Some(name) });
        }
    }
}

/// Reads `Caps::saved` bytes in order; None past their end.
struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let r = self.b.get(self.at..end)?;
        self.at = end;
        Some(r)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn text(&mut self) -> Option<String> {
        let n = self.u16()? as usize;
        core::str::from_utf8(self.take(n)?).ok().map(String::from)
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
        nr::THREAD_SET_TLS => {
            crate::ctx(i).set_tls(a[0]);
            ret(nr::SUCCESS)
        }
        nr::FUTEX_WAIT => futex_wait(i, c, a[0], a[1], a[2]),
        nr::FUTEX_WAKE => futex_wake(k8, a[0], a[1], a[2]),
        // A template's snapshot point (nr.rs); a clone resumes here with 0.
        nr::TASK_FREEZE if !crate::is_template(k) => ret(nr::EINVAL),
        nr::TASK_FREEZE if !crate::only_thread(k8) => ret(nr::EBUSY),
        nr::TASK_FREEZE => TNext::Freeze,
        nr::POLL_ONEOFF => return poll(i, c, k, a),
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

/// `poll_oneoff(in, out, n, *nevents)`. If nothing is ready it waits: for
/// clocks alone, asleep until the earliest; with a descriptor that may
/// become ready (a listener, a link), tried again whenever anything moves
/// on the machine, or at the earliest clock.
fn poll(i: usize, c: usize, k: usize, a: [u64; 6]) -> (TNext, u64) {
    let (sin, sout, n, pnev) = (a[0], a[1], a[2], a[3]);
    if n == 0 || n > nr::MAX_POLL {
        return (ret(nr::EINVAL), u64::MAX);
    }
    let pm = crate::cur_pm();
    let Some(subs) = sys::read_user(pm, sin, n.saturating_mul(nr::SUBSCRIPTION_SIZE)) else { return (ret(nr::EFAULT), u64::MAX) };
    if !crate::user_can(sout, n.saturating_mul(nr::EVENT_SIZE), true) || !crate::user_can(pnev, 8, true) {
        return (ret(nr::EFAULT), u64::MAX);
    }
    let Ok(k8) = u8::try_from(k) else { return (ret(nr::ENOSYS), u64::MAX) };
    let now = arch::now_us();
    let mut out: Vec<u8> = Vec::new();
    // The earliest clock not yet due: (its deadline, its userdata).
    let mut first: Option<(u64, u64)> = None;
    // A descriptor that is not ready now may be later.
    let mut later = false;
    let Some(mut p) = crate::proc_mut(k) else { return (ret(nr::ENOSYS), u64::MAX) };
    let began = p.cap.poll_began(i, now);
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
                    nr::CLOCK_MONOTONIC | nr::CLOCK_REALTIME => began.saturating_add(timeout.div_ceil(1000)),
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
            nr::EVENTTYPE_FD_READ | nr::EVENTTYPE_FD_WRITE => {
                let read = tag == nr::EVENTTYPE_FD_READ;
                match p.cap.get(u64::from(le_u32(s, 16))) {
                    None => event(&mut out, userdata, nr::EBADF, tag, 0),
                    Some(Fd::Stdin) if read => event(&mut out, userdata, nr::SUCCESS, tag, nr::EVENT_FD_READWRITE_HANGUP),
                    Some(Fd::Stdout | Fd::Stderr) if !read => event(&mut out, userdata, nr::SUCCESS, tag, 0),
                    Some(Fd::File { .. }) if read => event(&mut out, userdata, nr::SUCCESS, tag, 0),
                    Some(Fd::Listener { li, .. }) if read => {
                        if crate::links::pending(k8, *li) {
                            event(&mut out, userdata, nr::SUCCESS, tag, 0);
                        } else if crate::links::spent(k8, *li) {
                            // A clone's run that may take no more: it may end.
                            event(&mut out, userdata, nr::SUCCESS, tag, nr::EVENT_FD_READWRITE_HANGUP);
                        } else {
                            later = true;
                        }
                    }
                    Some(Fd::Link { id, .. }) => match crate::links::ready(k8, *id, crate::links::ACCEPTOR) {
                        None => event(&mut out, userdata, nr::EBADF, tag, 0),
                        Some((r, w, hup, _)) => {
                            let flags = if hup { nr::EVENT_FD_READWRITE_HANGUP } else { 0 };
                            if (read && r) || (!read && w) {
                                event(&mut out, userdata, nr::SUCCESS, tag, flags);
                            } else {
                                later = true;
                            }
                        }
                    },
                    _ => {} // never ready
                }
            }
            _ => event(&mut out, userdata, nr::EINVAL, tag, 0),
        }
    }
    let wait = out.is_empty();
    if wait && later {
        // Tried again when anything moves, or at the earliest clock.
        return (TNext::Retry, first.map_or(u64::MAX, |(d, _)| d));
    }
    p.cap.poll_done(i);
    drop(p);
    if wait {
        if let Some((_, userdata)) = first {
            event(&mut out, userdata, nr::SUCCESS, nr::EVENTTYPE_CLOCK, 0);
        }
    }
    let count = out.len() as u64 / nr::EVENT_SIZE;
    if !sys::write_user(pm, sout, out.len() as u64, &out) || !abi::write_u64(pm, pnev, count) {
        return (ret(nr::EFAULT), u64::MAX);
    }
    if wait {
        // Until the clock's deadline, or for ever if nothing can be ready.
        return (crate::block(i, c, crate::SLEEP, first.map_or(u64::MAX, |(d, _)| d), true), u64::MAX);
    }
    (ret(nr::SUCCESS), u64::MAX)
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
            nr::FD_WRITE | nr::SOCK_SEND if matches!(self.cap.get(a[0]), Some(Fd::Link { .. })) => {
                let Some(&Fd::Link { id, nonblock }) = self.cap.get(a[0]) else { return Some(nr::EBADF) };
                let (pn, flags) = if n == nr::SOCK_SEND { (a[4], a[3]) } else { (a[3], 0) };
                if flags != 0 {
                    return Some(nr::ENOTSUP);
                }
                if !crate::user_can(pn, 8, true) {
                    return Some(nr::EFAULT);
                }
                match link_send(self.fds.owner(), id, nonblock, a[1], a[2]) {
                    Err(WAIT) => return None,
                    Err(e) => e,
                    Ok(k) => put_u64(pn, k),
                }
            }
            nr::FD_READ | nr::SOCK_RECV if matches!(self.cap.get(a[0]), Some(Fd::Link { .. })) => {
                let Some(&Fd::Link { id, nonblock }) = self.cap.get(a[0]) else { return Some(nr::EBADF) };
                let (pn, flags) = if n == nr::SOCK_RECV { (a[4], a[3]) } else { (a[3], 0) };
                if flags != 0 {
                    return Some(nr::ENOTSUP);
                }
                if !crate::user_can(pn, 8, true) || (n == nr::SOCK_RECV && !crate::user_can(a[5], 2, true)) {
                    return Some(nr::EFAULT);
                }
                match link_recv(self.fds.owner(), id, nonblock, a[1], a[2]) {
                    Err(WAIT) => return None,
                    Err(e) => e,
                    Ok(k) if n == nr::SOCK_RECV && !sys::write_user(pm, a[5], 2, &[0, 0]) => nr::EFAULT,
                    Ok(k) => put_u64(pn, k),
                }
            }
            nr::SOCK_SEND | nr::SOCK_RECV => match self.cap.get(a[0]) {
                None => nr::EBADF,
                Some(_) => nr::ENOTSOCK,
            },
            nr::SOCK_ACCEPT => {
                let Some(&Fd::Listener { li, nonblock }) = self.cap.get(a[0]) else {
                    return Some(if self.cap.get(a[0]).is_some() { nr::ENOTSOCK } else { nr::EBADF });
                };
                if a[1] & !u64::from(nr::FDFLAGS_NONBLOCK) != 0 {
                    return Some(nr::EINVAL);
                }
                if !crate::user_can(a[2], 4, true) {
                    return Some(nr::EFAULT);
                }
                let owner = self.fds.owner();
                let Some(id) = crate::links::accept(owner, li) else {
                    // A spent copy (`links::spent`) is given nothing more:
                    // waiting for it would be forever.
                    return if nonblock || crate::links::spent(owner, li) { Some(nr::EAGAIN) } else { None };
                };
                match self.cap.fds.insert(Fd::Link { id, nonblock: a[1] != 0 }) {
                    Ok(fd) if abi::write_u32(pm, a[2], fd as u32) => nr::SUCCESS,
                    Ok(fd) => {
                        // Checked writable above; never here.
                        let _ = self.cap.fds.remove(fd);
                        crate::links::shut(owner, id, crate::links::ACCEPTOR, true);
                        nr::EFAULT
                    }
                    Err(_) => {
                        crate::links::shut(owner, id, crate::links::ACCEPTOR, true);
                        nr::EMFILE
                    }
                }
            }
            nr::SOCK_SHUTDOWN => match self.cap.get(a[0]) {
                Some(&Fd::Link { id, .. }) => {
                    if a[1] & !(nr::SDFLAGS_RD | nr::SDFLAGS_WR) != 0 || a[1] == 0 {
                        nr::EINVAL
                    } else if a[1] & nr::SDFLAGS_WR != 0 && !crate::links::shut(self.fds.owner(), id, crate::links::ACCEPTOR, false) {
                        nr::EBADF
                    } else {
                        nr::SUCCESS
                    }
                }
                Some(_) => nr::ENOTSOCK,
                None => nr::EBADF,
            },
            nr::FD_FDSTAT_SET_FLAGS => {
                let nb = a[1] == u64::from(nr::FDFLAGS_NONBLOCK);
                if a[1] != 0 && !nb {
                    return Some(nr::ENOTSUP);
                }
                match usize::try_from(a[0]).ok().and_then(|i| self.cap.fds.get_mut(i)) {
                    Some(Fd::Listener { nonblock, .. } | Fd::Link { nonblock, .. }) => {
                        *nonblock = nb;
                        nr::SUCCESS
                    }
                    Some(_) if !nb => nr::SUCCESS,
                    Some(_) => nr::ENOTSUP,
                    None => nr::EBADF,
                }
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
                Some(Fd::File { path, pos }) => {
                    let (path, pos) = (path.clone(), *pos);
                    match self.file_read(&path, pos, a[1], a[2], a[3]) {
                        Ok(n) => {
                            if let Some(Fd::File { pos, .. }) = usize::try_from(a[0]).ok().and_then(|i| self.cap.fds.get_mut(i)) {
                                *pos = pos.saturating_add(n);
                            }
                            nr::SUCCESS
                        }
                        Err(e) => e,
                    }
                }
                Some(Fd::Dir { .. }) => nr::EISDIR,
                _ => nr::EBADF,
            },
            nr::FD_PREAD => match self.cap.get(a[0]) {
                Some(Fd::File { path, .. }) => {
                    let path = path.clone();
                    self.file_read(&path, a[3], a[1], a[2], a[4]).err().unwrap_or(nr::SUCCESS)
                }
                Some(Fd::Dir { .. }) => nr::EISDIR,
                Some(_) => nr::ESPIPE,
                None => nr::EBADF,
            },
            nr::FD_SEEK => {
                let i = usize::try_from(a[0]).ok();
                let size = match self.cap.get(a[0]) {
                    Some(Fd::File { path, .. }) => self.fds.vfs.stat(path).map_or(0, |st| st.size),
                    Some(Fd::Dir { .. }) => return Some(nr::EISDIR),
                    Some(_) => return Some(nr::ESPIPE),
                    None => return Some(nr::EBADF),
                };
                let Some(Fd::File { pos, .. }) = i.and_then(|i| self.cap.fds.get_mut(i)) else { return Some(nr::EBADF) };
                let from = match a[2] {
                    nr::WHENCE_SET => 0,
                    nr::WHENCE_CUR => *pos,
                    nr::WHENCE_END => size,
                    _ => return Some(nr::EINVAL),
                };
                let to = i128::from(from).saturating_add(i128::from(a[1] as i64));
                let Ok(to) = u64::try_from(to) else { return Some(nr::EINVAL) };
                *pos = to;
                put_u64(a[3], to)
            }
            nr::FD_TELL => match self.cap.get(a[0]) {
                Some(Fd::File { pos, .. }) => put_u64(a[1], *pos),
                Some(Fd::Dir { .. }) => nr::EISDIR,
                Some(_) => nr::ESPIPE,
                None => nr::EBADF,
            },
            nr::FD_ADVISE => match self.cap.get(a[0]) {
                Some(Fd::File { .. }) => nr::SUCCESS,
                Some(_) => nr::EBADF,
                None => nr::EBADF,
            },
            nr::FD_FILESTAT_GET => {
                let st = match self.cap.get(a[0]) {
                    Some(Fd::File { path, .. }) | Some(Fd::Dir { path, .. }) => match self.fds.vfs.stat(path) {
                        Some(st) => (if st.dir { nr::FILETYPE_DIRECTORY } else { nr::FILETYPE_REGULAR_FILE }, st.size, ino(path)),
                        None => return Some(nr::ENOENT),
                    },
                    Some(Fd::Stdin | Fd::Stdout | Fd::Stderr) => (nr::FILETYPE_CHARACTER_DEVICE, 0, 0),
                    Some(Fd::Listener { .. } | Fd::Link { .. }) => (nr::FILETYPE_SOCKET_STREAM, 0, 0),
                    None => return Some(nr::EBADF),
                };
                write_filestat(pm, a[1], st)
            }
            nr::PATH_FILESTAT_GET => {
                let path = match self.beneath(a[0], a[2], a[3]) {
                    Ok(p) => p,
                    Err(e) => return Some(e),
                };
                match self.fds.vfs.stat(&path) {
                    Some(st) => write_filestat(pm, a[4], (if st.dir { nr::FILETYPE_DIRECTORY } else { nr::FILETYPE_REGULAR_FILE }, st.size, ino(&path))),
                    None => nr::ENOENT,
                }
            }
            nr::PATH_OPEN => return Some(self.path_open(a[0])),
            nr::FD_READDIR => {
                let Some(Fd::Dir { path, .. }) = self.cap.get(a[0]) else {
                    return Some(if self.cap.get(a[0]).is_some() { nr::ENOTDIR } else { nr::EBADF });
                };
                let path = path.clone();
                self.readdir(&path, a[1], a[2], a[3], a[4])
            }
            nr::FD_CLOSE => match usize::try_from(a[0]).ok().and_then(|i| self.cap.fds.remove(i)) {
                Some(Fd::Link { id, .. }) => {
                    crate::links::shut(self.fds.owner(), id, crate::links::ACCEPTOR, true);
                    nr::SUCCESS
                }
                Some(_) => nr::SUCCESS,
                None => nr::EBADF,
            },
            nr::FD_FDSTAT_GET => {
                let (kind, flags, rights) = match self.cap.get(a[0]) {
                    Some(Fd::Stdin) => (nr::FILETYPE_CHARACTER_DEVICE, 0, nr::RIGHT_FD_READ | nr::RIGHT_POLL_FD_READWRITE),
                    Some(Fd::Stdout | Fd::Stderr) => (nr::FILETYPE_CHARACTER_DEVICE, 0, nr::RIGHT_FD_WRITE | nr::RIGHT_POLL_FD_READWRITE),
                    Some(Fd::Listener { nonblock, .. }) => (nr::FILETYPE_SOCKET_STREAM, if *nonblock { nr::FDFLAGS_NONBLOCK } else { 0 }, nr::RIGHT_SOCK_ACCEPT | nr::RIGHT_POLL_FD_READWRITE),
                    Some(Fd::Link { nonblock, .. }) => (
                        nr::FILETYPE_SOCKET_STREAM,
                        if *nonblock { nr::FDFLAGS_NONBLOCK } else { 0 },
                        nr::RIGHT_FD_READ | nr::RIGHT_FD_WRITE | nr::RIGHT_POLL_FD_READWRITE | nr::RIGHT_SOCK_SHUTDOWN,
                    ),
                    Some(Fd::Dir { .. }) => (nr::FILETYPE_DIRECTORY, 0, nr::RIGHTS_RO_DIR),
                    Some(Fd::File { .. }) => (nr::FILETYPE_REGULAR_FILE, 0, nr::RIGHTS_RO_FILE),
                    None => return Some(nr::EBADF),
                };
                // What `path_open` beneath a directory may ask: a file's
                // read-only rights, or a directory's; and `fd_write`, so an
                // open for writing asks for it (libc masks the rights it
                // asks by these) and is refused, ENOTCAPABLE, rather than
                // opened read-only.
                let inherit = if kind == nr::FILETYPE_DIRECTORY { nr::RIGHTS_RO_FILE | nr::RIGHTS_RO_DIR | nr::RIGHT_FD_WRITE } else { 0 };
                let mut b = [0u8; nr::FDSTAT_SIZE as usize];
                if let Some(t) = b.get_mut(0) {
                    *t = kind;
                }
                for (d, s) in b.iter_mut().skip(2).zip(flags.to_le_bytes()) {
                    *d = s;
                }
                for (d, s) in b.iter_mut().skip(8).zip(rights.to_le_bytes()) {
                    *d = s;
                }
                for (d, s) in b.iter_mut().skip(16).zip(inherit.to_le_bytes()) {
                    *d = s;
                }
                if sys::write_user(pm, a[1], nr::FDSTAT_SIZE, &b) { nr::SUCCESS } else { nr::EFAULT }
            }
            // A granted directory: its GUEST name's length, then the name.
            nr::FD_PRESTAT_GET => match self.cap.get(a[0]) {
                Some(Fd::Dir { name: Some(n), .. }) => {
                    let mut b = [0u8; nr::PRESTAT_SIZE as usize];
                    for (d, s) in b.iter_mut().skip(8).zip((n.len() as u64).to_le_bytes()) {
                        *d = s;
                    }
                    if sys::write_user(pm, a[1], nr::PRESTAT_SIZE, &b) { nr::SUCCESS } else { nr::EFAULT }
                }
                // Open but no preopened directory (a listener, a link, an
                // opened file): NOTSUP, so wasi-libc's scan for preopens
                // (patch.py) goes on past it; EBADF ends the scan.
                Some(_) => nr::ENOTSUP,
                None => nr::EBADF,
            },
            nr::FD_PRESTAT_DIR_NAME => match self.cap.get(a[0]) {
                Some(Fd::Dir { name: Some(n), .. }) if a[2] < n.len() as u64 => nr::EINVAL,
                Some(Fd::Dir { name: Some(n), .. }) => {
                    if sys::write_user(pm, a[1], n.len() as u64, n.as_bytes()) { nr::SUCCESS } else { nr::EFAULT }
                }
                _ => nr::EBADF,
            },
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

/// The most bytes one `fd_read` or `fd_pread` of a file moves.
const FILE_IO: u64 = 1 << 20;

/// A path's inode number for `filestat`: a hash of its path (FNV-1a), the
/// same for the same file, never 0.
fn ino(path: &str) -> u64 {
    path.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)).max(1)
}

/// Write a `filestat` (`kind`, size, inode) at `at`: one link, no device,
/// no times (the files do not say when they changed).
fn write_filestat(pm: &crate::mmu::PageMap, at: u64, (kind, size, ino): (u8, u64, u64)) -> u64 {
    let mut b = [0u8; nr::FILESTAT_SIZE as usize];
    for (o, v) in [(8usize, ino), (24, 1), (32, size)] {
        for (d, s) in b.iter_mut().skip(o).zip(v.to_le_bytes()) {
            *d = s;
        }
    }
    if let Some(t) = b.get_mut(16) {
        *t = kind;
    }
    if sys::write_user(pm, at, nr::FILESTAT_SIZE, &b) { nr::SUCCESS } else { nr::EFAULT }
}

impl Proc {
    /// The path `[ptr, ptr + len)` names beneath directory descriptor `fd`:
    /// resolved lexically from the directory (`vfs::normalize`, the
    /// verified `policy::normalize`, as if the directory were the root), so
    /// never above it, whatever its `..`.
    fn beneath(&self, fd: u64, ptr: u64, len: u64) -> Result<String, u64> {
        let base = match self.cap.get(fd) {
            Some(Fd::Dir { path, .. }) => path.clone(),
            Some(_) => return Err(nr::ENOTDIR),
            None => return Err(nr::EBADF),
        };
        if len > nr::PATH_MAX {
            return Err(nr::ENAMETOOLONG);
        }
        let raw = sys::read_user(crate::cur_pm(), ptr, len).ok_or(nr::EFAULT)?;
        if raw.contains(&0) {
            return Err(nr::EINVAL);
        }
        let rel = String::from_utf8(raw).map_err(|_| nr::EINVAL)?;
        let rel = crate::vfs::normalize(&alloc::format!("/{rel}"));
        Ok(match (base.as_str(), rel.as_str()) {
            (_, "/") => base,
            ("/", _) => rel,
            _ => alloc::format!("{base}{rel}"),
        })
    }

    /// `path_open`, its nine arguments as a block at `blk` (`nr.rs`): fd,
    /// dirflags, path, path length, oflags, rights, inheriting rights,
    /// fdflags, where the new descriptor goes. Read-only: anything that
    /// would create, truncate, append or write is ENOTCAPABLE.
    fn path_open(&mut self, blk: u64) -> u64 {
        let pm = crate::cur_pm();
        let Some(raw) = sys::read_user(pm, blk, 72) else { return nr::EFAULT };
        let arg = |i: usize| raw.get(i.saturating_mul(8)..i.saturating_mul(8).saturating_add(8)).and_then(|b| <[u8; 8]>::try_from(b).ok()).map_or(0, u64::from_le_bytes);
        let (fd, ptr, len, oflags, rights, fdflags, out) = (arg(0), arg(2), arg(3), arg(4), arg(5), arg(7), arg(8));
        let path = match self.beneath(fd, ptr, len) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if oflags & (nr::OFLAGS_CREAT | nr::OFLAGS_TRUNC | nr::OFLAGS_EXCL) != 0 || fdflags & nr::FDFLAGS_APPEND != 0 || rights & !(nr::RIGHTS_RO_FILE | nr::RIGHTS_RO_DIR) != 0 {
            return nr::ENOTCAPABLE;
        }
        if oflags & !nr::OFLAGS_DIRECTORY != 0 {
            return nr::EINVAL;
        }
        let Some(st) = self.fds.vfs.stat(&path) else { return nr::ENOENT };
        if oflags & nr::OFLAGS_DIRECTORY != 0 && !st.dir {
            return nr::ENOTDIR;
        }
        if !crate::user_can(out, 4, true) {
            return nr::EFAULT;
        }
        let f = if st.dir { Fd::Dir { path, name: None } } else { Fd::File { path, pos: 0 } };
        match self.cap.fds.insert(f) {
            Ok(n) if abi::write_u32(pm, out, n as u32) => nr::SUCCESS,
            Ok(n) => {
                let _ = self.cap.fds.remove(n);
                nr::EFAULT
            }
            Err(_) => nr::EMFILE,
        }
    }

    /// Read file `path` from `off` into the iovecs at `iov` (`cnt` of
    /// them), at most `FILE_IO` bytes; the count goes to `nread`. The bytes
    /// read.
    fn file_read(&self, path: &str, off: u64, iov: u64, cnt: u64, nread: u64) -> Result<u64, u64> {
        let pm = crate::cur_pm();
        if !crate::user_can(nread, 8, true) {
            return Err(nr::EFAULT);
        }
        let v = abi::read_iovecs(pm, iov, cnt, 1024).map_err(|e| from_linux(e.wrapping_neg()))?;
        let mut total = 0u64;
        for (base, len) in v {
            let want = len.min(FILE_IO.saturating_sub(total));
            if want == 0 {
                break;
            }
            let Some(b) = self.fds.vfs.read(path, off.saturating_add(total), want as usize) else {
                return Err(if total == 0 { nr::ENOENT } else { break });
            };
            if !b.is_empty() && !sys::write_user(pm, base, b.len() as u64, &b) {
                return Err(nr::EFAULT);
            }
            total = total.saturating_add(b.len() as u64);
            if (b.len() as u64) < want {
                break;
            }
        }
        if abi::write_u64(pm, nread, total) { Ok(total) } else { Err(nr::EFAULT) }
    }

    /// `fd_readdir` of directory `path` into `[buf, buf + len)`, from entry
    /// `cookie` (the entries in name order, `.` and `..` first): each a
    /// `dirent` then its name, the last cut at the buffer's end as WASI
    /// says; the bytes used go to `used`.
    fn readdir(&self, path: &str, buf: u64, len: u64, cookie: u64, used: u64) -> u64 {
        let pm = crate::cur_pm();
        let mut names: Vec<(String, bool)> = Vec::new();
        names.push((String::from("."), true));
        names.push((String::from(".."), true));
        names.extend(self.fds.vfs.list(path));
        let mut out: Vec<u8> = Vec::new();
        // An index of our own, not enumerate (whose counter is checked).
        let mut i = cookie;
        while let Some((name, dir)) = usize::try_from(i).ok().and_then(|j| names.get(j)) {
            if out.len() as u64 >= len {
                break;
            }
            let child = if path == "/" { alloc::format!("/{name}") } else { alloc::format!("{path}/{name}") };
            let mut d = [0u8; nr::DIRENT_SIZE as usize];
            let next = (i as u64).saturating_add(1);
            for (o, v) in [(0usize, next), (8, ino(&child))] {
                for (dst, s) in d.iter_mut().skip(o).zip(v.to_le_bytes()) {
                    *dst = s;
                }
            }
            for (dst, s) in d.iter_mut().skip(16).zip((name.len() as u32).to_le_bytes()) {
                *dst = s;
            }
            if let Some(t) = d.get_mut(20) {
                *t = if *dir { nr::FILETYPE_DIRECTORY } else { nr::FILETYPE_REGULAR_FILE };
            }
            out.extend_from_slice(&d);
            out.extend_from_slice(name.as_bytes());
            i = next;
        }
        out.truncate(usize::try_from(len).unwrap_or(usize::MAX));
        if !sys::write_user(pm, buf, out.len() as u64, &out) {
            return nr::EFAULT;
        }
        put_u64(used, out.len() as u64)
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

/// A call on a link has to wait (`link_recv`, `link_send`).
const WAIT: u64 = u64::MAX;

/// The most bytes one read or write on a link moves.
const LINK_IO: u64 = 1 << 20;

/// Read from link `id` (the accepting end) into the iovecs at `iov`: the
/// bytes read (0: the other end is done), or `Err(WAIT)`.
fn link_recv(owner: u8, id: usize, nonblock: bool, iov: u64, cnt: u64) -> Result<u64, u64> {
    let pm = crate::cur_pm();
    let v = abi::read_iovecs(pm, iov, cnt, 64).map_err(|e| from_linux(e.wrapping_neg()))?;
    // Every buffer must be the task's before a byte is taken.
    if v.iter().any(|&(b, l)| !crate::user_can(b, l, true)) {
        return Err(nr::EFAULT);
    }
    let want = v.iter().fold(0u64, |t, &(_, l)| t.saturating_add(l)).min(LINK_IO);
    if want == 0 {
        return Ok(0);
    }
    match crate::links::read(owner, id, crate::links::ACCEPTOR, want as usize) {
        crate::links::Read::Data(d) => {
            let mut at = 0usize;
            for (b, l) in v {
                let Some(piece) = d.get(at..at.saturating_add(l as usize).min(d.len())) else { break };
                if piece.is_empty() {
                    break;
                }
                // Checked writable above.
                let _ = sys::write_user(pm, b, piece.len() as u64, piece);
                at = at.saturating_add(piece.len());
            }
            Ok(d.len() as u64)
        }
        crate::links::Read::End | crate::links::Read::Refused => Ok(0),
        crate::links::Read::Wait if nonblock => Err(nr::EAGAIN),
        crate::links::Read::Wait => Err(WAIT),
        crate::links::Read::Bad => Err(nr::EBADF),
    }
}

/// Write the iovecs at `iov` to link `id` (the accepting end), as much as
/// it has room for: the bytes written, or `Err(WAIT)` while it has none.
fn link_send(owner: u8, id: usize, nonblock: bool, iov: u64, cnt: u64) -> Result<u64, u64> {
    let pm = crate::cur_pm();
    let v = abi::read_iovecs(pm, iov, cnt, 64).map_err(|e| from_linux(e.wrapping_neg()))?;
    let room = match crate::links::room(owner, id, crate::links::ACCEPTOR) {
        None => return Err(nr::EPIPE),
        Some(0) if nonblock => return Err(nr::EAGAIN),
        Some(0) => return Err(WAIT),
        Some(r) => r as u64,
    };
    let mut bytes: Vec<u8> = Vec::new();
    for (b, l) in v {
        let take = l.min(room.saturating_sub(bytes.len() as u64));
        if take == 0 {
            break;
        }
        let Some(d) = sys::read_user(pm, b, take) else { return Err(nr::EFAULT) };
        bytes.extend_from_slice(&d);
    }
    crate::links::write(owner, id, crate::links::ACCEPTOR, &bytes).map(|n| n as u64).ok_or(nr::EPIPE)
}
