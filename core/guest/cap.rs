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
use crate::{abi, arch, sys, TNext};

#[path = "linux/capabi/src/nr.rs"]
pub mod nr;

/// What a descriptor is (the verified table's, `src/captab.rs`).
pub use crate::captab::Fd;

/// A task's descriptors: the only things it can name.
pub struct Caps {
    /// Verified (`src/captab.rs`): every directory and file in it is at or
    /// beneath one the task was granted.
    t: crate::captab::Caps,
    /// The threads waiting in `poll_oneoff`, and when each began: a
    /// relative clock counts from there, however often the call is tried.
    polls: Vec<(usize, u64)>,
    /// Its outgoing requests since it last accepted one (verified
    /// `fetch::Fetches`): none until a run accepts a request.
    fetches: crate::fetch::Fetches,
    /// Its calls to other functions since it last accepted a request
    /// (`call_open`; the same verified count, its cap `nr::CALL_MAX` for a
    /// registry run whose line says `call=`, else 0).
    calls: crate::fetch::Fetches,
    /// Its object calls (`obj_open`) since it last accepted a request,
    /// counted the same way (verified `fetch::Fetches`) against its
    /// tenant's `obj=`.
    objs: crate::fetch::Fetches,
    /// Its database calls (`db_open`) since it last accepted a request,
    /// counted the same way, its cap `nr::DB_MAX` for a registry run whose
    /// line says `db`, else 0.
    dbs: crate::fetch::Fetches,
    /// The files of its run's `/tmp` it holds open: (descriptor, the
    /// file's number in `tmp::Tmp`). A descriptor follows its file, not
    /// its name (`guest/tmp.rs`).
    tmp_ids: Vec<(u64, usize)>,
}

/// A path the table holds, as the filesystem view takes it. Every one came
/// from a `str` (`grant_dirs`) or from whole components of one (`beneath`),
/// so is UTF-8; one that is not names nothing.
fn text(p: &[u8]) -> Option<&str> {
    core::str::from_utf8(p).ok()
}

impl Caps {
    /// A task's table at its start: its three standard streams. `own`: it
    /// runs its own TCP (`tcp=own`), the only table that may open its
    /// network descriptor (verified `captab::Caps::net`).
    pub fn new(own: bool) -> Caps {
        Caps { t: crate::captab::Caps::new(own), polls: Vec::new(), fetches: crate::fetch::Fetches::none(), calls: crate::fetch::Fetches::none(), objs: crate::fetch::Fetches::none(), dbs: crate::fetch::Fetches::none(), tmp_ids: Vec::new() }
    }

    /// A clone's table (`linux::Proc::for_clone`): the template's where it
    /// froze, descriptor for descriptor, each listener replaced by the
    /// clone's own copy of it (`listener`: `links::copy_of`). Anything
    /// else is dropped: a link end is the template's connection (a template
    /// freezes holding none), and a listener with no copy is not the
    /// clone's to accept on (verified `captab::Caps::for_clone`).
    pub fn for_clone(&self, own: bool, listener: impl Fn(usize) -> Option<usize>) -> Caps {
        let copies: Vec<(usize, usize)> = self.t.listener_ids().into_iter().filter_map(|li| listener(li).map(|c| (li, c))).collect();
        Caps { t: self.t.for_clone(&copies, own), polls: Vec::new(), fetches: crate::fetch::Fetches::none(), calls: crate::fetch::Fetches::none(), objs: crate::fetch::Fetches::none(), dbs: crate::fetch::Fetches::none(), tmp_ids: Vec::new() }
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
        let n = self.t.len();
        let mut v = Vec::new();
        v.extend_from_slice(&u16::try_from(n).ok()?.to_le_bytes());
        let str = |v: &mut Vec<u8>, s: &[u8]| -> Option<()> {
            v.extend_from_slice(&u16::try_from(s.len()).ok()?.to_le_bytes());
            v.extend_from_slice(s);
            Some(())
        };
        for i in 0..n {
            match self.t.get(i as u64) {
                None => v.push(0),
                Some(Fd::Stdin) => v.push(1),
                Some(Fd::Stdout) => v.push(2),
                Some(Fd::Stderr) => v.push(3),
                Some(&Fd::Listener { li, nonblock }) => {
                    let ord = listeners.iter().position(|&l| l == li)?;
                    v.extend_from_slice(&[4, u8::try_from(ord).ok()?, nonblock as u8]);
                }
                Some(Fd::Dir { path, name, write }) => {
                    // 7: with the write right (`/tmp`, or beneath it).
                    v.push(if *write { 7 } else { 5 });
                    str(&mut v, path)?;
                    match name {
                        Some(nm) => {
                            v.push(1);
                            str(&mut v, nm)?;
                        }
                        None => v.push(0),
                    }
                }
                // A file of the run's `/tmp`: its layer's clones start with
                // an empty one, so a layer holding one is not saved.
                Some(Fd::File { write: true, .. }) => return None,
                Some(Fd::File { path, .. }) if text(path).is_some_and(crate::tmp::within) => return None,
                Some(Fd::File { path, pos, .. }) => {
                    v.push(6);
                    str(&mut v, path)?;
                    v.extend_from_slice(&pos.to_le_bytes());
                }
                Some(Fd::Link { .. } | Fd::Conn { .. } | Fd::Net) => return None,
            }
        }
        Some(v)
    }

    /// Nothing at all (a task between runs).
    pub fn none() -> Caps {
        Caps { t: crate::captab::Caps::none(), polls: Vec::new(), fetches: crate::fetch::Fetches::none(), calls: crate::fetch::Fetches::none(), objs: crate::fetch::Fetches::none(), dbs: crate::fetch::Fetches::none(), tmp_ids: Vec::new() }
    }

    fn get(&self, fd: u64) -> Option<&Fd> {
        self.t.get(fd)
    }

    /// The `/tmp` file descriptor `fd` holds open, if it is one.
    fn tmp_id(&self, fd: u64) -> Option<usize> {
        self.tmp_ids.iter().find(|(f, _)| *f == fd).map(|&(_, id)| id)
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

    /// Its descriptors from a saved layer's (verified
    /// `captab::Caps::restore`, against the directories it holds now);
    /// false, and nothing changed, if the bytes are not a table it may
    /// hold.
    pub fn restore_fds(&mut self, b: &[u8], listeners: &[usize]) -> bool {
        match self.cap.t.restore(b, listeners) {
            Some(t) => {
                self.cap = Caps { t, polls: Vec::new(), fetches: crate::fetch::Fetches::none(), calls: crate::fetch::Fetches::none(), objs: crate::fetch::Fetches::none(), dbs: crate::fetch::Fetches::none(), tmp_ids: Vec::new() };
                true
            }
            None => false,
        }
    }

    /// Would a clone of this template, granted `dirs` (`grant_dirs`) and
    /// `/tmp` if `tmp` (`grant_tmp`), take these bytes in `restore_fds`?
    pub fn fds_fit(&self, b: &[u8], listeners: &[usize], dirs: &[(String, String)], tmp: bool) -> bool {
        let mut t = self.cap.t.for_clone(&[], self.own_tcp);
        for (path, name) in dirs {
            let _ = t.grant_dir(path.as_bytes().to_vec(), name.as_bytes().to_vec());
        }
        if tmp {
            let _ = t.grant_tmp(Vec::from(crate::tmp::ROOT), Vec::from(crate::tmp::ROOT));
        }
        t.restore(b, listeners).is_some()
    }

    /// Its listeners (`listen=`), as descriptors 3, 4, ... in order.
    pub fn grant_listeners(&mut self, ls: Vec<usize>) {
        for li in ls {
            let _ = self.cap.t.grant_listener(li);
        }
    }

    /// Its directories (`dir=HOST::GUEST:ro`), read-only, as the next
    /// descriptors in order (after its listeners): `(HOST, GUEST)`, HOST
    /// already normalized and checked to be a directory in its view.
    pub fn grant_dirs(&mut self, dirs: Vec<(String, String)>) {
        for (path, name) in dirs {
            let _ = self.cap.t.grant_dir(path.into_bytes(), name.into_bytes());
        }
    }

    /// Its run's ephemeral files (`tmp=`): an empty `/tmp` of at most `cap`
    /// bytes, and the writable directory that reaches it as the next
    /// descriptor (after its `dir=`s), named `/tmp` (verified
    /// `captab::Caps::grant_tmp`).
    pub fn grant_tmp(&mut self, cap: u64) {
        self.vfs.mount_tmp(cap);
        let _ = self.cap.t.grant_tmp(Vec::from(crate::tmp::ROOT), Vec::from(crate::tmp::ROOT));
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
        16 => nr::EBUSY,
        18 => nr::EXDEV,
        27 => nr::EFBIG,
        20 => nr::ENOTDIR,
        21 => nr::EISDIR,
        22 => nr::EINVAL,
        28 => nr::ENOSPC,
        38 => nr::ENOSYS,
        39 => nr::ENOTEMPTY,
        110 => nr::ETIMEDOUT,
        7 => nr::E2BIG,
        8 => nr::ENOEXEC,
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

/// `region_read` and `region_write` on process `k`'s raw region: the
/// buffer checked whole before the disk is touched, then copied a request
/// at a time through the verified `sys` calls; every sector through the
/// verified `volume::at` (`vol.rs`).
fn region_rw(k: usize, off: u64, buf: u64, len: u64, pn: u64, write: bool) -> u64 {
    if crate::vol::region_size(k).is_none() {
        return nr::ENOTCAPABLE;
    }
    let len = len.min(nr::REGION_IO_MAX);
    if !crate::user_can(pn, 8, true) || (len > 0 && !crate::user_can(buf, len, !write)) {
        return nr::EFAULT;
    }
    if len == 0 {
        return put_u64(pn, 0);
    }
    let pm = crate::cur_pm();
    let r = if write {
        let mut fill = |o: u64, dst: &mut [u8]| match sys::read_user(pm, buf.wrapping_add(o), dst.len() as u64) {
            Some(v) if v.len() == dst.len() => {
                dst.copy_from_slice(&v);
                true
            }
            _ => false,
        };
        crate::vol::region_io(k, off, len, crate::vol::Io::Write(&mut fill))
    } else {
        let mut put = |o: u64, src: &[u8]| sys::write_user(pm, buf.wrapping_add(o), src.len() as u64, src);
        crate::vol::region_io(k, off, len, crate::vol::Io::Read(&mut put))
    };
    if r < 0 {
        return from_linux(r);
    }
    put_u64(pn, r as u64)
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
        // A gateway's own TCP: the calls that reach the network stack.
        nr::NET_CLAIM | nr::NET_TAKE | nr::NET_SEND | nr::NET_BLOCK => {
            let Some(mut p) = crate::proc_mut(k) else { return (ret(nr::ENOSYS), u64::MAX) };
            ret(p.net_call(big, n, a))
        }
        // A control task's and the log shipper's calls: the core's own,
        // gated by the verified envelope (`Shared::control_call`).
        nr::CORE_LOAD..=nr::CORE_CODE => ret(core_call(big, k, n, a)),
        _ => {
            // The entropy device and the disk are the core's: under its lock.
            let held = if matches!(n, nr::RANDOM_GET | nr::REGION_READ | nr::REGION_WRITE) { big.held() } else { None };
            let Some(mut p) = crate::proc_mut(k) else { return (ret(nr::ENOSYS), u64::MAX) };
            p.cpu_us = crate::cpu::run_us(k);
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
                let f = p.cap.get(u64::from(le_u32(s, 16)));
                match f {
                    None => event(&mut out, userdata, nr::EBADF, tag, 0),
                    Some(Fd::Stdin) if read => event(&mut out, userdata, nr::SUCCESS, tag, nr::EVENT_FD_READWRITE_HANGUP),
                    Some(Fd::Stdout | Fd::Stderr) if !read => event(&mut out, userdata, nr::SUCCESS, tag, 0),
                    // A file is always ready, to read or (with the write
                    // right) to write.
                    Some(Fd::File { .. }) => event(&mut out, userdata, nr::SUCCESS, tag, 0),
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
                    Some(Fd::Net) if read => {
                        if crate::netstack::own_pending(k8) {
                            event(&mut out, userdata, nr::SUCCESS, tag, 0);
                        } else {
                            later = true;
                        }
                    }
                    Some(Fd::Link { .. } | Fd::Conn { .. }) => match end_of(f).and_then(|(id, side, _)| crate::links::ready(k8, id, side)) {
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
            nr::FD_WRITE | nr::SOCK_SEND if matches!(self.cap.get(a[0]), Some(Fd::Link { .. } | Fd::Conn { .. })) => {
                let Some((id, side, nonblock)) = end_of(self.cap.get(a[0])) else { return Some(nr::EBADF) };
                let (pn, flags) = if n == nr::SOCK_SEND { (a[4], a[3]) } else { (a[3], 0) };
                if flags != 0 {
                    return Some(nr::ENOTSUP);
                }
                if !crate::user_can(pn, 8, true) {
                    return Some(nr::EFAULT);
                }
                match link_send(self.owner, id, side, nonblock, a[1], a[2]) {
                    Err(WAIT) => return None,
                    Err(e) => e,
                    Ok(k) => put_u64(pn, k),
                }
            }
            nr::FD_READ | nr::SOCK_RECV if matches!(self.cap.get(a[0]), Some(Fd::Link { .. } | Fd::Conn { .. })) => {
                let Some((id, side, nonblock)) = end_of(self.cap.get(a[0])) else { return Some(nr::EBADF) };
                let (pn, flags) = if n == nr::SOCK_RECV { (a[4], a[3]) } else { (a[3], 0) };
                if flags != 0 {
                    return Some(nr::ENOTSUP);
                }
                if !crate::user_can(pn, 8, true) || (n == nr::SOCK_RECV && !crate::user_can(a[5], 2, true)) {
                    return Some(nr::EFAULT);
                }
                match link_recv(self.owner, id, side, nonblock, a[1], a[2]) {
                    Err(WAIT) => return None,
                    Err(e) => e,
                    Ok(k) if n == nr::SOCK_RECV && !sys::write_user(pm, a[5], 2, &[0, 0]) => nr::EFAULT,
                    Ok(k) => put_u64(pn, k),
                }
            }
            nr::LINK_CONNECT => self.link_connect(a[0], a[1], a[2]),
            nr::FETCH_OPEN => self.service_open(a[0], crate::linktab::SVC_EGRESS),
            nr::CALL_OPEN => self.call_open(a[0], a[1], a[2]),
            nr::OBJ_OPEN => self.service_open(a[0], crate::linktab::SVC_OBJECTS),
            nr::DB_OPEN => self.service_open(a[0], crate::linktab::SVC_DB),
            nr::REGION_SIZE => match crate::vol::region_size(self.owner as usize) {
                Some(b) => put_u64(a[0], b),
                None => nr::ENOTCAPABLE,
            },
            nr::REGION_READ | nr::REGION_WRITE => {
                if held.is_none() {
                    return Some(nr::EIO);
                }
                region_rw(self.owner as usize, a[0], a[1], a[2], a[3], n == nr::REGION_WRITE)
            }
            nr::NET_OPEN => {
                if !self.own_tcp {
                    return Some(nr::ENOTCAPABLE);
                }
                if !crate::user_can(a[0], 4, true) {
                    return Some(nr::EFAULT);
                }
                match self.cap.t.net() {
                    Some(fd) if abi::write_u32(pm, a[0], fd as u32) => nr::SUCCESS,
                    Some(fd) => {
                        let _ = self.cap.t.close(fd as u64);
                        nr::EFAULT
                    }
                    None => nr::EMFILE,
                }
            }
            nr::NET_INFO => {
                if !matches!(self.cap.get(a[0]), Some(Fd::Net)) {
                    return Some(if self.cap.get(a[0]).is_some() { nr::ENOTCAPABLE } else { nr::EBADF });
                }
                from_linux(self.own_call(&mut None, 0x1008, [a[1], 0, 0, 0, 0, 0]))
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
                let owner = self.owner;
                let Some(id) = crate::links::accept(owner, li) else {
                    // A spent copy (`links::spent`) is given nothing more:
                    // waiting for it would be forever.
                    return if nonblock || crate::links::spent(owner, li) { Some(nr::EAGAIN) } else { None };
                };
                // A run took a request: its outgoing requests count from
                // here, up to its tenant's `fetch=` (0 for any other task).
                self.cap.fetches.start(crate::fetch_cap_of(owner));
                self.cap.calls.start(crate::call_cap_of(owner));
                self.cap.objs.start(crate::obj_cap_of(owner));
                self.cap.dbs.start(crate::db_cap_of(owner));
                match self.cap.t.accepted(id, a[1] != 0) {
                    Some(fd) if abi::write_u32(pm, a[2], fd as u32) => nr::SUCCESS,
                    Some(fd) => {
                        // Checked writable above; never here.
                        let _ = self.cap.t.close(fd as u64);
                        crate::links::shut(owner, id, crate::links::ACCEPTOR, true);
                        nr::EFAULT
                    }
                    None => {
                        crate::links::shut(owner, id, crate::links::ACCEPTOR, true);
                        nr::EMFILE
                    }
                }
            }
            nr::SOCK_SHUTDOWN => match end_of(self.cap.get(a[0])) {
                Some((id, side, _)) => {
                    if a[1] & !(nr::SDFLAGS_RD | nr::SDFLAGS_WR) != 0 || a[1] == 0 {
                        nr::EINVAL
                    } else if a[1] & nr::SDFLAGS_WR != 0 && !crate::links::shut(self.owner, id, side, false) {
                        nr::EBADF
                    } else {
                        nr::SUCCESS
                    }
                }
                None if self.cap.get(a[0]).is_some() => nr::ENOTSOCK,
                None => nr::EBADF,
            },
            nr::FD_FDSTAT_SET_FLAGS => {
                let nb = a[1] == u64::from(nr::FDFLAGS_NONBLOCK);
                if a[1] != 0 && !nb {
                    return Some(nr::ENOTSUP);
                }
                // A link the task opened is always non-blocking.
                if matches!(self.cap.get(a[0]), Some(Fd::Conn { .. })) {
                    return Some(if nb { nr::SUCCESS } else { nr::ENOTSUP });
                }
                match self.cap.t.set_nonblock(a[0], nb) {
                    Some(true) => nr::SUCCESS,
                    Some(false) if !nb => nr::SUCCESS,
                    Some(false) => nr::ENOTSUP,
                    None => nr::EBADF,
                }
            }
            // A file of the run's `/tmp`, through a descriptor with the
            // write right.
            nr::FD_WRITE if matches!(self.cap.get(a[0]), Some(Fd::File { .. } | Fd::Dir { .. })) => self.file_write(a[0], None, a[1], a[2], a[3]),
            nr::FD_PWRITE => self.file_write(a[0], Some(a[3]), a[1], a[2], a[4]),
            nr::FD_FILESTAT_SET_SIZE => match self.writable_file(a[0]) {
                Ok(id) => self.tmp_do(|t| t.truncate(id, a[1])),
                Err(e) => e,
            },
            nr::FD_ALLOCATE => match self.writable_file(a[0]) {
                Ok(id) => {
                    let Some(end) = a[1].checked_add(a[2]) else { return Some(nr::EFBIG) };
                    let size = self.vfs.tmp().and_then(|t| t.size(id)).unwrap_or(0);
                    if end <= size { nr::SUCCESS } else { self.tmp_do(|t| t.truncate(id, end)) }
                }
                Err(e) => e,
            },
            // The files are in memory: nothing to wait for.
            nr::FD_SYNC | nr::FD_DATASYNC => match self.cap.get(a[0]) {
                Some(Fd::File { .. } | Fd::Dir { .. }) => nr::SUCCESS,
                Some(_) => nr::EINVAL,
                None => nr::EBADF,
            },
            // No times are kept: setting them changes nothing, but only
            // in the run's `/tmp`.
            nr::FD_FILESTAT_SET_TIMES => match self.cap.get(a[0]) {
                Some(Fd::File { path, .. } | Fd::Dir { path, .. }) if text(path).is_some_and(|p| self.vfs.in_tmp(p)) => nr::SUCCESS,
                Some(Fd::File { .. } | Fd::Dir { .. }) => nr::ENOTCAPABLE,
                Some(_) => nr::EINVAL,
                None => nr::EBADF,
            },
            nr::PATH_FILESTAT_SET_TIMES => {
                let Some(raw) = sys::read_user(pm, a[0], 56) else { return Some(nr::EFAULT) };
                let arg = |i: usize| le_u64(&raw, i.saturating_mul(8));
                match self.beneath_w(arg(0), arg(2), arg(3)) {
                    Ok(path) if self.vfs.stat(&path).is_some() => nr::SUCCESS,
                    Ok(_) => nr::ENOENT,
                    Err(e) => e,
                }
            }
            nr::PATH_CREATE_DIRECTORY => match self.beneath_w(a[0], a[1], a[2]) {
                Ok(path) => self.tmp_do(|t| t.mkdir(&path)),
                Err(e) => e,
            },
            nr::PATH_UNLINK_FILE => match self.beneath_w(a[0], a[1], a[2]) {
                Ok(path) => self.tmp_do(|t| t.unlink(&path)),
                Err(e) => e,
            },
            nr::PATH_REMOVE_DIRECTORY => match self.beneath_w(a[0], a[1], a[2]) {
                Ok(path) => self.tmp_do(|t| t.rmdir(&path)),
                Err(e) => e,
            },
            nr::PATH_RENAME => {
                let from = match self.beneath_w(a[0], a[1], a[2]) {
                    Ok(p) => p,
                    Err(e) => return Some(e),
                };
                match self.beneath_w(a[3], a[4], a[5]) {
                    Ok(to) => self.tmp_do(|t| t.rename(&from, &to)),
                    Err(e) => e,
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
                Some(Fd::File { pos, .. }) => {
                    let pos = *pos;
                    let src = self.src(a[0]);
                    match self.file_read(&src, pos, a[1], a[2], a[3]) {
                        Ok(n) => {
                            self.cap.t.set_pos(a[0], pos.saturating_add(n));
                            nr::SUCCESS
                        }
                        Err(e) => e,
                    }
                }
                Some(Fd::Dir { .. }) => nr::EISDIR,
                _ => nr::EBADF,
            },
            nr::FD_PREAD => match self.cap.get(a[0]) {
                Some(Fd::File { .. }) => {
                    let src = self.src(a[0]);
                    self.file_read(&src, a[3], a[1], a[2], a[4]).err().unwrap_or(nr::SUCCESS)
                }
                Some(Fd::Dir { .. }) => nr::EISDIR,
                Some(_) => nr::ESPIPE,
                None => nr::EBADF,
            },
            nr::FD_SEEK => {
                let (size, pos) = match self.cap.get(a[0]) {
                    Some(Fd::File { pos, .. }) => (self.src_stat(&self.src(a[0])).map_or(0, |st| st.1), *pos),
                    Some(Fd::Dir { .. }) => return Some(nr::EISDIR),
                    Some(_) => return Some(nr::ESPIPE),
                    None => return Some(nr::EBADF),
                };
                let from = match a[2] {
                    nr::WHENCE_SET => 0,
                    nr::WHENCE_CUR => pos,
                    nr::WHENCE_END => size,
                    _ => return Some(nr::EINVAL),
                };
                let to = i128::from(from).saturating_add(i128::from(a[1] as i64));
                let Ok(to) = u64::try_from(to) else { return Some(nr::EINVAL) };
                self.cap.t.set_pos(a[0], to);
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
                    Some(Fd::File { .. }) => match self.src_stat(&self.src(a[0])) {
                        Some((_, size, ino)) => (nr::FILETYPE_REGULAR_FILE, size, ino),
                        None => return Some(nr::EBADF),
                    },
                    Some(Fd::Dir { path, .. }) => match text(path).and_then(|p| self.vfs.stat(p)) {
                        Some(st) => (if st.dir { nr::FILETYPE_DIRECTORY } else { nr::FILETYPE_REGULAR_FILE }, st.size, ino(path)),
                        None => return Some(nr::ENOENT),
                    },
                    Some(Fd::Stdin | Fd::Stdout | Fd::Stderr) => (nr::FILETYPE_CHARACTER_DEVICE, 0, 0),
                    Some(Fd::Listener { .. } | Fd::Link { .. } | Fd::Conn { .. }) => (nr::FILETYPE_SOCKET_STREAM, 0, 0),
                    Some(Fd::Net) => (nr::FILETYPE_UNKNOWN, 0, 0),
                    None => return Some(nr::EBADF),
                };
                write_filestat(pm, a[1], st)
            }
            nr::PATH_FILESTAT_GET => {
                let path = match self.beneath(a[0], a[2], a[3]) {
                    Ok(p) => p,
                    Err(e) => return Some(e),
                };
                match self.vfs.stat(&path) {
                    Some(st) => write_filestat(pm, a[4], (if st.dir { nr::FILETYPE_DIRECTORY } else { nr::FILETYPE_REGULAR_FILE }, st.size, self.ino_at(&path))),
                    None => nr::ENOENT,
                }
            }
            nr::PATH_OPEN => return Some(self.path_open(a[0])),
            nr::FD_READDIR => {
                let Some(Fd::Dir { path, .. }) = self.cap.get(a[0]) else {
                    return Some(if self.cap.get(a[0]).is_some() { nr::ENOTDIR } else { nr::EBADF });
                };
                let path = String::from(text(path).unwrap_or_default());
                self.readdir(&path, a[1], a[2], a[3], a[4])
            }
            nr::FD_CLOSE => match self.cap.t.close(a[0]) {
                Some(Fd::File { .. }) => {
                    if let Some(id) = self.cap.tmp_id(a[0]) {
                        self.cap.tmp_ids.retain(|(f, _)| *f != a[0]);
                        if let Some(t) = self.vfs.tmp_mut() {
                            t.close(id);
                        }
                    }
                    nr::SUCCESS
                }
                Some(Fd::Link { id, .. }) => {
                    crate::links::shut(self.owner, id, crate::links::ACCEPTOR, true);
                    nr::SUCCESS
                }
                Some(Fd::Conn { id }) => {
                    crate::links::shut(self.owner, id, crate::links::CONNECTOR, true);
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
                    Some(Fd::Conn { .. }) => (
                        nr::FILETYPE_SOCKET_STREAM,
                        nr::FDFLAGS_NONBLOCK,
                        nr::RIGHT_FD_READ | nr::RIGHT_FD_WRITE | nr::RIGHT_POLL_FD_READWRITE | nr::RIGHT_SOCK_SHUTDOWN,
                    ),
                    Some(Fd::Net) => (nr::FILETYPE_UNKNOWN, 0, nr::RIGHT_POLL_FD_READWRITE),
                    Some(Fd::Dir { write: true, .. }) => (nr::FILETYPE_DIRECTORY, 0, nr::RIGHTS_RW_DIR),
                    Some(Fd::Dir { .. }) => (nr::FILETYPE_DIRECTORY, 0, nr::RIGHTS_RO_DIR),
                    Some(Fd::File { write: true, append, .. }) => (nr::FILETYPE_REGULAR_FILE, if *append { nr::FDFLAGS_APPEND as u16 } else { 0 }, nr::RIGHTS_RW_FILE),
                    Some(Fd::File { .. }) => (nr::FILETYPE_REGULAR_FILE, 0, nr::RIGHTS_RO_FILE),
                    None => return Some(nr::EBADF),
                };
                // What `path_open` beneath a directory may ask: a file's
                // read-only rights, or a directory's; and `fd_write`, so an
                // open for writing asks for it (libc masks the rights it
                // asks by these) and is refused, ENOTCAPABLE, rather than
                // opened read-only. Beneath a writable one (`/tmp`): a
                // writable file's or directory's.
                let inherit = match self.cap.get(a[0]) {
                    Some(Fd::Dir { write: true, .. }) => nr::RIGHTS_RW_FILE | nr::RIGHTS_RW_DIR,
                    Some(Fd::Dir { .. }) => nr::RIGHTS_RO_FILE | nr::RIGHTS_RO_DIR | nr::RIGHT_FD_WRITE,
                    _ => 0,
                };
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
                    if sys::write_user(pm, a[1], n.len() as u64, n) { nr::SUCCESS } else { nr::EFAULT }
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

/// The most bytes one `fd_read`, `fd_pread`, `fd_write` or `fd_pwrite` of
/// a file moves.
const FILE_IO: u64 = 1 << 20;

/// Where a file descriptor's bytes are (`Proc::src`).
enum Src {
    /// A read-only file of the task's view, by path.
    Path(String),
    /// A file of the run's `/tmp`, by its number (`tmp.rs`).
    Tmp(usize),
    /// A `/tmp` path it holds no number for.
    Gone,
}

/// The inode of `/tmp` file `id`: its own range, never 0.
fn tmp_ino(id: usize) -> u64 {
    0x7470_0000_0000_0000 | (id as u64).saturating_add(1)
}

/// A path's inode number for `filestat`: a hash of its path (FNV-1a), the
/// same for the same file, never 0.
fn ino(path: &[u8]) -> u64 {
    path.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3)).max(1)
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
        match self.cap.get(fd) {
            Some(Fd::Dir { .. }) => {}
            Some(_) => return Err(nr::ENOTDIR),
            None => return Err(nr::EBADF),
        }
        if len > nr::PATH_MAX {
            return Err(nr::ENAMETOOLONG);
        }
        let raw = sys::read_user(crate::cur_pm(), ptr, len).ok_or(nr::EFAULT)?;
        if raw.contains(&0) || core::str::from_utf8(&raw).is_err() {
            return Err(nr::EINVAL);
        }
        let path = match self.cap.t.beneath(fd, &raw) {
            Ok(p) => p,
            Err(true) => return Err(nr::ENOTDIR),
            Err(false) => return Err(nr::EBADF),
        };
        // Checked as `open` will (verified `captab::Caps::admits`), so
        // nothing is looked up that the task could not open.
        if !self.cap.t.admits(&path) {
            return Err(nr::ENOTCAPABLE);
        }
        String::from_utf8(path).map_err(|_| nr::EINVAL)
    }

    /// `path_open`, its nine arguments as a block at `blk` (`nr.rs`): fd,
    /// dirflags, path, path length, oflags, rights, inheriting rights,
    /// fdflags, where the new descriptor goes. Beneath a read-only
    /// directory, read-only: anything that would create, truncate, append
    /// or write is ENOTCAPABLE. Beneath a writable one (`/tmp`, `tmp=`), a
    /// file may be created, truncated and opened for writing, in the run's
    /// own ephemeral store (`tmp.rs`); the new descriptor has the write
    /// right only if one was asked for (and the verified table gives it
    /// only beneath a directory granted writable, `captab::Caps::open`).
    fn path_open(&mut self, blk: u64) -> u64 {
        let pm = crate::cur_pm();
        let Some(raw) = sys::read_user(pm, blk, 72) else { return nr::EFAULT };
        let arg = |i: usize| raw.get(i.saturating_mul(8)..i.saturating_mul(8).saturating_add(8)).and_then(|b| <[u8; 8]>::try_from(b).ok()).map_or(0, u64::from_le_bytes);
        let (fd, ptr, len, oflags, rights, fdflags, out) = (arg(0), arg(2), arg(3), arg(4), arg(5), arg(7), arg(8));
        let path = match self.beneath(fd, ptr, len) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let dir_w = matches!(self.cap.get(fd), Some(Fd::Dir { write: true, .. }));
        let (create, excl, trunc, append) = (oflags & nr::OFLAGS_CREAT != 0, oflags & nr::OFLAGS_EXCL != 0, oflags & nr::OFLAGS_TRUNC != 0, fdflags & nr::FDFLAGS_APPEND != 0);
        let changes = create || excl || trunc || append || rights & nr::RIGHTS_FILE_WRITE != 0;
        let allowed = if dir_w { nr::RIGHTS_RW_FILE | nr::RIGHTS_RW_DIR } else { nr::RIGHTS_RO_FILE | nr::RIGHTS_RO_DIR };
        if (changes && !dir_w) || rights & !allowed != 0 {
            return nr::ENOTCAPABLE;
        }
        if oflags & !(nr::OFLAGS_CREAT | nr::OFLAGS_DIRECTORY | nr::OFLAGS_EXCL | nr::OFLAGS_TRUNC) != 0 {
            return nr::EINVAL;
        }
        if !crate::user_can(out, 4, true) {
            return nr::EFAULT;
        }
        if self.vfs.in_tmp(&path) {
            return self.tmp_open(path, dir_w, oflags, rights, append, out);
        }
        if changes {
            // A writable directory outside `/tmp`: there is none.
            return nr::ENOTCAPABLE;
        }
        let Some(st) = self.vfs.stat(&path) else { return nr::ENOENT };
        if oflags & nr::OFLAGS_DIRECTORY != 0 && !st.dir {
            return nr::ENOTDIR;
        }
        match self.cap.t.open(path.into_bytes(), st.dir, false, false) {
            Ok(n) if abi::write_u32(pm, out, n as u32) => nr::SUCCESS,
            Ok(n) => {
                let _ = self.cap.t.close(n as u64);
                nr::EFAULT
            }
            Err(true) => nr::ENOTCAPABLE,
            Err(false) => nr::EMFILE,
        }
    }

    /// `path_open` of `path` in the run's `/tmp` (checked by `path_open`:
    /// `dir_w` says whether the directory it was named from has the write
    /// right, and only then are `oflags` or `rights` that change anything
    /// here).
    fn tmp_open(&mut self, path: String, dir_w: bool, oflags: u64, rights: u64, append: bool, out: u64) -> u64 {
        let how = crate::tmp::How { create: oflags & nr::OFLAGS_CREAT != 0, excl: oflags & nr::OFLAGS_EXCL != 0, trunc: oflags & nr::OFLAGS_TRUNC != 0, dir: oflags & nr::OFLAGS_DIRECTORY != 0 };
        let Some(t) = self.vfs.tmp_mut() else { return nr::ENOENT };
        let node = match t.open(&path, how) {
            Ok(n) => n,
            Err(e) => return from_linux(e.wrapping_neg()),
        };
        let (dir, write, id) = match node {
            crate::tmp::Node::Dir if rights & nr::RIGHTS_FILE_WRITE != 0 || append => return nr::EISDIR,
            crate::tmp::Node::Dir => (true, dir_w && rights & nr::RIGHTS_DIR_WRITE != 0, None),
            crate::tmp::Node::File(id) => (false, dir_w && rights & nr::RIGHTS_FILE_WRITE != 0, Some(id)),
        };
        let undo = |p: &mut Proc| {
            if let (Some(id), Some(t)) = (id, p.vfs.tmp_mut()) {
                t.close(id);
            }
        };
        match self.cap.t.open(path.into_bytes(), dir, write, append) {
            Ok(n) => {
                if let Some(id) = id {
                    self.cap.tmp_ids.retain(|(f, _)| *f != n as u64);
                    self.cap.tmp_ids.push((n as u64, id));
                }
                if abi::write_u32(crate::cur_pm(), out, n as u32) {
                    nr::SUCCESS
                } else {
                    // Checked writable above; never here.
                    let _ = self.cap.t.close(n as u64);
                    self.cap.tmp_ids.retain(|(f, _)| *f != n as u64);
                    undo(self);
                    nr::EFAULT
                }
            }
            Err(e) => {
                undo(self);
                if e { nr::ENOTCAPABLE } else { nr::EMFILE }
            }
        }
    }

    /// Where file descriptor `fd`'s bytes are: a file of the run's `/tmp`
    /// by its number, or a read-only file by its path; `Gone` for a `/tmp`
    /// path it holds no number for (a template's, which its clone's empty
    /// `/tmp` does not have).
    fn src(&self, fd: u64) -> Src {
        if let Some(id) = self.cap.tmp_id(fd) {
            return Src::Tmp(id);
        }
        match self.cap.get(fd) {
            Some(Fd::File { path, .. }) => match text(path) {
                Some(p) if !self.vfs.in_tmp(p) => Src::Path(String::from(p)),
                _ => Src::Gone,
            },
            _ => Src::Gone,
        }
    }

    /// A file's kind (false: a file), size and inode.
    fn src_stat(&self, src: &Src) -> Option<(bool, u64, u64)> {
        match src {
            Src::Path(p) => self.vfs.stat(p).map(|st| (st.dir, st.size, ino(p.as_bytes()))),
            Src::Tmp(id) => self.vfs.tmp()?.size(*id).map(|n| (false, n, tmp_ino(*id))),
            Src::Gone => None,
        }
    }

    /// The inode `filestat` gives for `path`: a `/tmp` file's is its
    /// number's, so it is the same through a rename and through `fd`s.
    fn ino_at(&self, path: &str) -> u64 {
        match self.vfs.tmp().filter(|_| self.vfs.in_tmp(path)).and_then(|t| t.stat(path)) {
            Some(st) if !st.dir => tmp_ino(st.id),
            _ => ino(path.as_bytes()),
        }
    }

    /// The `/tmp` file descriptor `fd` holds with the write right: its
    /// number, or the error a write through it gets.
    fn writable_file(&self, fd: u64) -> Result<usize, u64> {
        match self.cap.get(fd) {
            Some(Fd::File { write: true, .. }) => self.cap.tmp_id(fd).ok_or(nr::EBADF),
            Some(Fd::File { .. } | Fd::Dir { .. }) => Err(nr::EBADF),
            Some(_) => Err(nr::EINVAL),
            None => Err(nr::EBADF),
        }
    }

    /// `f` on the run's `/tmp`, its error as WASI's.
    fn tmp_do(&mut self, f: impl FnOnce(&mut crate::tmp::Tmp) -> Result<(), i64>) -> u64 {
        match self.vfs.tmp_mut() {
            Some(t) => match f(t) {
                Ok(()) => nr::SUCCESS,
                Err(e) => from_linux(e.wrapping_neg()),
            },
            None => nr::ENOTCAPABLE,
        }
    }

    /// The path `[ptr, ptr + len)` names beneath directory `fd`, which must
    /// have the write right, as a path the task may change: at or beneath
    /// a directory it was granted writable (verified
    /// `captab::Caps::admits_write`), in its run's `/tmp`.
    fn beneath_w(&self, fd: u64, ptr: u64, len: u64) -> Result<String, u64> {
        match self.cap.get(fd) {
            Some(Fd::Dir { write: true, .. }) => {}
            Some(Fd::Dir { .. }) => return Err(nr::ENOTCAPABLE),
            Some(_) => return Err(nr::ENOTDIR),
            None => return Err(nr::EBADF),
        }
        let path = self.beneath(fd, ptr, len)?;
        if !self.cap.t.admits_write(path.as_bytes()) || !self.vfs.in_tmp(&path) {
            return Err(nr::ENOTCAPABLE);
        }
        Ok(path)
    }

    /// `fd_write` (`at` None: at the descriptor's position, or its file's
    /// end if it appends, and the position moves past what was written) or
    /// `fd_pwrite` (at `at`) of the iovecs at `iov` to a `/tmp` file, at
    /// most `FILE_IO` bytes; the count goes to `nwritten`.
    fn file_write(&mut self, fd: u64, at: Option<u64>, iov: u64, cnt: u64, nwritten: u64) -> u64 {
        let (pos, append) = match self.cap.get(fd) {
            Some(&Fd::File { pos, append, .. }) => (pos, append),
            Some(Fd::Dir { .. }) => return nr::EBADF,
            Some(_) if at.is_some() => return nr::ESPIPE,
            Some(_) => return nr::EBADF,
            None => return nr::EBADF,
        };
        let id = match self.writable_file(fd) {
            Ok(id) => id,
            Err(e) => return e,
        };
        let pm = crate::cur_pm();
        if !crate::user_can(nwritten, 8, true) {
            return nr::EFAULT;
        }
        let v = match abi::read_iovecs(pm, iov, cnt, 1024) {
            Ok(v) => v,
            Err(e) => return from_linux(e.wrapping_neg()),
        };
        let mut bytes: Vec<u8> = Vec::new();
        for (base, len) in v {
            let take = len.min(FILE_IO.saturating_sub(bytes.len() as u64));
            if take == 0 {
                break;
            }
            let Some(d) = sys::read_user(pm, base, take) else { return nr::EFAULT };
            bytes.extend_from_slice(&d);
        }
        let Some(t) = self.vfs.tmp_mut() else { return nr::EBADF };
        let off = match at {
            Some(o) => o,
            None if append => t.size(id).unwrap_or(0),
            None => pos,
        };
        let n = match t.write(id, off, &bytes) {
            Ok(n) => n as u64,
            Err(e) => return from_linux(e.wrapping_neg()),
        };
        if at.is_none() {
            self.cap.t.set_pos(fd, off.saturating_add(n));
        }
        put_u64(nwritten, n)
    }

    /// Read file `src` from `off` into the iovecs at `iov` (`cnt` of
    /// them), at most `FILE_IO` bytes; the count goes to `nread`. The bytes
    /// read.
    fn file_read(&self, src: &Src, off: u64, iov: u64, cnt: u64, nread: u64) -> Result<u64, u64> {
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
            let at = off.saturating_add(total);
            let got = match src {
                Src::Path(path) => self.vfs.read(path, at, want as usize),
                Src::Tmp(id) => self.vfs.tmp().and_then(|t| t.read(*id, at, want as usize)),
                Src::Gone => return Err(nr::EBADF),
            };
            let Some(b) = got else {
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
        names.extend(self.vfs.list(path));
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
            let child_ino = if *dir { ino(child.as_bytes()) } else { self.ino_at(&child) };
            for (o, v) in [(0usize, next), (8, child_ino)] {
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

/// Read from end `side` of link `id` into the iovecs at `iov`: the bytes
/// read (0: the other end is done), or `Err(WAIT)`. The connecting end of a
/// link the core refused (its tenant took no request) reads `CONNREFUSED`.
fn link_recv(owner: u8, id: usize, side: usize, nonblock: bool, iov: u64, cnt: u64) -> Result<u64, u64> {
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
    match crate::links::read(owner, id, side, want as usize) {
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
        crate::links::Read::Refused if side == crate::links::CONNECTOR => Err(nr::ECONNREFUSED),
        crate::links::Read::End | crate::links::Read::Refused => Ok(0),
        crate::links::Read::Wait if nonblock => Err(nr::EAGAIN),
        crate::links::Read::Wait => Err(WAIT),
        crate::links::Read::Bad => Err(nr::EBADF),
    }
}

/// Write the iovecs at `iov` to end `side` of link `id`, as much as it has
/// room for: the bytes written, or `Err(WAIT)` while it has none.
fn link_send(owner: u8, id: usize, side: usize, nonblock: bool, iov: u64, cnt: u64) -> Result<u64, u64> {
    let pm = crate::cur_pm();
    let v = abi::read_iovecs(pm, iov, cnt, 64).map_err(|e| from_linux(e.wrapping_neg()))?;
    let room = match crate::links::room(owner, id, side) {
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
    crate::links::write(owner, id, side, &bytes).map(|n| n as u64).ok_or(nr::EPIPE)
}

/// A link end's number, which end it is, and whether it is non-blocking
/// (a connecting end always is).
fn end_of(f: Option<&Fd>) -> Option<(usize, usize, bool)> {
    match f {
        Some(&Fd::Link { id, nonblock }) => Some((id, crate::links::ACCEPTOR, nonblock)),
        Some(&Fd::Conn { id }) => Some((id, crate::links::CONNECTOR, true)),
        _ => None,
    }
}

// ------------------------------------------------------ a gateway's calls --

impl Proc {
    /// `link_connect(name, len, *fd)`: the connecting end of a link to the
    /// listener `name`, which this task's command line names (`link=`,
    /// checked by the link table: `links::connect`).
    fn link_connect(&mut self, name: u64, len: u64, pfd: u64) -> u64 {
        if len == 0 || len > 64 {
            return nr::EINVAL;
        }
        if !crate::user_can(pfd, 4, true) {
            return nr::EFAULT;
        }
        let Some(n) = sys::read_user(crate::cur_pm(), name, len) else { return nr::EFAULT };
        let owner = self.owner;
        let id = match crate::links::connect(owner, &n) {
            crate::links::Connect::Made(id) => id,
            crate::links::Connect::NotAllowed => return nr::ENOTCAPABLE,
            crate::links::Connect::Full => return nr::EAGAIN,
        };
        match self.cap.t.connected(id) {
            Some(fd) if abi::write_u32(crate::cur_pm(), pfd, fd as u32) => nr::SUCCESS,
            Some(fd) => {
                // Checked writable above; never here.
                let _ = self.cap.t.close(fd as u64);
                crate::links::shut(owner, id, crate::links::CONNECTOR, true);
                nr::EFAULT
            }
            None => {
                crate::links::shut(owner, id, crate::links::CONNECTOR, true);
                nr::EMFILE
            }
        }
    }

    /// `fetch_open(*fd)`: an outgoing request, if the run's tenant allows
    /// one more for the request it serves (verified `fetch::Fetches`): the
    /// connecting end of a link to the egress task, which reads first the
    /// core's tag for this task's tenant (verified
    /// `linktab::Table::connect_tagged`). `obj_open(*fd)` is the same for
    /// an object call, to the objects task, against the tenant's `obj=`;
    /// `db_open(*fd)` for a database call, to the db task, its tag naming
    /// the function and its shard (`crate::db_tag`).
    fn service_open(&mut self, pfd: u64, svc: u8) -> u64 {
        if !crate::user_can(pfd, 4, true) {
            return nr::EFAULT;
        }
        let owner = self.owner;
        let count = match svc {
            crate::linktab::SVC_OBJECTS => &mut self.cap.objs,
            crate::linktab::SVC_DB => &mut self.cap.dbs,
            _ => &mut self.cap.fetches,
        };
        if count.cap() == 0 {
            return nr::ENOTCAPABLE;
        }
        let tag = if svc == crate::linktab::SVC_DB {
            match crate::db_tag(owner) {
                Some(t) => t,
                None => return nr::ENOTCAPABLE,
            }
        } else {
            crate::service_tag(owner, svc)
        };
        let open = u32::try_from(crate::links::tagged_of(owner, svc)).unwrap_or(u32::MAX);
        match count.take(open) {
            crate::fetch::Take::Granted => {}
            crate::fetch::Take::Spent => return nr::EDQUOT,
            crate::fetch::Take::Busy => return nr::EBUSY,
        }
        let id = match crate::links::service_connect(owner, svc, &tag) {
            crate::links::Connect::Made(id) => id,
            // Not made: it does not count.
            crate::links::Connect::NotAllowed => {
                count.give_back();
                return nr::ENOTCAPABLE;
            }
            crate::links::Connect::Full => {
                count.give_back();
                return nr::EAGAIN;
            }
        };
        match self.cap.t.connected(id) {
            Some(fd) if abi::write_u32(crate::cur_pm(), pfd, fd as u32) => nr::SUCCESS,
            Some(fd) => {
                let _ = self.cap.t.close(fd as u64);
                crate::links::shut(owner, id, crate::links::CONNECTOR, true);
                nr::EFAULT
            }
            None => {
                crate::links::shut(owner, id, crate::links::CONNECTOR, true);
                nr::EMFILE
            }
        }
    }

    /// `call_open(name, len, *fd)`: a call to function NAME, if the run's
    /// registry line names it in `call=` (`crate::call_tag`) and it may
    /// make one more for the request it serves (verified `fetch::Fetches`,
    /// its own count, open at once with its outgoing requests): the
    /// connecting end of a link to the egress task, which reads first the
    /// core's tag, the caller and NAME (verified
    /// `linktab::Table::connect_tagged`), and routes the call.
    fn call_open(&mut self, name: u64, len: u64, pfd: u64) -> u64 {
        if len == 0 || len > 64 {
            return nr::EINVAL;
        }
        if !crate::user_can(pfd, 4, true) {
            return nr::EFAULT;
        }
        let Some(n) = sys::read_user(crate::cur_pm(), name, len) else { return nr::EFAULT };
        let owner = self.owner;
        if self.cap.calls.cap() == 0 {
            return nr::ENOTCAPABLE;
        }
        let Some(tag) = crate::call_tag(owner, &n) else { return nr::ENOTCAPABLE };
        let open = u32::try_from(crate::links::tagged_of(owner, crate::linktab::SVC_EGRESS)).unwrap_or(u32::MAX);
        match self.cap.calls.take(open) {
            crate::fetch::Take::Granted => {}
            crate::fetch::Take::Spent => return nr::EDQUOT,
            crate::fetch::Take::Busy => return nr::EBUSY,
        }
        let id = match crate::links::service_connect(owner, crate::linktab::SVC_EGRESS, &tag) {
            crate::links::Connect::Made(id) => id,
            // Not made: it does not count.
            crate::links::Connect::NotAllowed => {
                self.cap.calls.give_back();
                return nr::ENOTCAPABLE;
            }
            crate::links::Connect::Full => {
                self.cap.calls.give_back();
                return nr::EAGAIN;
            }
        };
        match self.cap.t.connected(id) {
            Some(fd) if abi::write_u32(crate::cur_pm(), pfd, fd as u32) => nr::SUCCESS,
            Some(fd) => {
                let _ = self.cap.t.close(fd as u64);
                crate::links::shut(owner, id, crate::links::CONNECTOR, true);
                nr::EFAULT
            }
            None => {
                crate::links::shut(owner, id, crate::links::CONNECTOR, true);
                nr::EMFILE
            }
        }
    }

    /// `net_claim(fd, port)`, `net_take(fd, buf, len, *n)` and
    /// `net_send(fd, buf, len, *n)` on the task's network descriptor: the
    /// Linux layer's calls for an app's own TCP (`own_call`: the verified
    /// port table and frame check), with WASI's results.
    fn net_call(&mut self, big: &mut crate::Big, n: u64, a: [u64; 6]) -> u64 {
        match self.cap.get(a[0]) {
            Some(Fd::Net) => {}
            Some(_) => return nr::ENOTCAPABLE,
            None => return nr::EBADF,
        }
        let out = if n == nr::NET_BLOCK { a[1] } else { a[3] };
        if n != nr::NET_CLAIM && !crate::user_can(out, 8, true) {
            return nr::EFAULT;
        }
        // Claiming a port and taking frames reach the stack (under the
        // lock); sending goes to the card through the frame check.
        let mut none: Option<crate::netstack::NetStack> = None;
        let net: &mut Option<crate::netstack::NetStack> = if n == nr::NET_SEND { &mut none } else { big.net_polled() };
        match n {
            nr::NET_CLAIM => match self.own_call(net, 0x1002, [a[1], 0, 0, 0, 0, 0]) {
                0 => nr::SUCCESS,
                -98 => nr::EADDRINUSE,
                -13 => nr::EACCES,
                -105 => nr::ENOBUFS,
                r => from_linux(r),
            },
            nr::NET_SEND if a[2] == 0 => put_u64(a[3], 0),
            nr::NET_BLOCK => match self.own_call(net, 0x1007, [0; 6]) {
                r if r > 0 => put_u64(a[1], r as u64),
                _ => nr::EADDRNOTAVAIL,
            },
            _ => {
                let call = if n == nr::NET_TAKE { 0x1004 } else { 0x1005 };
                match self.own_call(net, call, [a[1], a[2], 0, 0, 0, 0]) {
                    r if r >= 0 => put_u64(a[3], r as u64),
                    r => from_linux(r),
                }
            }
        }
    }
}

/// `core_load` .. `core_code` (nr.rs): the core's calls for a control task,
/// the log shipper and the code loader, as the Linux ABI's 0x1200..0x1205 make them, the
/// result in WASI's form (an errno, and the byte count through the last
/// pointer). Who may make each is the verified envelope's to say, in
/// `Shared::control_call`; nothing here grants anything.
fn core_call(big: &mut crate::Big, k: usize, n: u64, a: [u64; 6]) -> u64 {
    let (call, args, out) = match n {
        nr::CORE_LOAD => (crate::nr::LOAD, [a[0], a[1], a[2], 0, 0, 0], None),
        nr::CORE_LOGS => (crate::nr::LOGS, [a[0], a[1], a[2], a[3], 0, 0], Some(a[4])),
        nr::CORE_STATS => (crate::nr::STATS, [a[0], a[1], a[2], 0, 0, 0], Some(a[3])),
        nr::CORE_TNONCE => (crate::nr::TNONCE, [a[0], 0, 0, 0, 0, 0], None),
        nr::CORE_TLOGS => (crate::nr::TLOGS, [a[0], a[1], a[2], a[3], 0, 0], Some(a[4])),
        nr::CORE_TSHIP => (crate::nr::TSHIP, [a[0], a[1], a[2], a[3], 0, 0], Some(a[4])),
        nr::CORE_CODEWANT => (crate::nr::CODEWANT, [a[0], a[1], 0, 0, 0, 0], Some(a[2])),
        nr::CORE_CODE => (crate::nr::CODE, [a[0], a[1], a[2], a[3], 0, 0], None),
        _ => return nr::ENOSYS,
    };
    // The count's place first: a call that did its work must be able to
    // say so.
    if let Some(o) = out {
        if !crate::user_can(o, 8, true) {
            return nr::EFAULT;
        }
    }
    match big.take().control_call(k, call, args) {
        Some(TNext::Ret(r)) if (r as i64) < 0 => from_linux(r as i64),
        Some(TNext::Ret(r)) => match out {
            Some(o) => put_u64(o, r),
            None => nr::SUCCESS,
        },
        _ => nr::ENOSYS,
    }
}
