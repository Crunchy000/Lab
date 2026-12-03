//! The core as the WASI host of a wasm container (`box/`, rbox). Trusted,
//! unverified glue, like `machine.rs`.
//!
//! In this mode the container is not interpreted: the browser runs its wasm
//! natively, as a separate WebAssembly instance with its own linear memory.
//! Each `wasi_snapshot_preview1` import is wired by JavaScript to the export
//! of the same name here (`wasi_*`). The container's pointers are offsets in
//! its own memory; every one is checked by the verified `sys::read_user` /
//! `sys::write_user` against a page map that covers exactly that memory, and
//! only then copied by the trusted `guest_read` / `guest_write` imports.
//!
//! Isolation differs from the interpreter mode: the container cannot name
//! the core's memory at all (wasm gives each instance its own memory), so
//! the page map does not enforce isolation here; the wasm sandbox does. The
//! verified checks still stop the core itself, which copies on the
//! container's behalf, from being handed an out-of-range or wrapping
//! pointer, and the verified file store still enforces the disk limits.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::machine::{m, now_us, wall_ns, Entry, Node};
use crate::mmu::{self, PageMap};
use crate::sys;

#[link(wasm_import_module = "host")]
extern "C" {
    /// Copy `len` bytes at `src` in the container's memory to `dst` in ours.
    fn guest_read_into(src: u32, len: u32, dst: *mut u8);
    /// Copy `len` bytes at `src` in our memory to `dst` in the container's.
    fn guest_write_from(dst: u32, src: *const u8, len: u32);
    /// The container's memory size in bytes.
    fn guest_size() -> u32;
}

// WASI errno values.
const SUCCESS: i32 = 0;
const EAGAIN: i32 = 6;
const EPERM: i32 = 63;
const EBADF: i32 = 8;
const EEXIST: i32 = 20;
const EFAULT: i32 = 21;
const EINVAL: i32 = 28;
const EISDIR: i32 = 31;
const ENOENT: i32 = 44;
const ENOSYS: i32 = 52;
const ENOTDIR: i32 = 54;
const ENOTEMPTY: i32 = 55;
const ENOTSUP: i32 = 58;
const ESPIPE: i32 = 70;

const FT_CHAR: u8 = 2;
const FT_DIR: u8 = 3;
const FT_FILE: u8 = 4;
const FT_SOCKET: u8 = 6; // SOCKET_STREAM

enum Fd {
    Stdin,
    Stdout,
    Stderr,
    Dir { path: String },
    File { id: usize, path: String, off: u64, append: bool },
    /// A socket of `net.rs` (always non-blocking).
    Sock { id: usize },
}

struct Run {
    args: Vec<Vec<u8>>,
    env: Vec<Vec<u8>>,
    stdin: Vec<u8>,
    stdin_off: usize,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    fds: Vec<Option<Fd>>,
    exit: Option<i32>,
    /// The container's memory as an app window: pages `[0, size / 4096)`
    /// read-write at `APP_START + offset`, the rest unmapped.
    pm_size: u32,
    /// One page map per 64 MiB window of the memory (see `window_pm`).
    pms: Vec<PageMap>,
    rng: u64,
    /// When nothing was ready at the last `poll_oneoff`: the earliest clock
    /// deadline asked for (monotonic ns), or `u64::MAX`.
    wake_ns: u64,
    /// While one `poll_oneoff` call is being retried: when its first attempt
    /// ran, which relative timeouts count from.
    poll_base: Option<u64>,
    /// The container's network identity (`net::Ip`): the node's, or a pod's.
    ip: u32,
    /// May change the cluster's service and name tables and start and stop
    /// containers (the kubelet, kube-proxy and DNS of the demo cluster).
    privileged: bool,
}

/// The containers that are running, by id (`wasi_begin`). Several can be
/// alive at once, each suspended in `poll_oneoff` while another runs; JS calls
/// `wasi_switch` before it enters the core for one of them.
static mut RUNS: Vec<Option<Run>> = Vec::new();
static mut CUR: usize = 0;
static mut FALLBACK: Option<Run> = None;

pub fn active() -> bool {
    #[allow(static_mut_refs)]
    unsafe { RUNS.iter().any(|r| r.is_some()) }
}

#[allow(static_mut_refs)]
fn r() -> &'static mut Run {
    // Outside a run (a call JS should not make) there is an empty one, so
    // there is no "not running" state to panic on.
    unsafe {
        let cur = CUR;
        if RUNS.len() <= cur {
            RUNS.resize_with(cur.saturating_add(1), || None);
        }
        match RUNS.get_mut(cur) {
            Some(slot) => slot.get_or_insert_with(Run::empty),
            None => FALLBACK.get_or_insert_with(Run::empty),
        }
    }
}

/// Make container `id` the one the next `wasi_*` calls are for.
#[no_mangle]
pub extern "C" fn wasi_switch(id: u32) {
    unsafe { CUR = id as usize }
}

impl Run {
    fn empty() -> Run {
        Run {
            args: Vec::new(),
            env: Vec::new(),
            stdin: Vec::new(),
            stdin_off: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            fds: Vec::new(),
            exit: None,
            pm_size: u32::MAX,
            pms: Vec::new(),
            rng: 0x9e37_79b9_7f4a_7c15,
            wake_ns: u64::MAX,
            poll_base: None,
            ip: crate::net::NODE_IP,
            privileged: false,
        }
    }
}

pub fn guest_read(off: u64, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    unsafe { guest_read_into(off as u32, len as u32, v.as_mut_ptr()) };
    v
}

pub fn guest_write(off: u64, src: &[u8]) {
    unsafe { guest_write_from(off as u32, src.as_ptr(), src.len() as u32) };
}

/// The container's memory is checked in windows of `APP_SIZE` (64 MiB, the
/// verified page map's span): window `k` covers offsets
/// `[k * APP_SIZE, (k + 1) * APP_SIZE)`, mapped read-write up to the
/// memory's current size. A copy that crosses a window boundary is split,
/// and each piece goes through the verified check of its own window.
const WIN: u64 = mmu::APP_SIZE;

/// Offset of the window the verified check is working on (read by
/// `machine::raw_read` / `raw_write` to reach the right bytes).
static mut WIN_BASE: u64 = 0;

pub fn win_base() -> u64 {
    unsafe { WIN_BASE }
}

/// The page map of window `k` for the memory's current size. The maps are
/// rebuilt only when the memory grows.
fn window_pm(run: &mut Run, k: u64) -> Option<&PageMap> {
    let size = unsafe { guest_size() };
    if size != run.pm_size {
        run.pms.clear();
        let mut w = 0u64;
        while w.saturating_mul(WIN) < size as u64 {
            let pages = ((size as u64).saturating_sub(w.saturating_mul(WIN)) / 4096).min(mmu::PAGES);
            run.pms.push(window_map(pages));
            w = w.saturating_add(1);
        }
        run.pm_size = size;
    }
    run.pms.get(usize::try_from(k).ok()?)
}

/// A page map with pages `[0, pages)` read-write (`pages <= PAGES`).
#[inline(never)]
fn window_map(pages: u64) -> PageMap {
    let mut pm = PageMap::new(mmu::APP_PHYS0);
    pm.set(0, pages, mmu::P_RW);
    pm
}

/// The pieces of `[ptr, ptr + len)` per window: (window, offset in it, length).
fn pieces(ptr: u32, len: u32) -> Vec<(u64, u64, u64)> {
    let (mut at, end) = (ptr as u64, (ptr as u64).saturating_add(len as u64));
    let mut v = Vec::new();
    loop {
        let k = at / WIN;
        let stop = end.min(k.saturating_add(1).saturating_mul(WIN));
        v.push((k, at % WIN, stop.saturating_sub(at)));
        if stop >= end {
            return v;
        }
        at = stop;
    }
}

/// Read `[ptr, ptr + len)` of the container's memory, through the verified check.
fn rd(ptr: u32, len: u32) -> Option<Vec<u8>> {
    let run = r();
    let mut out = Vec::new();
    for (k, off, n) in pieces(ptr, len) {
        let pm = window_pm(run, k)?;
        unsafe { WIN_BASE = k.saturating_mul(WIN) };
        out.extend_from_slice(&sys::read_user(pm, mmu::APP_START.saturating_add(off), n)?);
    }
    Some(out)
}

/// Write `data` at `ptr` in the container's memory, through the verified
/// check. Every piece is checked before any is written.
fn wr(ptr: u32, data: &[u8]) -> bool {
    let run = r();
    let Ok(len) = u32::try_from(data.len()) else { return false };
    let ps = pieces(ptr, len);
    for &(k, off, n) in &ps {
        let Some(pm) = window_pm(run, k) else { return false };
        if !pm.range_ok(mmu::APP_START.saturating_add(off), n, true) {
            return false;
        }
    }
    let mut rest = data;
    for (k, off, n) in ps {
        let Some((a, b)) = rest.split_at_checked(n as usize) else { return false };
        let Some(pm) = window_pm(run, k) else { return false };
        unsafe { WIN_BASE = k.saturating_mul(WIN) };
        if !sys::write_user(pm, mmu::APP_START.saturating_add(off), n, a) {
            return false;
        }
        rest = b;
    }
    true
}

fn wr32(ptr: u32, v: u32) -> bool {
    wr(ptr, &v.to_le_bytes())
}
fn wr64(ptr: u32, v: u64) -> bool {
    wr(ptr, &v.to_le_bytes())
}

fn rd32(ptr: u32) -> Option<u32> {
    Some(u32::from_le_bytes(rd(ptr, 4)?.try_into().ok()?))
}

/// The iovec list `[(buf, len)]` at `iovs`.
fn iovecs(iovs: u32, n: u32) -> Option<Vec<(u32, u32)>> {
    if n > 1024 {
        return None;
    }
    let b = rd(iovs, n.saturating_mul(8))?;
    let mut r = crate::machine::Rd::new(&b);
    let mut v = Vec::new();
    while let (Some(p), Some(l)) = (r.u32(), r.u32()) {
        v.push((p, l));
    }
    Some(v)
}

macro_rules! tryf {
    ($e:expr) => {
        match $e {
            Some(v) => v,
            None => return EFAULT,
        }
    };
}

// ------------------------------------------------------------- paths --

/// Join `rel` onto directory `base` and normalise (`.`, `..`, slashes).
fn join(base: &str, rel: &str) -> String {
    let mut parts: Vec<&str> = if rel.starts_with('/') { Vec::new() } else { base.split('/').filter(|p| !p.is_empty()).collect() };
    for p in rel.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    let mut out = String::new();
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(p);
    }
    out
}

fn find(path: &str) -> Option<(usize, Node)> {
    if path.is_empty() {
        return Some((usize::MAX, Node::Dir));
    }
    let mut k = 0usize;
    for e in &m().names {
        if e.name == path {
            return Some((k, e.node));
        }
        k = k.saturating_add(1);
    }
    None
}

fn parent_ok(path: &str) -> bool {
    match path.rfind('/') {
        None => true,
        Some(i) => matches!(path.get(..i).and_then(find), Some((_, Node::Dir))),
    }
}

fn dir_path(fd: u32) -> Result<String, i32> {
    match r().fds.get(fd as usize) {
        Some(Some(Fd::Dir { path })) => Ok(path.clone()),
        Some(Some(_)) => Err(ENOTDIR),
        _ => Err(EBADF),
    }
}

fn resolve(fd: u32, ptr: u32, len: u32) -> Result<String, i32> {
    let base = dir_path(fd)?;
    if len > 4096 {
        return Err(EINVAL);
    }
    let b = rd(ptr, len).ok_or(EFAULT)?;
    let rel = String::from_utf8(b).map_err(|_| EINVAL)?;
    Ok(join(&base, &rel))
}

fn new_fd(f: Fd) -> u32 {
    let fds = &mut r().fds;
    let mut k = 0u32;
    for s in fds.iter_mut() {
        if s.is_none() {
            *s = Some(f);
            return k;
        }
        k = k.saturating_add(1);
    }
    fds.push(Some(f));
    (fds.len() as u32).saturating_sub(1)
}

fn filestat(node: Option<Node>, ft: u8, ino: u64, mtime: u64) -> [u8; 64] {
    let mut b = [0u8; 64];
    let size = match node {
        Some(Node::File(id)) => m().store.size(id).unwrap_or(0) as u64,
        _ => 0,
    };
    // dev, ino, filetype, (padding), nlink, size, atim, mtim, ctim
    let mut put = |o: usize, v: u64| {
        if let Some(d) = b.get_mut(o..o.saturating_add(8)) {
            d.copy_from_slice(&v.to_le_bytes());
        }
    };
    put(0, 1);
    put(8, ino);
    put(24, 1);
    put(32, size);
    put(40, mtime);
    put(48, mtime);
    put(56, mtime);
    if let Some(t) = b.get_mut(16) {
        *t = ft;
    }
    b
}

fn touch(path: &str) {
    if let Some(e) = m().names.iter_mut().find(|e| e.name == path) {
        e.mtime_ns = wall_ns();
    }
}

// ----------------------------------------------------- run lifecycle --

/// Start a container run: `argv` and `stdin` from `scratch` as
/// `[argc u32][len u32 arg]...[stdin...]`. JS then instantiates the
/// container and calls its `_start`.
#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn wasi_begin() -> u32 {
    let b = unsafe { core::mem::take(&mut crate::machine::SCRATCH) };
    let mut rd = crate::machine::Rd::new(&b);
    // [flags u32][ip u32][nenv u32]{len u32, bytes}[argc u32]{len u32, bytes}[stdin]
    let flags = rd.u32().unwrap_or(0);
    let ip = rd.u32().unwrap_or(crate::net::NODE_IP);
    let nenv = rd.u32().unwrap_or(0);
    let mut extra_env = Vec::new();
    for _ in 0..nenv {
        let Some(n) = rd.u32() else { break };
        let Some(a) = rd.take(n as usize) else { break };
        let mut a = a.to_vec();
        a.push(0);
        extra_env.push(a);
    }
    let argc = rd.u32().unwrap_or(0);
    let mut args = Vec::new();
    for _ in 0..argc {
        let Some(n) = rd.u32() else { break };
        let Some(a) = rd.take(n as usize) else { break };
        let mut a = a.to_vec();
        a.push(0);
        args.push(a);
    }
    let stdin = rd.rest().to_vec();
    let mut env: Vec<Vec<u8>> = ["HOME=/", "PATH=/bin", "TERM=xterm-256color", "COLUMNS=80", "LANG=C.UTF-8", "TZ=UTC"]
        .iter()
        .map(|s| {
            let mut v = s.as_bytes().to_vec();
            v.push(0);
            v
        })
        .collect();
    env.extend(extra_env);
    let run = Run {
            args,
            env,
            stdin,
            stdin_off: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            fds: vec![Some(Fd::Stdin), Some(Fd::Stdout), Some(Fd::Stderr), Some(Fd::Dir { path: String::new() })],
            exit: None,
            pm_size: u32::MAX,
            pms: Vec::new(),
            rng: now_us() ^ wall_ns() ^ 0x9e37_79b9_7f4a_7c15,
            wake_ns: u64::MAX,
            poll_base: None,
            ip,
            privileged: flags & 1 != 0,
        };
    unsafe {
        let id = match RUNS.iter().position(|r| r.is_none()) {
            Some(i) => i,
            None => {
                RUNS.push(None);
                RUNS.len().saturating_sub(1)
            }
        };
        if let Some(slot) = RUNS.get_mut(id) {
            *slot = Some(run);
        }
        CUR = id;
        id as u32
    }
}

/// End the run; its stdout and stderr go to `scratch` as
/// `[exit i32][stdout_len u32][stdout][stderr]`, and the length is returned.
#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn wasi_end() -> u32 {
    let run = unsafe { RUNS.get_mut(CUR).and_then(|s| s.take()) };
    let Some(run) = run else { return 0 };
    // Its sockets close with it: peers see the end of the stream, and its
    // listeners stop accepting.
    for f in run.fds.iter().flatten() {
        if let Fd::Sock { id } = f {
            crate::net::close(*id);
        }
    }
    let mut v = Vec::new();
    v.extend_from_slice(&run.exit.unwrap_or(0).to_le_bytes());
    v.extend_from_slice(&(run.stdout.len() as u32).to_le_bytes());
    v.extend_from_slice(&run.stdout);
    v.extend_from_slice(&run.stderr);
    unsafe {
        crate::machine::SCRATCH = v;
        crate::machine::SCRATCH.len() as u32
    }
}

/// Take what container `id` has written to stdout and stderr so far (it keeps
/// running): `scratch` gets `[stdout_len u32][stdout][stderr]`, and the length
/// is returned. Lets a page show the log of a server that never exits.
#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn wasi_drain(id: u32) -> u32 {
    let Some(Some(run)) = (unsafe { RUNS.get_mut(id as usize) }) else { return 0 };
    let out = core::mem::take(&mut run.stdout);
    let err = core::mem::take(&mut run.stderr);
    let mut v = Vec::new();
    v.extend_from_slice(&(out.len() as u32).to_le_bytes());
    v.extend_from_slice(&out);
    v.extend_from_slice(&err);
    unsafe {
        crate::machine::SCRATCH = v;
        crate::machine::SCRATCH.len() as u32
    }
}

/// Replace or append to a file with `scratch` (the shell's `>` and `>>`).
/// `scratch` holds `[path_len u32][path][data]`. Returns a WASI errno.
#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn fs_put(append: u32) -> i32 {
    let b = unsafe { core::mem::take(&mut crate::machine::SCRATCH) };
    let mut rd = crate::machine::Rd::new(&b);
    let Some(n) = rd.u32() else { return EINVAL };
    let Some(Ok(path)) = rd.take(n as usize).map(core::str::from_utf8) else { return EINVAL };
    let data = rd.rest();
    let path = join("", path);
    let mm = m();
    let id = match find(&path) {
        Some((_, Node::Dir)) => return EISDIR,
        Some((_, Node::File(id))) => id,
        None => {
            if !parent_ok(&path) {
                return ENOENT;
            }
            match mm.store.create(&[]) {
                Ok(id) => {
                    mm.names.push(Entry { name: path.clone(), node: Node::File(id), mtime_ns: wall_ns() });
                    id
                }
                Err(e) => return errno(e),
            }
        }
    };
    let at = if append != 0 {
        mm.store.size(id).unwrap_or(0) as u64
    } else {
        if let Err(e) = mm.store.truncate(id, 0) {
            return errno(e);
        }
        0
    };
    mm.dirty = true;
    touch(&path);
    match mm.store.write(id, at, data) {
        Ok(_) => SUCCESS,
        Err(e) => errno(e),
    }
}

/// The verified store's Linux errno as a WASI errno.
fn errno(e: i64) -> i32 {
    match e {
        28 => 51, // ENOSPC
        27 => 22, // EFBIG
        2 => ENOENT,
        _ => EINVAL,
    }
}

// -------------------------------------------------------------- WASI --

#[no_mangle]
pub extern "C" fn wasi_args_sizes_get(argc: u32, size: u32) -> i32 {
    let n: usize = r().args.iter().fold(0usize, |t, a| t.saturating_add(a.len()));
    if wr32(argc, r().args.len() as u32) && wr32(size, n as u32) { SUCCESS } else { EFAULT }
}

fn put_list(list: Vec<Vec<u8>>, ptrs: u32, buf: u32) -> i32 {
    let mut at = buf;
    let mut k = 0u32;
    for a in list.iter() {
        let slot = k.checked_mul(4).and_then(|o| ptrs.checked_add(o));
        let next = at.checked_add(a.len() as u32);
        match (slot, next) {
            (Some(slot), Some(next)) if wr32(slot, at) && wr(at, a) => {
                at = next;
                k = k.saturating_add(1);
            }
            _ => return EFAULT,
        }
    }
    SUCCESS
}

#[no_mangle]
pub extern "C" fn wasi_args_get(ptrs: u32, buf: u32) -> i32 {
    put_list(r().args.clone(), ptrs, buf)
}

#[no_mangle]
pub extern "C" fn wasi_environ_sizes_get(count: u32, size: u32) -> i32 {
    let n: usize = r().env.iter().fold(0usize, |t, a| t.saturating_add(a.len()));
    if wr32(count, r().env.len() as u32) && wr32(size, n as u32) { SUCCESS } else { EFAULT }
}

#[no_mangle]
pub extern "C" fn wasi_environ_get(ptrs: u32, buf: u32) -> i32 {
    put_list(r().env.clone(), ptrs, buf)
}

#[no_mangle]
pub extern "C" fn wasi_clock_res_get(_id: u32, out: u32) -> i32 {
    if wr64(out, 1000) { SUCCESS } else { EFAULT }
}

#[no_mangle]
pub extern "C" fn wasi_clock_time_get(id: u32, _precision: u64, out: u32) -> i32 {
    let t = if id == 0 { wall_ns() } else { now_us().saturating_sub(m().boot_us).saturating_mul(1000) };
    if wr64(out, t) { SUCCESS } else { EFAULT }
}

/// Not cryptographic: a xorshift seeded from the clocks. Enough for hash
/// seeds and `shuf`.
#[no_mangle]
pub extern "C" fn wasi_random_get(buf: u32, len: u32) -> i32 {
    if len > 1 << 20 {
        return EINVAL;
    }
    let run = r();
    let mut v = Vec::with_capacity(len as usize);
    while v.len() < len as usize {
        run.rng ^= run.rng << 13;
        run.rng ^= run.rng >> 7;
        run.rng ^= run.rng << 17;
        v.extend_from_slice(&run.rng.to_le_bytes());
    }
    v.truncate(len as usize);
    if wr(buf, &v) { SUCCESS } else { EFAULT }
}

#[no_mangle]
pub extern "C" fn wasi_proc_exit(code: u32) {
    r().exit = Some(code as i32);
}

/// Whether an fd subscription is ready: sockets by their buffers, everything
/// else always (stdin is fully buffered before the run, files never block).
fn fd_ready(fd: u32, read: bool) -> bool {
    match r().fds.get(fd as usize) {
        Some(Some(Fd::Sock { id })) => {
            if read {
                crate::net::readable(*id)
            } else {
                crate::net::writable(*id)
            }
        }
        _ => true,
    }
}

fn event(ud: u64, ty: u8) -> [u8; 32] {
    let mut e = [0u8; 32];
    if let Some(d) = e.get_mut(0..8) {
        d.copy_from_slice(&ud.to_le_bytes());
    }
    if let Some(t) = e.get_mut(10) {
        *t = ty;
    }
    e
}

/// Report the subscriptions that are ready now. This never waits: when none
/// is, it returns EAGAIN and leaves the earliest clock deadline for
/// `wasi_poll_wake_ms`, and the caller (JS, which can suspend the container
/// and run another) waits and asks again.
#[no_mangle]
pub extern "C" fn wasi_poll_oneoff(subs: u32, events: u32, n: u32, nevents: u32) -> i32 {
    if n == 0 || n > 16384 {
        return EINVAL;
    }
    let b = tryf!(rd(subs, n.saturating_mul(48)));
    let mut out = Vec::new();
    let now = now_us().saturating_mul(1000);
    // Relative timeouts count from the first attempt of a retried call.
    let base = r().poll_base.unwrap_or(now);
    let mut wake = u64::MAX;
    for s in b.as_chunks::<48>().0 {
        let mut r = crate::machine::Rd::new(s);
        let ud = r.take(8).and_then(|x| x.try_into().ok()).map(u64::from_le_bytes).unwrap_or(0);
        let tag = r.u8().unwrap_or(0);
        let mut r = crate::machine::Rd::new(s.get(24..).unwrap_or(&[]));
        let timeout = r.take(8).and_then(|x| x.try_into().ok()).map(u64::from_le_bytes).unwrap_or(0);
        let flags = s.get(40).copied().unwrap_or(0);
        match tag {
            0 => {
                let abs = flags & 1 != 0;
                let id = s.get(16).copied().unwrap_or(1);
                let dl = if !abs {
                    base.saturating_add(timeout)
                } else if id == 0 {
                    // Realtime: convert to the monotonic clock.
                    now.saturating_add(timeout.saturating_sub(wall_ns()))
                } else {
                    timeout
                };
                if dl <= now {
                    out.extend_from_slice(&event(ud, 0));
                } else {
                    wake = wake.min(dl);
                }
            }
            1 | 2 => {
                let fd = s.get(16..20).and_then(|x| x.try_into().ok()).map(u32::from_le_bytes).unwrap_or(u32::MAX);
                if fd_ready(fd, tag == 1) {
                    out.extend_from_slice(&event(ud, tag));
                }
            }
            _ => return EINVAL,
        }
    }
    if out.is_empty() {
        let run = r();
        run.wake_ns = wake;
        run.poll_base = Some(base);
        return EAGAIN;
    }
    r().poll_base = None;
    let k = (out.len() / 32) as u32;
    if wr(events, &out) && wr32(nevents, k) { SUCCESS } else { EFAULT }
}

/// After an EAGAIN from `wasi_poll_oneoff`: the earliest clock deadline it
/// saw, in milliseconds on the page's clock (`now_ms`), or -1 for none.
#[no_mangle]
pub extern "C" fn wasi_poll_wake_ms() -> f64 {
    let w = r().wake_ns;
    if w == u64::MAX {
        -1.0
    } else {
        (w as f64) / 1e6
    }
}

// ---------------------------------------------------------------- sockets --
// Standard WASI sock_accept / sock_shutdown, and the `core_net` module Go's
// net package is overlaid with (go/build.sh): listen, connect, sockname.

#[no_mangle]
pub extern "C" fn wasi_fd_fdstat_set_flags(fd: u32, _flags: u32) -> i32 {
    match r().fds.get(fd as usize) {
        Some(Some(_)) => SUCCESS,
        _ => EBADF,
    }
}

fn sock_id(fd: u32) -> Option<usize> {
    match r().fds.get(fd as usize) {
        Some(Some(Fd::Sock { id })) => Some(*id),
        _ => None,
    }
}

#[no_mangle]
pub extern "C" fn wasi_sock_accept(fd: u32, _flags: u32, out: u32) -> i32 {
    let Some(id) = sock_id(fd) else { return EBADF };
    match crate::net::accept(id) {
        Ok(c) => {
            let nfd = new_fd(Fd::Sock { id: c });
            if wr32(out, nfd) { SUCCESS } else { EFAULT }
        }
        Err(e) => e,
    }
}

#[no_mangle]
pub extern "C" fn wasi_sock_shutdown(fd: u32, how: u32) -> i32 {
    let Some(id) = sock_id(fd) else { return EBADF };
    match crate::net::shutdown(id, how) {
        Ok(()) => SUCCESS,
        Err(e) => e,
    }
}

/// Listen on `port` (0: any free one). The address is the container's own IP
/// whatever it asks for (any, loopback or its own). The new fd and the port.
#[no_mangle]
pub extern "C" fn net_listen(ip: u32, port: u32, fd_out: u32, port_out: u32) -> i32 {
    let Ok(port) = u16::try_from(port) else { return EINVAL };
    match crate::net::listen(r().ip, ip, port) {
        Ok((id, p)) => {
            let nfd = new_fd(Fd::Sock { id });
            if wr32(fd_out, nfd) && wr32(port_out, p as u32) { SUCCESS } else { EFAULT }
        }
        Err(e) => e,
    }
}

/// Connect to `ip:port`; the connection exists when this returns.
#[no_mangle]
pub extern "C" fn net_connect(ip: u32, port: u32, fd_out: u32) -> i32 {
    let Ok(port) = u16::try_from(port) else { return EINVAL };
    match crate::net::connect(r().ip, ip, port) {
        Ok(id) => {
            let nfd = new_fd(Fd::Sock { id });
            if wr32(fd_out, nfd) { SUCCESS } else { EFAULT }
        }
        Err(e) => e,
    }
}

/// The local (`peer` = 0) or remote address of a socket.
#[no_mangle]
pub extern "C" fn net_sockname(fd: u32, peer: u32, ip_out: u32, port_out: u32) -> i32 {
    let Some(id) = sock_id(fd) else { return EBADF };
    let Some((l, rm)) = crate::net::addrs(id) else { return EBADF };
    let (ip, p) = if peer == 0 { l } else { rm };
    if wr32(ip_out, ip) && wr32(port_out, p as u32) { SUCCESS } else { EFAULT }
}

/// A name's IPv4 address as this container sees it (its namespace is the
/// `POD_NAMESPACE` environment variable).
#[no_mangle]
pub extern "C" fn net_resolve(name: u32, len: u32, ip_out: u32) -> i32 {
    if len > 255 {
        return EINVAL;
    }
    let b = tryf!(rd(name, len));
    let Ok(name) = String::from_utf8(b) else { return EINVAL };
    let run = r();
    let ns = run
        .env
        .iter()
        .find_map(|e| e.strip_prefix(b"POD_NAMESPACE=").map(|v| v.strip_suffix(&[0]).unwrap_or(v)))
        .and_then(|v| core::str::from_utf8(v).ok())
        .unwrap_or("default");
    match crate::net::resolve(&name, ns, run.ip) {
        Some(ip) => {
            if wr32(ip_out, ip) { SUCCESS } else { EFAULT }
        }
        None => ENOENT,
    }
}

// The calls below change the whole cluster's networking or start containers:
// only privileged containers (the demo's kubelet, kube-proxy and DNS) may.

fn privileged() -> bool {
    r().privileged
}

/// `vip:port` forwards to `n` endpoints, `[ip u32, port u32]` each at `eps`.
#[no_mangle]
pub extern "C" fn net_service_set(vip: u32, port: u32, eps: u32, n: u32) -> i32 {
    if !privileged() {
        return EPERM;
    }
    let Ok(port) = u16::try_from(port) else { return EINVAL };
    if n > 1024 {
        return EINVAL;
    }
    let b = tryf!(rd(eps, n.saturating_mul(8)));
    let mut v = Vec::new();
    let mut r = crate::machine::Rd::new(&b);
    while let (Some(ip), Some(p)) = (r.u32(), r.u32()) {
        let Ok(p) = u16::try_from(p) else { return EINVAL };
        v.push((ip, p));
    }
    crate::net::service_set(vip, port, v);
    SUCCESS
}

#[no_mangle]
pub extern "C" fn net_service_del(vip: u32, port: u32) -> i32 {
    if !privileged() {
        return EPERM;
    }
    let Ok(port) = u16::try_from(port) else { return EINVAL };
    crate::net::service_del(vip, port);
    SUCCESS
}

/// Name `name` resolves to `ip`; ip 0 removes the name.
#[no_mangle]
pub extern "C" fn net_dns_set(name: u32, len: u32, ip: u32) -> i32 {
    if !privileged() {
        return EPERM;
    }
    if len > 255 {
        return EINVAL;
    }
    let b = tryf!(rd(name, len));
    let Ok(name) = String::from_utf8(b) else { return EINVAL };
    if ip == 0 {
        crate::net::dns_del(&name);
    } else {
        crate::net::dns_set(&name, ip);
    }
    SUCCESS
}

#[link(wasm_import_module = "host")]
extern "C" {
    /// A container image (a wasm module) for JS to keep under its digest.
    fn container_load(digest: *const u8, dlen: u32, data: *const u8, len: u32) -> i32;
    /// Start a container described by JSON (digest, argv, env, ip). Its id, or
    /// minus an errno.
    fn container_spawn(json: *const u8, len: u32) -> i32;
    fn container_kill(id: u32) -> i32;
    fn container_state(id: u32) -> i32;
}

/// Hand JS a module to keep under `digest`; ENOENT from `net_spawn` later
/// means it has none.
#[no_mangle]
pub extern "C" fn net_load(digest: u32, dlen: u32, data: u32, len: u32) -> i32 {
    if !privileged() {
        return EPERM;
    }
    if dlen > 256 || len > 256 << 20 {
        return EINVAL;
    }
    let d = tryf!(rd(digest, dlen));
    let b = tryf!(rd(data, len));
    unsafe { container_load(d.as_ptr(), d.len() as u32, b.as_ptr(), b.len() as u32) }
}

/// Start a container: `json` is `{"digest","argv","env","ip","priv"}`. Its id
/// is written to `id_out`.
#[no_mangle]
pub extern "C" fn net_spawn(json: u32, len: u32, id_out: u32) -> i32 {
    if !privileged() {
        return EPERM;
    }
    if len > 1 << 16 {
        return EINVAL;
    }
    let b = tryf!(rd(json, len));
    let id = unsafe { container_spawn(b.as_ptr(), b.len() as u32) };
    if id < 0 {
        return id.saturating_neg();
    }
    if wr32(id_out, id as u32) { SUCCESS } else { EFAULT }
}

/// A container's state: -1 still running, -2 no such container, otherwise
/// its exit code. Written to `out`.
#[no_mangle]
pub extern "C" fn net_state(id: u32, out: u32) -> i32 {
    if !privileged() {
        return EPERM;
    }
    let s = unsafe { container_state(id) };
    if wr32(out, s as u32) { SUCCESS } else { EFAULT }
}

#[no_mangle]
pub extern "C" fn net_kill(id: u32) -> i32 {
    if !privileged() {
        return EPERM;
    }
    unsafe { container_kill(id) }
}

#[no_mangle]
pub extern "C" fn wasi_sched_yield() -> i32 {
    SUCCESS
}

#[no_mangle]
pub extern "C" fn wasi_fd_write(fd: u32, iovs: u32, n: u32, nwritten: u32) -> i32 {
    let list = tryf!(iovecs(iovs, n));
    let mut data = Vec::new();
    for (p, l) in list {
        data.extend_from_slice(&tryf!(rd(p, l)));
    }
    let run = r();
    let written = match run.fds.get_mut(fd as usize) {
        Some(Some(Fd::Stdout)) => {
            run.stdout.extend_from_slice(&data);
            data.len()
        }
        Some(Some(Fd::Stderr)) => {
            run.stderr.extend_from_slice(&data);
            data.len()
        }
        Some(Some(Fd::File { id, path, off, append })) => {
            let mm = m();
            let at = if *append { mm.store.size(*id).unwrap_or(0) as u64 } else { *off };
            match mm.store.write(*id, at, &data) {
                Ok(k) => {
                    *off = at.saturating_add(k as u64);
                    mm.dirty = true;
                    let p = path.clone();
                    touch(&p);
                    k
                }
                Err(e) => return errno(e),
            }
        }
        Some(Some(Fd::Sock { id })) => match crate::net::write(*id, &data) {
            Ok(k) => k,
            Err(e) => return e,
        },
        Some(Some(Fd::Dir { .. })) => return EISDIR,
        Some(Some(Fd::Stdin)) | Some(None) | None => return EBADF,
    };
    if wr32(nwritten, written as u32) { SUCCESS } else { EFAULT }
}

#[no_mangle]
pub extern "C" fn wasi_fd_read(fd: u32, iovs: u32, n: u32, nread: u32) -> i32 {
    let list = tryf!(iovecs(iovs, n));
    let want: usize = list.iter().fold(0usize, |t, (_, l)| t.saturating_add(*l as usize));
    let run = r();
    let data = match run.fds.get_mut(fd as usize) {
        Some(Some(Fd::Stdin)) => {
            let end = run.stdin_off.saturating_add(want).min(run.stdin.len());
            let d = run.stdin.get(run.stdin_off..end).unwrap_or(&[]).to_vec();
            run.stdin_off = end;
            d
        }
        Some(Some(Fd::File { id, off, .. })) => {
            let mm = m();
            let size = mm.store.size(*id).unwrap_or(0) as u64;
            let k = (want as u64).min(size.saturating_sub(*off)) as usize;
            let d = tryf!(mm.store.read(*id, *off, k));
            *off = off.saturating_add(d.len() as u64);
            d
        }
        Some(Some(Fd::Sock { id })) => match crate::net::read(*id, want) {
            Ok(d) => d,
            Err(e) => return e,
        },
        Some(Some(Fd::Dir { .. })) => return EISDIR,
        _ => return EBADF,
    };
    let mut at = 0usize;
    for (p, l) in list {
        if at >= data.len() {
            break;
        }
        let end = at.saturating_add(l as usize).min(data.len());
        let Some(chunk) = data.get(at..end) else { return EFAULT };
        if !wr(p, chunk) {
            return EFAULT;
        }
        at = end;
    }
    if wr32(nread, data.len() as u32) { SUCCESS } else { EFAULT }
}

#[no_mangle]
pub extern "C" fn wasi_fd_close(fd: u32) -> i32 {
    match r().fds.get_mut(fd as usize) {
        Some(s @ Some(_)) => {
            if let Some(Fd::Sock { id }) = s.take() {
                crate::net::close(id);
            }
            SUCCESS
        }
        _ => EBADF,
    }
}

#[no_mangle]
pub extern "C" fn wasi_fd_seek(fd: u32, offset: i64, whence: u32, out: u32) -> i32 {
    let run = r();
    let new = match run.fds.get_mut(fd as usize) {
        Some(Some(Fd::File { id, off, .. })) => {
            let size = m().store.size(*id).unwrap_or(0) as i64;
            let base = match whence {
                0 => 0,
                1 => *off as i64,
                2 => size,
                _ => return EINVAL,
            };
            let Some(n) = base.checked_add(offset).filter(|n| *n >= 0) else { return EINVAL };
            *off = n as u64;
            n as u64
        }
        Some(Some(Fd::Dir { .. })) => return EISDIR,
        Some(Some(_)) => return ESPIPE,
        _ => return EBADF,
    };
    if wr64(out, new) { SUCCESS } else { EFAULT }
}

#[no_mangle]
pub extern "C" fn wasi_fd_fdstat_get(fd: u32, out: u32) -> i32 {
    let ft = match r().fds.get(fd as usize) {
        Some(Some(Fd::Stdin | Fd::Stdout | Fd::Stderr)) => FT_CHAR,
        Some(Some(Fd::Dir { .. })) => FT_DIR,
        Some(Some(Fd::File { .. })) => FT_FILE,
        Some(Some(Fd::Sock { .. })) => FT_SOCKET,
        _ => return EBADF,
    };
    let mut b = [0u8; 24];
    b[0] = ft;
    if ft == FT_SOCKET {
        b[2] = 4; // FDFLAGS_NONBLOCK: sockets never block
    }
    b[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
    b[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
    if wr(out, &b) { SUCCESS } else { EFAULT }
}

#[no_mangle]
pub extern "C" fn wasi_fd_filestat_get(fd: u32, out: u32) -> i32 {
    let st = match r().fds.get(fd as usize) {
        Some(Some(Fd::Stdin | Fd::Stdout | Fd::Stderr)) => filestat(None, FT_CHAR, fd as u64, 0),
        Some(Some(Fd::Dir { .. })) => filestat(Some(Node::Dir), FT_DIR, 1, 0),
        Some(Some(Fd::File { id, path, .. })) => {
            let mt = m().names.iter().find(|e| e.name == *path).map(|e| e.mtime_ns).unwrap_or(0);
            filestat(Some(Node::File(*id)), FT_FILE, (*id as u64).saturating_add(2), mt)
        }
        _ => return EBADF,
    };
    if wr(out, &st) { SUCCESS } else { EFAULT }
}

#[no_mangle]
pub extern "C" fn wasi_fd_filestat_set_size(fd: u32, size: u64) -> i32 {
    match r().fds.get(fd as usize) {
        Some(Some(Fd::File { id, .. })) => match m().store.truncate(*id, size) {
            Ok(()) => {
                m().dirty = true;
                SUCCESS
            }
            Err(e) => errno(e),
        },
        Some(Some(_)) => EINVAL,
        _ => EBADF,
    }
}

#[no_mangle]
pub extern "C" fn wasi_fd_prestat_get(fd: u32, out: u32) -> i32 {
    if fd != 3 {
        return EBADF;
    }
    let mut b = [0u8; 8];
    b[4..8].copy_from_slice(&1u32.to_le_bytes());
    if wr(out, &b) { SUCCESS } else { EFAULT }
}

#[no_mangle]
pub extern "C" fn wasi_fd_prestat_dir_name(fd: u32, buf: u32, len: u32) -> i32 {
    if fd != 3 {
        return EBADF;
    }
    if len < 1 {
        return EINVAL;
    }
    if wr(buf, b"/") { SUCCESS } else { EFAULT }
}

#[no_mangle]
pub extern "C" fn wasi_fd_readdir(fd: u32, buf: u32, len: u32, cookie: u64, used: u32) -> i32 {
    let path = match dir_path(fd) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let prefix = if path.is_empty() { String::new() } else { path.clone() + "/" };
    let mut list: Vec<(Vec<u8>, u8, u64)> = vec![(b".".to_vec(), FT_DIR, 1), (b"..".to_vec(), FT_DIR, 1)];
    let mut k = 0u64;
    for e in m().names.iter() {
        k = k.saturating_add(1);
        if let Some(rest) = e.name.strip_prefix(&prefix) {
            if !rest.is_empty() && !rest.contains('/') {
                let ft = if e.node == Node::Dir { FT_DIR } else { FT_FILE };
                list.push((rest.as_bytes().to_vec(), ft, k.saturating_add(1)));
            }
        }
    }
    let mut out = Vec::new();
    let mut i = cookie;
    for (name, ft, ino) in list.iter().skip(usize::try_from(cookie).unwrap_or(usize::MAX)) {
        let mut d = [0u8; 24];
        let (cookie_d, rest) = d.split_at_mut(8);
        i = i.saturating_add(1);
        cookie_d.copy_from_slice(&i.to_le_bytes());
        let (ino_d, rest) = rest.split_at_mut(8);
        ino_d.copy_from_slice(&ino.to_le_bytes());
        let (len_d, rest) = rest.split_at_mut(4);
        len_d.copy_from_slice(&(name.len() as u32).to_le_bytes());
        if let Some(t) = rest.first_mut() {
            *t = *ft;
        }
        out.extend_from_slice(&d);
        out.extend_from_slice(name);
        if out.len() >= len as usize {
            break;
        }
    }
    out.truncate(len as usize);
    if wr(buf, &out) && wr32(used, out.len() as u32) { SUCCESS } else { EFAULT }
}

#[no_mangle]
pub extern "C" fn wasi_path_open(
    fd: u32,
    _dirflags: u32,
    ptr: u32,
    len: u32,
    oflags: u32,
    _rights: u64,
    _inherit: u64,
    fdflags: u32,
    out: u32,
) -> i32 {
    const CREAT: u32 = 1;
    const DIRECTORY: u32 = 2;
    const EXCL: u32 = 4;
    const TRUNC: u32 = 8;
    let path = match resolve(fd, ptr, len) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let mm = m();
    let f = match find(&path) {
        Some((_, Node::Dir)) => {
            if oflags & (CREAT | TRUNC) != 0 && oflags & DIRECTORY == 0 && oflags & EXCL != 0 {
                return EEXIST;
            }
            Fd::Dir { path }
        }
        Some(_) if oflags & DIRECTORY != 0 => return ENOTDIR,
        Some(_) if oflags & CREAT != 0 && oflags & EXCL != 0 => return EEXIST,
        Some((_, Node::File(id))) => {
            if oflags & TRUNC != 0 {
                if let Err(e) = mm.store.truncate(id, 0) {
                    return errno(e);
                }
                mm.dirty = true;
                touch(&path);
            }
            Fd::File { id, path, off: 0, append: fdflags & 1 != 0 }
        }
        None if oflags & CREAT != 0 => {
            if !parent_ok(&path) {
                return ENOENT;
            }
            match mm.store.create(&[]) {
                Ok(id) => {
                    mm.names.push(Entry { name: path.clone(), node: Node::File(id), mtime_ns: wall_ns() });
                    mm.dirty = true;
                    Fd::File { id, path, off: 0, append: fdflags & 1 != 0 }
                }
                Err(e) => return errno(e),
            }
        }
        None => return ENOENT,
    };
    let n = new_fd(f);
    if wr32(out, n) { SUCCESS } else { EFAULT }
}

#[no_mangle]
pub extern "C" fn wasi_path_filestat_get(fd: u32, _flags: u32, ptr: u32, len: u32, out: u32) -> i32 {
    let path = match resolve(fd, ptr, len) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let st = match find(&path) {
        Some((k, Node::Dir)) => {
            let mt = m().names.get(k).map(|e| e.mtime_ns).unwrap_or(0);
            filestat(Some(Node::Dir), FT_DIR, k.wrapping_add(2) as u64, mt)
        }
        Some((k, n @ Node::File(_))) => {
            let mt = m().names.get(k).map(|e| e.mtime_ns).unwrap_or(0);
            filestat(Some(n), FT_FILE, (k as u64).saturating_add(2), mt)
        }
        None => return ENOENT,
    };
    if wr(out, &st) { SUCCESS } else { EFAULT }
}

#[no_mangle]
pub extern "C" fn wasi_path_filestat_set_times(fd: u32, _flags: u32, ptr: u32, len: u32, _a: u64, _m: u64, _f: u32) -> i32 {
    match resolve(fd, ptr, len) {
        Ok(p) if find(&p).is_some() => {
            touch(&p);
            SUCCESS
        }
        Ok(_) => ENOENT,
        Err(e) => e,
    }
}

#[no_mangle]
pub extern "C" fn wasi_path_create_directory(fd: u32, ptr: u32, len: u32) -> i32 {
    let path = match resolve(fd, ptr, len) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if path.is_empty() || find(&path).is_some() {
        return EEXIST;
    }
    if !parent_ok(&path) {
        return ENOENT;
    }
    let mm = m();
    if !mm.store.add_dir() {
        return 51; // ENOSPC: the verified entry limit
    }
    mm.names.push(Entry { name: path, node: Node::Dir, mtime_ns: wall_ns() });
    mm.dirty = true;
    SUCCESS
}

#[no_mangle]
pub extern "C" fn wasi_path_remove_directory(fd: u32, ptr: u32, len: u32) -> i32 {
    let path = match resolve(fd, ptr, len) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let k = match find(&path) {
        Some((k, Node::Dir)) if k != usize::MAX => k,
        Some((_, Node::File(_))) => return ENOTDIR,
        Some(_) => return EINVAL,
        None => return ENOENT,
    };
    let prefix = path.clone() + "/";
    let mm = m();
    if mm.names.iter().any(|e| e.name.starts_with(&prefix)) {
        return ENOTEMPTY;
    }
    remove_at(&mut mm.names, k);
    mm.store.drop_dir();
    mm.dirty = true;
    SUCCESS
}

#[no_mangle]
pub extern "C" fn wasi_path_unlink_file(fd: u32, ptr: u32, len: u32) -> i32 {
    let path = match resolve(fd, ptr, len) {
        Ok(p) => p,
        Err(e) => return e,
    };
    match find(&path) {
        Some((k, Node::File(id))) => {
            let mm = m();
            remove_at(&mut mm.names, k);
            mm.store.remove(id);
            mm.dirty = true;
            SUCCESS
        }
        Some(_) => EISDIR,
        None => ENOENT,
    }
}

#[no_mangle]
pub extern "C" fn wasi_path_rename(fd: u32, ptr: u32, len: u32, fd2: u32, ptr2: u32, len2: u32) -> i32 {
    let (from, to) = match (resolve(fd, ptr, len), resolve(fd2, ptr2, len2)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    let Some((k, node)) = find(&from) else { return ENOENT };
    if k == usize::MAX || to.is_empty() || !parent_ok(&to) {
        return EINVAL;
    }
    if node == Node::Dir && (to == from || to.starts_with(&(from.clone() + "/"))) {
        return EINVAL;
    }
    let mm = m();
    // Replace an existing file at the target.
    if let Some((t, tn)) = find(&to) {
        match (tn, node) {
            (Node::File(id), Node::File(_)) => {
                remove_at(&mut mm.names, t);
                mm.store.remove(id);
            }
            (Node::Dir, _) => return EISDIR,
            _ => return ENOTDIR,
        }
    }
    let prefix = from.clone() + "/";
    for e in mm.names.iter_mut() {
        if e.name == from {
            e.name = to.clone();
        } else if let Some(rest) = e.name.strip_prefix(&prefix) {
            e.name = format!("{to}/{rest}");
        }
    }
    mm.dirty = true;
    SUCCESS
}

#[no_mangle]
pub extern "C" fn wasi_path_link(_: u32, _: u32, _: u32, _: u32, _: u32, _: u32, _: u32) -> i32 {
    ENOTSUP
}

#[no_mangle]
pub extern "C" fn wasi_path_symlink(_: u32, _: u32, _: u32, _: u32, _: u32) -> i32 {
    ENOTSUP
}

#[no_mangle]
pub extern "C" fn wasi_path_readlink(_: u32, _: u32, _: u32, _: u32, _: u32, _: u32) -> i32 {
    EINVAL
}

/// `Vec::remove` without its out-of-range panic: an index past the end removes nothing.
fn remove_at<T>(v: &mut Vec<T>, k: usize) {
    let mut i = 0usize;
    v.retain(|_| {
        let keep = i != k;
        i = i.saturating_add(1);
        keep
    });
}
