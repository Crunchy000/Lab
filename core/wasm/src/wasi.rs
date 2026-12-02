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

enum Fd {
    Stdin,
    Stdout,
    Stderr,
    Dir { path: String },
    File { id: usize, path: String, off: u64, append: bool },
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
    pm: PageMap,
    pm_size: u32,
    rng: u64,
}

static mut RUN: Option<Run> = None;

pub fn active() -> bool {
    #[allow(static_mut_refs)]
    unsafe { RUN.is_some() }
}

#[allow(static_mut_refs)]
fn r() -> &'static mut Run {
    unsafe { RUN.as_mut().expect("no container running") }
}

pub fn guest_read(off: u64, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    unsafe { guest_read_into(off as u32, len as u32, v.as_mut_ptr()) };
    v
}

pub fn guest_write(off: u64, src: &[u8]) {
    unsafe { guest_write_from(off as u32, src.as_ptr(), src.len() as u32) };
}

/// Refresh the page map if the container's memory grew.
fn sync_pm(run: &mut Run) {
    let size = unsafe { guest_size() };
    if size != run.pm_size {
        let pages = (size as u64 / 4096).min(mmu::PAGES);
        run.pm = PageMap::new(mmu::APP_PHYS0);
        run.pm.set(0, pages, mmu::P_RW);
        run.pm_size = size;
    }
}

/// Read `[ptr, ptr + len)` of the container's memory, through the verified check.
fn rd(ptr: u32, len: u32) -> Option<Vec<u8>> {
    let run = r();
    sync_pm(run);
    sys::read_user(&run.pm, mmu::APP_START + ptr as u64, len as u64)
}

/// Write `data` at `ptr` in the container's memory, through the verified check.
fn wr(ptr: u32, data: &[u8]) -> bool {
    let run = r();
    sync_pm(run);
    sys::write_user(&run.pm, mmu::APP_START + ptr as u64, data.len() as u64, data)
}

fn wr32(ptr: u32, v: u32) -> bool {
    wr(ptr, &v.to_le_bytes())
}
fn wr64(ptr: u32, v: u64) -> bool {
    wr(ptr, &v.to_le_bytes())
}

fn rd32(ptr: u32) -> Option<u32> {
    rd(ptr, 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()))
}

/// The iovec list `[(buf, len)]` at `iovs`.
fn iovecs(iovs: u32, n: u32) -> Option<Vec<(u32, u32)>> {
    if n > 1024 {
        return None;
    }
    let b = rd(iovs, n * 8)?;
    Some(b.chunks(8).map(|c| (u32::from_le_bytes(c[0..4].try_into().unwrap()), u32::from_le_bytes(c[4..8].try_into().unwrap()))).collect())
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
    parts.join("/")
}

fn find(path: &str) -> Option<(usize, Node)> {
    if path.is_empty() {
        return Some((usize::MAX, Node::Dir));
    }
    m().names.iter().position(|e| e.name == path).map(|k| (k, m().names[k].node))
}

fn parent_ok(path: &str) -> bool {
    match path.rfind('/') {
        None => true,
        Some(i) => matches!(find(&path[..i]), Some((_, Node::Dir))),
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
    for (k, s) in fds.iter_mut().enumerate() {
        if s.is_none() {
            *s = Some(f);
            return k as u32;
        }
    }
    fds.push(Some(f));
    fds.len() as u32 - 1
}

fn filestat(node: Option<Node>, ft: u8, ino: u64, mtime: u64) -> [u8; 64] {
    let mut b = [0u8; 64];
    let size = match node {
        Some(Node::File(id)) => m().store.size(id).unwrap_or(0) as u64,
        _ => 0,
    };
    b[0..8].copy_from_slice(&1u64.to_le_bytes());
    b[8..16].copy_from_slice(&ino.to_le_bytes());
    b[16] = ft;
    b[24..32].copy_from_slice(&1u64.to_le_bytes());
    b[32..40].copy_from_slice(&size.to_le_bytes());
    for o in [40, 48, 56] {
        b[o..o + 8].copy_from_slice(&mtime.to_le_bytes());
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
pub extern "C" fn wasi_begin() {
    let b = unsafe { core::mem::take(&mut crate::machine::SCRATCH) };
    let mut o = 0usize;
    let u32_at = |o: usize| b.get(o..o + 4).map(|x| u32::from_le_bytes(x.try_into().unwrap()) as usize).unwrap_or(0);
    let argc = u32_at(0);
    o += 4;
    let mut args = Vec::new();
    for _ in 0..argc {
        let n = u32_at(o);
        o += 4;
        let mut a = b.get(o..o + n).unwrap_or(&[]).to_vec();
        a.push(0);
        args.push(a);
        o += n;
    }
    let stdin = b.get(o..).unwrap_or(&[]).to_vec();
    let env = ["HOME=/", "PATH=/bin", "TERM=xterm-256color", "COLUMNS=80", "LANG=C.UTF-8", "TZ=UTC"]
        .iter()
        .map(|s| {
            let mut v = s.as_bytes().to_vec();
            v.push(0);
            v
        })
        .collect();
    unsafe {
        RUN = Some(Run {
            args,
            env,
            stdin,
            stdin_off: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            fds: vec![Some(Fd::Stdin), Some(Fd::Stdout), Some(Fd::Stderr), Some(Fd::Dir { path: String::new() })],
            exit: None,
            pm: PageMap::new(mmu::APP_PHYS0),
            pm_size: u32::MAX,
            rng: now_us() ^ wall_ns() ^ 0x9e37_79b9_7f4a_7c15,
        })
    };
}

/// End the run; its stdout and stderr go to `scratch` as
/// `[exit i32][stdout_len u32][stdout][stderr]`, and the length is returned.
#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn wasi_end() -> u32 {
    let run = unsafe { RUN.take() };
    let Some(run) = run else { return 0 };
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

/// Replace or append to a file with `scratch` (the shell's `>` and `>>`).
/// `scratch` holds `[path_len u32][path][data]`. Returns a WASI errno.
#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn fs_put(append: u32) -> i32 {
    let b = unsafe { core::mem::take(&mut crate::machine::SCRATCH) };
    let Some(n) = b.get(0..4).map(|x| u32::from_le_bytes(x.try_into().unwrap()) as usize) else { return EINVAL };
    let Some(Ok(path)) = b.get(4..4 + n).map(|p| core::str::from_utf8(p)) else { return EINVAL };
    let data = &b[4 + n..];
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
    let n: usize = r().args.iter().map(|a| a.len()).sum();
    if wr32(argc, r().args.len() as u32) && wr32(size, n as u32) { SUCCESS } else { EFAULT }
}

fn put_list(list: Vec<Vec<u8>>, ptrs: u32, buf: u32) -> i32 {
    let mut at = buf;
    for (k, a) in list.iter().enumerate() {
        if !wr32(ptrs + 4 * k as u32, at) || !wr(at, a) {
            return EFAULT;
        }
        at += a.len() as u32;
    }
    SUCCESS
}

#[no_mangle]
pub extern "C" fn wasi_args_get(ptrs: u32, buf: u32) -> i32 {
    put_list(r().args.clone(), ptrs, buf)
}

#[no_mangle]
pub extern "C" fn wasi_environ_sizes_get(count: u32, size: u32) -> i32 {
    let n: usize = r().env.iter().map(|a| a.len()).sum();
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
    let t = if id == 0 { wall_ns() } else { (now_us() - m().boot_us) * 1000 };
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
                    *off = at + k as u64;
                    mm.dirty = true;
                    let p = path.clone();
                    touch(&p);
                    k
                }
                Err(e) => return errno(e),
            }
        }
        Some(Some(Fd::Dir { .. })) => return EISDIR,
        Some(Some(Fd::Stdin)) | Some(None) | None => return EBADF,
    };
    if wr32(nwritten, written as u32) { SUCCESS } else { EFAULT }
}

#[no_mangle]
pub extern "C" fn wasi_fd_read(fd: u32, iovs: u32, n: u32, nread: u32) -> i32 {
    let list = tryf!(iovecs(iovs, n));
    let want: usize = list.iter().map(|(_, l)| *l as usize).sum();
    let run = r();
    let data = match run.fds.get_mut(fd as usize) {
        Some(Some(Fd::Stdin)) => {
            let end = (run.stdin_off + want).min(run.stdin.len());
            let d = run.stdin[run.stdin_off..end].to_vec();
            run.stdin_off = end;
            d
        }
        Some(Some(Fd::File { id, off, .. })) => {
            let mm = m();
            let size = mm.store.size(*id).unwrap_or(0) as u64;
            let k = (want as u64).min(size.saturating_sub(*off)) as usize;
            let d = tryf!(mm.store.read(*id, *off, k));
            *off += d.len() as u64;
            d
        }
        Some(Some(Fd::Dir { .. })) => return EISDIR,
        _ => return EBADF,
    };
    let mut at = 0usize;
    for (p, l) in list {
        if at >= data.len() {
            break;
        }
        let k = (l as usize).min(data.len() - at);
        if !wr(p, &data[at..at + k]) {
            return EFAULT;
        }
        at += k;
    }
    if wr32(nread, data.len() as u32) { SUCCESS } else { EFAULT }
}

#[no_mangle]
pub extern "C" fn wasi_fd_close(fd: u32) -> i32 {
    match r().fds.get_mut(fd as usize) {
        Some(s @ Some(_)) => {
            *s = None;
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
        _ => return EBADF,
    };
    let mut b = [0u8; 24];
    b[0] = ft;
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
            filestat(Some(Node::File(*id)), FT_FILE, *id as u64 + 2, mt)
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
    for (k, e) in m().names.iter().enumerate() {
        if let Some(rest) = e.name.strip_prefix(&prefix) {
            if !rest.is_empty() && !rest.contains('/') {
                let ft = if e.node == Node::Dir { FT_DIR } else { FT_FILE };
                list.push((rest.as_bytes().to_vec(), ft, k as u64 + 2));
            }
        }
    }
    let mut out = Vec::new();
    for (i, (name, ft, ino)) in list.iter().enumerate().skip(cookie as usize) {
        let mut d = [0u8; 24];
        d[0..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        d[8..16].copy_from_slice(&ino.to_le_bytes());
        d[16..20].copy_from_slice(&(name.len() as u32).to_le_bytes());
        d[20] = *ft;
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
        Some((k, n @ Node::File(_))) => filestat(Some(n), FT_FILE, k as u64 + 2, m().names[k].mtime_ns),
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
    mm.names.remove(k);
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
            mm.names.remove(k);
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
                mm.names.remove(t);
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
