//! The browser machine: app memory, the page walk, the loader, the system
//! calls, and the exports JavaScript calls. Trusted, unverified glue around
//! the verified `mmu.rs`, `sys.rs` and `files.rs`.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use std::collections::VecDeque;

use crate::a64::{Cpu, Exit, Mem, CNTFRQ};
use crate::files::Store;
use crate::mmu::{self, PageMap};
use crate::sys;

/// The shell, built by `app/` (see build.sh).
static APP: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/wsh.elf"));

/// The stack: the top 256 KiB of the app window.
const STACK_TOP: u64 = mmu::APP_END;
const STACK_BOTTOM: u64 = mmu::APP_END - 0x4_0000;

const ENOENT: i64 = 2;
const EBADF: i64 = 9;
const EFAULT: i64 = 14;
const EEXIST: i64 = 17;
const ENOTDIR: i64 = 20;
const EISDIR: i64 = 21;
const EINVAL: i64 = 22;
const EMFILE: i64 = 24;
const ENAMETOOLONG: i64 = 36;
const ENOSYS: i64 = 38;

#[link(wasm_import_module = "host")]
extern "C" {
    /// Milliseconds since the page loaded (`performance.now()`).
    fn now_ms() -> f64;
    /// Milliseconds since 1970 (`Date.now()`).
    fn wall_ms() -> f64;
}

pub fn wall_ns() -> u64 {
    (unsafe { wall_ms() } * 1e6) as u64
}

pub fn now_us() -> u64 {
    (unsafe { now_ms() } * 1000.0) as u64
}

enum Fd {
    Console,
    Dir { pos: usize },
    File { id: usize, off: u64, append: bool },
}

pub struct Machine {
    /// The process's physical memory: page `i` of the app window is at
    /// `arena[i * 4096 ..]`, as `mmu::pte` maps it (`pb | i << 12`).
    arena: Vec<u8>,
    pm: PageMap,
    cpu: Cpu,
    fds: Vec<Option<Fd>>,
    /// The container's files: names here (unverified), contents and limits
    /// in the verified store.
    pub names: Vec<Entry>,
    pub store: Store,
    input: VecDeque<u8>,
    pub out: Vec<u8>,
    /// Files changed since JS last saved them.
    pub dirty: bool,
    pub boot_us: u64,
    restarts: u32,
    /// The ELF the core loads (the built-in shell unless JS gave another).
    image: Vec<u8>,
    exits: u64,
}

static mut M: Option<Machine> = None;

#[allow(static_mut_refs)]
pub fn m() -> &'static mut Machine {
    unsafe { M.as_mut().expect("boot first") }
}

/// App memory `[addr, addr + len)`. Trusted, and only called by `sys.rs`'s
/// `raw` functions, after the verified check (`PageMap::range_ok`) put the
/// whole range inside the app window and on pages that allow the access.
/// The app is the interpreted process (its arena) or, while a wasm container
/// runs, that container's linear memory (`wasi.rs`).
pub fn raw_read(addr: u64, len: usize) -> Vec<u8> {
    if crate::wasi::active() {
        return crate::wasi::guest_read(addr - mmu::APP_START, len);
    }
    let o = (addr - mmu::APP_START) as usize;
    m().arena[o..o + len].to_vec()
}

pub fn raw_write(addr: u64, src: &[u8]) {
    if crate::wasi::active() {
        return crate::wasi::guest_write(addr - mmu::APP_START, src);
    }
    let o = (addr - mmu::APP_START) as usize;
    m().arena[o..o + src.len()].copy_from_slice(src)
}

/// A file or directory of the container's disk. Names and the tree are
/// unverified; file contents and the disk limits live in the verified
/// `files::Store`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Node {
    File(usize),
    Dir,
}

pub struct Entry {
    /// Full path without a leading slash, e.g. `notes/a.txt`.
    pub name: String,
    pub node: Node,
    pub mtime_ns: u64,
}

// ------------------------------------------------------------- page walk --

/// The CPU's MMU: walks the verified level-3 descriptors (`PageMap::l3`) as
/// `mmu::walk3` specifies, for an EL0 access.
struct Walker<'a> {
    arena: &'a mut [u8],
    pm: &'a PageMap,
    boot_us: u64,
}

impl Walker<'_> {
    fn translate(&self, va: u64, write: bool, exec: bool) -> Option<usize> {
        if !(mmu::APP_START <= va && va < mmu::APP_END) {
            return None; // outside the window: no table maps it for EL0
        }
        let d = self.pm.l3[((va - mmu::APP_START) >> 12) as usize];
        if d & 3 != 3 {
            return None; // invalid (or a block at level 3, which is Wild)
        }
        let el0 = d & 0x40 != 0;
        let ro = d & 0x80 != 0;
        let uxn = d & 0x0040_0000_0000_0000 != 0;
        let ok = if exec { el0 && !uxn } else if write { el0 && !ro } else { el0 };
        if !ok {
            return None;
        }
        let pa = (d & mmu::TBL) | (va & 0xfff);
        let off = pa.checked_sub(self.pm.pb)?;
        if off >= mmu::APP_SIZE {
            return None;
        }
        Some(off as usize)
    }

    fn bytes(&mut self, va: u64, size: usize, write: bool) -> Option<[usize; 8]> {
        let mut at = [0usize; 8];
        // Same page: translate once.
        if (va & 0xfff) as usize + size <= 4096 {
            let o = self.translate(va, write, false)?;
            for k in 0..size {
                at[k] = o + k;
            }
        } else {
            for k in 0..size {
                at[k] = self.translate(va.wrapping_add(k as u64), write, false)?;
            }
        }
        Some(at)
    }
}

impl Mem for Walker<'_> {
    fn fetch(&mut self, va: u64) -> Option<u32> {
        let o = self.translate(va, false, true)?;
        Some(u32::from_le_bytes(self.arena[o..o + 4].try_into().unwrap()))
    }
    fn load(&mut self, va: u64, size: usize) -> Option<u64> {
        let at = self.bytes(va, size, false)?;
        let mut v = 0u64;
        for k in 0..size {
            v |= (self.arena[at[k]] as u64) << (8 * k);
        }
        Some(v)
    }
    fn store(&mut self, va: u64, size: usize, v: u64) -> Option<()> {
        let at = self.bytes(va, size, true)?;
        for k in 0..size {
            self.arena[at[k]] = (v >> (8 * k)) as u8;
        }
        Some(())
    }
    fn counter(&mut self) -> u64 {
        (now_us() - self.boot_us) * (CNTFRQ / 1_000_000)
    }
}

// ---------------------------------------------------------------- loader --

fn le(img: &[u8], o: usize, n: usize) -> Option<u64> {
    let b = img.get(o..o.checked_add(n)?)?;
    let mut v = 0u64;
    for (k, x) in b.iter().enumerate() {
        v |= (*x as u64) << (8 * k);
    }
    Some(v)
}

/// Load a static ELF into a fresh address space; the entry point and the
/// initial stack pointer. Segments go in through the verified
/// `sys::load_segment`, then each page gets its final permission (W^X)
/// through the verified `PageMap::set`.
fn load(img: &[u8], pm: &mut PageMap) -> Result<(u64, u64), String> {
    if !img.starts_with(b"\x7fELF\x02\x01") || le(img, 0x12, 2) != Some(183) {
        return Err("not a 64-bit little-endian aarch64 ELF".into());
    }
    let entry = le(img, 0x18, 8).ok_or("truncated")?;
    let phoff = le(img, 0x20, 8).ok_or("truncated")? as usize;
    let phsz = le(img, 0x36, 2).ok_or("truncated")? as usize;
    let phnum = le(img, 0x38, 2).ok_or("truncated")? as usize;
    let mut want = vec![mmu::P_NONE; mmu::PAGES as usize];
    // Open the whole window read-write while the segments are copied in.
    pm.set(0, mmu::PAGES, mmu::P_RW);
    for i in 0..phnum {
        let p = phoff + i * phsz;
        if le(img, p, 4) != Some(1) {
            continue; // not PT_LOAD
        }
        let flags = le(img, p + 4, 4).ok_or("truncated")?;
        let off = le(img, p + 8, 8).ok_or("truncated")? as usize;
        let vaddr = le(img, p + 16, 8).ok_or("truncated")?;
        let filesz = le(img, p + 32, 8).ok_or("truncated")? as usize;
        let memsz = le(img, p + 40, 8).ok_or("truncated")?;
        let data = img.get(off..off + filesz).ok_or("segment outside the image")?;
        if !sys::load_segment(pm, vaddr, memsz, data) {
            return Err(format!("segment at {vaddr:#x} is outside the app window"));
        }
        let perm = match (flags & 2 != 0, flags & 1 != 0) {
            (true, true) => return Err(format!("segment at {vaddr:#x} is writable and executable")),
            (true, false) => mmu::P_RW,
            (false, true) => mmu::P_RX,
            (false, false) => mmu::P_R,
        };
        let lo = (vaddr - mmu::APP_START) / 4096;
        let hi = (vaddr + memsz - mmu::APP_START).div_ceil(4096);
        for k in lo..hi {
            let w = &mut want[k as usize];
            *w = match (*w, perm) {
                (mmu::P_NONE, p) => p,
                (a, b) if a == b => a,
                (mmu::P_R, b) | (b, mmu::P_R) => b,
                _ => return Err("a page would be writable and executable".into()),
            };
        }
    }
    let mut i = 0usize;
    while i < want.len() {
        let mut j = i + 1;
        while j < want.len() && want[j] == want[i] {
            j += 1;
        }
        pm.set(i as u64, j as u64, want[i]);
        i = j;
    }
    let (slo, shi) = ((STACK_BOTTOM - mmu::APP_START) / 4096, (STACK_TOP - mmu::APP_START) / 4096);
    pm.set(slo, shi, mmu::P_RW);
    // argc = 0, argv = { NULL }, envp = { NULL }, auxv = { AT_NULL }.
    let sp = STACK_TOP - 64;
    if !sys::clear_user(pm, sp, 64) {
        return Err("no stack".into());
    }
    Ok((entry, sp))
}

impl Machine {
    fn print(&mut self, s: &str) {
        self.out.extend_from_slice(s.as_bytes());
    }

    /// A fresh run of the app: new memory and registers, the console fds;
    /// the files stay (they are the container's disk).
    fn start(&mut self) {
        self.arena.fill(0);
        self.pm = PageMap::new(mmu::APP_PHYS0);
        self.fds = vec![Some(Fd::Console), Some(Fd::Console), Some(Fd::Console)];
        let img = core::mem::take(&mut self.image);
        let r = load(&img, &mut self.pm);
        self.image = img;
        match r {
            Ok((entry, sp)) => self.cpu = Cpu::new(entry, sp),
            Err(e) => {
                self.print(&format!("core: cannot load the app: {e}\r\n"));
                self.cpu = Cpu::new(0, 0);
            }
        }
    }

    fn restart(&mut self, why: &str) {
        self.restarts += 1;
        self.print(&format!("\r\n\x1b[33mcore: {why}; app restarted (restart {})\x1b[0m\r\n", self.restarts));
        self.start();
    }

    fn walker(&mut self) -> (Walker<'_>, &mut Cpu) {
        (Walker { arena: &mut self.arena, pm: &self.pm, boot_us: self.boot_us }, &mut self.cpu)
    }

    // ------------------------------------------------------------ syscalls

    /// A NUL-terminated path from app memory, read through the verified check.
    fn path(&self, addr: u64) -> Result<String, i64> {
        let mut s = Vec::new();
        for k in 0..256u64 {
            let b = sys::read_user(&self.pm, addr.wrapping_add(k), 1).ok_or(EFAULT)?;
            if b[0] == 0 {
                let s = String::from_utf8(s).map_err(|_| EINVAL)?;
                return Ok(String::from(s.trim_start_matches('/')));
            }
            s.push(b[0]);
        }
        Err(ENAMETOOLONG)
    }

    fn lookup(&self, name: &str) -> Option<usize> {
        self.names.iter().find_map(|e| match e.node {
            Node::File(id) if e.name == name => Some(id),
            _ => None,
        })
    }

    fn new_fd(&mut self, f: Fd) -> i64 {
        for (k, slot) in self.fds.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(f);
                return k as i64;
            }
        }
        if self.fds.len() >= 64 {
            return -EMFILE;
        }
        self.fds.push(Some(f));
        self.fds.len() as i64 - 1
    }

    /// One system call. `None`: block (stdin is empty), retry later.
    fn syscall(&mut self, n: u64, a: [u64; 6]) -> Option<i64> {
        let r = match n {
            63 => return self.sys_read(a[0], a[1], a[2]),
            64 => self.sys_write(a[0], a[1], a[2]),
            56 => self.sys_openat(a[1], a[2]),
            57 => match self.fds.get_mut(a[0] as usize) {
                Some(f @ Some(_)) => {
                    *f = None;
                    0
                }
                _ => -EBADF,
            },
            61 => self.sys_getdents(a[0], a[1], a[2]),
            35 => match self.path(a[1]) {
                Ok(p) => match self.names.iter().position(|e| e.name == p && e.node != Node::Dir) {
                    Some(k) => {
                        if let Node::File(id) = self.names.remove(k).node {
                            self.store.remove(id);
                        }
                        self.dirty = true;
                        0
                    }
                    None => -ENOENT,
                },
                Err(e) => -e,
            },
            113 => {
                let us = now_us() - self.boot_us;
                let mut ts = Vec::with_capacity(16);
                ts.extend_from_slice(&(us / 1_000_000).to_le_bytes());
                ts.extend_from_slice(&((us % 1_000_000) * 1000).to_le_bytes());
                if sys::write_user(&self.pm, a[1], 16, &ts) { 0 } else { -EFAULT }
            }
            160 => {
                let mut u = vec![0u8; 390];
                for (k, f) in ["Linux", "browser", "0.1-verified-core", "wasm", "aarch64-on-wasm32", ""].iter().enumerate() {
                    u[k * 65..k * 65 + f.len()].copy_from_slice(f.as_bytes());
                }
                if sys::write_user(&self.pm, a[0], 390, &u) { 0 } else { -EFAULT }
            }
            93 | 94 => {
                self.restart(&format!("the app exited with status {}", a[0] as i64));
                return Some(i64::MIN);
            }
            _ => {
                self.print(&format!("core: system call {n} is not supported (ENOSYS)\r\n"));
                -ENOSYS
            }
        };
        Some(r)
    }

    fn sys_read(&mut self, fd: u64, buf: u64, len: u64) -> Option<i64> {
        let len = len.min(65536);
        match self.fds.get_mut(fd as usize) {
            Some(Some(Fd::Console)) => {
                if self.input.is_empty() {
                    return None;
                }
                let n = (len as usize).min(self.input.len());
                let bytes: Vec<u8> = self.input.iter().take(n).copied().collect();
                if !sys::write_user(&self.pm, buf, len, &bytes) {
                    return Some(-EFAULT);
                }
                self.input.drain(..n);
                Some(n as i64)
            }
            Some(Some(Fd::File { id, off, .. })) => {
                let (id, o) = (*id, *off);
                let size = self.store.size(id).unwrap_or(0) as u64;
                let n = len.min(size.saturating_sub(o)) as usize;
                let Some(data) = self.store.read(id, o, n) else { return Some(-EINVAL) };
                if !sys::write_user(&self.pm, buf, len, &data) {
                    return Some(-EFAULT);
                }
                if let Some(Some(Fd::File { off, .. })) = self.fds.get_mut(fd as usize) {
                    *off += data.len() as u64;
                }
                Some(data.len() as i64)
            }
            Some(Some(Fd::Dir { .. })) => Some(-EISDIR),
            _ => Some(-EBADF),
        }
    }

    fn sys_write(&mut self, fd: u64, buf: u64, len: u64) -> i64 {
        // The verified check: every page of [buf, buf + len) must be app
        // memory the app may read, or EFAULT.
        let Some(data) = sys::read_user(&self.pm, buf, len.min(1 << 20)) else { return -EFAULT };
        match self.fds.get_mut(fd as usize) {
            Some(Some(Fd::Console)) => {
                self.out.extend_from_slice(&data);
                data.len() as i64
            }
            Some(Some(Fd::File { id, off, append })) => {
                let id = *id;
                let at = if *append { self.store.size(id).unwrap_or(0) as u64 } else { *off };
                match self.store.write(id, at, &data) {
                    Ok(n) => {
                        if let Some(Some(Fd::File { off, .. })) = self.fds.get_mut(fd as usize) {
                            *off = at + n as u64;
                        }
                        self.dirty = true;
                        n as i64
                    }
                    Err(e) => -e,
                }
            }
            Some(Some(Fd::Dir { .. })) => -EISDIR,
            _ => -EBADF,
        }
    }

    fn sys_openat(&mut self, path: u64, flags: u64) -> i64 {
        const O_CREAT: u64 = 0o100;
        const O_EXCL: u64 = 0o200;
        const O_TRUNC: u64 = 0o1000;
        const O_APPEND: u64 = 0o2000;
        const O_DIRECTORY: u64 = 0o200000;
        let p = match self.path(path) {
            Ok(p) => p,
            Err(e) => return -e,
        };
        if p.is_empty() || p == "." {
            return self.new_fd(Fd::Dir { pos: 0 });
        }
        if flags & O_DIRECTORY != 0 {
            return -ENOTDIR;
        }
        if p.contains('/') || p.len() > 60 {
            return -ENOENT;
        }
        let id = match self.lookup(&p) {
            Some(_) if flags & O_CREAT != 0 && flags & O_EXCL != 0 => return -EEXIST,
            Some(id) => {
                if flags & O_TRUNC != 0 {
                    if let Err(e) = self.store.truncate(id, 0) {
                        return -e;
                    }
                    self.dirty = true;
                }
                id
            }
            None if flags & O_CREAT != 0 => match self.store.create(&[]) {
                Ok(id) => {
                    self.names.push(Entry { name: p, node: Node::File(id), mtime_ns: wall_ns() });
                    self.dirty = true;
                    id
                }
                Err(e) => return -e,
            },
            None => return -ENOENT,
        };
        self.new_fd(Fd::File { id, off: 0, append: flags & O_APPEND != 0 })
    }

    fn sys_getdents(&mut self, fd: u64, buf: u64, len: u64) -> i64 {
        let pos = match self.fds.get(fd as usize) {
            Some(Some(Fd::Dir { pos })) => *pos,
            Some(Some(_)) => return -ENOTDIR,
            _ => return -EBADF,
        };
        let mut out = Vec::new();
        let mut k = pos;
        while k < self.names.len() {
            if self.names[k].name.contains('/') {
                k += 1;
                continue;
            }
            let name = self.names[k].name.as_bytes();
            let reclen = (19 + name.len() + 1).div_ceil(8) * 8;
            if out.len() + reclen > len as usize {
                break;
            }
            let mut rec = vec![0u8; reclen];
            rec[0..8].copy_from_slice(&(k as u64 + 1).to_le_bytes());
            rec[8..16].copy_from_slice(&(k as u64 + 1).to_le_bytes());
            rec[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
            rec[18] = if self.names[k].node == Node::Dir { 4 } else { 8 }; // DT_DIR, DT_REG
            rec[19..19 + name.len()].copy_from_slice(name);
            out.extend_from_slice(&rec);
            k += 1;
        }
        if out.is_empty() && k < self.names.len() {
            return -EINVAL;
        }
        if !sys::write_user(&self.pm, buf, len, &out) {
            return -EFAULT;
        }
        if let Some(Some(Fd::Dir { pos })) = self.fds.get_mut(fd as usize) {
            *pos = k;
        }
        out.len() as i64
    }

    // ----------------------------------------------------------------- run

    /// Run the app for up to `budget` instructions. 0: budget used up (call
    /// again), 1: waiting for input.
    fn run(&mut self, budget: u64) -> u32 {
        let mut left = budget;
        while left > 0 {
            let slice = left.min(100_000);
            let (mut w, cpu) = self.walker();
            let before = cpu.pc;
            let e = cpu.run(&mut w, slice);
            match e {
                Exit::Budget => left -= slice,
                Exit::Syscall => {
                    left = left.saturating_sub(1);
                    let c = &self.cpu;
                    let (n, a) = (c.x[8], [c.x[0], c.x[1], c.x[2], c.x[3], c.x[4], c.x[5]]);
                    match self.syscall(n, a) {
                        Some(i64::MIN) => {} // restarted
                        Some(r) => self.cpu.x[0] = r as u64,
                        None => {
                            // Block: run the svc again when input arrives.
                            self.cpu.pc -= 4;
                            return 1;
                        }
                    }
                }
                Exit::Fault { addr, write, exec } => {
                    let kind = if exec { "fetch from" } else if write { "store to" } else { "load from" };
                    let pc = self.cpu.pc;
                    self.restart(&format!("the app faulted: {kind} {addr:#x} at pc {pc:#x} (not its memory)"));
                }
                Exit::Illegal(i) => {
                    let pc = self.cpu.pc;
                    self.restart(&format!("instruction {i:#010x} at pc {pc:#x} is not supported"));
                }
                Exit::Breakpoint => self.restart("the app hit a breakpoint"),
                Exit::Misaligned => {
                    let _ = before;
                    self.restart("misaligned pc");
                }
            }
        }
        0
    }

    // ------------------------------------------------------ disk snapshot

    /// The disk as `[kind u8][name_len u16][name][len u32][data]...` (kind 0
    /// file, 1 directory), for IndexedDB.
    fn snapshot(&self) -> Vec<u8> {
        let mut v = Vec::new();
        for e in &self.names {
            let name = &e.name;
            let data = match e.node {
                Node::File(id) => self.store.read(id, 0, self.store.size(id).unwrap_or(0)).unwrap_or_default(),
                Node::Dir => Vec::new(),
            };
            v.push((e.node == Node::Dir) as u8);
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(name.as_bytes());
            v.extend_from_slice(&(data.len() as u32).to_le_bytes());
            v.extend_from_slice(&data);
        }
        v
    }

    fn restore(&mut self, b: &[u8]) {
        let mut o = 0usize;
        while o + 3 <= b.len() {
            let dir = b[o] == 1;
            o += 1;
            let nl = u16::from_le_bytes([b[o], b[o + 1]]) as usize;
            o += 2;
            let Some(name) = b.get(o..o + nl) else { break };
            o += nl;
            let Some(len) = b.get(o..o + 4) else { break };
            let len = u32::from_le_bytes(len.try_into().unwrap()) as usize;
            o += 4;
            let Some(data) = b.get(o..o + len) else { break };
            o += len;
            let Ok(name) = core::str::from_utf8(name) else { continue };
            // The verified store enforces the disk limits on what comes back.
            let name = String::from(name);
            if dir {
                if self.store.add_dir() {
                    self.names.push(Entry { name, node: Node::Dir, mtime_ns: wall_ns() });
                }
            } else if let Ok(id) = self.store.create(data) {
                self.names.push(Entry { name, node: Node::File(id), mtime_ns: wall_ns() });
            }
        }
    }
}

// --------------------------------------------------------------- exports --

/// Scratch space JS writes into before `restore` or `load_image`.
pub static mut SCRATCH: Vec<u8> = Vec::new();

#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn scratch(len: u32) -> *mut u8 {
    unsafe {
        SCRATCH = vec![0u8; len as usize];
        SCRATCH.as_mut_ptr()
    }
}

#[no_mangle]
pub extern "C" fn boot() {
    let boot_us = now_us();
    unsafe {
        M = Some(Machine {
            arena: vec![0u8; mmu::APP_SIZE as usize],
            pm: PageMap::new(mmu::APP_PHYS0),
            cpu: Cpu::new(0, 0),
            fds: Vec::new(),
            names: Vec::new(),
            store: Store::new(),
            input: VecDeque::new(),
            out: Vec::new(),
            dirty: false,
            boot_us,
            restarts: 0,
            image: APP.to_vec(),
            exits: 0,
        })
    }
    let m = m();
    m.print("core: verified isolation core, wasm32 build (mmu.rs, sys.rs, files.rs from Lab/core)\r\n");
}

/// Restore files saved earlier (from `scratch`), before `start`.
#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn restore() {
    let b = unsafe { core::mem::take(&mut SCRATCH) };
    let m = m();
    m.restore(&b);
    let n = m.names.len();
    m.print(&format!("core: {n} file(s) restored from IndexedDB\r\n"));
}

/// Start the app.
#[no_mangle]
pub extern "C" fn start() {
    let m = m();
    m.print("core: loading wsh (static aarch64 ELF) into a fresh page map, W^X\r\n");
    m.start();
}

#[no_mangle]
pub extern "C" fn key(b: u32) {
    m().input.push_back(b as u8);
}

#[no_mangle]
pub extern "C" fn run(budget: u32) -> u32 {
    m().run(budget as u64)
}

#[no_mangle]
pub extern "C" fn out_ptr() -> *const u8 {
    m().out.as_ptr()
}

#[no_mangle]
pub extern "C" fn out_len() -> u32 {
    m().out.len() as u32
}

#[no_mangle]
pub extern "C" fn out_clear() {
    m().out.clear();
}

/// 1 if the files changed since the last `snapshot`.
#[no_mangle]
pub extern "C" fn dirty() -> u32 {
    m().dirty as u32
}

/// Serialize the files into `scratch` and return their length; JS reads
/// them from `scratch_ptr`.
#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn snapshot() -> u32 {
    let m = m();
    m.dirty = false;
    let v = m.snapshot();
    unsafe {
        SCRATCH = v;
        SCRATCH.len() as u32
    }
}

#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn scratch_ptr() -> *const u8 {
    unsafe { SCRATCH.as_ptr() }
}

#[no_mangle]
pub extern "C" fn restarts() -> u32 {
    m().restarts
}
