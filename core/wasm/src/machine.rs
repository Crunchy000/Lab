//! The browser host state: the container disk (names in unverified glue,
//! contents and limits in the verified `files::Store`), the clock, and the
//! exports JavaScript uses to save and restore the disk. Trusted,
//! unverified glue around the verified `files.rs` and `sys.rs`.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::files::Store;
use crate::mmu;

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

pub struct Machine {
    /// The container's files: names here (unverified), contents and limits
    /// in the verified store.
    pub names: Vec<Entry>,
    pub store: Store,
    /// Files changed since JS last saved them.
    pub dirty: bool,
    pub boot_us: u64,
}

static mut M: Option<Machine> = None;

#[allow(static_mut_refs)]
pub fn m() -> &'static mut Machine {
    unsafe { M.as_mut().expect("boot first") }
}

/// Container memory `[addr, addr + len)`. Trusted, and only called by
/// `sys.rs`'s `raw` functions, after the verified check
/// (`PageMap::range_ok`) put the whole range inside the app window and on
/// pages that allow the access. The memory is the running wasm container's
/// linear memory (`wasi.rs`).
pub fn raw_read(addr: u64, len: usize) -> Vec<u8> {
    crate::wasi::guest_read(addr - mmu::APP_START, len)
}

pub fn raw_write(addr: u64, src: &[u8]) {
    crate::wasi::guest_write(addr - mmu::APP_START, src)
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

impl Machine {
    // ------------------------------------------------------ disk snapshot

    /// The disk as `[kind u8][name_len u16][name][len u32][data]...` (kind 0
    /// file, 1 directory), for IndexedDB.
    pub fn snapshot(&self) -> Vec<u8> {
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

    pub fn restore(&mut self, b: &[u8]) {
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

/// Scratch space JS writes into before `restore` or a container run.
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
        M = Some(Machine { names: Vec::new(), store: Store::new(), dirty: false, boot_us })
    }
}

/// Restore files saved earlier (from `scratch`).
#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn restore() {
    let b = unsafe { core::mem::take(&mut SCRATCH) };
    m().restore(&b);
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
