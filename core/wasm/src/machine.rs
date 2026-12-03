//! The browser host state: the task disk (names in unverified glue,
//! contents and limits in the verified `files::Store`), the clock, and the
//! exports JavaScript uses to save and restore the disk. Trusted,
//! unverified glue around the verified `files.rs` and `sys.rs`.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::files::Store;
use crate::tasks::Tasks;
use crate::mmu;

#[link(wasm_import_module = "host")]
extern "C" {
    /// Milliseconds since the page loaded (`performance.now()`).
    fn now_ms() -> f64;
    /// Milliseconds since 1970 (`Date.now()`).
    fn wall_ms() -> f64;
    /// Fill `[ptr, ptr + len)` of our memory from the platform's
    /// cryptographic generator (`crypto.getRandomValues`).
    fn random_fill(ptr: *mut u8, len: u32);
}

/// A `u64` from the platform's cryptographic generator.
pub fn secure_u64() -> u64 {
    let mut b = [0u8; 8];
    unsafe { random_fill(b.as_mut_ptr(), 8) };
    u64::from_le_bytes(b)
}

/// `n` bytes from the platform's cryptographic generator.
pub fn secure_bytes(n: usize) -> alloc::vec::Vec<u8> {
    let mut v = alloc::vec![0u8; n];
    if let Ok(len) = u32::try_from(n) {
        unsafe { random_fill(v.as_mut_ptr(), len) };
    }
    v
}

pub fn wall_ns() -> u64 {
    (unsafe { wall_ms() } * 1e6) as u64
}

pub fn now_us() -> u64 {
    (unsafe { now_ms() } * 1000.0) as u64
}

pub struct Machine {
    /// The tasks' files: names here (unverified), contents and limits
    /// in the verified store.
    pub names: Vec<Entry>,
    pub store: Store,
    /// Files changed since JS last saved them.
    pub dirty: bool,
    pub boot_us: u64,
}

/// Each task's files, in the verified task table (`tasks.rs`), under the
/// same id as its run in `p3.rs`: a task reaches only its own files.
static mut FS: Option<Tasks<Machine>> = None;
/// The task the next calls are for: (slot, generation), set by `p3_switch`.
pub static mut CUR_TASK: (u32, u32) = (u32::MAX, 0);
/// Outside any task (a call the page should not make): a throwaway disk.
static mut NO_TASK: Option<Machine> = None;
/// Tasks one core hosts at once.
pub const MAX_TASKS: usize = 1024;

#[allow(static_mut_refs)]
fn fs() -> &'static mut Tasks<Machine> {
    unsafe { FS.get_or_insert_with(|| Tasks::new(MAX_TASKS)) }
}

/// Start the files of a new task; its id, which must equal its run's.
pub fn fs_start() -> Option<(u32, u32)> {
    fs().start(Machine::new()).ok()
}

/// Drop the files of task `(idx, gen)`.
pub fn fs_end(idx: u32, gen: u32) {
    let _ = fs().end(idx, gen);
}

impl Machine {
    fn new() -> Machine {
        Machine { names: Vec::new(), store: Store::new(), dirty: false, boot_us: now_us() }
    }
}

/// The current task's files (`CUR_TASK`), found through the verified task
/// table; outside a task, a throwaway disk that no task ever sees.
#[allow(static_mut_refs)]
pub fn m() -> &'static mut Machine {
    unsafe {
        let (i, g) = CUR_TASK;
        match FS.as_mut().and_then(|t| t.get_mut(i, g)) {
            Some(x) => x,
            None => NO_TASK.insert(Machine::new()),
        }
    }
}

/// A bounds-checked reader over bytes JS handed us.
pub struct Rd<'a> {
    b: &'a [u8],
    o: usize,
}

impl<'a> Rd<'a> {
    pub fn new(b: &'a [u8]) -> Rd<'a> {
        Rd { b, o: 0 }
    }

    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let e = self.o.checked_add(n)?;
        let s = self.b.get(self.o..e)?;
        self.o = e;
        Some(s)
    }

    pub fn rest(&mut self) -> &'a [u8] {
        let s = self.b.get(self.o..).unwrap_or(&[]);
        self.o = self.b.len();
        s
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    pub fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
}

/// Task memory `[addr, addr + len)`. Trusted, and only called by
/// `sys.rs`'s `raw` functions, after the verified check
/// (`PageMap::range_ok`) put the whole range inside the app window and on
/// pages that allow the access. The memory is the running task's
/// linear memory (`guest.rs`).
pub fn raw_read(addr: u64, len: usize) -> Vec<u8> {
    crate::guest::guest_read(addr.wrapping_sub(mmu::APP_START).wrapping_add(crate::guest::win_base()), len)
}

pub fn raw_write(addr: u64, src: &[u8]) {
    crate::guest::guest_write(addr.wrapping_sub(mmu::APP_START).wrapping_add(crate::guest::win_base()), src)
}

/// A file or directory of the task disk. Names and the tree are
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
        let mut r = Rd::new(b);
        while let (Some(kind), Some(nl)) = (r.u8(), r.u16()) {
            let Some(name) = r.take(nl as usize) else { break };
            let Some(len) = r.u32() else { break };
            let Some(data) = r.take(len as usize) else { break };
            let Ok(name) = core::str::from_utf8(name) else { continue };
            // The verified store enforces the disk limits on what comes back.
            let name = String::from(name);
            if kind == 1 {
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

/// Scratch space JS writes into before `restore` or a task run.
pub static mut SCRATCH: Vec<u8> = Vec::new();

#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn scratch(len: u32) -> *mut u8 {
    unsafe {
        SCRATCH = vec![0u8; len as usize];
        SCRATCH.as_mut_ptr()
    }
}

/// Forget every task (a fresh core).
#[no_mangle]
pub extern "C" fn boot() {
    unsafe {
        FS = None;
        CUR_TASK = (u32::MAX, 0);
    }
    crate::p3::reset();
}

/// Restore files saved earlier (from `scratch`) into the current task.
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
