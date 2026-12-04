//! The core as the WASI 0.3 (p3) host of a task. Trusted,
//! unverified glue, like `guest.rs` and `fs.rs`.
//!
//! A task is a component. The page (`web/p3.js`) instantiates its
//! core modules from the flat plan `p3/plan` wrote, and wires every `canon`
//! function to an export here: the async built-ins (`p3_stream_read`,
//! `p3_waitable_set_wait`, ...) and the lowered WASI functions
//! (`p3_filesystem_types__descriptor_open_at`, ...), with the core-wasm
//! signature the canonical ABI gives each.
//!
//! What this module keeps, per task, is the component instance's one
//! handle table (resources, stream and future ends, waitable sets, subtasks,
//! indices from 1, freed slots reused) and the streams and futures between
//! the task and the host. Every pointer the task passes, and every
//! byte the core writes back (return areas, strings, lists, stream data), goes
//! through the verified `sys::read_user` / `sys::write_user` (`GuestMem`),
//! and file data through the verified `files::Store`.
//!
//! No preemption. p3 is cooperative: a task (or one of its threads) that
//! has nothing to do calls `waitable-set.wait`. The core never blocks: the
//! host end of every stream finishes a copy at once (files and stdout are
//! memory, stdin is read before the run), so a task only waits for a clock
//! or for another of its threads.
//! Then `waitable-set.wait` returns `WOULD_BLOCK` and the page sleeps until
//! `p3_wake_ms` and calls it again (synchronously in Node, suspended with
//! JSPI in a browser).
//!
//! Not here yet: wasi:sockets (would need a socket layer in the core),
//! streams and futures with both ends in the task, futures the
//! task creates, and exported (task-defined) resources. These trap
//! with a message rather than misbehave.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::machine::{m, now_us, wall_ns, Entry, Node};
use crate::fs::{find, join, parent_ok, remove_at, touch};
use crate::guest::GuestMem;
use crate::policy::Budget;
use crate::slots::Slots;
use crate::tasks::Tasks;
use crate::machine::CUR_TASK;

#[path = "p2.rs"]
mod p2;

#[link(wasm_import_module = "host")]
extern "C" {
    /// Allocate in the task with the realloc the current canon
    /// function names (`cabi_realloc`); 0 if it has none.
    fn guest_alloc(align: u32, size: u32) -> u32;
}

/// Per-task limits, so a task cannot make the core allocate without bound.
/// (Its own memory is bounded by the wasm engine: `p3/plan --max-mib`.)
const MAX_HANDLES: usize = 4096;
const MAX_OUTPUT: usize = 16 << 20;
/// Cooperative threads per task, the implicit main thread included.
const MAX_THREADS: usize = 64;

// Canonical ABI codes.
const BLOCKED: u32 = 0xffff_ffff;
/// Ours, not the ABI's: `waitable-set.wait` has nothing yet; JS sleeps
/// until `p3_wake_ms` and calls again.
const WOULD_BLOCK: u32 = 0xffff_fffe;
const COMPLETED: u32 = 0;
const DROPPED: u32 = 1;
const CANCELLED: u32 = 2;
const EV_NONE: u32 = 0;
const EV_SUBTASK: u32 = 1;
const EV_STREAM_READ: u32 = 2;
const EV_FUTURE_READ: u32 = 4;
const ST_STARTED: u32 = 1;
const ST_RETURNED: u32 = 2;
const ST_CANCELLED_BEFORE_RETURNED: u32 = 4;

/// Stream element types this host knows (`p3.js` maps the plan's names).
const ELEM_U8: u32 = 0;
const ELEM_DIRENT: u32 = 1;
/// Future payload types: `result<_, wasi:cli/types.error-code>` and
/// `result<_, wasi:filesystem/types.error-code>`.
const FUT_CLI: u32 = 0;
const FUT_FS: u32 = 1;

// wasi:filesystem/types.error-code cases.
const E_ACCESS: u8 = 0;
const E_BAD_DESCRIPTOR: u8 = 2;
const E_EXIST: u8 = 6;
const E_FILE_TOO_LARGE: u8 = 7;
pub(crate) const E_INVALID: u8 = 11;
pub(crate) const E_IS_DIRECTORY: u8 = 13;
pub(crate) const E_NO_ENTRY: u8 = 19;
const E_INSUFFICIENT_SPACE: u8 = 22;
const E_NOT_DIRECTORY: u8 = 23;
const E_NOT_EMPTY: u8 = 24;
const E_UNSUPPORTED: u8 = 26;
const E_NOT_PERMITTED: u8 = 30;
const E_CROSS_DEVICE: u8 = 35;

// wasi:filesystem/types.descriptor-type cases.
const T_DIR: u8 = 2;
const T_FILE: u8 = 5;

/// The verified store's (Linux) errno as a filesystem error-code.
pub(crate) fn fs_err(e: i64) -> u8 {
    match e {
        28 => E_INSUFFICIENT_SPACE,
        27 => E_FILE_TOO_LARGE,
        2 => E_NO_ENTRY,
        _ => E_INVALID,
    }
}

/// Set while a WASI 0.2 function runs (`p2.rs` wraps the 0.3 ones it
/// shares): the result writers below then use 0.2's layouts and codes.
pub(crate) static mut V2: bool = false;
pub(crate) fn v2() -> bool {
    unsafe { V2 }
}
/// 0.2's filesystem error-code enum has `would-block` (1), which 0.3 dropped.
pub(crate) fn code2(c: u8) -> u8 {
    if c == 0 { 0 } else { c.saturating_add(1) }
}

enum Desc {
    Dir { path: String },
    File { id: usize, path: String, write: bool },
}

/// Where the bytes a task writes into a stream go.
enum Sink {
    Stdout,
    Stderr,
    File { id: usize, path: String, off: u64, append: bool },
}

/// Where the elements a task reads from a stream come from.
enum Source {
    Bytes { data: Vec<u8>, off: usize },
    File { id: usize, off: u64 },
    Dir { entries: Vec<(u8, String)>, next: usize },
}

struct Stream {
    elem: u32,
    sink: Option<Sink>,
    source: Option<Source>,
    /// The future that reports how the stream ended, if any.
    fut: Option<usize>,
    /// The host end is finished (source exhausted, or a write failed).
    host_done: bool,
}

struct Future {
    elem: u32,
    /// The value once known: Ok, or an error-code case.
    value: Option<Result<(), u8>>,
    /// A `future.read` that returned BLOCKED: the handle and where the value goes.
    reader: Option<(u32, u32)>,
}

enum H {
    Desc(Desc),
    StreamR(usize),
    StreamW(usize),
    FutureR(usize),
    Set,
    /// A host call lowered async (`wait-for`): done once the clock passes.
    Subtask { deadline_us: u64 },
    // WASI 0.2 resources (`p2.rs`).
    /// `wasi:io/streams.input-stream` / `output-stream`: stream `k`.
    In(usize),
    Out(usize),
    /// `wasi:io/poll.pollable`: ready once the clock passes (0: always).
    Poll { deadline_us: u64 },
    /// `wasi:io/error.error`: a 0.3 filesystem error-code.
    Error(u8),
    /// `wasi:filesystem/types.directory-entry-stream`: stream `k`.
    DirIter(usize),
}

struct Slot {
    h: H,
    /// The waitable set this waitable is in (0: none).
    set: u32,
    /// An event waiting to be delivered: (code, payload).
    pending: Option<(u32, u32)>,
}

struct Run {
    args: Vec<String>,
    env: Vec<(String, String)>,
    /// The working directory the task starts in (`initial-cwd`).
    cwd: String,
    stdin: Vec<u8>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    exit: Option<i32>,
    mem: GuestMem,
    /// The handle table: handle `h` is slot `h - 1` (0 names nothing). A
    /// verified `Slots`: never more than `MAX_HANDLES` slots, a live handle
    /// is never overwritten, the lowest free slot is reused.
    table: Slots<Slot>,
    /// The verified output caps (`policy::Budget`): bytes of stdout and of
    /// stderr can never pass `MAX_OUTPUT`.
    out_budget: Budget,
    err_budget: Budget,
    streams: Vec<Option<Stream>>,
    futures: Vec<Option<Future>>,
    rng: u64,
    trap: Option<String>,
    /// The earliest clock deadline a `waitable-set.wait` found (µs), or MAX.
    wake_us: u64,
    /// The task's wall-clock limit (µs on the `now_ms` clock), or MAX.
    deadline_us: u64,
    /// The task's thread table, a verified `Slots` capped at `MAX_THREADS`:
    /// thread index `i` is slot `i - 1`; index 1 is the main thread. The
    /// page keeps each thread's stack (a suspended JSPI call).
    threads: Slots<()>,
}

impl Run {
    fn new(args: Vec<String>, stdin: Vec<u8>) -> Run {
        let env = [("HOME", "/"), ("PATH", "/bin"), ("TERM", "xterm-256color"), ("COLUMNS", "80"), ("LANG", "C.UTF-8"), ("TZ", "UTC")]
            .iter()
            .map(|(k, v)| (String::from(*k), String::from(*v)))
            .collect();
        Run {
            args,
            env,
            cwd: String::from("/"),
            stdin,
            stdout: Vec::new(),
            stderr: Vec::new(),
            exit: None,
            mem: GuestMem::new(),
            table: Slots::new(MAX_HANDLES),
            out_budget: Budget::new(MAX_OUTPUT as u64),
            err_budget: Budget::new(MAX_OUTPUT as u64),
            streams: Vec::new(),
            futures: Vec::new(),
            rng: seed(),
            trap: None,
            wake_us: u64::MAX,
            deadline_us: u64::MAX,
            threads: main_thread(),
        }
    }

    /// Stop the task: JS throws after the call returns.
    fn trap(&mut self, msg: &str) {
        if self.trap.is_none() {
            self.trap = Some(String::from(msg));
        }
    }

    fn add(&mut self, h: H) -> u32 {
        match self.table.insert(Slot { h, set: 0, pending: None }) {
            Ok(i) => u32::try_from(i.saturating_add(1)).unwrap_or(0),
            Err(_) => {
                self.trap("over the task's handle limit");
                0
            }
        }
    }

    fn slot(&mut self, h: u32) -> Option<&mut Slot> {
        self.table.get_mut((h as usize).checked_sub(1)?)
    }

    fn remove(&mut self, h: u32) -> Option<H> {
        Some(self.table.remove((h as usize).checked_sub(1)?)?.h)
    }

    /// A stopped run (a call outside any task, with a stale id, from inside
    /// realloc, or past a limit) never touches task memory: whichever
    /// memory the page has selected may belong to another task.
    fn rd(&mut self, ptr: u32, len: u32) -> Option<Vec<u8>> {
        if self.trap.is_some() {
            return None;
        }
        self.mem.rd(ptr, len)
    }

    fn wr(&mut self, ptr: u32, data: &[u8]) -> bool {
        if self.trap.is_some() {
            return false;
        }
        self.mem.wr(ptr, data)
    }

    /// Write, or trap: a bad return-area pointer is the task's bug.
    fn put(&mut self, ptr: u32, data: &[u8]) {
        if !self.wr(ptr, data) {
            self.trap("out-of-bounds pointer (refused by the verified check)");
        }
    }

    fn put32(&mut self, ptr: u32, v: u32) {
        self.put(ptr, &v.to_le_bytes())
    }

    fn put64(&mut self, ptr: u32, v: u64) {
        self.put(ptr, &v.to_le_bytes())
    }

    /// File `id` has left the store, which hands the lowest free number to
    /// the next file created: point every descriptor and stream on it at no
    /// file, so none of them can read or write whichever file gets `id` next
    /// (the store refuses a number it does not hold).
    fn forget_file(&mut self, id: usize) {
        for i in 0..self.table.len() {
            if let Some(Slot { h: H::Desc(Desc::File { id: f, .. }), .. }) = self.table.get_mut(i) {
                if *f == id {
                    *f = usize::MAX;
                }
            }
        }
        for s in self.streams.iter_mut().flatten() {
            if let Some(Source::File { id: f, .. }) = &mut s.source {
                if *f == id {
                    *f = usize::MAX;
                }
            }
            if let Some(Sink::File { id: f, .. }) = &mut s.sink {
                if *f == id {
                    *f = usize::MAX;
                }
            }
        }
    }

    /// Allocate `data` in the task and copy it there; its pointer.
    fn alloc_copy(&mut self, align: u32, data: &[u8]) -> u32 {
        let Ok(len) = u32::try_from(data.len()) else {
            self.trap("allocation too large");
            return 0;
        };
        // A stopped task (and a call that re-entered from realloc) never
        // runs task code again.
        if self.trap.is_some() || unsafe { IN_ALLOC } {
            return 0;
        }
        let p = unsafe {
            IN_ALLOC = true;
            REENTERED_CALL = false;
            let p = guest_alloc(align, len);
            IN_ALLOC = false;
            p
        };
        if unsafe { REENTERED_CALL } {
            self.trap("the task called the core from inside cabi_realloc");
            return 0;
        }
        if p == 0 && len != 0 {
            self.trap("cabi_realloc failed (or none was given)");
            return 0;
        }
        self.put(p, data);
        p
    }

    /// A string argument `[ptr, ptr + len)`.
    fn string(&mut self, ptr: u32, len: u32) -> Option<String> {
        if len > 4096 {
            return None;
        }
        String::from_utf8(self.rd(ptr, len)?).ok()
    }

    fn new_stream(&mut self, s: Stream) -> usize {
        if let Some(k) = self.streams.iter().position(|x| x.is_none()) {
            if let Some(slot) = self.streams.get_mut(k) {
                *slot = Some(s);
                return k;
            }
        }
        self.streams.push(Some(s));
        self.streams.len().saturating_sub(1)
    }

    fn new_future(&mut self, elem: u32) -> usize {
        let f = Future { elem, value: None, reader: None };
        if let Some(k) = self.futures.iter().position(|x| x.is_none()) {
            if let Some(slot) = self.futures.get_mut(k) {
                *slot = Some(f);
                return k;
            }
        }
        self.futures.push(Some(f));
        self.futures.len().saturating_sub(1)
    }

    /// Settle future `k`; a reader that was blocked gets the value written
    /// and its event.
    fn resolve(&mut self, k: usize, v: Result<(), u8>) {
        let Some(Some(f)) = self.futures.get_mut(k) else { return };
        if f.value.is_some() {
            return;
        }
        f.value = Some(v);
        let elem = f.elem;
        if let Some((h, ptr)) = f.reader.take() {
            self.write_result(elem, ptr, v);
            if let Some(s) = self.slot(h) {
                s.pending = Some((EV_FUTURE_READ, COMPLETED));
            }
        }
    }

    /// `result<_, error-code>` at `ptr`: cli's error-code is an enum (one
    /// byte at offset 1), filesystem's a variant with a string case (tag at
    /// offset 4; the string case is never used here).
    fn write_result(&mut self, elem: u32, ptr: u32, v: Result<(), u8>) {
        match (v, elem) {
            (Ok(()), _) => self.put(ptr, &[0]),
            // 0.2: filesystem's error-code is an enum too.
            (Err(c), FUT_FS) if v2() => self.put(ptr, &[1, code2(c)]),
            (Err(c), FUT_CLI) => self.put(ptr, &[1, c]),
            (Err(c), _) => self.put(ptr, &[1, 0, 0, 0, c]),
        }
    }

    /// The `wasi:random/insecure` stream (xorshift). Not for keys.
    fn next_rand(&mut self) -> u64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.rng
    }
}

/// A seed for the insecure stream, from the secure generator (never 0,
/// which xorshift would keep).
fn seed() -> u64 {
    let x = crate::machine::secure_u64();
    if x == 0 { 0x9e37_79b9_7f4a_7c15 } else { x }
}

// ------------------------------------------------------------ runs --

/// Every task this core hosts, in the verified task table (`tasks.rs`):
/// a call finds only the run of the task the page switched to, by its id
/// (slot, generation), and an ended task's id never names anything again.
static mut RUNS: Option<Tasks<Run>> = None;
static mut FALLBACK: Option<Run> = None;
/// The generation of the task `p3_begin` started last (its slot is the
/// return value).
static mut BEGUN_GEN: u32 = 0;
/// Set while the core is inside the task's `cabi_realloc` (`alloc_copy`),
/// which holds a `&mut` to the task's run. A call into the core from there
/// is the task's bug (the component model forbids it: `may_leave`); it gets
/// `REENTERED`, a separate throwaway run, so the core never makes a second
/// `&mut` to the same run, and the task is stopped once realloc returns.
static mut IN_ALLOC: bool = false;
static mut REENTERED_CALL: bool = false;
static mut REENTERED: Option<Run> = None;

#[allow(static_mut_refs)]
fn r() -> &'static mut Run {
    unsafe {
        if IN_ALLOC {
            REENTERED_CALL = true;
            let f = REENTERED.get_or_insert_with(|| Run::new(Vec::new(), Vec::new()));
            f.trap("the task called the core from inside cabi_realloc");
            return f;
        }
        let (i, g) = CUR_TASK;
        match RUNS.as_mut().and_then(|t| t.get_mut(i, g)) {
            Some(run) => {
                // Every call into the core comes through here: a task past
                // its time limit is stopped at its next call.
                if run.deadline_us != u64::MAX && now_us() > run.deadline_us {
                    run.trap("over the task's time limit");
                }
                run
            }
            // Outside a run (a call JS should not make): a throwaway one,
            // already trapped, so nothing it does is kept.
            None => {
                let f = FALLBACK.get_or_insert_with(|| Run::new(Vec::new(), Vec::new()));
                f.trap("no task is running");
                f
            }
        }
    }
}

/// Start a task run: `scratch` holds `[argc u32][len u32 arg]...[stdin...]`.
#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn p3_begin() -> u32 {
    let b = unsafe { core::mem::take(&mut crate::machine::SCRATCH) };
    let mut rd = crate::machine::Rd::new(&b);
    let argc = rd.u32().unwrap_or(0);
    let mut args = Vec::new();
    for _ in 0..argc {
        let Some(n) = rd.u32() else { break };
        let Some(a) = rd.take(n as usize) else { break };
        args.push(String::from_utf8_lossy(a).into_owned());
    }
    let run = Run::new(args, rd.rest().to_vec());
    unsafe {
        V2 = false;
        let runs = RUNS.get_or_insert_with(|| Tasks::new(crate::machine::MAX_TASKS));
        let Ok((i, g)) = runs.start(run) else { return u32::MAX };
        // The task's files go in the same slot of the files table: both
        // tables start and end together, which this checks.
        match crate::machine::fs_start() {
            Some(id) if id == (i, g) => {}
            other => {
                if let Some((fi, fg)) = other {
                    crate::machine::fs_end(fi, fg);
                }
                let _ = runs.end(i, g);
                return u32::MAX;
            }
        }
        CUR_TASK = (i, g);
        BEGUN_GEN = g;
        i
    }
}

/// Set the environment and working directory of the task just started
/// (`p3_begin`): `scratch` holds `[n u32]`, then `n` pairs `[len u32 key]
/// [len u32 value]`, then optionally `[len u32 cwd]`. Replaces the default
/// environment. Keys or values past the scratch end are dropped; a cwd that
/// is not absolute is ignored. Returns the number of pairs set.
#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn p3_set_env() -> u32 {
    let b = unsafe { core::mem::take(&mut crate::machine::SCRATCH) };
    let mut rd = crate::machine::Rd::new(&b);
    let n = rd.u32().unwrap_or(0);
    let mut env = Vec::new();
    for _ in 0..n.min(4096) {
        let Some(kl) = rd.u32() else { break };
        let Some(k) = rd.take(kl as usize) else { break };
        let Some(vl) = rd.u32() else { break };
        let Some(v) = rd.take(vl as usize) else { break };
        env.push((String::from_utf8_lossy(k).into_owned(), String::from_utf8_lossy(v).into_owned()));
    }
    let cwd = rd.u32().and_then(|l| rd.take(l as usize)).map(|c| String::from_utf8_lossy(c).into_owned());
    let run = r();
    let set = env.len() as u32;
    run.env = env;
    if let Some(c) = cwd {
        if c.starts_with('/') {
            run.cwd = c;
        }
    }
    set
}

/// The generation of the task the last `p3_begin` started; with its slot,
/// the id the page passes to `p3_switch`.
#[no_mangle]
pub extern "C" fn p3_begin_gen() -> u32 {
    unsafe { BEGUN_GEN }
}

/// Forget every task (`boot`).
pub fn reset() {
    unsafe {
        RUNS = None;
        IN_ALLOC = false;
    }
}

/// Give the current task a wall-clock limit of `ms` from now.
#[no_mangle]
pub extern "C" fn p3_set_time_limit_ms(ms: u32) {
    let run = r();
    run.deadline_us = now_us().saturating_add(u64::from(ms).saturating_mul(1000));
}

/// The task's fuel ran out (`p3plan` counts function entries and loop
/// back-edges): check its time limit, as at any other call. A task past it
/// is stopped here, even one that makes no other calls.
#[no_mangle]
pub extern "C" fn p3_fuel() {
    let _ = r();
}

#[no_mangle]
pub extern "C" fn p3_switch(idx: u32, gen: u32) {
    // Never while the core is inside a task's realloc (only the page calls
    // this, but the core does not rely on it).
    if unsafe { !IN_ALLOC } {
        unsafe { CUR_TASK = (idx, gen) }
    }
}

/// End the run: `[exit i32][stdout_len u32][stdout][stderr]` into `scratch`.
#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn p3_end() -> u32 {
    // A trap thrown inside realloc unwinds past `alloc_copy` without
    // clearing the flag; the page always ends the task after that.
    unsafe { IN_ALLOC = false };
    let (i, g) = unsafe { CUR_TASK };
    crate::machine::fs_end(i, g);
    let Some(run) = (unsafe { RUNS.as_mut().and_then(|t| t.end(i, g)) }) else { return 0 };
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

/// If the last call trapped: the message's length, in `scratch`; else 0.
#[no_mangle]
#[allow(static_mut_refs)]
pub extern "C" fn p3_trap() -> u32 {
    match r().trap.take() {
        Some(t) => unsafe {
            crate::machine::SCRATCH = t.into_bytes();
            crate::machine::SCRATCH.len() as u32
        },
        None => 0,
    }
}

/// When the clock the task waits for is due (ms on the `now_ms`
/// clock), or -1 if it waits for nothing that time will bring.
#[no_mangle]
pub extern "C" fn p3_wake_ms() -> f64 {
    let w = r().wake_us;
    if w == u64::MAX { -1.0 } else { w as f64 / 1000.0 }
}

// -------------------------------------------- streams and futures --

/// `stream.new`: both ends to the task, `readable | writable << 32`.
#[no_mangle]
pub extern "C" fn p3_stream_new(elem: u32) -> u64 {
    let run = r();
    let k = run.new_stream(Stream { elem, sink: None, source: None, fut: None, host_done: false });
    let rh = run.add(H::StreamR(k));
    let wh = run.add(H::StreamW(k));
    (rh as u64) | ((wh as u64) << 32)
}

fn stream_of(run: &mut Run, h: u32, readable: bool) -> Option<usize> {
    match run.slot(h).map(|s| &s.h) {
        Some(H::StreamR(k)) if readable => Some(*k),
        Some(H::StreamW(k)) if !readable => Some(*k),
        _ => None,
    }
}

/// `stream.read`: copy up to `n` elements from the host end into `ptr`.
#[no_mangle]
pub extern "C" fn p3_stream_read(elem: u32, h: u32, ptr: u32, n: u32) -> u32 {
    let run = r();
    let Some(k) = stream_of(run, h, true) else {
        run.trap("stream.read: not a readable stream end");
        return 0;
    };
    let Some(Some(st)) = run.streams.get_mut(k) else { return 0 };
    if st.elem != elem {
        run.trap("stream.read: element type mismatch");
        return 0;
    }
    if st.host_done {
        return DROPPED;
    }
    let Some(src) = st.source.as_mut() else {
        run.trap("stream.read: both ends are in the task (not supported)");
        return 0;
    };
    // Take up to n elements from the source.
    let (bytes, ents, end) = match src {
        Source::Bytes { data, off } => {
            let rest = data.get(*off..).unwrap_or(&[]);
            let take = rest.len().min(n as usize);
            let v = rest.get(..take).unwrap_or(&[]).to_vec();
            *off = off.saturating_add(take);
            (v, Vec::new(), take == 0)
        }
        Source::File { id, off } => {
            let size = m().store.size(*id).unwrap_or(0) as u64;
            let take = size.saturating_sub(*off).min(n as u64).min(1 << 20) as usize;
            let v = if take == 0 { Vec::new() } else { m().store.read(*id, *off, take).unwrap_or_default() };
            *off = off.saturating_add(v.len() as u64);
            let end = v.is_empty();
            (v, Vec::new(), end)
        }
        Source::Dir { entries, next } => {
            let rest = entries.get(*next..).unwrap_or(&[]);
            let take = rest.len().min(n as usize);
            let v: Vec<(u8, String)> = rest.get(..take).unwrap_or(&[]).to_vec();
            *next = next.saturating_add(take);
            (Vec::new(), v, take == 0)
        }
    };
    if end {
        st.host_done = true;
        let fut = st.fut;
        if let Some(f) = fut {
            run.resolve(f, Ok(()));
        }
        return DROPPED;
    }
    let count = match elem {
        ELEM_U8 => {
            if !run.wr(ptr, &bytes) {
                run.trap("stream.read: buffer out of bounds (refused by the verified check)");
                return 0;
            }
            bytes.len()
        }
        _ => {
            // directory-entry: { type: descriptor-type (16 bytes), name: string } = 24 bytes.
            let mut at = ptr;
            for (t, name) in &ents {
                let sp = run.alloc_copy(1, name.as_bytes());
                let mut e = [0u8; 24];
                if let Some(b) = e.get_mut(0) {
                    *b = *t;
                }
                if let Some(b) = e.get_mut(16..20) {
                    b.copy_from_slice(&sp.to_le_bytes());
                }
                if let Some(b) = e.get_mut(20..24) {
                    b.copy_from_slice(&(name.len() as u32).to_le_bytes());
                }
                run.put(at, &e);
                at = at.wrapping_add(24);
            }
            ents.len()
        }
    };
    COMPLETED | ((count as u32) << 4)
}

/// `stream.write`: the host end takes all `n` bytes at once.
#[no_mangle]
pub extern "C" fn p3_stream_write(elem: u32, h: u32, ptr: u32, n: u32) -> u32 {
    let run = r();
    let Some(k) = stream_of(run, h, false) else {
        run.trap("stream.write: not a writable stream end");
        return 0;
    };
    if elem != ELEM_U8 {
        run.trap("stream.write: only byte streams are supported");
        return 0;
    }
    let Some(data) = run.rd(ptr, n) else {
        run.trap("stream.write: buffer out of bounds (refused by the verified check)");
        return 0;
    };
    if run.streams.get(k).and_then(|s| s.as_ref()).is_some_and(|s| s.host_done) {
        return DROPPED;
    }
    let res = match sink_write(run, k, &data) {
        Some(r) => r,
        None => return 0,
    };
    let Some(Some(st)) = run.streams.get_mut(k) else { return 0 };
    match res {
        Ok(()) => COMPLETED | (n << 4),
        Err(c) => {
            st.host_done = true;
            let fut = st.fut;
            if let Some(f) = fut {
                run.resolve(f, Err(c));
            }
            DROPPED
        }
    }
}

/// Write `data` to stream `k`'s host end (stdout, stderr or a file): Ok,
/// a filesystem error-code, or None if the task was stopped (output limit,
/// or the readable end still in the task).
fn sink_write(run: &mut Run, k: usize, data: &[u8]) -> Option<Result<(), u8>> {
    let Some(Some(st)) = run.streams.get_mut(k) else { return Some(Err(E_BAD_DESCRIPTOR)) };
    match st.sink.as_mut() {
        None => {
            run.trap("stream.write: the readable end is still in the task (not supported)");
            None
        }
        Some(Sink::Stdout) | Some(Sink::Stderr) => {
            let (out, budget) = if matches!(st.sink, Some(Sink::Stdout)) { (&mut run.stdout, &mut run.out_budget) } else { (&mut run.stderr, &mut run.err_budget) };
            if !budget.take(data.len() as u64) {
                run.trap("over the task's output limit");
                return None;
            }
            out.extend_from_slice(data);
            Some(Ok(()))
        }
        Some(Sink::File { id, path, off, append }) => {
            let mm = m();
            let at = if *append { mm.store.size(*id).unwrap_or(0) as u64 } else { *off };
            Some(match mm.store.write(*id, at, data) {
                Ok(w) => {
                    *off = at.saturating_add(w as u64);
                    mm.dirty = true;
                    let p = path.clone();
                    touch(&p);
                    Ok(())
                }
                Err(e) => Err(fs_err(e)),
            })
        }
    }
}

/// Up to `n` bytes from a byte source (stdin or a file); empty at its end.
fn source_bytes(src: &mut Source, n: usize) -> Vec<u8> {
    match src {
        Source::Bytes { data, off } => {
            let rest = data.get(*off..).unwrap_or(&[]);
            let take = rest.len().min(n);
            let v = rest.get(..take).unwrap_or(&[]).to_vec();
            *off = off.saturating_add(take);
            v
        }
        Source::File { id, off } => {
            let size = m().store.size(*id).unwrap_or(0) as u64;
            let take = size.saturating_sub(*off).min(n as u64).min(1 << 20) as usize;
            let v = if take == 0 { Vec::new() } else { m().store.read(*id, *off, take).unwrap_or_default() };
            *off = off.saturating_add(v.len() as u64);
            v
        }
        Source::Dir { .. } => Vec::new(),
    }
}

/// Nothing is ever left in flight (the host finishes each copy at once).
#[no_mangle]
pub extern "C" fn p3_stream_cancel(h: u32) -> u32 {
    let _ = h;
    CANCELLED
}

fn drop_end(h: u32, readable: bool) {
    let run = r();
    let Some(k) = stream_of(run, h, readable) else {
        run.trap("stream drop: not a stream end of that kind");
        return;
    };
    run.remove(h);
    // The task is done with its end: the host end ends too, and the
    // stream's future (if the task wrote) reports success.
    let fut = run.streams.get(k).and_then(|s| s.as_ref()).and_then(|s| s.fut);
    if let Some(slot) = run.streams.get_mut(k) {
        *slot = None;
    }
    if let Some(f) = fut {
        run.resolve(f, Ok(()));
    }
}

#[no_mangle]
pub extern "C" fn p3_stream_drop_readable(h: u32) {
    drop_end(h, true)
}

#[no_mangle]
pub extern "C" fn p3_stream_drop_writable(h: u32) {
    drop_end(h, false)
}

/// `future.read`: the value now, or BLOCKED and an event when it is known.
#[no_mangle]
pub extern "C" fn p3_future_read(elem: u32, h: u32, ptr: u32) -> u32 {
    let run = r();
    let k = match run.slot(h).map(|s| &s.h) {
        Some(H::FutureR(k)) => *k,
        _ => {
            run.trap("future.read: not a readable future end");
            return 0;
        }
    };
    let Some(Some(f)) = run.futures.get_mut(k) else { return 0 };
    if f.elem != elem {
        run.trap("future.read: payload type mismatch");
        return 0;
    }
    match f.value {
        Some(v) => {
            run.write_result(elem, ptr, v);
            COMPLETED
        }
        None => {
            f.reader = Some((h, ptr));
            BLOCKED
        }
    }
}

#[no_mangle]
pub extern "C" fn p3_future_cancel_read(h: u32) -> u32 {
    let run = r();
    if let Some(H::FutureR(k)) = run.slot(h).map(|s| &s.h) {
        let k = *k;
        if let Some(Some(f)) = run.futures.get_mut(k) {
            f.reader = None;
        }
    }
    CANCELLED
}

#[no_mangle]
pub extern "C" fn p3_future_drop_readable(h: u32) {
    let run = r();
    match run.slot(h).map(|s| &s.h) {
        Some(H::FutureR(k)) => {
            let k = *k;
            run.remove(h);
            if let Some(slot) = run.futures.get_mut(k) {
                *slot = None;
            }
            // A stream still pointing at it forgets it.
            for s in run.streams.iter_mut().flatten() {
                if s.fut == Some(k) {
                    s.fut = None;
                }
            }
        }
        _ => run.trap("future.drop-readable: not a readable future end"),
    }
}

/// `future.new`, `future.write`, `stream` ends both in the task,
/// `resource.new`, ...: built-ins this host does not offer yet.
#[no_mangle]
pub extern "C" fn p3_unsupported() {
    r().trap("a component-model built-in this host does not support yet");
}

#[no_mangle]
pub extern "C" fn p3_resource_drop(h: u32) {
    let run = r();
    match run.slot(h).map(|s| &s.h) {
        Some(H::Desc(_)) => {
            run.remove(h);
        }
        _ => run.trap("resource.drop: not a resource handle"),
    }
}

// --------------------------------------- waitables and subtasks --

#[no_mangle]
pub extern "C" fn p3_waitable_set_new() -> u32 {
    r().add(H::Set)
}

#[no_mangle]
pub extern "C" fn p3_waitable_join(w: u32, s: u32) {
    let run = r();
    if s != 0 && !matches!(run.slot(s).map(|x| &x.h), Some(H::Set)) {
        run.trap("waitable.join: not a waitable set");
        return;
    }
    match run.slot(w) {
        Some(slot) if matches!(slot.h, H::StreamR(_) | H::StreamW(_) | H::FutureR(_) | H::Subtask { .. }) => slot.set = s,
        _ => run.trap("waitable.join: not a waitable"),
    }
}

#[no_mangle]
pub extern "C" fn p3_waitable_set_drop(s: u32) {
    let run = r();
    if !matches!(run.slot(s).map(|x| &x.h), Some(H::Set)) {
        run.trap("waitable-set.drop: not a waitable set");
        return;
    }
    if (0..run.table.len()).any(|i| run.table.get(i).is_some_and(|x| x.set == s)) {
        run.trap("waitable-set.drop: the set still has waitables");
        return;
    }
    run.remove(s);
}

/// The next event in set `s`: (code, index, payload), after letting due
/// clocks finish. Records the next clock deadline in `wake_us`.
fn next_event(run: &mut Run, s: u32) -> Option<(u32, u32, u32)> {
    let now = now_us();
    let mut wake = u64::MAX;
    for k in 0..run.table.len() {
        if let Some(x) = run.table.get_mut(k) {
            if let H::Subtask { deadline_us } = x.h {
                if x.pending.is_none() && deadline_us != u64::MAX {
                    if deadline_us <= now {
                        x.pending = Some((EV_SUBTASK, ST_RETURNED));
                        x.h = H::Subtask { deadline_us: u64::MAX };
                    } else if x.set == s {
                        wake = wake.min(deadline_us);
                    }
                }
            }
            if x.set == s {
                if let Some((code, payload)) = x.pending.take() {
                    run.wake_us = u64::MAX;
                    return Some((code, u32::try_from(k.saturating_add(1)).unwrap_or(0), payload));
                }
            }
        }
    }
    run.wake_us = wake;
    None
}

fn deliver(run: &mut Run, ptr: u32, ev: (u32, u32, u32)) -> u32 {
    let (code, i, payload) = ev;
    let mut b = [0u8; 8];
    let (a, c) = b.split_at_mut(4);
    a.copy_from_slice(&i.to_le_bytes());
    c.copy_from_slice(&payload.to_le_bytes());
    run.put(ptr, &b);
    code
}

/// `waitable-set.wait`: an event, or `WOULD_BLOCK` (JS runs another thread,
/// or sleeps until `p3_wake_ms`, and calls again).
#[no_mangle]
pub extern "C" fn p3_waitable_set_wait(s: u32, ptr: u32) -> u32 {
    let run = r();
    if !matches!(run.slot(s).map(|x| &x.h), Some(H::Set)) {
        run.trap("waitable-set.wait: not a waitable set");
        return 0;
    }
    match next_event(run, s) {
        Some(ev) => deliver(run, ptr, ev),
        // Nothing yet. With cooperative threads another thread may still
        // cause the event, so the page decides when a wait is a deadlock
        // (`p3_wake_ms` is -1 when no clock will end it).
        None => WOULD_BLOCK,
    }
}

#[no_mangle]
pub extern "C" fn p3_waitable_set_poll(s: u32, ptr: u32) -> u32 {
    let run = r();
    if !matches!(run.slot(s).map(|x| &x.h), Some(H::Set)) {
        run.trap("waitable-set.poll: not a waitable set");
        return 0;
    }
    match next_event(run, s) {
        Some(ev) => deliver(run, ptr, ev),
        None => deliver(run, ptr, (EV_NONE, 0, 0)),
    }
}

#[no_mangle]
pub extern "C" fn p3_subtask_drop(h: u32) {
    let run = r();
    match run.slot(h).map(|s| &s.h) {
        Some(H::Subtask { deadline_us }) if *deadline_us == u64::MAX => {
            run.remove(h);
        }
        Some(H::Subtask { .. }) => run.trap("subtask.drop: the subtask has not finished"),
        _ => run.trap("subtask.drop: not a subtask"),
    }
}

#[no_mangle]
pub extern "C" fn p3_subtask_cancel(h: u32) -> u32 {
    let run = r();
    match run.slot(h) {
        Some(s) if matches!(s.h, H::Subtask { .. }) => {
            let done = matches!(s.h, H::Subtask { deadline_us } if deadline_us == u64::MAX);
            s.h = H::Subtask { deadline_us: u64::MAX };
            s.pending = None;
            if done { ST_RETURNED } else { ST_CANCELLED_BEFORE_RETURNED }
        }
        _ => {
            run.trap("subtask.cancel: not a subtask");
            0
        }
    }
}

// ------------------------------------------------- cooperative threads --

/// `thread.new-indirect`: a new thread index, or -1 when the task is at its
/// thread limit (the spec lets a host refuse; wasi-libc's `pthread_create`
/// then returns EAGAIN).
#[no_mangle]
pub extern "C" fn p3_thread_new() -> i32 {
    match r().threads.insert(()) {
        Ok(k) => i32::try_from(k.saturating_add(1)).unwrap_or(-1),
        Err(()) => -1,
    }
}

/// A thread table holding only the main thread (index 1).
fn main_thread() -> Slots<()> {
    let mut t = Slots::new(MAX_THREADS);
    let _ = t.insert(());
    t
}

/// Thread `i` returned from its start function: its index is free again.
#[no_mangle]
pub extern "C" fn p3_thread_exit(i: u32) {
    let run = r();
    // The main thread (1) never exits this way; `remove` empties exactly
    // the one slot, or reports it was not live.
    if i <= 1 || run.threads.remove((i as usize).saturating_sub(1)).is_none() {
        run.trap("thread exit: not a live thread");
    }
}

/// Whether `i` names a live thread of the task (else the built-in traps).
#[no_mangle]
pub extern "C" fn p3_thread_live(i: u32) -> u32 {
    let run = r();
    let live = (i as usize).checked_sub(1).is_some_and(|k| run.threads.is_live(k));
    if !live {
        run.trap("not a live thread index");
    }
    live as u32
}

// ------------------------------------------------------ wasi:cli --

fn put_strings(run: &mut Run, ret: u32, list: &[&str]) {
    let mut arr = Vec::new();
    for s in list {
        let p = run.alloc_copy(1, s.as_bytes());
        arr.extend_from_slice(&p.to_le_bytes());
        arr.extend_from_slice(&(s.len() as u32).to_le_bytes());
    }
    let ap = run.alloc_copy(4, &arr);
    run.put32(ret, ap);
    run.put32(ret.wrapping_add(4), list.len() as u32);
}

#[no_mangle]
pub extern "C" fn p3_cli_environment__get_arguments(ret: u32) {
    let run = r();
    let args = run.args.clone();
    let v: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    put_strings(run, ret, &v);
}

#[no_mangle]
pub extern "C" fn p3_cli_environment__get_environment(ret: u32) {
    let run = r();
    let env = run.env.clone();
    let mut v: Vec<&str> = Vec::new();
    for (k, x) in &env {
        v.push(k);
        v.push(x);
    }
    // list<tuple<string, string>> has the same layout as a list of strings
    // twice as long; only the count differs.
    put_strings(run, ret, &v);
    run.put32(ret.wrapping_add(4), env.len() as u32);
}

#[no_mangle]
pub extern "C" fn p3_cli_environment__get_initial_cwd(ret: u32) {
    let run = r();
    let cwd = run.cwd.clone();
    let p = run.alloc_copy(1, cwd.as_bytes());
    run.put(ret, &[1, 0, 0, 0]);
    run.put32(ret.wrapping_add(4), p);
    run.put32(ret.wrapping_add(8), cwd.len() as u32);
}

#[no_mangle]
pub extern "C" fn p3_cli_exit__exit(status: u32) {
    r().exit = Some(if status == 0 { 0 } else { 1 });
}

#[no_mangle]
pub extern "C" fn p3_cli_exit__exit_with_code(code: u32) {
    r().exit = Some((code & 0xff) as i32);
}

/// `stdin.read-via-stream`: the stdin the run was given, then the end.
#[no_mangle]
pub extern "C" fn p3_cli_stdin__read_via_stream(ret: u32) {
    let run = r();
    let data = core::mem::take(&mut run.stdin);
    let f = run.new_future(FUT_CLI);
    let k = run.new_stream(Stream { elem: ELEM_U8, sink: None, source: Some(Source::Bytes { data, off: 0 }), fut: Some(f), host_done: false });
    let sh = run.add(H::StreamR(k));
    let fh = run.add(H::FutureR(f));
    run.put32(ret, sh);
    run.put32(ret.wrapping_add(4), fh);
}

/// Take a readable stream end the task passes to the host: it leaves
/// the task's table and the host becomes its reader.
fn take_readable(run: &mut Run, h: u32, sink: Sink, fut_elem: u32) -> u32 {
    let Some(k) = stream_of(run, h, true) else {
        run.trap("expected a readable stream end");
        return 0;
    };
    run.remove(h);
    let f = run.new_future(fut_elem);
    if let Some(Some(st)) = run.streams.get_mut(k) {
        st.sink = Some(sink);
        st.fut = Some(f);
    }
    run.add(H::FutureR(f))
}

#[no_mangle]
pub extern "C" fn p3_cli_stdout__write_via_stream(h: u32) -> u32 {
    take_readable(r(), h, Sink::Stdout, FUT_CLI)
}

#[no_mangle]
pub extern "C" fn p3_cli_stderr__write_via_stream(h: u32) -> u32 {
    take_readable(r(), h, Sink::Stderr, FUT_CLI)
}

/// No terminals: output is collected, not shown live (`option::none`).
#[no_mangle]
pub extern "C" fn p3_cli_terminal_stdin__get_terminal_stdin(ret: u32) {
    r().put(ret, &[0]);
}

#[no_mangle]
pub extern "C" fn p3_cli_terminal_stdout__get_terminal_stdout(ret: u32) {
    r().put(ret, &[0]);
}

#[no_mangle]
pub extern "C" fn p3_cli_terminal_stderr__get_terminal_stderr(ret: u32) {
    r().put(ret, &[0]);
}

// --------------------------------------------- clocks and random --

#[no_mangle]
pub extern "C" fn p3_clocks_monotonic_clock__now() -> u64 {
    now_us().saturating_sub(m().boot_us).saturating_mul(1000)
}

#[no_mangle]
pub extern "C" fn p3_clocks_monotonic_clock__get_resolution() -> u64 {
    1000
}

/// `wait-for`, lowered async: done at once for 0, else a subtask that the
/// clock finishes (`waitable-set.wait` reports it).
#[no_mangle]
pub extern "C" fn p3_clocks_monotonic_clock__wait_for(ns: u64) -> u32 {
    if ns == 0 {
        return ST_RETURNED;
    }
    let run = r();
    let h = run.add(H::Subtask { deadline_us: now_us().saturating_add(ns.div_ceil(1000)) });
    ST_STARTED | (h << 4)
}

#[no_mangle]
pub extern "C" fn p3_clocks_monotonic_clock__wait_until(mark: u64) -> u32 {
    p3_clocks_monotonic_clock__wait_for(mark.saturating_sub(p3_clocks_monotonic_clock__now()))
}

#[no_mangle]
pub extern "C" fn p3_clocks_system_clock__now(ret: u32) {
    let ns = wall_ns();
    let run = r();
    run.put64(ret, ns / 1_000_000_000);
    run.put32(ret.wrapping_add(8), (ns % 1_000_000_000) as u32);
}

#[no_mangle]
pub extern "C" fn p3_clocks_system_clock__get_resolution() -> u64 {
    1000
}

/// `wasi:random/random`: the platform's cryptographic generator
/// (`crypto.getRandomValues`), as the interface requires.
#[no_mangle]
pub extern "C" fn p3_random_random__get_random_u64() -> u64 {
    let _ = r();
    crate::machine::secure_u64()
}

#[no_mangle]
pub extern "C" fn p3_random_random__get_random_bytes(len: u64, ret: u32) {
    let run = r();
    if len > 1 << 20 {
        run.trap("get-random-bytes: too many bytes");
        return;
    }
    let v = crate::machine::secure_bytes(len as usize);
    let p = run.alloc_copy(1, &v);
    run.put32(ret, p);
    run.put32(ret.wrapping_add(4), len as u32);
}

#[no_mangle]
pub extern "C" fn p3_random_insecure_seed__get_insecure_seed(ret: u32) {
    let run = r();
    let (a, b) = (run.next_rand(), run.next_rand());
    run.put64(ret, a);
    run.put64(ret.wrapping_add(8), b);
}

#[no_mangle]
pub extern "C" fn p3_random_insecure__get_insecure_random_u64() -> u64 {
    r().next_rand()
}

// ----------------------------------------------- wasi:filesystem --

/// The root directory, the one preopen.
#[no_mangle]
pub extern "C" fn p3_filesystem_preopens__get_directories(ret: u32) {
    let run = r();
    let h = run.add(H::Desc(Desc::Dir { path: String::new() }));
    let sp = run.alloc_copy(1, b"/");
    let mut e = Vec::new();
    e.extend_from_slice(&h.to_le_bytes());
    e.extend_from_slice(&sp.to_le_bytes());
    e.extend_from_slice(&1u32.to_le_bytes());
    let lp = run.alloc_copy(4, &e);
    run.put32(ret, lp);
    run.put32(ret.wrapping_add(4), 1);
}

fn desc(run: &mut Run, h: u32) -> Result<&Desc, u8> {
    match run.slot(h).map(|s| &s.h) {
        Some(H::Desc(d)) => Ok(d),
        _ => Err(E_BAD_DESCRIPTOR),
    }
}

fn dir_of(run: &mut Run, h: u32) -> Result<String, u8> {
    match desc(run, h)? {
        Desc::Dir { path } => Ok(path.clone()),
        Desc::File { .. } => Err(E_NOT_DIRECTORY),
    }
}

/// The path `[ptr, ptr + len)` relative to directory descriptor `h`.
fn at(run: &mut Run, h: u32, ptr: u32, len: u32) -> Result<String, u8> {
    let base = dir_of(run, h)?;
    let rel = run.string(ptr, len).ok_or(E_INVALID)?;
    if rel.starts_with('/') {
        // Paths are relative to a preopen; absolute ones escape it.
        return Err(E_NOT_PERMITTED);
    }
    Ok(join(&base, &rel))
}

/// `result<_, error-code>` at `ret`.
fn ret_unit(run: &mut Run, ret: u32, v: Result<(), u8>) {
    run.write_result(FUT_FS, ret, v)
}

/// `result<T, error-code>` where T has alignment 4 or less: payload at +4.
fn ret_err4(run: &mut Run, ret: u32, c: u8) {
    let c = if v2() { code2(c) } else { c };
    run.put(ret, &[1, 0, 0, 0, c]);
}

/// `result<T, error-code>` where T has alignment 8: payload at +8.
fn ret_err8(run: &mut Run, ret: u32, c: u8) {
    let c = if v2() { code2(c) } else { c };
    run.put(ret, &[1, 0, 0, 0, 0, 0, 0, 0, c]);
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_read_via_stream(h: u32, off: u64, ret: u32) {
    let run = r();
    let src = match desc(run, h) {
        Ok(Desc::File { id, .. }) => Ok(Source::File { id: *id, off }),
        Ok(Desc::Dir { .. }) => Err(E_IS_DIRECTORY),
        Err(e) => Err(e),
    };
    let f = run.new_future(FUT_FS);
    let (source, done) = match src {
        Ok(s) => (Some(s), false),
        Err(e) => {
            run.resolve(f, Err(e));
            (None, true)
        }
    };
    let k = run.new_stream(Stream { elem: ELEM_U8, sink: None, source, fut: Some(f), host_done: done });
    let sh = run.add(H::StreamR(k));
    let fh = run.add(H::FutureR(f));
    run.put32(ret, sh);
    run.put32(ret.wrapping_add(4), fh);
}

fn write_stream(h: u32, data: u32, off: u64, append: bool) -> u32 {
    let run = r();
    let sink = match desc(run, h) {
        Ok(Desc::File { id, path, write: true }) => Ok(Sink::File { id: *id, path: path.clone(), off, append }),
        Ok(Desc::File { .. }) => Err(E_ACCESS),
        Ok(Desc::Dir { .. }) => Err(E_IS_DIRECTORY),
        Err(e) => Err(e),
    };
    match sink {
        Ok(s) => take_readable(run, data, s, FUT_FS),
        Err(e) => {
            // The future reports the error; the data stream is dropped by us.
            let fh = take_readable(run, data, Sink::Stderr, FUT_FS);
            if let Some(H::FutureR(f)) = run.slot(fh).map(|s| &s.h) {
                let f = *f;
                run.resolve(f, Err(e));
                for s in run.streams.iter_mut().flatten() {
                    if s.fut == Some(f) {
                        s.host_done = true;
                    }
                }
            }
            fh
        }
    }
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_write_via_stream(h: u32, data: u32, off: u64) -> u32 {
    write_stream(h, data, off, false)
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_append_via_stream(h: u32, data: u32) -> u32 {
    write_stream(h, data, 0, true)
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_get_flags(h: u32, ret: u32) {
    let run = r();
    let flags: u8 = match desc(run, h) {
        Ok(Desc::Dir { .. }) => 1 | 32, // read, mutate-directory
        Ok(Desc::File { write: true, .. }) => 1 | 2,
        Ok(Desc::File { .. }) => 1,
        Err(e) if v2() => return run.put(ret, &[1, code2(e)]),
        Err(e) => return ret_err4(run, ret, e),
    };
    // 0.2: result<flags, enum>, payload at 1.
    if v2() {
        return run.put(ret, &[0, flags]);
    }
    run.put(ret, &[0, 0, 0, 0, flags]);
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_get_type(h: u32, ret: u32) {
    let run = r();
    let t = match desc(run, h) {
        Ok(Desc::Dir { .. }) => T_DIR,
        Ok(Desc::File { .. }) => T_FILE,
        Err(e) if v2() => return run.put(ret, &[1, code2(e)]),
        Err(e) => return ret_err4(run, ret, e),
    };
    // 0.2: descriptor-type is an enum with `unknown` first; payload at 1.
    if v2() {
        return run.put(ret, &[0, t.saturating_add(1)]);
    }
    run.put(ret, &[0, 0, 0, 0, t]);
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_set_size(h: u32, size: u64, ret: u32) {
    let run = r();
    let v = match desc(run, h) {
        Ok(Desc::File { id, path, write: true }) => {
            let (id, path) = (*id, path.clone());
            let mm = m();
            match mm.store.truncate(id, size) {
                Ok(()) => {
                    mm.dirty = true;
                    touch(&path);
                    Ok(())
                }
                Err(e) => Err(fs_err(e)),
            }
        }
        Ok(Desc::File { .. }) => Err(E_ACCESS),
        Ok(Desc::Dir { .. }) => Err(E_IS_DIRECTORY),
        Err(e) => Err(e),
    };
    ret_unit(run, ret, v)
}

/// The entries of directory `path`, as the stream hands them out.
fn entries(path: &str) -> Vec<(u8, String)> {
    let prefix = if path.is_empty() { String::new() } else { format!("{path}/") };
    let mut v = Vec::new();
    for e in m().names.iter() {
        if let Some(rest) = e.name.strip_prefix(&prefix) {
            if !rest.is_empty() && !rest.contains('/') {
                v.push((if e.node == Node::Dir { T_DIR } else { T_FILE }, String::from(rest)));
            }
        }
    }
    v
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_read_directory(h: u32, ret: u32) {
    let run = r();
    let f = run.new_future(FUT_FS);
    let (source, done) = match dir_of(run, h) {
        Ok(p) => (Some(Source::Dir { entries: entries(&p), next: 0 }), false),
        Err(e) => {
            run.resolve(f, Err(e));
            (None, true)
        }
    };
    let k = run.new_stream(Stream { elem: ELEM_DIRENT, sink: None, source, fut: Some(f), host_done: done });
    let sh = run.add(H::StreamR(k));
    let fh = run.add(H::FutureR(f));
    run.put32(ret, sh);
    run.put32(ret.wrapping_add(4), fh);
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_create_directory_at(h: u32, ptr: u32, len: u32, ret: u32) {
    let run = r();
    let v = at(run, h, ptr, len).and_then(|path| {
        if path.is_empty() || find(&path).is_some() {
            return Err(E_EXIST);
        }
        if !parent_ok(&path) {
            return Err(E_NO_ENTRY);
        }
        let mm = m();
        if !mm.store.add_dir() {
            return Err(E_INSUFFICIENT_SPACE); // the verified entry limit
        }
        mm.names.push(Entry { name: path, node: Node::Dir, mtime_ns: wall_ns() });
        mm.dirty = true;
        Ok(())
    });
    ret_unit(run, ret, v)
}

/// descriptor-stat (104 bytes, alignment 8) for `path`.
fn stat_of(path: &str) -> Result<[u8; 104], u8> {
    let (k, node) = find(path).ok_or(E_NO_ENTRY)?;
    let mm = m();
    let mt = mm.names.get(k).map(|e| e.mtime_ns).unwrap_or(0);
    let (t, size) = match node {
        Node::Dir => (T_DIR, 0u64),
        Node::File(id) => (T_FILE, mm.store.size(id).unwrap_or(0) as u64),
    };
    let mut b = [0u8; 104];
    let mut put = |o: usize, v: &[u8]| {
        for (d, x) in b.iter_mut().skip(o).zip(v) {
            *d = *x;
        }
    };
    put(0, &[t]);
    put(16, &1u64.to_le_bytes()); // link-count
    put(24, &size.to_le_bytes());
    // data-access, data-modification, status-change: some(instant)
    for o in [32usize, 56, 80] {
        put(o, &[1]);
        put(o.saturating_add(8), &(mt / 1_000_000_000).to_le_bytes());
        put(o.saturating_add(16), &((mt % 1_000_000_000) as u32).to_le_bytes());
    }
    Ok(b)
}

fn ret_stat(run: &mut Run, ret: u32, v: Result<[u8; 104], u8>) {
    match v {
        Ok(st) if v2() => {
            // 0.2's descriptor-stat (96 bytes): the type is a one-byte enum
            // (`unknown` first), so everything after it moves up 8 bytes.
            let mut b = [0u8; 96];
            if let (Some(d), Some(s)) = (b.get_mut(8..96), st.get(16..104)) {
                d.copy_from_slice(s);
            }
            if let (Some(d), Some(t)) = (b.get_mut(0), st.first()) {
                *d = t.saturating_add(1);
            }
            run.put(ret, &[0]);
            run.put(ret.wrapping_add(8), &b);
        }
        Ok(st) => {
            run.put(ret, &[0]);
            run.put(ret.wrapping_add(8), &st);
        }
        Err(e) => ret_err8(run, ret, e),
    }
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_stat(h: u32, ret: u32) {
    let run = r();
    let path = match desc(run, h) {
        Ok(Desc::Dir { path }) | Ok(Desc::File { path, .. }) => Ok(path.clone()),
        Err(e) => Err(e),
    };
    let v = path.and_then(|p| stat_of(&p));
    ret_stat(run, ret, v)
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_stat_at(h: u32, _flags: u32, ptr: u32, len: u32, ret: u32) {
    let run = r();
    let v = at(run, h, ptr, len).and_then(|p| stat_of(&p));
    ret_stat(run, ret, v)
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn p3_filesystem_types__descriptor_set_times_at(
    h: u32,
    _flags: u32,
    ptr: u32,
    len: u32,
    _a: u32,
    _as: u64,
    _an: u32,
    _m: u32,
    _ms: u64,
    _mn: u32,
    ret: u32,
) {
    let run = r();
    let v = at(run, h, ptr, len).and_then(|p| {
        if find(&p).is_none() {
            return Err(E_NO_ENTRY);
        }
        touch(&p);
        Ok(())
    });
    ret_unit(run, ret, v)
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn p3_filesystem_types__descriptor_link_at(
    _h: u32,
    _f: u32,
    _p: u32,
    _l: u32,
    _h2: u32,
    _p2: u32,
    _l2: u32,
    ret: u32,
) {
    let run = r();
    ret_unit(run, ret, Err(E_UNSUPPORTED))
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_open_at(h: u32, _pflags: u32, ptr: u32, len: u32, oflags: u32, flags: u32, ret: u32) {
    const CREATE: u32 = 1;
    const DIRECTORY: u32 = 2;
    const EXCLUSIVE: u32 = 4;
    const TRUNCATE: u32 = 8;
    const WRITE: u32 = 2;
    let run = r();
    let write = flags & WRITE != 0;
    let d = at(run, h, ptr, len).and_then(|path| {
        let mm = m();
        match find(&path) {
            Some(_) if oflags & CREATE != 0 && oflags & EXCLUSIVE != 0 => Err(E_EXIST),
            Some((_, Node::Dir)) if write => Err(E_IS_DIRECTORY),
            Some((_, Node::Dir)) => Ok(Desc::Dir { path }),
            Some(_) if oflags & DIRECTORY != 0 => Err(E_NOT_DIRECTORY),
            Some((_, Node::File(id))) => {
                if oflags & TRUNCATE != 0 {
                    if !write {
                        return Err(E_ACCESS);
                    }
                    mm.store.truncate(id, 0).map_err(fs_err)?;
                    mm.dirty = true;
                    touch(&path);
                }
                Ok(Desc::File { id, path, write })
            }
            None if oflags & CREATE != 0 => {
                if oflags & DIRECTORY != 0 {
                    return Err(E_INVALID);
                }
                if !parent_ok(&path) {
                    return Err(E_NO_ENTRY);
                }
                let id = mm.store.create(&[]).map_err(fs_err)?;
                mm.names.push(Entry { name: path.clone(), node: Node::File(id), mtime_ns: wall_ns() });
                mm.dirty = true;
                Ok(Desc::File { id, path, write })
            }
            None => Err(E_NO_ENTRY),
        }
    });
    match d {
        Ok(d) => {
            let nh = run.add(H::Desc(d));
            run.put(ret, &[0, 0, 0, 0]);
            run.put32(ret.wrapping_add(4), nh);
        }
        Err(e) => ret_err4(run, ret, e),
    }
}

/// No symbolic links on this disk.
#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_readlink_at(h: u32, ptr: u32, len: u32, ret: u32) {
    let run = r();
    let e = match at(run, h, ptr, len) {
        Ok(p) if find(&p).is_some() => E_INVALID,
        Ok(_) => E_NO_ENTRY,
        Err(e) => e,
    };
    ret_err4(run, ret, e)
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_remove_directory_at(h: u32, ptr: u32, len: u32, ret: u32) {
    let run = r();
    let v = at(run, h, ptr, len).and_then(|path| {
        let k = match find(&path) {
            Some((k, Node::Dir)) if k != usize::MAX => k,
            Some((_, Node::File(_))) => return Err(E_NOT_DIRECTORY),
            Some(_) => return Err(E_INVALID),
            None => return Err(E_NO_ENTRY),
        };
        let prefix = format!("{path}/");
        let mm = m();
        if mm.names.iter().any(|e| e.name.starts_with(&prefix)) {
            return Err(E_NOT_EMPTY);
        }
        remove_at(&mut mm.names, k);
        mm.store.drop_dir();
        mm.dirty = true;
        Ok(())
    });
    ret_unit(run, ret, v)
}

#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn p3_filesystem_types__descriptor_rename_at(h: u32, ptr: u32, len: u32, h2: u32, ptr2: u32, len2: u32, ret: u32) {
    let run = r();
    let v = at(run, h, ptr, len).and_then(|from| Ok((from, at(run, h2, ptr2, len2)?))).and_then(|(from, to)| {
        let Some((k, node)) = find(&from) else { return Err(E_NO_ENTRY) };
        if k == usize::MAX || to.is_empty() || !parent_ok(&to) {
            return Err(E_INVALID);
        }
        if node == Node::Dir && (to == from || to.starts_with(&format!("{from}/"))) {
            return Err(E_INVALID);
        }
        let mm = m();
        if let Some((t, tn)) = find(&to) {
            match (tn, node) {
                (Node::File(id), Node::File(_)) => {
                    remove_at(&mut mm.names, t);
                    mm.store.remove(id);
                    run.forget_file(id);
                }
                (Node::Dir, _) => return Err(E_IS_DIRECTORY),
                _ => return Err(E_NOT_DIRECTORY),
            }
        }
        let prefix = format!("{from}/");
        for e in mm.names.iter_mut() {
            if e.name == from {
                e.name = to.clone();
            } else if let Some(rest) = e.name.strip_prefix(&prefix) {
                e.name = format!("{to}/{rest}");
            }
        }
        mm.dirty = true;
        Ok(())
    });
    ret_unit(run, ret, v)
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_symlink_at(_h: u32, _p: u32, _l: u32, _p2: u32, _l2: u32, ret: u32) {
    let run = r();
    ret_unit(run, ret, Err(E_UNSUPPORTED))
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_unlink_file_at(h: u32, ptr: u32, len: u32, ret: u32) {
    let run = r();
    let v = at(run, h, ptr, len).and_then(|path| match find(&path) {
        Some((k, Node::File(id))) => {
            let mm = m();
            remove_at(&mut mm.names, k);
            mm.store.remove(id);
            run.forget_file(id);
            mm.dirty = true;
            Ok(())
        }
        Some(_) => Err(E_IS_DIRECTORY),
        None => Err(E_NO_ENTRY),
    });
    ret_unit(run, ret, v)
}

/// The same file has the same hash: its position in the name list, which
/// is what `ls` and `cp` compare.
fn hash_of(path: &str) -> Result<u64, u8> {
    let (k, _) = find(path).ok_or(E_NO_ENTRY)?;
    Ok((k as u64).wrapping_add(2))
}

fn ret_hash(run: &mut Run, ret: u32, v: Result<u64, u8>) {
    match v {
        Ok(x) => {
            run.put(ret, &[0]);
            run.put64(ret.wrapping_add(8), x);
            run.put64(ret.wrapping_add(16), 0x5033); // "P3"
        }
        Err(e) => ret_err8(run, ret, e),
    }
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_metadata_hash(h: u32, ret: u32) {
    let run = r();
    let v = match desc(run, h) {
        Ok(Desc::Dir { path }) | Ok(Desc::File { path, .. }) => Ok(path.clone()),
        Err(e) => Err(e),
    };
    let v = v.and_then(|p| hash_of(&p));
    ret_hash(run, ret, v)
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_metadata_hash_at(h: u32, _f: u32, ptr: u32, len: u32, ret: u32) {
    let run = r();
    let v = at(run, h, ptr, len).and_then(|p| hash_of(&p));
    ret_hash(run, ret, v)
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_is_same_object(h: u32, h2: u32) -> u32 {
    let run = r();
    let a = match desc(run, h) {
        Ok(Desc::Dir { path }) | Ok(Desc::File { path, .. }) => path.clone(),
        Err(_) => return 0,
    };
    match desc(run, h2) {
        Ok(Desc::Dir { path }) | Ok(Desc::File { path, .. }) => (*path == a) as u32,
        Err(_) => 0,
    }
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_sync(_h: u32, ret: u32) {
    ret_unit(r(), ret, Ok(()))
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_sync_data(_h: u32, ret: u32) {
    ret_unit(r(), ret, Ok(()))
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_advise(_h: u32, _o: u64, _l: u64, _a: u32, ret: u32) {
    ret_unit(r(), ret, Ok(()))
}

#[no_mangle]
pub extern "C" fn p3_filesystem_types__descriptor_set_times(_h: u32, _a: u32, _as: u64, _an: u32, _m: u32, _ms: u64, _mn: u32, ret: u32) {
    ret_unit(r(), ret, Ok(()))
}
