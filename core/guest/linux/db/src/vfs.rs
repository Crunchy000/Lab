//! An in-memory VFS (`mem`), SQLite's only one here (`SQLITE_OS_OTHER`).
//!
//! A database is a `dbshard::table::Image` the db task registers by name
//! before it opens it ([`install`]): its page table, the pages changed
//! since, and a cache of chunks (`SQLSHARD.md`, "Databases bigger than
//! RAM"). A read of a page whose chunk is not in memory **faults**: it
//! answers `SQLITE_IOERR_READ`, which fails the batch (SQLite rolls its
//! transaction back from the journal in memory), and [`faulted`] says so;
//! the task fetches the chunks (`Image::faults`) and runs the batch again.
//! Every write marks
//! the 4 KiB pieces it touched; `pages::take` hands the task those pieces,
//! as they are now, and the file's size: one group of commits, ready to
//! store (`crate::pages`). Nothing else is a file: the journal is kept in
//! SQLite's memory (`journal_mode=MEMORY`), temporary tables too
//! (`SQLITE_TEMP_STORE=3`), and a name that was not registered (an
//! `ATTACH`, a path) cannot be opened.
//!
//! One thread: the db task has one, and SQLite is built without mutexes.
//! The host's tests run on several, so the registry and each file are
//! behind a lock all the same.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
use core::cell::UnsafeCell;
use core::ffi::{c_char, c_int, c_void, CStr};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use dbshard::table::{Image, Miss, Table, PAGE};

use crate::ffi::*;

/// The unit of change recorded: 4 KiB, whatever the page size.
pub const PIECE: usize = 4096;

/// A spin lock: uncontended in the task (one thread), contended only by the
/// host's test threads.
pub struct Lock<T> {
    busy: AtomicBool,
    v: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for Lock<T> {}
unsafe impl<T: Send> Send for Lock<T> {}

impl<T> Lock<T> {
    pub const fn new(v: T) -> Lock<T> {
        Lock { busy: AtomicBool::new(false), v: UnsafeCell::new(v) }
    }
    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        while self.busy.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            core::hint::spin_loop();
        }
        let r = f(unsafe { &mut *self.v.get() });
        self.busy.store(false, Ordering::Release);
        r
    }
}

pub struct Data {
    pub img: Image,
    /// Pieces written since the last `take`.
    pub dirty: BTreeSet<u32>,
    /// Whether the size changed since the last `take`.
    pub resized: bool,
}

impl Default for Data {
    fn default() -> Data {
        Data { img: Image::new(Table::empty(), 0, u64::MAX / 2), dirty: BTreeSet::new(), resized: false }
    }
}

pub type File = Arc<Lock<Data>>;

/// Set by a read (or a write of part of a page) that needed a chunk not in
/// memory.
static FAULT: AtomicBool = AtomicBool::new(false);

/// Whether a fault happened since the last call.
pub fn faulted() -> bool {
    FAULT.swap(false, Ordering::Relaxed)
}

/// Whether a fault happened since `faulted` was last called (kept).
pub fn fault_pending() -> bool {
    FAULT.load(Ordering::Relaxed)
}

static FILES: Lock<BTreeMap<String, File>> = Lock::new(BTreeMap::new());

/// Register database `name` as `img`, for `sqlite3_open_v2` to find.
pub fn install(name: &str, img: Image) -> File {
    let f: File = Arc::new(Lock::new(Data { img, dirty: BTreeSet::new(), resized: false }));
    FILES.with(|m| m.insert(String::from(name), f.clone()));
    f
}

/// Forget database `name` (once its connection is closed).
pub fn remove(name: &str) {
    FILES.with(|m| m.remove(name));
}

fn lookup(name: &str) -> Option<File> {
    FILES.with(|m| m.get(name).cloned())
}

/// The wall clock SQLite's `date('now')` reads, set by the task (ms since 1970).
static WALL_MS: AtomicU64 = AtomicU64::new(0);
static SEED: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);

pub fn set_wall_ms(ms: u64) {
    WALL_MS.store(ms, Ordering::Relaxed);
}

/// Seed `random()` and `randomblob()` (from the core's entropy, in the task).
pub fn seed(s: u64) {
    SEED.store(s | 1, Ordering::Relaxed);
}

#[repr(C)]
struct MemFile {
    base: sqlite3_file,
    /// `Arc::into_raw` of the file, or null once closed.
    file: *const Lock<Data>,
}

unsafe fn file_of<'a>(f: *mut sqlite3_file) -> &'a Lock<Data> {
    &*(*(f as *mut MemFile)).file
}

unsafe extern "C" fn x_close(f: *mut sqlite3_file) -> c_int {
    let m = f as *mut MemFile;
    if !(*m).file.is_null() {
        drop(Arc::from_raw((*m).file));
        (*m).file = ptr::null();
    }
    SQLITE_OK
}

unsafe extern "C" fn x_read(f: *mut sqlite3_file, buf: *mut c_void, n: c_int, off: i64) -> c_int {
    let out = core::slice::from_raw_parts_mut(buf as *mut u8, n as usize);
    file_of(f).with(|d| {
        let off = off as u64;
        match d.img.read(off, out) {
            Ok(()) if off + out.len() as u64 > d.img.size() => SQLITE_IOERR_SHORT_READ,
            Ok(()) => SQLITE_OK,
            Err(_) => {
                FAULT.store(true, Ordering::Relaxed);
                SQLITE_IOERR_READ
            }
        }
    })
}

fn mark(d: &mut Data, from: usize, to: usize) {
    if to > from {
        for p in from / PIECE..=(to - 1) / PIECE {
            d.dirty.insert(p as u32);
        }
    }
}

unsafe extern "C" fn x_write(f: *mut sqlite3_file, buf: *const c_void, n: c_int, off: i64) -> c_int {
    let src = core::slice::from_raw_parts(buf as *const u8, n as usize);
    file_of(f).with(|d| {
        let (off, end) = (off as u64, off as u64 + src.len() as u64);
        let old = d.img.size();
        // Bytes skipped over are written as zeros (so the pages they fall
        // in are in memory, to record), and recorded too.
        let r = if off > old { d.img.write(old, &alloc::vec![0u8; (off - old) as usize]) } else { Ok(()) };
        match r.and_then(|()| d.img.write(off, src)) {
            Ok(()) => {}
            Err(Miss::Full) => return SQLITE_FULL,
            Err(Miss::Fault) => {
                FAULT.store(true, Ordering::Relaxed);
                return SQLITE_IOERR_WRITE;
            }
        }
        if end > old {
            mark(d, old as usize, end as usize);
            d.resized = true;
        }
        mark(d, off as usize, end as usize);
        SQLITE_OK
    })
}

unsafe extern "C" fn x_truncate(f: *mut sqlite3_file, size: i64) -> c_int {
    file_of(f).with(|d| {
        let size = size as u64;
        if size < d.img.size() {
            // The piece the end now falls in is shorter: in memory first, to
            // record.
            if size % PIECE as u64 != 0 {
                let at = size - size % PIECE as u64;
                let mut b = [0u8; PAGE];
                if d.img.read(at, &mut b).and_then(|()| d.img.write(at, &b)).is_err() {
                    FAULT.store(true, Ordering::Relaxed);
                    return SQLITE_IOERR_TRUNCATE;
                }
                d.dirty.insert((size / PIECE as u64) as u32);
            }
            if d.img.set_size(size).is_err() {
                return SQLITE_FULL;
            }
            d.resized = true;
        }
        SQLITE_OK
    })
}

unsafe extern "C" fn x_sync(_: *mut sqlite3_file, _: c_int) -> c_int {
    SQLITE_OK
}

unsafe extern "C" fn x_file_size(f: *mut sqlite3_file, out: *mut i64) -> c_int {
    *out = file_of(f).with(|d| d.img.size() as i64);
    SQLITE_OK
}

unsafe extern "C" fn x_lock(_: *mut sqlite3_file, _: c_int) -> c_int {
    SQLITE_OK
}

unsafe extern "C" fn x_check_reserved_lock(_: *mut sqlite3_file, out: *mut c_int) -> c_int {
    *out = 0;
    SQLITE_OK
}

unsafe extern "C" fn x_file_control(_: *mut sqlite3_file, _: c_int, _: *mut c_void) -> c_int {
    SQLITE_NOTFOUND
}

unsafe extern "C" fn x_sector_size(_: *mut sqlite3_file) -> c_int {
    PIECE as c_int
}

unsafe extern "C" fn x_device_characteristics(_: *mut sqlite3_file) -> c_int {
    SQLITE_IOCAP_ATOMIC | SQLITE_IOCAP_SAFE_APPEND | SQLITE_IOCAP_SEQUENTIAL | SQLITE_IOCAP_POWERSAFE_OVERWRITE
}

static METHODS: sqlite3_io_methods = sqlite3_io_methods {
    i_version: 1,
    x_close,
    x_read,
    x_write,
    x_truncate,
    x_sync,
    x_file_size,
    x_lock,
    x_unlock: x_lock,
    x_check_reserved_lock,
    x_file_control,
    x_sector_size,
    x_device_characteristics,
};

unsafe fn name_of<'a>(z: *const c_char) -> Option<&'a str> {
    if z.is_null() {
        None
    } else {
        CStr::from_ptr(z).to_str().ok()
    }
}

unsafe extern "C" fn x_open(_: *mut sqlite3_vfs, z: *const c_char, f: *mut sqlite3_file, flags: c_int, out: *mut c_int) -> c_int {
    let m = f as *mut MemFile;
    (*m).base.methods = ptr::null();
    (*m).file = ptr::null();
    let file = match name_of(z) {
        // Only a registered database, and only as the main database.
        Some(n) if flags & SQLITE_OPEN_MAIN_DB != 0 => match lookup(n) {
            Some(f) => f,
            None => return SQLITE_CANTOPEN,
        },
        // A nameless scratch file SQLite asks for: its own, in memory.
        None => Arc::new(Lock::new(Data::default())),
        Some(_) => return SQLITE_CANTOPEN,
    };
    (*m).file = Arc::into_raw(file);
    (*m).base.methods = &METHODS;
    if !out.is_null() {
        *out = flags;
    }
    SQLITE_OK
}

unsafe extern "C" fn x_delete(_: *mut sqlite3_vfs, _: *const c_char, _: c_int) -> c_int {
    // Only the journal is ever deleted, and it is never a file here.
    SQLITE_OK
}

unsafe extern "C" fn x_access(_: *mut sqlite3_vfs, z: *const c_char, _: c_int, out: *mut c_int) -> c_int {
    *out = name_of(z).is_some_and(|n| lookup(n).is_some()) as c_int;
    SQLITE_OK
}

unsafe extern "C" fn x_full_pathname(_: *mut sqlite3_vfs, z: *const c_char, n: c_int, out: *mut c_char) -> c_int {
    let s = CStr::from_ptr(z).to_bytes();
    if s.len() + 1 > n as usize {
        return SQLITE_CANTOPEN;
    }
    ptr::copy_nonoverlapping(s.as_ptr() as *const c_char, out, s.len());
    *out.add(s.len()) = 0;
    SQLITE_OK
}

unsafe extern "C" fn x_randomness(_: *mut sqlite3_vfs, n: c_int, out: *mut c_char) -> c_int {
    let out = core::slice::from_raw_parts_mut(out as *mut u8, n as usize);
    let mut x = SEED.load(Ordering::Relaxed);
    for b in out.iter_mut() {
        // xorshift64*
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        *b = (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8;
    }
    SEED.store(x, Ordering::Relaxed);
    n
}

unsafe extern "C" fn x_sleep(_: *mut sqlite3_vfs, us: c_int) -> c_int {
    us
}

/// Milliseconds from the Julian day 0 to 1970.
const UNIX_EPOCH_JD_MS: i64 = 210_866_760_000_000;

unsafe extern "C" fn x_current_time_int64(_: *mut sqlite3_vfs, out: *mut i64) -> c_int {
    *out = UNIX_EPOCH_JD_MS + WALL_MS.load(Ordering::Relaxed) as i64;
    SQLITE_OK
}

unsafe extern "C" fn x_current_time(v: *mut sqlite3_vfs, out: *mut f64) -> c_int {
    let mut ms = 0i64;
    x_current_time_int64(v, &mut ms);
    *out = ms as f64 / 86_400_000.0;
    SQLITE_OK
}

unsafe extern "C" fn x_get_last_error(_: *mut sqlite3_vfs, _: c_int, _: *mut c_char) -> c_int {
    0
}

struct Vfs(UnsafeCell<sqlite3_vfs>);
unsafe impl Sync for Vfs {}

static VFS: Vfs = Vfs(UnsafeCell::new(sqlite3_vfs {
    i_version: 2,
    sz_os_file: core::mem::size_of::<MemFile>() as c_int,
    mx_pathname: 256,
    p_next: ptr::null_mut(),
    z_name: c"mem".as_ptr(),
    p_app_data: ptr::null_mut(),
    x_open,
    x_delete,
    x_access,
    x_full_pathname,
    x_dl_open: None,
    x_dl_error: None,
    x_dl_sym: None,
    x_dl_close: None,
    x_randomness,
    x_sleep,
    x_current_time,
    x_get_last_error,
    x_current_time_int64,
}));

/// SQLite's start-up with no OS layer: this VFS, as the default.
#[no_mangle]
pub extern "C" fn sqlite3_os_init() -> c_int {
    unsafe { sqlite3_vfs_register(VFS.0.get(), 1) }
}

#[no_mangle]
pub extern "C" fn sqlite3_os_end() -> c_int {
    SQLITE_OK
}
