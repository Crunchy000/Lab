//! One database: a SQLite connection on the in-memory VFS, and a batch of
//! statements run as one transaction.
//!
//! What a batch may not do, refused by SQLite's authorizer before a
//! statement runs: begin, commit or roll back (the batch is the
//! transaction), attach or detach another database, or a `PRAGMA` that is
//! not one of those that only describe the schema or check it. A batch has
//! a budget of SQLite's VM steps, so a runaway query ends with an error
//! rather than holding the task (and every other database on it).

use alloc::boxed::Box;
use alloc::ffi::CString;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::Cell;
use core::ffi::{c_char, c_int, c_void, CStr};
use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::ffi::*;
use crate::vfs::{self, File};

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Stmt {
    pub sql: String,
    pub params: Vec<Value>,
}

/// What one statement gave.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Out {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    /// Rows the statement changed (0 for one that changes none).
    pub changes: i64,
    pub last_row_id: i64,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The database's largest size, in bytes (`max_page_count`).
    pub max_bytes: u64,
    /// SQLite VM steps one batch may take, in thousands.
    pub steps_k: u64,
    /// Bytes of the database's chunks kept in memory (`max_mib=`).
    pub cache_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_bytes: 64 << 20, steps_k: 100_000, cache_bytes: 64 << 20 }
    }
}

/// The `PRAGMA`s a batch may use: they read the schema or check it.
const PRAGMAS: &[&str] = &[
    "table_info", "table_xinfo", "table_list", "index_info", "index_xinfo", "index_list",
    "foreign_key_list", "foreign_key_check", "integrity_check", "quick_check", "optimize",
    "function_list", "collation_list", "pragma_list", "page_count", "page_size", "freelist_count",
];

/// What the authorizer and the progress handler see.
struct Guard {
    /// While the batch's own statements run (not the task's BEGIN and COMMIT).
    user: Cell<bool>,
    /// Progress handler calls left (each a thousand VM steps).
    budget: Cell<u64>,
}

unsafe extern "C" fn authorize(arg: *mut c_void, action: c_int, a: *const c_char, _: *const c_char, _: *const c_char, _: *const c_char) -> c_int {
    let g = &*(arg as *const Guard);
    if !g.user.get() {
        return SQLITE_OK;
    }
    match action {
        SQLITE_TRANSACTION | SQLITE_SAVEPOINT | SQLITE_ATTACH | SQLITE_DETACH => SQLITE_DENY,
        SQLITE_PRAGMA => {
            let name = if a.is_null() { "" } else { CStr::from_ptr(a).to_str().unwrap_or("") };
            if PRAGMAS.iter().any(|p| p.eq_ignore_ascii_case(name)) {
                SQLITE_OK
            } else {
                SQLITE_DENY
            }
        }
        _ => SQLITE_OK,
    }
}

unsafe extern "C" fn progress(arg: *mut c_void) -> c_int {
    let g = &*(arg as *const Guard);
    let left = g.budget.get();
    if left == 0 {
        return 1;
    }
    g.budget.set(left - 1);
    0
}

extern "C" {
    fn sqlite3_progress_handler(db: *mut sqlite3, n: c_int, cb: Option<unsafe extern "C" fn(*mut c_void) -> c_int>, arg: *mut c_void);
}

static GEN: AtomicU64 = AtomicU64::new(0);

pub struct Db {
    db: *mut sqlite3,
    name: String,
    file: File,
    guard: Box<Guard>,
    limits: Limits,
}

fn errmsg(db: *mut sqlite3) -> String {
    unsafe { CStr::from_ptr(sqlite3_errmsg(db)) }.to_string_lossy().into_owned()
}

impl Db {
    /// Open the database whose file is `bytes` (empty: a new database).
    /// A database of these bytes, all in memory (a test's, or a snapshot
    /// from before page tables).
    pub fn open(bytes: Vec<u8>, limits: Limits) -> Result<Db, String> {
        Db::open_image(crate::pages::image_of(&bytes, limits.cache_bytes, limits.max_bytes)?, limits)
    }

    /// The database `img` (`dbshard::table::Image`): its page table, the
    /// pages changed since, its cache.
    pub fn open_image(img: dbshard::table::Image, limits: Limits) -> Result<Db, String> {
        let name = format!("db{}", GEN.fetch_add(1, Ordering::Relaxed));
        let file = vfs::install(&name, img);
        let mut db = ptr::null_mut();
        let cname = CString::new(name.as_str()).unwrap();
        let rc = unsafe { sqlite3_open_v2(cname.as_ptr(), &mut db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_EXRESCODE, c"mem".as_ptr()) };
        let guard = Box::new(Guard { user: Cell::new(false), budget: Cell::new(0) });
        let mut me = Db { db, name, file, guard, limits };
        if rc != SQLITE_OK {
            return Err(format!("open: {}", if db.is_null() { rc.to_string() } else { errmsg(db) }));
        }
        let g = &*me.guard as *const Guard as *mut c_void;
        unsafe {
            sqlite3_set_authorizer(db, Some(authorize), g);
            sqlite3_progress_handler(db, 1000, Some(progress), g);
            // A value or a statement: D1's limits (2 MB a value, 100 KB of SQL).
            sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 2_000_000);
            sqlite3_limit(db, SQLITE_LIMIT_SQL_LENGTH, 100_000);
        }
        me.exec("PRAGMA journal_mode=MEMORY")?;
        me.exec("PRAGMA synchronous=OFF")?;
        me.exec(&format!("PRAGMA max_page_count={}", (limits.max_bytes / 4096).max(1)))?;
        Ok(me)
    }

    /// The task's own statements (never a batch's).
    fn exec(&mut self, sql: &str) -> Result<(), String> {
        let s = CString::new(sql).map_err(|_| "a NUL in SQL".to_string())?;
        let mut e: *mut c_char = ptr::null_mut();
        self.guard.budget.set(u64::MAX);
        let rc = unsafe { sqlite3_exec(self.db, s.as_ptr(), ptr::null(), ptr::null_mut(), &mut e) };
        if rc != SQLITE_OK {
            let m = if e.is_null() { errmsg(self.db) } else { unsafe { CStr::from_ptr(e) }.to_string_lossy().into_owned() };
            unsafe { sqlite3_free(e as *mut c_void) };
            return Err(format!("{sql}: {m}"));
        }
        Ok(())
    }

    /// The task's own statement, for the tests (a `VACUUM`).
    #[cfg(test)]
    pub fn exec_raw(&mut self, sql: &str) -> Result<(), String> {
        self.exec(sql)
    }

    /// The database file as it is now.
    pub fn file(&self) -> &File {
        &self.file
    }

    /// A copy of the database file, if all of it is in memory (a test's).
    pub fn image(&self) -> Vec<u8> {
        self.file.with(|d| {
            let mut v = alloc::vec![0u8; d.img.size() as usize];
            d.img.read(0, &mut v).expect("all of it in memory");
            v
        })
    }

    /// Run `batch` as one transaction: every statement's result, or the
    /// first error (`"statement N: ..."`) with nothing of the batch kept.
    pub fn batch(&mut self, batch: &[Stmt]) -> Result<Vec<Out>, String> {
        self.exec("BEGIN IMMEDIATE")?;
        self.guard.budget.set(self.limits.steps_k);
        let mut r = self.run_all(batch);
        self.guard.user.set(false);
        // A read that faulted may have been passed over (integrity_check
        // reports it as a finding): the batch is undone whatever it
        // answered, and run again once the chunks are in.
        if r.is_ok() && vfs::fault_pending() {
            r = Err("a page not in memory".into());
        }
        match r {
            Ok(outs) => match self.exec("COMMIT") {
                Ok(()) => Ok(outs),
                Err(e) => {
                    let _ = self.exec("ROLLBACK");
                    Err(e)
                }
            },
            Err(e) => {
                if unsafe { sqlite3_get_autocommit(self.db) } == 0 {
                    let _ = self.exec("ROLLBACK");
                }
                Err(e)
            }
        }
    }

    fn run_all(&mut self, batch: &[Stmt]) -> Result<Vec<Out>, String> {
        let mut outs = Vec::with_capacity(batch.len());
        for (i, s) in batch.iter().enumerate() {
            self.guard.user.set(true);
            let r = self.run(s);
            self.guard.user.set(false);
            outs.push(r.map_err(|e| format!("statement {}: {e}", i + 1))?);
        }
        Ok(outs)
    }

    fn run(&mut self, s: &Stmt) -> Result<Out, String> {
        let sql = CString::new(s.sql.as_str()).map_err(|_| "a NUL in SQL".to_string())?;
        let mut st = ptr::null_mut();
        let mut tail: *const c_char = ptr::null();
        let rc = unsafe { sqlite3_prepare_v2(self.db, sql.as_ptr(), -1, &mut st, &mut tail) };
        if rc != SQLITE_OK {
            return Err(errmsg(self.db));
        }
        if st.is_null() {
            return Err("no statement".into());
        }
        let st = Finalize(st);
        let rest = unsafe { CStr::from_ptr(tail) }.to_bytes();
        if !rest.iter().all(|c| c.is_ascii_whitespace() || *c == b';') {
            return Err("more than one statement (give each its own entry)".into());
        }
        let want = unsafe { sqlite3_bind_parameter_count(st.0) } as usize;
        if want != s.params.len() {
            return Err(format!("{want} parameters, {} given", s.params.len()));
        }
        for (i, v) in s.params.iter().enumerate() {
            let i = i as c_int + 1;
            let rc = unsafe {
                match v {
                    Value::Null => sqlite3_bind_null(st.0, i),
                    Value::Int(x) => sqlite3_bind_int64(st.0, i, *x),
                    Value::Real(x) => sqlite3_bind_double(st.0, i, *x),
                    Value::Text(t) => sqlite3_bind_text(st.0, i, t.as_ptr() as *const c_char, t.len() as c_int, transient()),
                    Value::Blob(b) => sqlite3_bind_blob(st.0, i, b.as_ptr() as *const c_void, b.len() as c_int, transient()),
                }
            };
            if rc != SQLITE_OK {
                return Err(errmsg(self.db));
            }
        }
        let n = unsafe { sqlite3_column_count(st.0) };
        let mut out = Out::default();
        for i in 0..n {
            let p = unsafe { sqlite3_column_name(st.0, i) };
            out.columns.push(if p.is_null() { String::new() } else { unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned() });
        }
        loop {
            match unsafe { sqlite3_step(st.0) } {
                SQLITE_DONE => break,
                SQLITE_ROW => {
                    let mut row = Vec::with_capacity(n as usize);
                    for i in 0..n {
                        row.push(unsafe { column(st.0, i) });
                    }
                    out.rows.push(row);
                }
                _ => {
                    return Err(if self.guard.budget.get() == 0 { "the batch ran too long".into() } else { errmsg(self.db) });
                }
            }
        }
        if unsafe { sqlite3_get_autocommit(self.db) } != 0 {
            return Err("ended the batch's transaction".into());
        }
        unsafe {
            out.changes = if n == 0 { sqlite3_changes64(self.db) } else { 0 };
            out.last_row_id = sqlite3_last_insert_rowid(self.db);
        }
        Ok(out)
    }
}

struct Finalize(*mut sqlite3_stmt);

impl Drop for Finalize {
    fn drop(&mut self) {
        unsafe { sqlite3_finalize(self.0) };
    }
}

unsafe fn column(st: *mut sqlite3_stmt, i: c_int) -> Value {
    match sqlite3_column_type(st, i) {
        SQLITE_INTEGER => Value::Int(sqlite3_column_int64(st, i)),
        SQLITE_FLOAT => Value::Real(sqlite3_column_double(st, i)),
        SQLITE_NULL => Value::Null,
        SQLITE_BLOB => {
            let p = sqlite3_column_blob(st, i) as *const u8;
            let n = sqlite3_column_bytes(st, i) as usize;
            Value::Blob(if p.is_null() { Vec::new() } else { core::slice::from_raw_parts(p, n).to_vec() })
        }
        _ => {
            let p = sqlite3_column_text(st, i);
            let n = sqlite3_column_bytes(st, i) as usize;
            Value::Text(if p.is_null() { String::new() } else { String::from_utf8_lossy(core::slice::from_raw_parts(p, n)).into_owned() })
        }
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        unsafe { sqlite3_close_v2(self.db) };
        vfs::remove(&self.name);
    }
}
