//! A thin layer over libSQL's C API: open, run SQL, and the WAL frame calls
//! replication needs (`libsql_wal_get_frame` on the primary,
//! `libsql_wal_insert_*` on a replica), plus a whole-database copy
//! (`sqlite3_serialize`) for a replica too far behind.

use libsql_ffi as f;
use std::ffi::{CStr, CString};
use std::os::raw::{c_int, c_uint, c_void};
use std::ptr;

pub struct Conn {
    db: *mut f::sqlite3,
    pub page_size: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl Value {
    pub fn to_text(&self) -> String {
        match self {
            Value::Null => "NULL".into(),
            Value::Int(i) => i.to_string(),
            Value::Real(r) => r.to_string(),
            Value::Text(s) => s.clone(),
            Value::Blob(b) => b.iter().map(|x| format!("{x:02x}")).collect(),
        }
    }
}

pub type Rows = Vec<Vec<Value>>;

fn err(db: *mut f::sqlite3, rc: c_int, what: &str) -> String {
    let m = unsafe { CStr::from_ptr(f::sqlite3_errmsg(db)) }.to_string_lossy().into_owned();
    format!("{what}: {m} ({rc})")
}

impl Conn {
    /// Open (creating it if missing) the database at `path`, in WAL mode
    /// with exclusive locking: one process owns the file, so there is no
    /// shared-memory index (no `-shm`, no `mmap` of a file) and no file
    /// locks (the `unix-none` VFS). Checkpoints happen only when asked
    /// (`checkpoint`), so the WAL's frames stay put until the replication
    /// layer has read them.
    pub fn open(path: &str, full_sync: bool) -> Result<Conn, String> {
        Self::open_vfs(path, full_sync, "unix-none")
    }

    /// `open` through the named VFS (`region`: the database and its WAL on
    /// a raw disk region, `region.rs`).
    pub fn open_vfs(path: &str, full_sync: bool, vfs: &str) -> Result<Conn, String> {
        let p = CString::new(path).map_err(|_| "path has a NUL".to_string())?;
        let vfs = CString::new(vfs).unwrap();
        let mut db = ptr::null_mut();
        let rc = unsafe {
            f::sqlite3_open_v2(p.as_ptr(), &mut db, f::SQLITE_OPEN_READWRITE | f::SQLITE_OPEN_CREATE, vfs.as_ptr())
        };
        if rc != f::SQLITE_OK {
            let e = if db.is_null() { format!("open {path}: {rc}") } else { err(db, rc, "open") };
            unsafe { f::sqlite3_close(db) };
            return Err(e);
        }
        let mut c = Conn { db, page_size: 4096 };
        c.exec("PRAGMA locking_mode=EXCLUSIVE")?;
        c.exec("PRAGMA mmap_size=0")?;
        let mode = c.query("PRAGMA journal_mode=WAL")?;
        if mode.first().and_then(|r| r.first()) != Some(&Value::Text("wal".into())) {
            return Err(format!("journal_mode=WAL refused: {mode:?}"));
        }
        // FULL: every commit (and every inserted batch) is fsynced before it
        // counts. NORMAL: the WAL is fsynced only at checkpoints, so a crash
        // of the machine can lose the commits since (the replicas or the
        // archive may still hold them).
        c.exec(if full_sync { "PRAGMA synchronous=FULL" } else { "PRAGMA synchronous=NORMAL" })?;
        c.exec("PRAGMA wal_autocheckpoint=0")?;
        if let Some(Value::Int(n)) = c.query("PRAGMA page_size")?.first().and_then(|r| r.first()) {
            c.page_size = *n as usize;
        }
        Ok(c)
    }

    /// An empty in-memory database: what a node holds while its own is
    /// being replaced.
    pub fn placeholder() -> Result<Conn, String> {
        let p = CString::new(":memory:").unwrap();
        let mut db = ptr::null_mut();
        let rc = unsafe { f::sqlite3_open_v2(p.as_ptr(), &mut db, f::SQLITE_OPEN_READWRITE | f::SQLITE_OPEN_CREATE, ptr::null()) };
        if rc != f::SQLITE_OK {
            unsafe { f::sqlite3_close(db) };
            return Err(format!("open :memory:: {rc}"));
        }
        Ok(Conn { db, page_size: 4096 })
    }

    /// Run statements that return no rows.
    pub fn exec(&mut self, sql: &str) -> Result<(), String> {
        let s = CString::new(sql).map_err(|_| "SQL has a NUL".to_string())?;
        let mut e: *mut std::os::raw::c_char = ptr::null_mut();
        let rc = unsafe { f::sqlite3_exec(self.db, s.as_ptr(), None, ptr::null_mut(), &mut e) };
        if rc != f::SQLITE_OK {
            let m = if e.is_null() { err(self.db, rc, "exec") } else { unsafe { CStr::from_ptr(e) }.to_string_lossy().into_owned() };
            unsafe { f::sqlite3_free(e as *mut c_void) };
            return Err(m);
        }
        Ok(())
    }

    /// Run SQL (one or more statements) with `params` bound to the first,
    /// returning the rows of the last statement that returned any.
    pub fn query_with(&mut self, sql: &str, params: &[Value]) -> Result<Rows, String> {
        let s = CString::new(sql).map_err(|_| "SQL has a NUL".to_string())?;
        let mut rest = s.as_ptr();
        let mut out = Vec::new();
        let mut first = true;
        loop {
            let mut st = ptr::null_mut();
            let mut tail = ptr::null();
            let rc = unsafe { f::sqlite3_prepare_v2(self.db, rest, -1, &mut st, &mut tail) };
            if rc != f::SQLITE_OK {
                return Err(err(self.db, rc, "prepare"));
            }
            if st.is_null() {
                break; // only whitespace or comments left
            }
            if first {
                for (i, v) in params.iter().enumerate() {
                    let i = i as c_int + 1;
                    let rc = unsafe {
                        match v {
                            Value::Null => f::sqlite3_bind_null(st, i),
                            Value::Int(x) => f::sqlite3_bind_int64(st, i, *x),
                            Value::Real(x) => f::sqlite3_bind_double(st, i, *x),
                            Value::Text(t) => f::sqlite3_bind_text(st, i, t.as_ptr() as *const _, t.len() as c_int, f::SQLITE_TRANSIENT()),
                            Value::Blob(b) => f::sqlite3_bind_blob(st, i, b.as_ptr() as *const c_void, b.len() as c_int, f::SQLITE_TRANSIENT()),
                        }
                    };
                    if rc != f::SQLITE_OK {
                        unsafe { f::sqlite3_finalize(st) };
                        return Err(err(self.db, rc, "bind"));
                    }
                }
                first = false;
            }
            let mut rows = Vec::new();
            loop {
                let rc = unsafe { f::sqlite3_step(st) };
                if rc == f::SQLITE_DONE {
                    break;
                }
                if rc != f::SQLITE_ROW {
                    let e = err(self.db, rc, "step");
                    unsafe { f::sqlite3_finalize(st) };
                    return Err(e);
                }
                let n = unsafe { f::sqlite3_column_count(st) };
                let mut row = Vec::with_capacity(n as usize);
                for i in 0..n {
                    row.push(unsafe { column(st, i) });
                }
                rows.push(row);
            }
            unsafe { f::sqlite3_finalize(st) };
            if !rows.is_empty() {
                out = rows;
            }
            rest = tail;
            if rest.is_null() || unsafe { *rest } == 0 {
                break;
            }
        }
        Ok(out)
    }

    pub fn query(&mut self, sql: &str) -> Result<Rows, String> {
        self.query_with(sql, &[])
    }

    pub fn in_txn(&self) -> bool {
        unsafe { f::sqlite3_get_autocommit(self.db) == 0 }
    }

    /// Frames in the WAL now.
    pub fn frame_count(&mut self) -> Result<u32, String> {
        let mut n: c_uint = 0;
        let rc = unsafe { f::libsql_wal_frame_count(self.db, &mut n) };
        if rc != f::SQLITE_OK {
            return Err(err(self.db, rc, "libsql_wal_frame_count"));
        }
        Ok(n)
    }

    /// Bytes in one frame: its 24-byte header (page number, database size
    /// after a commit or 0, salts, checksums) and the page.
    pub fn frame_len(&self) -> usize {
        24 + self.page_size
    }

    /// Append WAL frames `from..=to` (1-based) to `out`.
    pub fn read_frames(&mut self, from: u32, to: u32, out: &mut Vec<u8>) -> Result<(), String> {
        let fl = self.frame_len();
        for i in from..=to {
            let at = out.len();
            out.resize(at + fl, 0);
            let rc = unsafe { f::libsql_wal_get_frame(self.db, i, out[at..].as_mut_ptr() as *mut c_void, fl as c_uint) };
            if rc != f::SQLITE_OK {
                return Err(err(self.db, rc, "libsql_wal_get_frame"));
            }
        }
        Ok(())
    }

    /// Apply a primary's frames (whole commits, `frame_len` bytes each) to
    /// this database's own WAL, as one transaction: a crash part way through
    /// leaves no trace of it (no commit frame). Durable when this returns
    /// (synchronous=FULL syncs the WAL at the commit frame).
    pub fn apply_frames(&mut self, frames: &[u8]) -> Result<(), String> {
        let fl = self.frame_len();
        if frames.len() % fl != 0 {
            return Err(format!("{} bytes of frames is not a whole number of {fl}-byte frames", frames.len()));
        }
        let base = self.frame_count()?;
        let rc = unsafe { f::libsql_wal_insert_begin(self.db) };
        if rc != f::SQLITE_OK {
            return Err(err(self.db, rc, "libsql_wal_insert_begin"));
        }
        let mut res = Ok(());
        for (k, fr) in frames.chunks(fl).enumerate() {
            let mut buf = fr.to_vec();
            let mut conflict: c_int = 0;
            let rc = unsafe {
                f::libsql_wal_insert_frame(self.db, base + 1 + k as u32, buf.as_mut_ptr() as *mut c_void, fl as c_uint, &mut conflict)
            };
            if rc != f::SQLITE_OK {
                res = Err(err(self.db, rc, if conflict != 0 { "libsql_wal_insert_frame (conflict)" } else { "libsql_wal_insert_frame" }));
                break;
            }
        }
        let rc = unsafe { f::libsql_wal_insert_end(self.db) };
        res?;
        if rc != f::SQLITE_OK {
            return Err(err(self.db, rc, "libsql_wal_insert_end"));
        }
        Ok(())
    }

    /// Copy the WAL into the database file and empty it.
    pub fn checkpoint(&mut self) -> Result<(), String> {
        let r = self.query("PRAGMA wal_checkpoint(TRUNCATE)")?;
        match r.first().and_then(|r| r.first()) {
            Some(Value::Int(0)) => Ok(()),
            other => Err(format!("checkpoint did not finish: {other:?}")),
        }
    }

    /// The whole database as it is now (the pages a reader sees, WAL
    /// included): what a replica too far behind starts again from.
    pub fn snapshot(&mut self) -> Result<Vec<u8>, String> {
        let main = CString::new("main").unwrap();
        let mut n: i64 = 0;
        let p = unsafe { f::sqlite3_serialize(self.db, main.as_ptr(), &mut n, 0) };
        if p.is_null() {
            // An empty database serializes to nothing.
            return if n == 0 { Ok(Vec::new()) } else { Err(err(self.db, 0, "sqlite3_serialize")) };
        }
        let v = unsafe { std::slice::from_raw_parts(p, n as usize) }.to_vec();
        unsafe { f::sqlite3_free(p as *mut c_void) };
        Ok(v)
    }
}

unsafe fn column(st: *mut f::sqlite3_stmt, i: c_int) -> Value {
    match f::sqlite3_column_type(st, i) {
        f::SQLITE_INTEGER => Value::Int(f::sqlite3_column_int64(st, i)),
        f::SQLITE_FLOAT => Value::Real(f::sqlite3_column_double(st, i)),
        f::SQLITE_NULL => Value::Null,
        f::SQLITE_BLOB => {
            let p = f::sqlite3_column_blob(st, i) as *const u8;
            let n = f::sqlite3_column_bytes(st, i) as usize;
            Value::Blob(if p.is_null() { Vec::new() } else { std::slice::from_raw_parts(p, n).to_vec() })
        }
        _ => {
            let p = f::sqlite3_column_text(st, i);
            let n = f::sqlite3_column_bytes(st, i) as usize;
            Value::Text(if p.is_null() { String::new() } else { String::from_utf8_lossy(std::slice::from_raw_parts(p, n)).into_owned() })
        }
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        unsafe { f::sqlite3_close(self.db) };
    }
}
