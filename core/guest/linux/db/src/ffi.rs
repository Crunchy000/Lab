//! The part of SQLite's C interface the db task uses (sqlite/sqlite3.h,
//! 3.55.0), declared by hand: the db task has no libc and no bindgen.

#![allow(non_camel_case_types, dead_code)]

use core::ffi::{c_char, c_int, c_void};

pub enum sqlite3 {}
pub enum sqlite3_stmt {}

pub const SQLITE_OK: c_int = 0;
pub const SQLITE_ERROR: c_int = 1;
pub const SQLITE_DENY: c_int = 1;
pub const SQLITE_NOTFOUND: c_int = 12;
pub const SQLITE_FULL: c_int = 13;
pub const SQLITE_CANTOPEN: c_int = 14;
pub const SQLITE_IOERR: c_int = 10;
pub const SQLITE_IOERR_SHORT_READ: c_int = SQLITE_IOERR | (2 << 8);
pub const SQLITE_IOERR_READ: c_int = SQLITE_IOERR | (1 << 8);
pub const SQLITE_IOERR_WRITE: c_int = SQLITE_IOERR | (3 << 8);
pub const SQLITE_IOERR_TRUNCATE: c_int = SQLITE_IOERR | (6 << 8);
pub const SQLITE_ROW: c_int = 100;
pub const SQLITE_DONE: c_int = 101;

pub const SQLITE_OPEN_READWRITE: c_int = 0x02;
pub const SQLITE_OPEN_CREATE: c_int = 0x04;
pub const SQLITE_OPEN_MAIN_DB: c_int = 0x100;
pub const SQLITE_OPEN_EXRESCODE: c_int = 0x0200_0000;

pub const SQLITE_INTEGER: c_int = 1;
pub const SQLITE_FLOAT: c_int = 2;
pub const SQLITE_TEXT: c_int = 3;
pub const SQLITE_BLOB: c_int = 4;
pub const SQLITE_NULL: c_int = 5;

pub const SQLITE_IOCAP_ATOMIC: c_int = 0x1;
pub const SQLITE_IOCAP_SAFE_APPEND: c_int = 0x200;
pub const SQLITE_IOCAP_SEQUENTIAL: c_int = 0x400;
pub const SQLITE_IOCAP_POWERSAFE_OVERWRITE: c_int = 0x1000;

// Authorizer action codes.
pub const SQLITE_PRAGMA: c_int = 19;
pub const SQLITE_TRANSACTION: c_int = 22;
pub const SQLITE_ATTACH: c_int = 24;
pub const SQLITE_DETACH: c_int = 25;
pub const SQLITE_SAVEPOINT: c_int = 32;
pub const SQLITE_FUNCTION: c_int = 31;

pub const SQLITE_LIMIT_LENGTH: c_int = 0;
pub const SQLITE_LIMIT_SQL_LENGTH: c_int = 1;

/// `SQLITE_TRANSIENT`: SQLite copies what it is given.
pub fn transient() -> Option<unsafe extern "C" fn(*mut c_void)> {
    // (sqlite3_destructor_type)-1
    unsafe { core::mem::transmute::<isize, Option<unsafe extern "C" fn(*mut c_void)>>(-1) }
}

#[repr(C)]
pub struct sqlite3_file {
    pub methods: *const sqlite3_io_methods,
}

#[repr(C)]
pub struct sqlite3_io_methods {
    pub i_version: c_int,
    pub x_close: unsafe extern "C" fn(*mut sqlite3_file) -> c_int,
    pub x_read: unsafe extern "C" fn(*mut sqlite3_file, *mut c_void, c_int, i64) -> c_int,
    pub x_write: unsafe extern "C" fn(*mut sqlite3_file, *const c_void, c_int, i64) -> c_int,
    pub x_truncate: unsafe extern "C" fn(*mut sqlite3_file, i64) -> c_int,
    pub x_sync: unsafe extern "C" fn(*mut sqlite3_file, c_int) -> c_int,
    pub x_file_size: unsafe extern "C" fn(*mut sqlite3_file, *mut i64) -> c_int,
    pub x_lock: unsafe extern "C" fn(*mut sqlite3_file, c_int) -> c_int,
    pub x_unlock: unsafe extern "C" fn(*mut sqlite3_file, c_int) -> c_int,
    pub x_check_reserved_lock: unsafe extern "C" fn(*mut sqlite3_file, *mut c_int) -> c_int,
    pub x_file_control: unsafe extern "C" fn(*mut sqlite3_file, c_int, *mut c_void) -> c_int,
    pub x_sector_size: unsafe extern "C" fn(*mut sqlite3_file) -> c_int,
    pub x_device_characteristics: unsafe extern "C" fn(*mut sqlite3_file) -> c_int,
}

#[repr(C)]
pub struct sqlite3_vfs {
    pub i_version: c_int,
    pub sz_os_file: c_int,
    pub mx_pathname: c_int,
    pub p_next: *mut sqlite3_vfs,
    pub z_name: *const c_char,
    pub p_app_data: *mut c_void,
    pub x_open: unsafe extern "C" fn(*mut sqlite3_vfs, *const c_char, *mut sqlite3_file, c_int, *mut c_int) -> c_int,
    pub x_delete: unsafe extern "C" fn(*mut sqlite3_vfs, *const c_char, c_int) -> c_int,
    pub x_access: unsafe extern "C" fn(*mut sqlite3_vfs, *const c_char, c_int, *mut c_int) -> c_int,
    pub x_full_pathname: unsafe extern "C" fn(*mut sqlite3_vfs, *const c_char, c_int, *mut c_char) -> c_int,
    pub x_dl_open: Option<unsafe extern "C" fn()>,
    pub x_dl_error: Option<unsafe extern "C" fn()>,
    pub x_dl_sym: Option<unsafe extern "C" fn()>,
    pub x_dl_close: Option<unsafe extern "C" fn()>,
    pub x_randomness: unsafe extern "C" fn(*mut sqlite3_vfs, c_int, *mut c_char) -> c_int,
    pub x_sleep: unsafe extern "C" fn(*mut sqlite3_vfs, c_int) -> c_int,
    pub x_current_time: unsafe extern "C" fn(*mut sqlite3_vfs, *mut f64) -> c_int,
    pub x_get_last_error: unsafe extern "C" fn(*mut sqlite3_vfs, c_int, *mut c_char) -> c_int,
    // Version 2.
    pub x_current_time_int64: unsafe extern "C" fn(*mut sqlite3_vfs, *mut i64) -> c_int,
}

pub type Authorizer = unsafe extern "C" fn(*mut c_void, c_int, *const c_char, *const c_char, *const c_char, *const c_char) -> c_int;

extern "C" {
    pub fn sqlite3_initialize() -> c_int;
    pub fn sqlite3_vfs_register(vfs: *mut sqlite3_vfs, make_default: c_int) -> c_int;
    pub fn sqlite3_open_v2(filename: *const c_char, db: *mut *mut sqlite3, flags: c_int, vfs: *const c_char) -> c_int;
    pub fn sqlite3_close_v2(db: *mut sqlite3) -> c_int;
    pub fn sqlite3_errmsg(db: *mut sqlite3) -> *const c_char;
    pub fn sqlite3_extended_errcode(db: *mut sqlite3) -> c_int;
    pub fn sqlite3_exec(db: *mut sqlite3, sql: *const c_char, cb: *const c_void, arg: *mut c_void, err: *mut *mut c_char) -> c_int;
    pub fn sqlite3_prepare_v2(db: *mut sqlite3, sql: *const c_char, n: c_int, st: *mut *mut sqlite3_stmt, tail: *mut *const c_char) -> c_int;
    pub fn sqlite3_step(st: *mut sqlite3_stmt) -> c_int;
    pub fn sqlite3_finalize(st: *mut sqlite3_stmt) -> c_int;
    pub fn sqlite3_bind_parameter_count(st: *mut sqlite3_stmt) -> c_int;
    pub fn sqlite3_bind_null(st: *mut sqlite3_stmt, i: c_int) -> c_int;
    pub fn sqlite3_bind_int64(st: *mut sqlite3_stmt, i: c_int, v: i64) -> c_int;
    pub fn sqlite3_bind_double(st: *mut sqlite3_stmt, i: c_int, v: f64) -> c_int;
    pub fn sqlite3_bind_text(st: *mut sqlite3_stmt, i: c_int, v: *const c_char, n: c_int, d: Option<unsafe extern "C" fn(*mut c_void)>) -> c_int;
    pub fn sqlite3_bind_blob(st: *mut sqlite3_stmt, i: c_int, v: *const c_void, n: c_int, d: Option<unsafe extern "C" fn(*mut c_void)>) -> c_int;
    pub fn sqlite3_column_count(st: *mut sqlite3_stmt) -> c_int;
    pub fn sqlite3_column_name(st: *mut sqlite3_stmt, i: c_int) -> *const c_char;
    pub fn sqlite3_column_type(st: *mut sqlite3_stmt, i: c_int) -> c_int;
    pub fn sqlite3_column_int64(st: *mut sqlite3_stmt, i: c_int) -> i64;
    pub fn sqlite3_column_double(st: *mut sqlite3_stmt, i: c_int) -> f64;
    pub fn sqlite3_column_text(st: *mut sqlite3_stmt, i: c_int) -> *const u8;
    pub fn sqlite3_column_blob(st: *mut sqlite3_stmt, i: c_int) -> *const c_void;
    pub fn sqlite3_column_bytes(st: *mut sqlite3_stmt, i: c_int) -> c_int;
    pub fn sqlite3_changes64(db: *mut sqlite3) -> i64;
    pub fn sqlite3_last_insert_rowid(db: *mut sqlite3) -> i64;
    pub fn sqlite3_get_autocommit(db: *mut sqlite3) -> c_int;
    pub fn sqlite3_set_authorizer(db: *mut sqlite3, cb: Option<Authorizer>, arg: *mut c_void) -> c_int;
    pub fn sqlite3_limit(db: *mut sqlite3, id: c_int, v: c_int) -> c_int;
    pub fn sqlite3_free(p: *mut c_void);
}
