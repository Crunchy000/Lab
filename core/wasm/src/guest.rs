//! A task's memory, as the core sees it. Trusted, unverified glue.
//!
//! The browser runs each task natively, as its own WebAssembly instance with
//! its own linear memory; the core cannot name that memory at all. When the
//! core copies on a task's behalf, every pointer and length is checked by the
//! verified `sys::read_user` / `sys::write_user` against a page map covering
//! exactly the task's memory, and only then copied by the trusted
//! `guest_read` / `guest_write` imports. So the core is never handed an
//! out-of-range or wrapping pointer, whatever the task passes.

use alloc::vec;
use alloc::vec::Vec;

use crate::mmu::{self, PageMap};
use crate::sys;

#[link(wasm_import_module = "host")]
extern "C" {
    /// Copy `len` bytes at `src` in the task's memory to `dst` in ours.
    fn guest_read_into(src: u32, len: u32, dst: *mut u8);
    /// Copy `len` bytes at `src` in our memory to `dst` in the task's.
    fn guest_write_from(dst: u32, src: *const u8, len: u32);
    /// The task's memory size in bytes.
    fn guest_size() -> u32;
}

pub fn guest_read(off: u64, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    unsafe { guest_read_into(off as u32, len as u32, v.as_mut_ptr()) };
    v
}

pub fn guest_write(off: u64, src: &[u8]) {
    unsafe { guest_write_from(off as u32, src.as_ptr(), src.len() as u32) };
}

/// The task's memory is checked in windows of `APP_SIZE` (64 MiB, the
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

/// The page maps the verified checks use for one task's memory: the
/// memory as an app window, pages `[0, size / 4096)` read-write at
/// `APP_START + offset`, the rest unmapped; one page map per 64 MiB window.
/// Shared by the WASI 0.1 host here and the WASI 0.3 host (`p3.rs`).
pub(crate) struct GuestMem {
    pm_size: u32,
    pms: Vec<PageMap>,
}

impl GuestMem {
    pub(crate) fn new() -> GuestMem {
        GuestMem { pm_size: u32::MAX, pms: Vec::new() }
    }

    /// The page map of window `k` for the memory's current size. The maps
    /// are rebuilt only when the memory grows.
    fn window_pm(&mut self, k: u64) -> Option<&PageMap> {
        let size = unsafe { guest_size() };
        if size != self.pm_size {
            self.pms.clear();
            let mut w = 0u64;
            while w.saturating_mul(WIN) < size as u64 {
                let pages = ((size as u64).saturating_sub(w.saturating_mul(WIN)) / 4096).min(mmu::UNIT_PAGES);
                self.pms.push(window_map(pages));
                w = w.saturating_add(1);
            }
            self.pm_size = size;
        }
        self.pms.get(usize::try_from(k).ok()?)
    }

    /// Read `[ptr, ptr + len)` of the task's memory, through the verified check.
    pub(crate) fn rd(&mut self, ptr: u32, len: u32) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        for (k, off, n) in pieces(ptr, len) {
            let pm = self.window_pm(k)?;
            unsafe { WIN_BASE = k.saturating_mul(WIN) };
            out.extend_from_slice(&sys::read_user(pm, mmu::APP_START.saturating_add(off), n)?);
        }
        Some(out)
    }

    /// Write `data` at `ptr` in the task's memory, through the verified
    /// check. Every piece is checked before any is written.
    pub(crate) fn wr(&mut self, ptr: u32, data: &[u8]) -> bool {
        let Ok(len) = u32::try_from(data.len()) else { return false };
        let ps = pieces(ptr, len);
        for &(k, off, n) in &ps {
            let Some(pm) = self.window_pm(k) else { return false };
            if !pm.range_ok(mmu::APP_START.saturating_add(off), n, true) {
                return false;
            }
        }
        let mut rest = data;
        for (k, off, n) in ps {
            let Some((a, b)) = rest.split_at_checked(n as usize) else { return false };
            let Some(pm) = self.window_pm(k) else { return false };
            unsafe { WIN_BASE = k.saturating_mul(WIN) };
            if !sys::write_user(pm, mmu::APP_START.saturating_add(off), n, a) {
                return false;
            }
            rest = b;
        }
        true
    }
}

/// A page map with pages `[0, pages)` read-write (`pages <= UNIT_PAGES`, one unit).
#[inline(never)]
fn window_map(pages: u64) -> PageMap {
    let mut pm = PageMap::new(mmu::unit_bases(0, 1));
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

