//! Verified syscall boundary: every pointer and length the app passes in is
//! checked before the core touches memory on its behalf.
//!
//! Proven: the core reads or writes app memory only through `read_user`,
//! `write_user` and `clear_user`, and those touch only `[addr, addr + len)`
//! inside the app window, and only where the process's page map allows it:
//! mapped pages to read, read-write pages to write. `mmu::lemma_range` shows
//! those are exactly bytes the app can read (and write) itself. So a syscall
//! never makes the core do more than the app could (no confused deputy),
//! whatever the app passes, including lengths that would wrap around the
//! address space or buffers that run into an unmapped or read-only page.
//! ELF segments of the app image are placed with the same check.

#![allow(unused_imports)]

use crate::mmu::*;
use alloc::vec::Vec;
use vstd::prelude::*;

verus! {

/// `[addr, addr + len)` lies inside the app region.
pub open spec fn user_ok(addr: nat, len: nat) -> bool {
    &&& APP_START <= addr
    &&& addr + len <= APP_END
}

/// The app may read (or, with `write`, write) all of `[addr, addr + len)`.
pub open spec fn user_may(pm: PageMap, addr: u64, len: u64, write: bool) -> bool {
    &&& user_ok(addr as nat, len as nat)
    &&& addr + len <= pm.end()
    &&& pages_ok(pm.perm@, addr, len, write)
}

pub fn user_range(addr: u64, len: u64) -> (r: bool)
    ensures
        r == user_ok(addr as nat, len as nat),
{
    addr >= APP_START && len <= APP_END - APP_START && addr <= APP_END - len
}

/// Copy `len` bytes out of app memory (through the app window).
#[verifier::external_body]
fn copy_from_user(pm: &PageMap, addr: u64, len: u64) -> (r: Vec<u8>)
    requires
        user_may(*pm, addr, len, false),
    ensures
        r@.len() == len,
{
    raw::read(addr, len as usize)
}

/// Copy `src` into app memory at `addr`.
#[verifier::external_body]
fn copy_to_user(pm: &PageMap, addr: u64, src: &[u8])
    requires
        user_may(*pm, addr, src@.len() as u64, true),
        src@.len() <= APP_END,
{
    raw::write(addr, src)
}

/// Zero `len` bytes of app memory at `addr`.
#[verifier::external_body]
fn zero_user(pm: &PageMap, addr: u64, len: u64)
    requires
        user_may(*pm, addr, len, true),
{
    raw::zero(addr, len as usize)
}

/// The app's buffer `[addr, addr + len)`, or `None` if the app could not
/// read all of it itself.
pub fn read_user(pm: &PageMap, addr: u64, len: u64) -> (r: Option<Vec<u8>>)
    requires
        pm.wf(),
    ensures
        r is Some <==> user_may(*pm, addr, len, false),
        r matches Some(v) ==> v@.len() == len,
{
    if pm.range_ok(addr, len, false) {
        Some(copy_from_user(pm, addr, len))
    } else {
        None
    }
}

/// Write `src` to the app's buffer at `addr` of capacity `cap`. Returns
/// false, touching nothing, if it does not fit or the app could not write
/// all of it itself.
pub fn write_user(pm: &PageMap, addr: u64, cap: u64, src: &[u8]) -> (r: bool)
    requires
        pm.wf(),
    ensures
        r ==> user_may(*pm, addr, src@.len() as u64, true) && src@.len() <= cap,
{
    let n = src.len() as u64;
    if n > cap || !pm.range_ok(addr, n, true) {
        return false;
    }
    copy_to_user(pm, addr, src);
    true
}

/// Zero `len` bytes of app memory at `addr`. Returns false, touching
/// nothing, if the app could not write all of it itself.
pub fn clear_user(pm: &PageMap, addr: u64, len: u64) -> (r: bool)
    requires
        pm.wf(),
    ensures
        r ==> user_may(*pm, addr, len, true),
{
    if !pm.range_ok(addr, len, true) {
        return false;
    }
    zero_user(pm, addr, len);
    true
}

/// Place an ELF segment: `memsz` bytes at `vaddr`, the first `data.len()`
/// from the image and the rest zeroed. Refuses a segment outside the app
/// region or not mapped read-write (the loader maps it read-write first and
/// gives it its final permission afterwards).
pub fn load_segment(pm: &PageMap, vaddr: u64, memsz: u64, data: &[u8]) -> (r: bool)
    requires
        pm.wf(),
    ensures
        r ==> user_may(*pm, vaddr, memsz, true) && data@.len() <= memsz,
{
    let n = data.len() as u64;
    if n > memsz || !pm.range_ok(vaddr, memsz, true) {
        return false;
    }
    proof {
        lemma_sub_range(pm.perm@, vaddr, memsz, n);
    }
    copy_to_user(pm, vaddr, data);
    zero_user(pm, vaddr + n, memsz - n);
    true
}

/// A piece of an allowed range is allowed.
proof fn lemma_sub_range(perm: Seq<u8>, addr: u64, len: u64, n: u64)
    requires
        user_ok(addr as nat, len as nat),
        pages_ok(perm, addr, len, true),
        n <= len,
    ensures
        pages_ok(perm, addr, n, true),
        pages_ok(perm, (addr + n) as u64, (len - n) as u64, true),
{
    if n > 0 {
        let e = (addr + len - 1) as u64;
        let e1 = (addr + n - 1) as u64;
        assert((e1 >> 12u64) <= (e >> 12u64)) by (bit_vector)
            requires
                e1 <= e,
        ;
    }
    if len - n > 0 {
        let e = (addr + len - 1) as u64;
        let s2 = (addr + n) as u64;
        assert((s2 >> 12u64) >= (addr >> 12u64)) by (bit_vector)
            requires
                addr <= s2,
        ;
    }
}

} // verus!

/// Raw access to app memory. Only reachable through the checked functions above.
mod raw {
    use alloc::vec::Vec;

    /// The checked address once more, without a branch (`nospec::window`):
    /// a copy the processor starts before the check above it resolves
    /// stays inside the app window (Spectre variant 1).
    #[cfg(target_os = "none")]
    fn masked(addr: u64, len: usize) -> u64 {
        crate::nospec::window(addr, len as u64, crate::mmu::APP_START, crate::mmu::APP_END)
    }

    #[cfg(target_os = "none")]
    pub fn read(addr: u64, len: usize) -> Vec<u8> {
        let addr = masked(addr, len);
        let mut v = alloc::vec![0u8; len];
        // SAFETY: the caller proved [addr, addr+len) is app memory, which the
        // core's page tables map read/write for EL1 too.
        unsafe { core::ptr::copy_nonoverlapping(addr as *const u8, v.as_mut_ptr(), len) };
        v
    }

    #[cfg(target_os = "none")]
    pub fn write(addr: u64, src: &[u8]) {
        let addr = masked(addr, src.len());
        // A clone's pages are its template's, read-only, until written:
        // each becomes its own first (`cow_prep`). If one cannot, nothing
        // is written, and the clone's run ends after the call.
        if !crate::cow_prep(addr, src.len()) {
            return;
        }
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), addr as *mut u8, src.len()) };
    }

    #[cfg(target_os = "none")]
    pub fn zero(addr: u64, len: usize) {
        let addr = masked(addr, len);
        if !crate::cow_prep(addr, len) {
            return;
        }
        unsafe { core::ptr::write_bytes(addr as *mut u8, 0, len) };
    }

    // The browser build (../wasm): app memory is the current process's
    // arena in the core's linear memory, or the linear memory of a wasm
    // container, reached through the (trusted) `crate::machine` accessors.
    #[cfg(target_arch = "wasm32")]
    pub fn read(addr: u64, len: usize) -> Vec<u8> {
        crate::machine::raw_read(addr, len)
    }

    #[cfg(target_arch = "wasm32")]
    pub fn write(addr: u64, src: &[u8]) {
        crate::machine::raw_write(addr, src)
    }

    #[cfg(target_arch = "wasm32")]
    pub fn zero(addr: u64, len: usize) {
        crate::machine::raw_write(addr, &alloc::vec![0u8; len])
    }

    // On the host there is no app memory: the crate brings a model of its
    // own (`crate::machine`). The unit tests (../unit) and the host fuzz
    // targets (../fuzz) run the checked functions above against it; the
    // host test binary (`main.rs`) never reaches these.
    #[cfg(not(any(target_os = "none", target_arch = "wasm32")))]
    pub fn read(addr: u64, len: usize) -> Vec<u8> {
        crate::machine::raw_read(addr, len)
    }

    #[cfg(not(any(target_os = "none", target_arch = "wasm32")))]
    pub fn write(addr: u64, src: &[u8]) {
        crate::machine::raw_write(addr, src)
    }

    #[cfg(not(any(target_os = "none", target_arch = "wasm32")))]
    pub fn zero(addr: u64, len: usize) {
        crate::machine::raw_zero(addr, len)
    }
}
