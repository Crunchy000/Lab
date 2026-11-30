//! Verified syscall boundary: every pointer and length the app passes in is
//! checked before the core touches memory on its behalf.
//!
//! Proven: the core reads or writes app memory only through `read_user` and
//! `write_user`, and those touch only `[addr, addr + len)` inside the app
//! region, which `mmu::lemma_app_rw` shows the app can already read and
//! write itself. So a syscall never makes the core do more than the app
//! could (no confused deputy), whatever the app passes, including lengths
//! that would wrap around the address space. ELF segments of the app image
//! are placed with the same check.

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

pub fn user_range(addr: u64, len: u64) -> (r: bool)
    ensures
        r == user_ok(addr as nat, len as nat),
{
    addr >= APP_START && len <= APP_END - APP_START && addr <= APP_END - len
}

/// Copy `len` bytes out of app memory (identity mapped).
#[verifier::external_body]
fn copy_from_user(addr: u64, len: u64) -> (r: Vec<u8>)
    requires
        user_ok(addr as nat, len as nat),
    ensures
        r@.len() == len,
{
    raw::read(addr, len as usize)
}

/// Copy `src` into app memory at `addr`.
#[verifier::external_body]
fn copy_to_user(addr: u64, src: &[u8])
    requires
        user_ok(addr as nat, src@.len()),
{
    raw::write(addr, src)
}

/// Zero `len` bytes of app memory at `addr`.
#[verifier::external_body]
fn zero_user(addr: u64, len: u64)
    requires
        user_ok(addr as nat, len as nat),
{
    raw::zero(addr, len as usize)
}

/// The app's buffer `[addr, addr + len)`, or `None` if it is not app memory.
pub fn read_user(addr: u64, len: u64) -> (r: Option<Vec<u8>>)
    ensures
        r is Some <==> user_ok(addr as nat, len as nat),
        r matches Some(v) ==> v@.len() == len,
{
    if user_range(addr, len) {
        Some(copy_from_user(addr, len))
    } else {
        None
    }
}

/// Write `src` to the app's buffer at `addr` of capacity `cap`. Returns
/// false, touching nothing, if it does not fit or is not app memory.
pub fn write_user(addr: u64, cap: u64, src: &[u8]) -> (r: bool)
    ensures
        r ==> user_ok(addr as nat, src@.len()) && src@.len() <= cap,
{
    let n = src.len() as u64;
    if n > cap || !user_range(addr, n) {
        return false;
    }
    copy_to_user(addr, src);
    true
}

/// Zero `len` bytes of app memory at `addr`: anonymous mmap and brk memory
/// must read as zero, whatever an earlier run left there. Returns false,
/// touching nothing, if the range is not app memory.
pub fn clear_user(addr: u64, len: u64) -> (r: bool)
    ensures
        r ==> user_ok(addr as nat, len as nat),
{
    if !user_range(addr, len) {
        return false;
    }
    zero_user(addr, len);
    true
}

/// Place an ELF segment: `memsz` bytes at `vaddr`, the first `data.len()`
/// from the image and the rest zeroed. Refuses a segment outside the app
/// region (the image is outside the proofs, but cannot escape them).
pub fn load_segment(vaddr: u64, memsz: u64, data: &[u8]) -> (r: bool)
    ensures
        r ==> user_ok(vaddr as nat, memsz as nat) && data@.len() <= memsz,
{
    let n = data.len() as u64;
    if n > memsz || !user_range(vaddr, memsz) {
        return false;
    }
    copy_to_user(vaddr, data);
    zero_user(vaddr + n, memsz - n);
    true
}

} // verus!

/// Raw access to app memory. Only reachable through the checked functions above.
mod raw {
    use alloc::vec::Vec;

    #[cfg(target_os = "none")]
    pub fn read(addr: u64, len: usize) -> Vec<u8> {
        let mut v = alloc::vec![0u8; len];
        // SAFETY: the caller proved [addr, addr+len) is app memory, which the
        // core's page tables map read/write for EL1 too.
        unsafe { core::ptr::copy_nonoverlapping(addr as *const u8, v.as_mut_ptr(), len) };
        v
    }

    #[cfg(target_os = "none")]
    pub fn write(addr: u64, src: &[u8]) {
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), addr as *mut u8, src.len()) };
    }

    #[cfg(target_os = "none")]
    pub fn zero(addr: u64, len: usize) {
        unsafe { core::ptr::write_bytes(addr as *mut u8, 0, len) };
    }

    // The host test binary never runs the isolation core.
    #[cfg(not(target_os = "none"))]
    pub fn read(_addr: u64, _len: usize) -> Vec<u8> {
        unreachable!("app memory exists only in the guest")
    }

    #[cfg(not(target_os = "none"))]
    pub fn write(_addr: u64, _src: &[u8]) {
        unreachable!("app memory exists only in the guest")
    }

    #[cfg(not(target_os = "none"))]
    pub fn zero(_addr: u64, _len: usize) {
        unreachable!("app memory exists only in the guest")
    }
}
