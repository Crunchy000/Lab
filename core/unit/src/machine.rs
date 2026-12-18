//! The machine under the core's modules, as far as they reach for one: the
//! physical memory that `chunks.rs` wipes, and the memory of the process
//! the core is serving, which `sys.rs` reads and writes once it has checked
//! a buffer. Each test thread has its own, so tests cannot disturb one
//! another.

use std::cell::RefCell;
use std::collections::BTreeMap;

#[derive(Default)]
struct Machine {
    wipes: Vec<(u64, u64)>,
    refuse_wipes: bool,
    /// Copy-on-write fills (`clones::Fill::copy`): (page, machine frame).
    fills: Vec<(u64, u32)>,
    refuse_fills: bool,
    /// The memory of the process the core is serving.
    bytes: Bytes,
    touched: Vec<Touch>,
}

/// One access the core made to app memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Touch {
    pub write: bool,
    pub addr: u64,
    pub len: u64,
}

thread_local! {
    static MACHINE: RefCell<Machine> = RefCell::new(Machine::default());
}

/// Wipe `len` bytes of physical memory at `pa`. False (and nothing wiped)
/// while the machine refuses wipes, as the core does for memory that is not
/// inside one process's region.
pub fn zero_phys(pa: u64, len: u64) -> bool {
    MACHINE.with(|m| {
        let mut m = m.borrow_mut();
        if m.refuse_wipes {
            return false;
        }
        m.wipes.push((pa, len));
        true
    })
}

/// Every wipe since the last call, in order: (physical address, length).
pub fn take_wipes() -> Vec<(u64, u64)> {
    MACHINE.with(|m| std::mem::take(&mut m.borrow_mut().wipes))
}

/// Refuse every wipe from now on (`true`), or allow them again (`false`).
pub fn refuse_wipes(on: bool) {
    MACHINE.with(|m| m.borrow_mut().refuse_wipes = on);
}

/// Fill machine frame `g` with what page `i` of the clone's window holds
/// (`clones::Fill::copy`). Recorded; false while fills are refused.
pub fn cow_fill(i: u64, g: u32) -> bool {
    MACHINE.with(|m| {
        let mut m = m.borrow_mut();
        if m.refuse_fills {
            return false;
        }
        m.fills.push((i, g));
        true
    })
}

/// Every fill since the last call, in order: (page, machine frame).
pub fn take_fills() -> Vec<(u64, u32)> {
    MACHINE.with(|m| std::mem::take(&mut m.borrow_mut().fills))
}

/// Refuse every fill from now on (`true`), or allow them again (`false`).
pub fn refuse_fills(on: bool) {
    MACHINE.with(|m| m.borrow_mut().refuse_fills = on);
}

// ------------------------------------------------------------ app memory --

/// Memory as a program sees it: a byte at every address, zero until
/// something else is written there.
#[derive(Clone, Default)]
pub struct Bytes {
    pages: BTreeMap<u64, Box<[u8; 4096]>>,
}

impl Bytes {
    /// Addresses wrap at the top of the address space, as the devices'
    /// do (a disk the fuzzer makes as large as 2^64 sectors is addressed
    /// `sector * 512` modulo 2^64, `device.rs`).
    pub fn write(&mut self, addr: u64, src: &[u8]) {
        let mut done = 0;
        while done < src.len() {
            let a = addr.wrapping_add(done as u64);
            let (page, off) = (a / 4096, (a % 4096) as usize);
            let n = (4096 - off).min(src.len() - done);
            self.pages.entry(page).or_insert_with(|| Box::new([0; 4096]))[off..off + n].copy_from_slice(&src[done..done + n]);
            done += n;
        }
    }

    /// Zero `[addr, addr + len)`, however long.
    pub fn zero(&mut self, addr: u64, len: u64) {
        let end = addr as u128 + len as u128;
        for (&page, bytes) in self.pages.range_mut(addr / 4096..) {
            let base = page as u128 * 4096;
            if base >= end {
                break;
            }
            let from = (addr as u128).max(base) - base;
            let to = end.min(base + 4096) - base;
            bytes[from as usize..to as usize].fill(0);
        }
    }

    /// Addresses wrap, as in `write`.
    pub fn read(&self, addr: u64, len: usize) -> Vec<u8> {
        let mut v = vec![0; len];
        let mut done = 0;
        while done < len {
            let a = addr.wrapping_add(done as u64);
            let (page, off) = (a / 4096, (a % 4096) as usize);
            let n = (4096 - off).min(len - done);
            if let Some(p) = self.pages.get(&page) {
                v[done..done + n].copy_from_slice(&p[off..off + n]);
            }
            done += n;
        }
        v
    }

    /// Is every byte zero?
    pub fn is_empty(&self) -> bool {
        self.pages.values().all(|p| p.iter().all(|&b| b == 0))
    }
}

impl PartialEq for Bytes {
    fn eq(&self, other: &Bytes) -> bool {
        let zero = [0u8; 4096];
        let page = |m: &Bytes, k: &u64| m.pages.get(k).map_or(zero, |p| **p);
        self.pages.keys().chain(other.pages.keys()).all(|k| page(self, k) == page(other, k))
    }
}

/// `sys.rs` reads app memory through this (its `raw::read`), after its
/// checks. Every access is remembered for `take_touched`.
pub fn raw_read(addr: u64, len: usize) -> Vec<u8> {
    MACHINE.with(|m| {
        let mut m = m.borrow_mut();
        m.touched.push(Touch { write: false, addr, len: len as u64 });
        m.bytes.read(addr, len)
    })
}

/// `sys.rs` writes app memory through this (its `raw::write`).
pub fn raw_write(addr: u64, src: &[u8]) {
    MACHINE.with(|m| {
        let mut m = m.borrow_mut();
        m.touched.push(Touch { write: true, addr, len: src.len() as u64 });
        m.bytes.write(addr, src);
    })
}

/// `sys.rs` zeroes app memory through this (its `raw::zero`).
pub fn raw_zero(addr: u64, len: usize) {
    MACHINE.with(|m| {
        let mut m = m.borrow_mut();
        m.touched.push(Touch { write: true, addr, len: len as u64 });
        m.bytes.zero(addr, len as u64);
    })
}

/// The program's own write to its memory (or the test's): not an access by
/// the core, so it is not remembered.
pub fn poke(addr: u64, src: &[u8]) {
    MACHINE.with(|m| m.borrow_mut().bytes.write(addr, src));
}

/// The program's own read of its memory.
pub fn peek(addr: u64, len: usize) -> Vec<u8> {
    MACHINE.with(|m| m.borrow().bytes.read(addr, len))
}

/// Every access the core made to app memory since the last call, in order.
pub fn take_touched() -> Vec<Touch> {
    MACHINE.with(|m| std::mem::take(&mut m.borrow_mut().touched))
}

/// All of app memory as it is now.
pub fn app_memory() -> Bytes {
    MACHINE.with(|m| m.borrow().bytes.clone())
}

/// Start again with app memory all zeros and nothing remembered.
pub fn fresh_app_memory() {
    MACHINE.with(|m| {
        let mut m = m.borrow_mut();
        m.bytes = Bytes::default();
        m.touched.clear();
    });
}
