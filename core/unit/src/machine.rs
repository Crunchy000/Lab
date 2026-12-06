//! The machine under the core's modules, as far as they reach for one: the
//! physical memory that `chunks.rs` wipes. Each test thread has its own, so
//! tests cannot disturb one another.

use std::cell::RefCell;

#[derive(Default)]
struct Machine {
    wipes: Vec<(u64, u64)>,
    refuse_wipes: bool,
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
