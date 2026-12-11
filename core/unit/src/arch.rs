//! What the guest's glue (`../guest`) asks of the machine besides its
//! devices: a clock (`crate::arch::now_us` in the guest) and a console
//! (`crate::println!`). Here both belong to the test thread.
//!
//! The clock moves only when it is read, by `step` microseconds each time
//! (10 to start with), or when a test moves it on (`pass`). So a timeout of
//! seconds runs out in a few thousand readings, and a test can say how much
//! time a call took without measuring anything real. Each reading is also a
//! moment in which the devices of the model machine act (`device::step`),
//! as QEMU's do while the core spins on the clock waiting for them.
//!
//! The console keeps every line, for the test to read (`said`).
//!
//! The CPU's random number generator (RNDR, RDRAND) is off until a test
//! turns it on (`cpu_rng_on`): it then gives the numbers of a counter run
//! through splitmix64, in order, after running dry for as many draws as the
//! test says (`cpu_rng_dry`).

use std::cell::{Cell, RefCell};

thread_local! {
    static NOW: Cell<u64> = const { Cell::new(0) };
    static STEP: Cell<u64> = const { Cell::new(10) };
    static LINES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    static CPU_RNG: Cell<bool> = const { Cell::new(false) };
    static CPU_DRAWS: Cell<u64> = const { Cell::new(0) };
    static CPU_DRY: Cell<u64> = const { Cell::new(0) };
}

/// The CPU's generator, if a test turned it on.
pub fn cpu_rng() -> Option<&'static str> {
    CPU_RNG.with(|c| c.get()).then_some("TEST")
}

/// The next number of the CPU's generator, or `None` while it runs dry.
pub fn cpu_random() -> Option<u64> {
    if !CPU_RNG.with(|c| c.get()) || CPU_DRY.with(|d| d.replace(d.get().saturating_sub(1))) > 0 {
        return None;
    }
    let n = CPU_DRAWS.with(|d| d.replace(d.get() + 1));
    Some(cpu_number(n))
}

/// The `n`th (from 0) number the CPU's generator gives.
pub fn cpu_number(n: u64) -> u64 {
    let mut z = n.wrapping_add(1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The CPU has a generator (or not), which has given nothing yet.
pub fn cpu_rng_on(on: bool) {
    CPU_RNG.with(|c| c.set(on));
    CPU_DRAWS.with(|d| d.set(0));
    CPU_DRY.with(|d| d.set(0));
}

/// The CPU's generator has no number for the next `n` draws.
pub fn cpu_rng_dry(n: u64) {
    CPU_DRY.with(|d| d.set(n));
}

/// How many numbers the CPU's generator has given.
pub fn cpu_draws() -> u64 {
    CPU_DRAWS.with(|d| d.get())
}

/// The time in microseconds; each reading moves the clock on by `step`,
/// and lets the devices act.
pub fn now_us() -> u64 {
    crate::device::step();
    NOW.with(|n| {
        let t = n.get();
        n.set(t.saturating_add(STEP.with(|s| s.get())));
        t
    })
}

/// From now on, each reading of the clock moves it on by `us`.
pub fn step(us: u64) {
    STEP.with(|s| s.set(us));
}

/// Time passes: `us` microseconds, with nothing read.
pub fn pass(us: u64) {
    NOW.with(|n| n.set(n.get().saturating_add(us)));
}

/// The time now, without reading the clock (so without moving it).
pub fn peek() -> u64 {
    NOW.with(|n| n.get())
}

/// A clock at 0 that moves `step` (10 µs) a reading, and a console with
/// nothing on it.
pub fn reset() {
    NOW.with(|n| n.set(0));
    STEP.with(|s| s.set(10));
    LINES.with(|l| l.borrow_mut().clear());
    cpu_rng_on(false);
}

/// A line on the console.
pub fn say(line: String) {
    LINES.with(|l| l.borrow_mut().push(line));
}

/// The lines said since the last `said` (or `reset`), and forget them.
pub fn said() -> Vec<String> {
    LINES.with(|l| std::mem::take(&mut *l.borrow_mut()))
}
