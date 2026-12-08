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

use std::cell::{Cell, RefCell};

thread_local! {
    static NOW: Cell<u64> = const { Cell::new(0) };
    static STEP: Cell<u64> = const { Cell::new(10) };
    static LINES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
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
}

/// A line on the console.
pub fn say(line: String) {
    LINES.with(|l| l.borrow_mut().push(line));
}

/// The lines said since the last `said` (or `reset`), and forget them.
pub fn said() -> Vec<String> {
    LINES.with(|l| std::mem::take(&mut *l.borrow_mut()))
}

// What `guest/sd.rs` asks of the Pi 5's glue: its console's bytes
// (`putc`), the log the console kept (`conlog`), the watchdog, and the
// hook `exit` runs first.

thread_local! {
    static OUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static LOG: RefCell<(Vec<u8>, u64)> = const { RefCell::new((Vec::new(), 0)) };
    static HOOK: Cell<Option<fn(u64)>> = const { Cell::new(None) };
}

/// A byte on the console.
pub fn putc(b: u8) {
    OUT.with(|o| o.borrow_mut().push(b));
}

/// What went to the console through `putc` since the last call.
pub fn printed() -> String {
    String::from_utf8_lossy(&OUT.with(|o| std::mem::take(&mut *o.borrow_mut()))).into_owned()
}

pub fn wdog_kick() {}

pub fn set_exit_hook(f: fn(u64)) {
    HOOK.with(|h| h.set(Some(f)));
}

/// What `exit(code)` does first: the hook, if one was set (once).
pub fn run_exit_hook(code: u64) {
    if let Some(f) = HOOK.with(|h| h.take()) {
        f(code);
    }
}

/// The console log, as `guest/arch/aarch64.rs`'s keeps it.
pub mod conlog {
    use super::LOG;

    /// The log holds `kept`, after `dropped` bytes that were overwritten.
    pub fn set(kept: &[u8], dropped: u64) {
        LOG.with(|l| *l.borrow_mut() = (kept.to_vec(), dropped));
    }

    pub fn len() -> (u64, u64) {
        LOG.with(|l| {
            let l = l.borrow();
            (l.0.len() as u64, l.1)
        })
    }

    pub fn read(off: u64, out: &mut [u8], avail: u64) {
        LOG.with(|l| {
            let l = l.borrow();
            for (i, o) in out.iter_mut().enumerate() {
                let k = off as usize + i;
                if i as u64 >= avail || k >= l.0.len() {
                    break;
                }
                *o = l.0[k];
            }
        })
    }
}
