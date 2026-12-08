//! The core's console log into RAM at exit on a Raspberry Pi 5 (feature
//! `pi5`), for the Pi's Linux to read after the reset: a run needs no
//! serial cable, and the core never writes the boot card.
//!
//! `pi5/install.sh` puts `ramlog=RUN` (a fresh number for each run) on the
//! core's command line. At exit (`arch::exit`, which every way out reaches:
//! a normal end, `fatal`, a core fault, a panic) this copies the newest
//! bytes of the console log (`arch::conlog`) into the last MiB of the
//! core's memory (`ramlog::AT`), then the header with the run, the exit code
//! and the lengths (`ramlog::header`, verified), and cleans it all to the
//! point of coherence so that it is in DRAM before PSCI SYSTEM_RESET. A warm
//! reset keeps DRAM; the next Linux reserves that MiB (`pi5/lab-ramlog.dts`)
//! and reads it (`pi5/ramlog.py`).
//!
//! Unverified glue: which bytes go where is `fill`, on a plain slice the
//! size of the region (tested in `../unit`); `write` is only the slice over
//! the region and the cache clean.

use crate::arch;
use crate::ramlog::{self, HDR, SIZE};
use core::sync::atomic::{AtomicU64, Ordering};

/// The run number from the command line (0 until it is read, or if it is
/// not there: `report.sh` takes no log of run 0 for its run's).
static RUN: AtomicU64 = AtomicU64::new(0);

pub fn set_run(run: u64) {
    RUN.store(run, Ordering::Relaxed);
}

/// The region's bytes: the newest of the console log from `HDR` on, then
/// the header for `run` and `code`. Returns the bytes of log kept. `out`
/// is the region: `SIZE` bytes (a shorter one gets nothing).
pub fn fill(out: &mut [u8], run: u64, code: u64) -> u64 {
    if (out.len() as u64) < SIZE {
        return 0;
    }
    let (len, dropped) = arch::conlog::len();
    let (skip, kept) = ramlog::span(len);
    let mut done = 0u64;
    while done < kept {
        let n = (kept - done).min(256);
        let at = (HDR + done) as usize;
        if let Some(dst) = out.get_mut(at..at + n as usize) {
            arch::conlog::read(skip + done, dst, n);
        }
        done += n;
    }
    let h = ramlog::header(run, code, kept, len.saturating_add(dropped));
    if let Some(dst) = out.get_mut(..HDR as usize) {
        dst.copy_from_slice(&h);
    }
    kept
}

/// At exit: the log into the region, cleaned to the point of coherence.
#[cfg(not(test))]
pub fn write(code: u64) {
    // SAFETY: the region is the core's own memory, mapped to the core
    // (identity, normal memory) and used by nothing else (the layout checks
    // in core.rs); this is the only code that touches it, at exit.
    let out = unsafe { core::slice::from_raw_parts_mut(ramlog::AT as usize as *mut u8, SIZE as usize) };
    let kept = fill(out, RUN.load(Ordering::Relaxed), code);
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let mut a = ramlog::AT;
        while a < ramlog::AT + HDR + kept {
            core::arch::asm!("dc civac, {}", in(reg) a, options(nostack));
            a += 64;
        }
        core::arch::asm!("dsb sy", options(nostack));
    }
}
