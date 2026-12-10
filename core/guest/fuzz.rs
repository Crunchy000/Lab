//! The fuzz build of the core (`--features fuzz`, built by `fuzz.sh`). Never
//! used in production: it gives an EL0 process a view of what the core did
//! for it, which breaks isolation on purpose (see ASSURANCE.md, "Fuzz build").
//!
//! Three things:
//!
//! * **Coverage** (`fuzz-cov`, with SanitizerCoverage inline 8-bit counters:
//!   one byte increment per edge, no call). Before each system call of a
//!   process that asked for coverage the counters are cleared; after it, the
//!   edges that were hit are kept for that process and handed out by
//!   `FUZZ_COV`. All work in the core happens under the one lock, so what was
//!   hit between the two points is that call's (interrupt glue that runs
//!   unlocked on another core can add a little noise). Processes that did not
//!   ask pay only the increments.
//!
//! * **Invariant checks**: the proven properties re-checked at run time on the
//!   state the hardware actually uses: the installed page tables (isolation,
//!   W^X, PXN on every app page, the installed level-3 tables equal to the
//!   verified page map: this checks the trusted `install` glue), the tables
//!   above them unchanged since boot, the saved SPSR (EL0t only), chunk and
//!   core ownership, that every TCP/UDP port in use belongs to a live
//!   process allowed to hold it, and that no call has allocated more than a
//!   heap reserve segment (what `src/heap.rs` assumes). A violation stops the machine with the last
//!   call that ran, so it can be replayed. The checks can be turned off at
//!   run time (`FUZZ_CTL`) to measure without them.
//!
//! * **No endless blocking** for fuzzing processes: a call that would block
//!   for more than `BLOCK_US` returns `EINTR`, and a futex wait or sleep ends
//!   after at most `BLOCK_US`, so one blocking call does not stall the fuzzer.
//!
//! Calls (Linux ABI, `svc #0`, numbers outside Linux's range):
//!   FUZZ_CTL(flags)        bit 0: checks on; bit 1: coverage for this process.
//!                          Returns the number of coverage counters (0 without
//!                          `fuzz-cov`).
//!   FUZZ_COV(buf, cap)     The edges the previous call hit, as u32 words
//!                          `index << 8 | min(hits, 255)`; returns how many.
//!   FUZZ_PC(index)         The address of the code counter `index` counts.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::{arch, mmu, sys};

pub const FUZZ_CTL: u64 = 0x2000;
pub const FUZZ_COV: u64 = 0x2001;
pub const FUZZ_PC: u64 = 0x2002;

/// A fuzzing process's call that would block returns EINTR after this long.
pub const BLOCK_US: u64 = 20_000;
/// Full sweep (every process, every table, ownership) at most this often.
const SWEEP_US: u64 = 500_000;

static CHECKS: AtomicBool = AtomicBool::new(true);
static LAST_SWEEP: AtomicU64 = AtomicU64::new(0);

// ------------------------------------------------------------ coverage ---

#[cfg(feature = "fuzz-cov")]
mod cov {
    extern "C" {
        static mut __start___sancov_cntrs: u8;
        static mut __stop___sancov_cntrs: u8;
        static __start___sancov_pcs: u64;
    }

    // LLVM's module constructors call these; the core runs no constructors
    // and finds the sections by their linker-made bounds instead.
    #[no_mangle]
    extern "C" fn __sanitizer_cov_8bit_counters_init(_a: *mut u8, _b: *mut u8) {}
    #[no_mangle]
    extern "C" fn __sanitizer_cov_pcs_init(_a: *const u64, _b: *const u64) {}

    pub fn counters() -> &'static mut [u8] {
        unsafe {
            let a = core::ptr::addr_of_mut!(__start___sancov_cntrs);
            let b = core::ptr::addr_of_mut!(__stop___sancov_cntrs);
            core::slice::from_raw_parts_mut(a, b as usize - a as usize)
        }
    }

    /// The pc table has two words per counter: the address and flags.
    pub fn pc(i: usize) -> u64 {
        if i >= counters().len() {
            return 0;
        }
        unsafe { *core::ptr::addr_of!(__start___sancov_pcs).add(2 * i) }
    }
}

#[cfg(not(feature = "fuzz-cov"))]
mod cov {
    pub fn counters() -> &'static mut [u8] {
        &mut []
    }
    pub fn pc(_i: usize) -> u64 {
        0
    }
}

/// Per-process fuzzing state, kept with the process record.
#[derive(Default)]
pub struct ProcFuzz {
    cov_on: bool,
    /// Edges the last call hit.
    hits: Vec<u32>,
    /// The last call: number and arguments (printed with a violation).
    last: (u64, [u64; 6]),
    /// When the current would-block call first blocked.
    blocked_since: Option<u64>,
}

impl ProcFuzz {
    pub fn on(&self) -> bool {
        self.cov_on
    }
}

/// Handle a fuzz call, if `n` is one. Otherwise note the call and, for a
/// process that asked for coverage, clear the counters.
pub fn before(f: &mut ProcFuzz, n: u64, a: [u64; 6]) -> Option<i64> {
    match n {
        FUZZ_CTL => {
            CHECKS.store(a[0] & 1 != 0, Ordering::Relaxed);
            f.cov_on = a[0] & 2 != 0;
            return Some(cov::counters().len() as i64);
        }
        FUZZ_COV => {
            let mut out = Vec::with_capacity(f.hits.len().min(a[1] as usize) * 4);
            for w in f.hits.iter().take(a[1] as usize) {
                out.extend_from_slice(&w.to_le_bytes());
            }
            let ok = sys::write_user(crate::cur_pm(), a[0], out.len() as u64, &out);
            return Some(if ok { (out.len() / 4) as i64 } else { -14 });
        }
        FUZZ_PC => return Some(cov::pc(a[0] as usize) as i64),
        _ => {}
    }
    f.last = (n, a);
    if f.cov_on {
        cov::counters().fill(0);
    }
    None
}

/// After a (non-fuzz) call: keep what it hit.
pub fn after_call(f: &mut ProcFuzz) {
    if !f.cov_on {
        return;
    }
    f.hits.clear();
    for (i, c) in cov::counters().iter().enumerate() {
        if *c != 0 {
            f.hits.push((i as u32) << 8 | *c as u32);
        }
    }
}

/// A call would block: should it give up (EINTR) instead?
pub fn give_up(f: &mut ProcFuzz) -> bool {
    if !f.cov_on {
        return false;
    }
    let now = arch::now_us();
    let since = *f.blocked_since.get_or_insert(now);
    if now - since > BLOCK_US {
        f.blocked_since = None;
        return true;
    }
    false
}

pub fn not_blocked(f: &mut ProcFuzz) {
    f.blocked_since = None;
}

// ---------------------------------------------------------- invariants ---

fn fail(what: String, k: usize, last: (u64, [u64; 6])) -> ! {
    crate::println!("FUZZ VIOLATION: {what}");
    crate::println!("FUZZ VIOLATION: after process {k}'s call {:#x} with args {:#x?}", last.0, last.1);
    arch::exit(3)
}

/// Descriptor bits (Arm ARM D8.3): valid+page, AF, AP[2:1], PXN, UXN.
const AP_SHIFT: u64 = 6;
const AF: u64 = 1 << 10;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;

/// Pages `install` has written since the last check, per process: `None`
/// after too many ranges (then the next check looks at every page).
static mut DIRTY: [Option<Vec<(u64, u64)>>; crate::MAX_PROCS] = [const { Some(Vec::new()) }; crate::MAX_PROCS];

/// `install(k, lo, hi)` wrote process `k`'s pages `[lo, hi)`.
pub fn dirty(k: usize, lo: u64, hi: u64) {
    let d = unsafe { &mut (*core::ptr::addr_of_mut!(DIRTY))[k] };
    match d {
        Some(v) if v.len() < 64 => v.push((lo, hi)),
        _ => *d = None,
    }
}

/// Process `k`'s installed level-3 tables: what the hardware walks.
fn installed_l3(k: usize) -> &'static [u64] {
    let a = crate::l3_addr(k).expect("fuzz build: a process number");
    let n = crate::units(k).1 * mmu::UNIT_PAGES;
    unsafe { core::slice::from_raw_parts(a as *const u64, n as usize) }
}

/// Check process `k`'s installed level-3 tables, decoded independently of
/// `mmu.rs`: every valid entry is a page of `k`'s own region at the right
/// offset, never executable at EL1, never writable and executable at EL0,
/// and exactly what the verified page map says. After each call only the
/// pages written since the last check (a whole decode on every call costs
/// 10x the calls per second under QEMU); every page on a sweep, which also
/// catches a write that did not go through `install`.
fn check_pages(k: usize, full: bool) -> Result<(), String> {
    let d = unsafe { &mut (*core::ptr::addr_of_mut!(DIRTY))[k] };
    let ranges = match (full, d.take()) {
        (false, Some(v)) => v,
        _ => alloc::vec![(0, crate::units(k).1 * mmu::UNIT_PAGES)],
    };
    *d = Some(Vec::new());
    let pm = crate::pm_of(k).expect("fuzz build: a process with a page map");
    // A process's units are next to each other: one region from the first.
    let pb = mmu::APP_PHYS0 + crate::units(k).0 * mmu::APP_SIZE;
    let t = installed_l3(k);
    for (lo, hi) in ranges {
        for i in lo as usize..hi as usize {
            check_page(k, i, t[i], pm, pb)?;
        }
    }
    Ok(())
}

fn check_page(k: usize, i: usize, d: u64, pm: &mmu::PageMap, pb: u64) -> Result<(), String> {
    let want = pm.pte_at(i as u64);
    if d != want {
        return Err(alloc::format!("process {k}: installed descriptor for page {i} is {d:#x}, page map says {want:#x}"));
    }
    let p = pm.perm[i];
    if d & 1 == 0 {
        if p != mmu::P_NONE {
            return Err(alloc::format!("process {k}: page {i} unmapped but its permission is {p}"));
        }
        return Ok(());
    }
    let va = mmu::APP_START + i as u64 * 4096;
    let oa = d & mmu::TBL;
    let ap = (d >> AP_SHIFT) & 3;
    let el0_write = ap == 0b01;
    let el0_access = ap & 1 == 1;
    let uxn = d & UXN != 0;
    let why = if d & 3 != 3 {
        "not a page descriptor"
    } else if oa != pb + i as u64 * 4096 {
        "maps memory outside its own region"
    } else if d & AF == 0 {
        "has no access flag"
    } else if !el0_access {
        "is not an EL0 page"
    } else if d & PXN == 0 {
        "is executable by the core"
    } else if el0_write && !uxn {
        "is writable and executable (W^X)"
    } else if (p, el0_write, uxn) != (mmu::P_RW, true, true)
        && (p, el0_write, uxn) != (mmu::P_R, false, true)
        && (p, el0_write, uxn) != (mmu::P_RX, false, false)
    {
        "does not match its permission"
    } else {
        return Ok(());
    };
    Err(alloc::format!("process {k}: page {va:#x} (descriptor {d:#x}, permission {p}) {why}"))
}

/// Process `k`'s level-1 and level-2 tables are still what the verified
/// `mmu::build` made at boot.
fn check_upper(k: usize) -> Result<(), String> {
    let l2_addr = unsafe { core::ptr::addr_of!(crate::L2[k]) as u64 };
    let (l1, l2) = mmu::build(l2_addr, crate::l3_addr(k).expect("fuzz build: a process number"), crate::units(k).1);
    let (t1, t2) = unsafe { (&(*core::ptr::addr_of!(crate::L1[k])).0, &(*core::ptr::addr_of!(crate::L2[k])).0) };
    if t1[..4] != l1[..] || t1[4..].iter().any(|&d| d != 0) {
        return Err(alloc::format!("process {k}: level-1 table changed since boot"));
    }
    if t2[..] != l2[..] {
        return Err(alloc::format!("process {k}: level-2 table changed since boot"));
    }
    Ok(())
}

fn check_ownership(core: &crate::Core, sched: &crate::Sched) -> Result<(), String> {
    let n = core.procs.len();
    for k in 0..n {
        // Another core's processes' tables are that core's to look at; no
        // chunk is in two tables (verified, `chunks::all_apart` at boot).
        if core.procs[k].life.is_done() || !crate::is_mine(k) {
            continue;
        }
        let Some(t) = crate::REGIONS.mine(k, crate::proc_home(k)) else { continue };
        for c in crate::region_chunks(k) {
            if !t.may_map(c) {
                return Err(alloc::format!("process {k} runs but does not own its memory chunk {c}"));
            }
        }
    }
    // The pool: every thread on a core is under its own process's tables,
    // as the table records them, and one thread per core.
    for c in 0..arch::MAX_CORES {
        let mut on = 0;
        for i in 0..crate::MAX_THREADS {
            let Some(t) = sched.threads.get(i) else { continue };
            if matches!(t.st, crate::threads::St::Running(x) | crate::threads::St::Dying(x) if x == c) {
                on += 1;
                if sched.threads.sp.get(c).copied().flatten() != Some(t.owner) {
                    return Err(alloc::format!("thread {i} of process {} is on core {c} under another process's tables", t.owner));
                }
            }
        }
        if on > 1 {
            return Err(alloc::format!("{on} threads on core {c}"));
        }
    }
    if let Some(net) = core.net.as_ref() {
        // Every port any process may hold, plus the ones nobody is allowed.
        let mut ports: Vec<u16> = alloc::vec![80, 443, 8080, 8081, 8443];
        for p in &core.procs {
            if let Some(a) = p.ports.as_deref() {
                ports.extend_from_slice(a);
            }
        }
        for &port in &ports {
            for (kind, o) in [("TCP", net.tcp_owner(port)), ("UDP", net.udp_owner(port))] {
                let Some(o) = o else { continue };
                let o = o as usize;
                if o >= n || core.procs[o].life.is_done() {
                    return Err(alloc::format!("{kind} port {port} is held by process {o}, which has ended"));
                }
                if let Some(a) = core.procs[o].ports.as_deref() {
                    if !a.contains(&port) {
                        return Err(alloc::format!("{kind} port {port} is held by process {o}, whose allow-list is {a:?}"));
                    }
                }
            }
        }
    }
    Ok(())
}

/// After a call of process `k`'s thread `i` on core `c` has been handled
/// (both locks held, so no other core runs `i` meanwhile).
pub fn after_trap(core: &crate::Core, sched: &crate::Sched, k: usize, i: usize, c: usize) {
    if !CHECKS.load(Ordering::Relaxed) {
        return;
    }
    let last = core.procs[k].fz.last;
    let r = (|| {
        let p = &core.procs[k];
        if matches!(p.life.phase(), crate::life::Phase::Running) {
            let active = crate::ACTIVE[c].load(Ordering::Relaxed);
            if active != k {
                return Err(alloc::format!("core {c} has process {active}'s tables installed after handling process {k}"));
            }
        }
        // Its registers only while it is still on this core: a thread that
        // blocked may already be running on another.
        let here = matches!(sched.threads.get(i).map(|t| t.st), Some(crate::threads::St::Running(x)) if x == c);
        if matches!(p.life.phase(), crate::life::Phase::Running) && here {
            let spsr = crate::ctx(i).spsr;
            if spsr & !0xf000_0000 != 0 {
                return Err(alloc::format!("process {k}'s thread {i} would resume with SPSR {spsr:#x} (only NZCV may be set)"));
            }
        }
        // The process that just ran on every call when it is fuzzing; every
        // process, the tables above and ownership every `SWEEP_US`.
        if core.procs[k].fz.on() {
            check_pages(k, false)?;
        }
        // What the heap budget assumes (src/heap.rs): no call allocates more
        // than a reserve segment.
        let peak = crate::rt::op_peak();
        if peak > crate::rt::HEAP_SEG {
            return Err(alloc::format!("one call allocated {peak} bytes, more than a reserve segment ({})", crate::rt::HEAP_SEG));
        }
        let now = arch::now_us();
        if now - LAST_SWEEP.load(Ordering::Relaxed) >= SWEEP_US {
            LAST_SWEEP.store(now, Ordering::Relaxed);
            for j in 0..core.procs.len() {
                check_pages(j, true)?;
                check_upper(j)?;
            }
            check_ownership(core, sched)?;
        }
        Ok(())
    })();
    if let Err(e) = r {
        fail(e, k, last)
    }
}
