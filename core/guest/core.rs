//! The isolation core (aarch64 `-M virt`): a small EL1 kernel that owns the
//! virtio-net device, the page tables and the interrupt controller, and runs
//! one or more programs (the picoserve app `app.rs`, or Linux-ABI programs
//! such as a tokio server) unprivileged at EL0, each in its own address space.
//!
//!   verified:   mmu.rs (page tables: a process reaches only its own region,
//!               and no process can reach another's or the core's),
//!               sys.rs (every app pointer and length checked),
//!               net.rs + virtq.rs (the device and its rings)
//!               threads.rs (which thread runs where, with which task's
//!               page tables; futex wakes)
//!   unverified: this file (boot, exception vectors, syscall dispatch,
//!               restart, watchdog, the lock), phy.rs (frame copies)
//!
//! SMP: every process (task) has its own page tables and is pinned to one
//! core (`threads::pin`, at boot): its threads run there only, many tasks one
//! after another on the same core. Before a thread runs, its core installs
//! its task's tables through the verified thread table (`threads::install`,
//! only with no thread on that core, only a task pinned to it), and
//! `threads::dispatch` puts a thread only on its task's core while that core
//! holds the task's tables. A task may have up to 16
//! threads (`clone`); each core has its own timer tick, and each thread its
//! watchdog. All state the cores share (device, network stack, sockets,
//! filesystem, process records) is behind one lock, `BKL`, held only while a
//! core is in the core, never while a process runs at EL0.
//!
//! The app shares no memory with the core: frames are copied across the
//! RECV and SEND syscalls. When the app panics, touches memory outside its
//! region, executes something illegal, or stops making syscalls for 3 s
//! (watchdog on the virtual timer), the core reloads it from the pristine
//! image QEMU staged (0x4700_0000 for process 0, then one slot per extra
//! process) and starts it again. The device, its rings, the core and the
//! other processes carry on. `exit(0)` from a process (GET /quit) ends it;
//! when every process has exited the machine powers off with success.

#![no_std]
#![no_main]
#![allow(unused_imports, unused_variables, dead_code)]

extern crate alloc;

#[path = "../src/bundle.rs"]
pub mod bundle;
#[path = "../src/lms.rs"]
pub mod lms;
#[path = "../src/sha256.rs"]
pub mod sha256;
#[path = "../src/spsc.rs"]
#[allow(dead_code, non_snake_case)]
pub mod spsc;
#[path = "../src/chunks.rs"]
pub mod chunks;
#[path = "../src/elf.rs"]
pub mod elf;
#[path = "../src/frames.rs"]
pub mod frames;
#[path = "../src/clones.rs"]
pub mod clones;
#[path = "../src/fdt.rs"]
pub mod fdt;
#[path = "../src/envelope.rs"]
pub mod envelope;
#[path = "../src/logauth.rs"]
pub mod logauth;
#[path = "../src/threads.rs"]
pub mod threads;
#[path = "../src/life.rs"]
#[allow(dead_code)]
pub mod life;
#[path = "../src/hw.rs"]
pub mod hw;
#[path = "../src/mmu.rs"]
pub mod mmu;
#[cfg(target_arch = "x86_64")]
#[path = "../src/mmu_x86.rs"]
pub mod mmu_x86;
#[path = "../src/net.rs"]
pub mod net;
#[path = "../src/nvme.rs"]
pub mod nvme;
#[path = "../src/ena.rs"]
pub mod ena;
#[path = "../src/files.rs"]
pub mod files;
#[path = "../src/volume.rs"]
pub mod volume;
#[path = "../src/blk.rs"]
pub mod blk;
#[path = "../src/pages.rs"]
pub mod pages;
#[path = "../src/netown.rs"]
pub mod netown;
#[path = "../src/egress.rs"]
pub mod egress;
#[path = "../src/policy.rs"]
pub mod policy;
#[path = "../src/rng.rs"]
pub mod rng;
#[path = "../src/slots.rs"]
pub mod slots;
#[path = "../src/linktab.rs"]
pub mod linktab;
#[path = "../src/captab.rs"]
pub mod captab;
#[path = "../src/regids.rs"]
pub mod regids;
#[path = "../src/sharing.rs"]
pub mod sharing;
#[path = "../src/layerhdr.rs"]
pub mod layerhdr;
#[path = "../src/nospec.rs"]
pub mod nospec;
#[path = "../src/sys.rs"]
pub mod sys;
#[path = "../src/ip.rs"]
pub mod ip;
#[path = "../src/udp.rs"]
pub mod udp;
#[path = "../src/virtq.rs"]
pub mod virtq;
#[path = "../src/vmem.rs"]
pub mod vmem;
#[path = "../src/abi.rs"]
pub mod abi;
#[path = "../src/abi_x86.rs"]
pub mod abi_x86;
#[path = "../src/capgate.rs"]
pub mod capgate;

#[cfg_attr(target_arch = "aarch64", path = "arch/aarch64.rs")]
#[cfg_attr(target_arch = "x86_64", path = "arch/x86_64.rs")]
mod arch;
#[macro_use]
mod rt;
/// The boundary between the core and a process: saved registers, entering
/// a thread and the trap that ends its run, the installed tables.
#[cfg_attr(target_arch = "aarch64", path = "arch/aarch64_user.rs")]
#[cfg_attr(target_arch = "x86_64", path = "arch/x86_64_user.rs")]
mod user;
use user::Ctx;
mod phy;
mod vdso;
/// The interrupt controller.
#[cfg_attr(target_arch = "aarch64", path = "gic.rs")]
#[cfg_attr(target_arch = "x86_64", path = "arch/x86_64_apic.rs")]
mod intc;
mod entropy;
mod netstack;
mod dhcp;
mod percore;
mod card;
mod slots_ext;
mod sock;
mod links;
mod registry;
mod tlog;
mod cpu;
mod store;
use registry::MAX_IDS;
mod vfs;
mod vol;
mod linux;
#[cfg(feature = "fuzz")]
mod fuzz;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicU8, AtomicUsize, Ordering};

/// Where QEMU stages the app's ELF image (`-device loader,force-raw=on`).
const APP_IMAGE: usize = 0x4700_0000;
/// Process `k`'s image is at `APP_IMAGE + k * APP_IMAGE_STRIDE`.
const APP_IMAGE_STRIDE: usize = 0x0040_0000;
/// The staged-image area: the 16 MiB below the app regions. The largest
/// slot, and so the largest program, is all of it.
const APP_IMAGE_MAX: usize = mmu::APP_PHYS0 as usize - APP_IMAGE;

/// The public half of the release key (an HSS/LMS key): the only key whose
/// signed bundles this core runs. Built in from the file `CORE_RELEASE_KEY`
/// names (guest/build.rs); without it the core runs no bundles at all.
const RELEASE_KEY: Option<[u8; bundle::KEY]> = include!(concat!(env!("OUT_DIR"), "/release_key.rs"));

/// The most a signed bundle may ask for. A manifest over these is refused
/// even when the signature is good.
const BUNDLE_LIMITS: bundle::Limits = bundle::Limits {
    max_heap_kib: 64 * 1024,
    max_mem_units: mmu::MAX_UNITS as u16,
    max_payload: APP_IMAGE_MAX as u32 - 4096,
    port_lo: 1,
    port_hi: 65535,
};

/// Process `k`'s command line (NUL-terminated text) is at `CMDLINE + k * CMDLINE_MAX`.
const CMDLINE: usize = 0x46ff_0000;
/// Each command line's slot: 4 KiB (16 of them end at the image slots).
const CMDLINE_MAX: usize = 0x1000;
const MAX_PROCS: usize = mmu::MAX_PROCS as usize;
/// CPU time at EL0 without a syscall before a process counts as hung.
const WATCHDOG_US: u64 = 3_000_000;

/// Crash-loop backoff. A run that ends (crash, panic, watchdog, heap) within
/// `QUICK_US` of its start is a quick crash; after `FREE_RESTARTS` of them
/// in a row the core waits before each restart, 1 s doubling to
/// `BACKOFF_MAX_US`. A run that lasts longer starts the count again.
/// `backoff=off` on a command line restarts that process at once, always.
/// The rule and its constants are verified (`src/life.rs`).

/// `restarts=N` on a command line: that process may be restarted N times;
/// the crash after that ends the run, `arch::exit(RESTARTS_EXIT)`. With
/// `restarts=0` the first crash ends it: a test whose program is meant to
/// fault (`images/stage.sh shootdown`) then ends the run. There is no
/// limit unless one is given.
const RESTARTS_EXIT: u64 = 3;

/// `deadline=SECS` on process 0's command line: the whole run may last
/// that long, then the core ends it, `arch::exit(DEADLINE_EXIT)`, whatever
/// its processes are doing. For a machine that is paid for by the second
/// (an AWS instance booted from a test image), so that no test can run, or
/// hang, for ever. Checked at each timer tick, on every core.
const DEADLINE_EXIT: u64 = 4;
/// When the run ends (`now_us`; 0: no deadline).
static DEADLINE_US: AtomicU64 = AtomicU64::new(0);
/// Set by the first core past the deadline, so that one says so.
static DEADLINE_HIT: AtomicBool = AtomicBool::new(false);

/// The run's deadline, from process 0's `deadline=` (at boot).
fn deadline_setup() {
    let Some(w) = cmd_word(0, "deadline=") else { return };
    match w.parse::<u64>() {
        Ok(secs) if secs > 0 => {
            DEADLINE_US.store(arch::now_us().saturating_add(secs.saturating_mul(1_000_000)), Ordering::Relaxed);
            println!("ok    deadline: the run ends after {secs} s, whatever runs (exit {DEADLINE_EXIT})");
        }
        _ => fatal(&format!("process 0: deadline={w} is not a whole number of seconds above 0")),
    }
}

/// End the run if it is past its deadline.
fn deadline_check(now: u64) {
    let d = DEADLINE_US.load(Ordering::Relaxed);
    if d != 0 && now >= d && !DEADLINE_HIT.swap(true, Ordering::AcqRel) {
        println!("FAIL  core: the run's deadline passed (deadline= on process 0's command line); ending it with exit code {DEADLINE_EXIT}");
        arch::exit(DEADLINE_EXIT);
    }
}

/// Deploy rollback. A program a control task loads is on trial: if it ends
/// (crash, panic, hang) within `TRIAL_US` of its start `TRIAL_CRASHES` times
/// in a row, the core puts the previous program back. A run that lasts
/// longer ends the trial (`src/life.rs`).
const TRIAL_CRASHES: u32 = life::TRIAL_CRASHES;

/// CPU caps and accounting, per tenant and per task: `cpu.rs`.
const CPU_WINDOW_US: u64 = cpu::WINDOW_US;
/// The core's own share of the heap after boot (on top of what boot used):
/// its tables, messages and the work it does for no container in particular.
const CORE_HEAP: usize = 4 << 20;
/// And this much more for each layer a registry may hold (`registry.rs`):
/// `LAYER_HEAP`, and `LAYER_HEAP_UNIT` for each 64 MiB unit of its
/// runtime's window (a layer's page map is 9 bytes a page, 144 KiB a
/// unit). A 64 MiB window takes 256 KiB a layer, as it always has; the
/// default 128 MiB one 416 KiB, about 20 MiB for all 48.
const LAYER_HEAP: usize = 96 << 10;
const LAYER_HEAP_UNIT: usize = 160 << 10;
/// Scheduler tick: also the preemption slice (10 ms).
const TICK_HZ: u64 = 100;
/// A thread whose turn has lasted this long gives way at its next call to
/// another thread of its core that can run (`Sched::other_able`), instead of
/// keeping the core until the tick. Servers that never block (each always
/// has a request waiting) share a core this way: with a 10 ms slice, 16 of
/// them on one core made a request wait up to 15 slices, 148 ms (KVM, Pi 5);
/// a thread that blocks sooner is not affected. `yield_us=N` on any
/// process's command line sets it for the machine (0 to 10000; 10000 is the
/// tick, so a thread keeps its whole turn).
///
/// 500 us from a sweep on the Pi (KVM, 16 connections a server): on one
/// core p99 is about (servers - 1) x this time, and the shorter it is the
/// more throughput the switches cost. With 16 servers on one core, 250 us
/// gave p99 4.2 ms and lost 26% of the requests a second against 10 ms;
/// 500 us gave 7.8 ms and lost 14%; 1000 us 15 ms and 8%. On two cores 500
/// us had the lowest p99 with 16 servers (3.3 ms) and lost about 5%.
const YIELD_US: u64 = 500;
static YIELD: AtomicU64 = AtomicU64::new(YIELD_US);

// --------------------------------------------------------- MMU (trusted) --

#[repr(C, align(4096))]
struct Table([u64; 512]);

/// One set of tables per process: level 1, level 2, and the level-3 tables
/// of its app window (32 per 64 MiB unit, one per 2 MiB, contiguous; made at
/// boot from the core's heap, `build_tables`).
static mut L1: [Table; MAX_PROCS] = [const { Table([0; 512]) }; MAX_PROCS];
static mut L2: [Table; MAX_PROCS] = [const { Table([0; 512]) }; MAX_PROCS];
/// On x86-64 there is a fourth level above them, the PML4 the walk starts
/// at (its one entry points at `L1`, the page-directory-pointer table;
/// `L2` is the page directory and the level-3 tables are the page tables).
#[cfg(target_arch = "x86_64")]
static mut L0: [Table; MAX_PROCS] = [const { Table([0; 512]) }; MAX_PROCS];
static mut L3: [u64; MAX_PROCS] = [0; MAX_PROCS];
/// Each process's memory: its first unit of the machine and how many
/// (`mmu::plan_units` at boot; fixed after).
static mut UNITS: [(u64, u64); MAX_PROCS] = [(0, 0); MAX_PROCS];

/// Process `k`'s units: (first unit of the machine, how many).
fn units(k: usize) -> (u64, u64) {
    if k >= MAX_PROCS {
        return (0, 0);
    }
    unsafe { (*core::ptr::addr_of!(UNITS))[k % MAX_PROCS] }
}
/// Each process's page map (verified: it keeps the level-3 descriptors in
/// step with the page permissions). Touched only by the core that process
/// runs on, or by core 0 before the other cores are released.
static mut PMS: [Option<mmu::PageMap>; MAX_IDS] = [const { None }; MAX_IDS];
/// The address space each core has installed (`usize::MAX`: none yet).
static ACTIVE: [percore::Padded<AtomicUsize>; arch::MAX_CORES] = [const { percore::Padded(AtomicUsize::new(usize::MAX)) }; arch::MAX_CORES];

// Process numbers. Every `k` the core uses is below `nproc <= MAX_PROCS`
// (one per staged image, `guest_main`); the accessors below still check, and
// do nothing (or refuse) for any other number, so none of them can panic.

/// Process `k`'s top table, the one the processor's walk starts at (its
/// level-1 table; on x86-64 its PML4), if `k` is a process number.
fn root_addr(k: usize) -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    return (k < MAX_PROCS).then(|| unsafe { core::ptr::addr_of!(L0[k % MAX_PROCS]) as u64 });
    #[cfg(not(target_arch = "x86_64"))]
    (k < MAX_PROCS).then(|| unsafe { core::ptr::addr_of!(L1[k % MAX_PROCS]) as u64 })
}

/// The level-3 descriptor the verified page map gives page `i`, in this
/// architecture's format.
fn pte_at(pm: &mmu::PageMap, i: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    return mmu_x86::pte_at(pm, i);
    #[cfg(not(target_arch = "x86_64"))]
    pm.pte_at(i)
}

/// Fill process `k`'s tables above its level-3 tables with what the
/// verified builder makes for a window of `n` units whose level-3 tables
/// are at `l3` (`l2_addr`: its level-2 table, checked by the caller).
///
/// # Safety
/// Boot, on core 0, before any core walks these tables; `k < MAX_PROCS`.
#[cfg(target_arch = "aarch64")]
unsafe fn build_upper(k: usize, l2_addr: u64, l3: u64, n: u64) {
    let (l1, l2) = mmu::build(l2_addr, l3, n);
    let t1 = &mut (*core::ptr::addr_of_mut!(L1[k])).0;
    let t2 = &mut (*core::ptr::addr_of_mut!(L2[k])).0;
    for (d, s) in t1.iter_mut().zip(l1.iter()) {
        *d = *s;
    }
    for (d, s) in t2.iter_mut().zip(l2.iter()) {
        *d = *s;
    }
}

/// The same on x86-64, with `mmu_x86::build`: the PML4, the
/// page-directory-pointer table and the page directory.
#[cfg(target_arch = "x86_64")]
unsafe fn build_upper(k: usize, l2_addr: u64, l3: u64, n: u64) {
    let l1_addr = core::ptr::addr_of!(L1[k]) as u64;
    // `mmu_x86::build`'s precondition for this table too.
    if l1_addr & 0xfff != 0 || l1_addr >= 0x1_0000_0000 {
        fatal("page tables are not page-aligned below 4 GiB");
    }
    let (pml4, pdpt, pd) = mmu_x86::build(l1_addr, l2_addr, l3, n);
    let t0 = &mut (*core::ptr::addr_of_mut!(L0[k])).0;
    let t1 = &mut (*core::ptr::addr_of_mut!(L1[k])).0;
    let t2 = &mut (*core::ptr::addr_of_mut!(L2[k])).0;
    for (t, v) in [(t0, pml4), (t1, pdpt), (t2, pd)] {
        for (d, s) in t.iter_mut().zip(v.iter()) {
            *d = *s;
        }
    }
}

/// Process `k`'s level-3 tables, once `build_tables(k)` has made them.
fn l3_addr(k: usize) -> Option<u64> {
    let a = if k < MAX_PROCS { unsafe { (*core::ptr::addr_of!(L3))[k % MAX_PROCS] } } else { 0 };
    (a != 0).then_some(a)
}

/// Process `k`'s page map, once `build_tables(k)` has made it.
fn pm_of(k: usize) -> Option<&'static mut mmu::PageMap> {
    if k >= MAX_IDS {
        return None;
    }
    unsafe { (*core::ptr::addr_of_mut!(PMS[k % MAX_IDS])).as_mut() }
}

/// Take id `k`'s page map out (a builder's, moving to its layer's id; a
/// dropped layer's).
fn pm_take(k: usize) -> Option<mmu::PageMap> {
    if k >= MAX_IDS {
        return None;
    }
    unsafe { (*core::ptr::addr_of_mut!(PMS[k % MAX_IDS])).take() }
}

fn pm_put(k: usize, pm: Option<mmu::PageMap>) {
    if k < MAX_IDS {
        unsafe { *core::ptr::addr_of_mut!(PMS[k % MAX_IDS]) = pm };
    }
}

/// The process whose address space this core has installed (`usize::MAX`:
/// none yet).
fn active() -> usize {
    ACTIVE[arch::core_id()].load(Ordering::Relaxed)
}

/// The page map of the process whose address space this core has installed:
/// what every syscall's pointer is checked against. A core runs a process
/// only after `activate`, so there is always one; if there were not, the
/// answer would be a page map with nothing mapped, and every pointer would
/// be refused.
pub fn cur_pm() -> &'static mmu::PageMap {
    match pm_of(active()) {
        Some(pm) => pm,
        None => deny_all(),
    }
}

/// A page map with nothing mapped (made the first time it is asked for).
fn deny_all() -> &'static mmu::PageMap {
    use core::sync::atomic::AtomicPtr;
    static NONE: AtomicPtr<mmu::PageMap> = AtomicPtr::new(core::ptr::null_mut());
    let p = NONE.load(Ordering::Acquire);
    if !p.is_null() {
        return unsafe { &*p };
    }
    let m: &'static mmu::PageMap = alloc::boxed::Box::leak(alloc::boxed::Box::new(mmu::PageMap::new(mmu::unit_bases(0, 1))));
    NONE.store(m as *const mmu::PageMap as *mut mmu::PageMap, Ordering::Release);
    m
}

/// May the current process itself read (or write) all of `[addr, addr + len)`?
pub fn user_can(addr: u64, len: u64, write: bool) -> bool {
    cur_pm().range_ok(addr, len, write)
}

/// Copy process `k`'s level-3 descriptors for pages `[lo, hi)` from its page
/// map into the installed tables, then drop stale translations on every core.
/// Trusted: these are the tables the walk reads.
///
/// Only descriptors that change are written, and one broadcast invalidation
/// covers them all when there is more than one. Under QEMU every broadcast
/// invalidation stops every core, and a map or unmap changes about six pages
/// (measured under HTTP load), so one per page made `mmap` and `munmap` take
/// 400 us each on four cores against 10 to 20 us on one. Flushing the whole
/// TLB costs little more than the pages themselves: each core already
/// flushes its own at every switch between processes (`ttbr_switch`).
fn install(k: usize, lo: u64, hi: u64) {
    let Some(pm) = pm_of(k) else { return };
    let hi = hi.min(pm.n_pages());
    #[cfg(feature = "fuzz")]
    fuzz::dirty(k, lo, hi);
    let Some(t) = l3_addr(k) else { return };
    let t = t as *mut u64;
    // How many descriptors changed, and the last one that did.
    let (mut changed, mut last) = (0u64, 0u64);
    for i in lo..hi {
        // `hi` is at most the window's pages: `pte_at`'s precondition.
        let d = pte_at(pm, i);
        let p = unsafe { t.add(i as usize) };
        if unsafe { core::ptr::read_volatile(p) } != d {
            unsafe { core::ptr::write_volatile(p, d) };
            changed = changed.saturating_add(1);
            last = i;
        }
    }
    unsafe {
        match changed {
            0 => {}
            // last < the window's pages: the address is inside it, far below 2^64.
            1 => user::inval_page(mmu::APP_START.wrapping_add(last.wrapping_mul(4096))),
            _ => user::inval_all(),
        }
    }
}

/// Give the current process's pages `[addr, addr + len)` permission `perm`
/// (`P_NONE` unmaps them). Page-aligned and inside the window: the verified
/// callers (`vmem.rs`, `Space::set_pages`) require it; anything else is
/// ignored.
///
/// A scratch region (`scratch=`) is not the process's to remap, so the
/// window ends where it starts as far as this is concerned. The core writes
/// file bytes there itself, at EL1, through the process's tables: a page of
/// it made read-only or unmapped would be a fault in the core, which stops
/// the machine (one `mprotect` and one file write did, `guest/hostile.sh`).
/// The region stays as `load_app` mapped it, read-write, for the whole run.
pub fn set_pages(addr: u64, len: u64, perm: u8) {
    let k = active();
    let Some(pm) = pm_of(k) else { return };
    if perm > mmu::P_RX {
        return;
    }
    // Whole pages of the window below the scratch region, or nothing
    // (`PageMap::page_span`, verified): `set`'s precondition, and every page
    // `install` copies.
    let Some((lo, hi)) = pm.page_span(addr, len, scratch_base(k)) else { return };
    pm.set(lo, hi, perm);
    install(k, lo, hi);
}

/// The current process's permission for the page holding `addr` (in the
/// window; outside it, no page: `P_NONE`). A page of its scratch region
/// reads as not mapped: `mprotect` then refuses it (`ENOMEM`) and `madvise`
/// leaves it alone, as `set_pages` would have.
pub fn page_perm(addr: u64) -> u8 {
    cur_pm().perm_at_addr(addr, scratch_base(active()))
}

/// The last calls that change a process's memory or threads (brk, mmap,
/// munmap, mremap, mprotect, madvise, clone, exit), with their results: what
/// the log of an app's page fault shows, because a fault on a page whose
/// permission is not what the program set says which call did not take
/// effect. One ring for the machine; no lock, written with relaxed stores,
/// read only while reporting a fault (a torn entry there is only a wrong
/// line in a log).
const SYSLOG_LEN: usize = 128;
static SYSLOG: [[AtomicU64; 6]; SYSLOG_LEN] = [const { [const { AtomicU64::new(0) }; 6] }; SYSLOG_LEN];
static SYSLOG_N: AtomicUsize = AtomicUsize::new(0);

fn syslog_note(k: usize, i: usize, nr: u64, a: [u64; 6], ret: u64) {
    if !matches!(nr, 214 | 215 | 216 | 220 | 222 | 226 | 233 | 93) {
        return;
    }
    let e = &SYSLOG[SYSLOG_N.fetch_add(1, Ordering::Relaxed) % SYSLOG_LEN];
    e[1].store(a[0], Ordering::Relaxed);
    e[2].store(a[1], Ordering::Relaxed);
    e[3].store(a[2], Ordering::Relaxed);
    e[4].store(a[3], Ordering::Relaxed);
    e[5].store(ret, Ordering::Relaxed);
    e[0].store(1 << 63 | (k as u64 & 0xff) << 48 | (i as u64 & 0xffff) << 32 | nr, Ordering::Release);
}

/// The last `max` such calls of process `k`, oldest first, one line each.
fn syslog_recent(k: usize, max: usize) -> String {
    let n = SYSLOG_N.load(Ordering::Relaxed);
    let mut lines: Vec<String> = Vec::new();
    for j in (n.saturating_sub(SYSLOG_LEN)..n).rev() {
        let e = &SYSLOG[j % SYSLOG_LEN];
        let h = e[0].load(Ordering::Acquire);
        if h >> 63 == 0 || (h >> 48) & 0xff != k as u64 & 0xff {
            continue;
        }
        let v: Vec<u64> = e.iter().map(|x| x.load(Ordering::Relaxed)).collect();
        lines.push(format!("t{} #{} ({:#x}, {:#x}, {:#x}, {:#x}) = {:#x}", (h >> 32) & 0xffff, h & 0xffff_ffff, v[1], v[2], v[3], v[4], v[5]));
        if lines.len() == max {
            break;
        }
    }
    let mut out = String::new();
    for l in lines.iter().rev() {
        if !out.is_empty() {
            out.push_str("; ");
        }
        out.push_str(l);
    }
    out
}

/// Build process `k`'s tables with the verified `mmu::build` (its window
/// points at its own level-3 tables) and an empty page map: nothing of the
/// window is mapped until the loader says so.
fn build_tables(k: usize) {
    let Some(_) = root_addr(k) else { return };
    let k = k % MAX_PROCS;
    // A clone slot's window is its template's size; its page map comes
    // with its first run (`Core::respawn`).
    let clone = template_of(k);
    let (first, n) = units(base_of(k));
    if !(1..=mmu::MAX_UNITS).contains(&n) || first.saturating_add(n) > mmu::TOTAL_UNITS {
        fatal("a process has no memory units");
    }
    // Its level-3 tables: 32 per unit, page-aligned, zeroed (every page
    // faults until the loader maps it), kept for the life of the machine.
    let tables: Vec<Table> = (0..n * mmu::UNIT_L3_TABLES).map(|_| Table([0; 512])).collect();
    let l3 = alloc::boxed::Box::leak(tables.into_boxed_slice()).as_ptr() as u64;
    unsafe { (*core::ptr::addr_of_mut!(L3))[k] = l3 };
    let l2_addr = unsafe { core::ptr::addr_of!(L2[k]) as u64 };
    // `mmu::build`'s precondition: page-aligned tables below 4 GiB. The
    // linker and the allocator place them so; checked here rather than assumed.
    let below_4g = |a: u64, n: u64| a.checked_add(n).is_some_and(|e| e <= 0x1_0000_0000);
    if l2_addr & 0xfff != 0 || !below_4g(l2_addr, 1) || l3 & 0xfff != 0 || !below_4g(l3, n * mmu::UNIT_L3_BYTES) {
        fatal("page tables are not page-aligned below 4 GiB");
    }
    unsafe { build_upper(k, l2_addr, l3, n) };
    if clone.is_some() {
        return;
    }
    unsafe { *core::ptr::addr_of_mut!(PMS[k]) = Some(mmu::PageMap::new(mmu::unit_bases(first, n))) };
    install(k, 0, n * mmu::UNIT_PAGES);
}

/// Before process `k`'s memory is wiped and its image loaded: map its whole
/// window read-write (the wipe and the loader reach it through the window).
fn open_window(k: usize) {
    let Some(pm) = pm_of(k) else { return };
    let n = pm.n_pages();
    pm.set(0, n, mmu::P_RW);
    install(k, 0, n);
}

/// Open the pages of process `k`'s window that hold the `i`th chunk of its
/// region read-write, as `open_window` does for the whole window.
fn open_chunk(k: usize, i: usize) {
    let Some(pm) = pm_of(k) else { return };
    const PER_CHUNK: u64 = chunks::CHUNK_BYTES / 4096;
    let lo = (i as u64).saturating_mul(PER_CHUNK);
    let hi = lo.saturating_add(PER_CHUNK);
    if hi > pm.n_pages() {
        return;
    }
    pm.set(lo, hi, mmu::P_RW);
    install(k, lo, hi);
}

/// Install the verified tables and move core 0 onto process 0's tables.
/// Trusted: the hardware walk is what `mmu::walk` models, and these are the
/// tables TTBR0 points at.
///
/// The MMU is already on: `_start` (asm/boot.S) turned it on with
/// `BOOT_L1`, an identity map of the device gigabyte and the core region
/// whose descriptors are exactly the ones `mmu::build` puts there (checked
/// on the binary by tests/mmu_asm_proof.py), and nothing at all of the app
/// window. So the switch is `ttbr_switch`: while this core's TLB may still
/// hold boot entries, every one of them is identical to the entry the new
/// tables give the same address, and the app window had none to go stale.
fn mmu_on(nproc: usize) {
    for k in 0..nproc {
        build_tables(k);
    }
    let Some(l1) = root_addr(0) else { fatal("no level-1 table for process 0") };
    // The table stores, visible to the walker before it may use them.
    user::tables_written();
    unsafe { user::switch_tables(l1, 0) };
    ACTIVE[0].store(0, Ordering::Relaxed);
}

/// The chunk table's one trusted write (`chunks::Ram::zero`): wipe physical
/// `[pa, pa + len)`. Refused (false, nothing written) unless it lies inside
/// one process's region. The core's own map does not reach process memory,
/// so the write goes through the app window with that process's tables,
/// whose window maps exactly its region.
pub fn zero_phys(pa: u64, len: u64) -> bool {
    // The process whose units hold `[pa, pa + len)`, and where that is in
    // its window: `mmu::wipe_at` (verified) says the bytes `[at, at + len)`
    // of the window are exactly them, inside its own unit.
    let Some((k, at)) = (0..MAX_PROCS).find_map(|k| {
        let (first, n) = units(k);
        let ok = (1..=mmu::MAX_UNITS).contains(&n) && first.saturating_add(n) <= mmu::TOTAL_UNITS;
        ok.then(|| mmu::wipe_at(pa, len, first, n)).flatten().map(|(at, _, _)| (k, at))
    }) else {
        return false;
    };
    let prev = active();
    if !activate(k) {
        return false;
    }
    unsafe { core::ptr::write_bytes(at as *mut u8, 0, len as usize) };
    if prev != usize::MAX {
        activate(prev);
    }
    true
}

/// Process `k`'s memory region, as chunk numbers (none for a `k` that is not
/// a process number).
fn region_chunks(k: usize) -> core::ops::Range<usize> {
    let (first, n) = units(k);
    if n == 0 {
        return 0..0;
    }
    // first + n <= TOTAL_UNITS (46): no overflow anywhere here, and the
    // units are next to each other, so their chunks are one range.
    let c = mmu::APP_PHYS0.wrapping_add(first.wrapping_mul(mmu::APP_SIZE)) / chunks::CHUNK_BYTES;
    c as usize..c.wrapping_add(n.wrapping_mul(mmu::APP_SIZE / chunks::CHUNK_BYTES)) as usize
}

/// Give process `k` its region's chunks through the verified table, which
/// wipes each one that is not known clean before handing it over. False if
/// any of them could not be had (owned by someone else, or not wiped).
fn claim_region(t: &mut chunks::Region, k: usize) -> bool {
    region_chunks(k).all(|c| t.claim(c))
}

/// Each process's chunk table (verified, `src/chunks.rs`): its own region's
/// chunks, reached only by its home core, with no lock. Made at boot from
/// the layout `chunks::all_apart` checked, so no chunk is in two tables.
static REGIONS: percore::PerProc<chunks::Region, MAX_PROCS> = percore::PerProc::new();

/// Process `k`'s chunk table, on its own core.
fn region_mut(k: usize) -> Option<percore::LocalGuard<'static, chunks::Region>> {
    let g = REGIONS.mine(k, proc_home(k));
    if g.is_none() {
        println!("FAIL  core: process {k}'s chunk table was asked for on core {}, its core is {} (or it is in use)", arch::core_id(), proc_home(k));
    }
    g
}

/// Process `k` ended: its chunks go back, to be wiped before it holds them
/// again.
fn release_chunks(k: usize) {
    if let Some(mut r) = region_mut(k) {
        r.release();
    }
}

/// How many of a region's chunks a restart wipes in one go (`claim_step`):
/// 2 MiB each, a few hundred microseconds on a Raspberry Pi 5.
const WIPE_STEP: usize = 1;
/// How long a restart's wipe may wait for idle cores before the scheduler
/// does it between threads anyway, so a busy machine still restarts it.
const WIPE_LATE_US: u64 = 20_000;

enum Claim {
    /// Every chunk of the region is process `k`'s (and was wiped when granted).
    Done,
    /// Some are not yet: ask again.
    More,
    /// One is someone else's, or could not be wiped.
    Refused,
}

/// `claim_region` a few chunks at a time: claim (so wipe) up to
/// `WIPE_STEP` of process `k`'s region chunks it does not hold yet. A whole
/// region is 64 MiB a unit, about 9 ms to wipe on a Pi 5, all under `BKL`:
/// done at once, every restart (each lambda request) stopped every other
/// container's calls and network for that long. The process starts only
/// once it holds every chunk (`Done`), so it never sees a chunk unwiped.
fn claim_step(k: usize) -> Claim {
    let Some(mut t) = region_mut(k) else { return Claim::Refused };
    let mut budget = WIPE_STEP;
    let region = region_chunks(k);
    let first = region.start;
    for c in region {
        if t.may_map(c) {
            continue;
        }
        if budget == 0 {
            return Claim::More;
        }
        // The wipe reaches the chunk through `k`'s window (`zero_phys`):
        // open just that chunk's pages of it. (Opening the whole window
        // is a pass over every page of it, 2 ms for one unit on a Pi 5.)
        open_chunk(k, c.wrapping_sub(first));
        if !t.claim(c) {
            return Claim::Refused;
        }
        budget = budget.saturating_sub(1);
    }
    Claim::Done
}

/// Switch this core to process `k`'s address space. From here, every user
/// address this core touches (`sys::read_user` and friends) is `k`'s. Each
/// core has its own TTBR0 and TLB, so the flush is local. False (nothing
/// changed) for a `k` that is not a process number.
fn activate(k: usize) -> bool {
    let me = &ACTIVE[arch::core_id()];
    if me.load(Ordering::Relaxed) == k {
        return true;
    }
    let Some(l1) = root_addr(k) else { return false };
    unsafe { user::switch_tables(l1, k) };
    me.store(k, Ordering::Relaxed);
    true
}

/// Stop the machine at boot, when what QEMU staged cannot be run (no image,
/// a malformed one, a device that will not start). Only `guest_main` may
/// call it before the first process runs: `tools/panic_audit.py` checks that
/// no path from the scheduler (`run`) or a secondary core reaches it, so
/// nothing an app or a device does after boot can stop the machine.
#[inline(never)]
fn fatal(why: &str) -> ! {
    println!("FAIL  core: {why}");
    arch::exit(1)
}

// ------------------------------------------------- watchdog (GICv2/v3) --

/// The tick (`arch::vtimer_start`).
const TICK_IRQ: usize = arch::TICK_IRQ;
/// The timer for the short nap of an idle core (`arch::ptimer_start`).
const NAP_IRQ: usize = arch::NAP_IRQ;
/// Software interrupt one core sends another to end its nap early.
const WAKE_SGI: usize = arch::WAKE_SGI;
/// How long a core sleeps when the thread it has would block at once
/// (`run`), or when it has nothing to run and the network card is not
/// watched (`sleep`).
const NAP_US: u64 = 500;
/// How long a core with nothing to run sleeps at most, when nothing is due
/// sooner. A safety net, like a parked call's recheck: the events that make
/// work wake it sooner.
const IDLE_US: u64 = RECHECK_US;

/// Set this core's tick a whole period ahead.
fn tick_arm() {
    let now = arch::now_us();
    deadline_check(now);
    arch::vtimer_start(arch::timer_hz() / TICK_HZ);
    if let Some(due) = TICK_DUE.get(arch::core_id()) {
        due.store(now.saturating_add(TICK_US), Ordering::Relaxed);
    }
}

/// The tick's period.
const TICK_US: u64 = 1_000_000 / TICK_HZ;

/// The shortest turn a CPU cap cuts (`cap_arm`): so a cap can overrun a
/// window by this much, not by a whole tick.
const CAP_MIN_US: u64 = 200;

/// A thread whose process, or tenant, may run only `left_us` more in this
/// window: its turn ends then, sooner than the tick (which the next turn
/// that starts sets again, `turn_start`).
fn cap_arm(left_us: u64, now: u64) {
    let c = arch::core_id();
    let us = left_us.max(CAP_MIN_US);
    let due = TICK_DUE.get(c).map_or(0, |d| d.load(Ordering::Relaxed));
    if due != 0 && now.saturating_add(us) >= due {
        return;
    }
    arch::vtimer_start((arch::timer_hz().saturating_mul(us) / 1_000_000).max(1));
    if let Some(d) = TICK_DUE.get(c) {
        d.store(now.saturating_add(us), Ordering::Relaxed);
    }
}

/// When each core's tick falls due (`now_us`; 0 while it is off), as
/// `tick_arm` last set it. Read by `turn_start` instead of the timer.
static TICK_DUE: [percore::Padded<core::sync::atomic::AtomicU64>; arch::MAX_CORES] =
    [const { percore::Padded(core::sync::atomic::AtomicU64::new(0)) }; arch::MAX_CORES];

fn watchdog_init() {
    intc::init();
    println!("ok    interrupts: {}", intc::describe());
    println!("ok    firmware: {}", hw::firmware());
    gic_cpu_init();
}

/// This core's side of the GIC: PPI enables and priorities are banked per
/// core, as are the CPU interface and the virtual timer.
fn gic_cpu_init() {
    // Enable the tick, the nap timer (PPI 30) and the wake SGI.
    intc::cpu_init(arch::core_id(), &[TICK_IRQ, NAP_IRQ, WAKE_SGI]);
    tick_arm();
}

/// Acknowledge the interrupt that ended a thread's turn; which it was
/// (`None`: spurious).
fn irq_ack() -> Option<usize> {
    let iar = intc::ack();
    let id = intc::intid(iar);
    match id {
        TICK_IRQ => tick_arm(),
        NAP_IRQ => nap_stop(),
        n if intc::spurious(n) => return None,
        _ => {}
    }
    intc::eoi(iar);
    Some(id)
}

/// How often the network card's home core looks at a card that cannot
/// interrupt (an ENA, polled) while one of its threads runs. Otherwise the
/// card is looked at only at a call that looks (an own-TCP app taking its
/// frames, an epoll wait) or when the core is idle: a thread that computes
/// for its whole slice left it unread for up to the 10 ms tick, more than
/// its receive ring holds under load (256 frames: about 300 Mbit/s for
/// 10 ms), and each frame the card then dropped cost its sender a
/// retransmission timeout, a second or more in smoltcp. The native
/// three-node cluster on one vCPU (c7g.medium) stalled that way under
/// parallel puts. At 1 ms the ring holds 3 Gbit/s.
const POLL_US: u64 = 1_000;

/// This core looks at the card on the poll timer (`POLL_US`) while its
/// threads run: it is the card's home and the card has no interrupt.
fn polls_card(c: usize) -> bool {
    NET_PRESENT.load(Ordering::Relaxed) && c == NET_HOME.load(Ordering::Relaxed) && NET_IRQ.load(Ordering::Relaxed).is_none()
}

/// Set the poll timer (the nap timer, which a running thread does not
/// otherwise use) `POLL_US` ahead, for the thread about to be entered.
fn poll_arm() {
    arch::ptimer_start((arch::timer_hz() / 1_000_000).saturating_mul(POLL_US));
    if let Some(armed) = NAP_ARMED.get(arch::core_id()) {
        armed.store(true, Ordering::Relaxed);
    }
}

/// The poll timer ended a thread's turn on the card's home core: look at
/// the card with no lock (TCP segments go straight to their servers), and
/// deal with what needs the stack (ARP, UDP, ICMP) under it, as an idle
/// core does. Whether it moved anything.
fn poll_tick() -> bool {
    netstack::stale();
    let moved = netstack::poll_card_if_free().unwrap_or(false);
    if netstack::stashed() {
        if let Some(mut g) = shared() {
            if let Some(n) = g.net.as_mut() {
                rt::as_core(|| n.poll());
                n.take_moved();
            }
        }
    }
    arch::con_drain();
    if LOCKSTATS.load(Ordering::Relaxed) {
        POLL_TICKS.fetch_add(1, Ordering::Relaxed);
    }
    moved
}

/// A core waiting for the disk (`vol.rs`: polled, interrupts masked, a
/// request at a time or four in flight) looks at a card that cannot
/// interrupt meanwhile, once `POLL_US` has gone by since the last look. On an
/// instance each NVMe request (8 KiB, written through to EBS) takes most of
/// a millisecond, so a 1 MiB write held the core for tens of them, the
/// card unread. Only the look with no lock: what needs the stack (ARP, UDP,
/// ICMP) waits in this core's stash for the next look under the lock (the
/// wait may be under it).
pub fn disk_waiting(looked: &mut u64) {
    let c = arch::core_id();
    let now = arch::now_us();
    // Since the card was last looked at by anyone, not since this wait
    // began: one request waits well under a millisecond, so counting from
    // its start never looked, while a 1 MiB write (128 requests of 8 KiB,
    // four in flight) held the core 30 ms (AWS, lockstats' longest gap).
    // `looked` only spaces out the tries when another core has the card.
    if now.saturating_sub(netstack::last_look()) < POLL_US || now.saturating_sub(*looked) < POLL_US / 8 || !polls_card(c) {
        return;
    }
    *looked = now;
    arch::con_drain();
    if netstack::poll_card_if_free().unwrap_or(false) {
        PROGRESS.fetch_add(1, Ordering::SeqCst);
        send_wake(wake_mask(c));
    }
    if LOCKSTATS.load(Ordering::Relaxed) {
        DISK_LOOKS.fetch_add(1, Ordering::Relaxed);
    }
}

/// Looks at the card while waiting for the disk since the last print.
static DISK_LOOKS: AtomicU64 = AtomicU64::new(0);

/// Poll-timer looks at the card since the last print (`LOCKSTATS`).
static POLL_TICKS: AtomicU64 = AtomicU64::new(0);

/// Cores asleep in `sleep`, to be woken when another core makes progress.
static NAPPING: [percore::Padded<core::sync::atomic::AtomicBool>; arch::MAX_CORES] =
    [const { percore::Padded(core::sync::atomic::AtomicBool::new(false)) }; arch::MAX_CORES];


/// Cores whose nap timer may still run: `nap` set it and nothing has
/// stopped it since. A turn stops it only then (`turn_start`).
static NAP_ARMED: [percore::Padded<core::sync::atomic::AtomicBool>; arch::MAX_CORES] =
    [const { percore::Padded(core::sync::atomic::AtomicBool::new(false)) }; arch::MAX_CORES];

/// Sleep (WFI) for at most `us` microseconds: until the nap timer, or any
/// interrupt this core would take, ends it. The interrupt stays pending for
/// `irq_drain`. If something else ended the nap, the nap timer still runs:
/// the next nap sets it again, and a thread's turn stops it (`turn_start`).
/// (Stopping it here, after every nap, cost a quarter of the throughput on
/// four cores under QEMU: the register write is emulated under QEMU's one
/// big lock, and idle cores nap dozens of times a request.)
fn nap(us: u64) {
    // The timer takes a signed 32-bit count.
    let ticks = (arch::timer_hz() / 1_000_000).saturating_mul(us).min(i32::MAX as u64);
    arch::ptimer_start(ticks);
    if let Some(armed) = NAP_ARMED.get(arch::core_id()) {
        armed.store(true, Ordering::Relaxed);
    }
    if LOCKSTATS.load(Ordering::Relaxed) {
        let t0 = arch::now_us();
        arch::wait_for_interrupt();
        wake_stat(WS_NAPS, 1);
        wake_stat(WS_ASLEEP_US, arch::now_us().saturating_sub(t0));
        return;
    }
    arch::wait_for_interrupt();
}

/// What ended each core's naps and how long they were (`LOCKSTATS`), per
/// core, reset at each print: naps, microseconds asleep, ended by the nap
/// timer, by a wake-up SGI, by the scheduler tick, by anything else (the
/// card's interrupt).
const WS_NAPS: usize = 0;
const WS_ASLEEP_US: usize = 1;
const WS_TIMER: usize = 2;
const WS_SGI: usize = 3;
const WS_TICK: usize = 4;
const WS_OTHER: usize = 5;
static WAKE_STATS: [[AtomicU64; 6]; arch::MAX_CORES] = [const { [const { AtomicU64::new(0) }; 6] }; arch::MAX_CORES];

fn wake_stat(what: usize, n: u64) {
    if let Some(e) = WAKE_STATS.get(arch::core_id()).and_then(|c| c.get(what)) {
        e.fetch_add(n, Ordering::Relaxed);
    }
}

/// Stop this core's nap timer.
fn nap_stop() {
    arch::ptimer_stop();
    if let Some(armed) = NAP_ARMED.get(arch::core_id()) {
        armed.store(false, Ordering::Relaxed);
    }
}

/// `nap`, for a long sleep: the scheduler tick is off meanwhile (there is
/// no thread to preempt) and starts again on the way out.
fn nap_long(us: u64) {
    arch::vtimer_stop();
    if let Some(due) = TICK_DUE.get(arch::core_id()) {
        due.store(0, Ordering::Relaxed);
    }
    nap(us);
    tick_arm();
}

/// How many interrupt numbers this GIC has (GICD_TYPER.ITLinesNumber).
fn gic_lines() -> usize {
    intc::lines()
}

/// Set up shared peripheral interrupt `irq`, a device's line: level
/// triggered, so a line raised before it is enabled is seen once it is; or,
/// for an MSI (`edge`: a write to the GICv2m frame, a pulse with no line
/// that stays high), edge triggered, so one that comes while it is disabled
/// is kept pending until it is enabled. Disabled and sent to no core until
/// a core asks for it (`gic_watch`).
fn gic_spi_init(irq: usize, edge: bool) {
    intc::spi_init(irq, edge);
}

/// Let `irq` reach core `c` alone (`Some`), or no core (`None`). The enable
/// bit, not the target, is what keeps it off the rest of the time: a GIC
/// with one core ignores the target and sends everything to that core.
fn gic_watch(irq: usize, c: Option<usize>) {
    intc::watch(irq, c);
}

/// Was `irq` raised (and not yet cleared)?
fn gic_pending(irq: usize) -> bool {
    intc::pending(irq)
}

/// How often the network card's interrupt ended a core's sleep.
static NET_WAKES: AtomicUsize = AtomicUsize::new(0);

/// Forget that `irq` was raised. Its line must be low already, or (level
/// triggered) it is pending again at once.
fn gic_clear(irq: usize) {
    intc::clear(irq);
}

/// Wake the cores in `mask` (bit `j`: core `j`) from their naps: one GIC
/// write, sent once this core's scheduler is let go (`wake_mask` chose them).
fn send_wake(mask: u64) {
    if mask != 0 {
        intc::sgi(mask, WAKE_SGI);
    }
}

/// Something changed in the shared state: wake every napping core but `c`.
fn wake_others(c: usize) {
    let mut targets = 0u64;
    for (i, n) in NAPPING.iter().enumerate() {
        if i != c && n.load(Ordering::SeqCst) {
            targets |= 1 << (i % arch::MAX_CORES); // i < MAX_CORES = 64
        }
    }
    if targets != 0 {
        intc::sgi(targets, WAKE_SGI);
    }
}

// ------------------------------------------------------------ app image --

use elf::Seg;

/// A staged ELF image, parsed and checked once at boot (unverified, but each
/// segment still goes through the verified `sys::load_segment`, which
/// refuses anything outside the app region). A restart reloads from the
/// pristine image with what was found here, so nothing about the image can
/// fail after boot.
struct Image {
    img: &'static [u8],
    entry: u64,
    /// Address of the program headers in memory (first PT_LOAD maps offset 0).
    phdr: u64,
    phent: u64,
    phnum: u64,
    image_end: u64,
    segs: Vec<Seg>,
    /// Set when the image came in a signed bundle: what its manifest grants
    /// (heap and ports), in place of the unsigned command line's.
    grant: Option<bundle::Admitted>,
    /// Each page's final permission: each segment's pages as its flags say
    /// (a page two segments share gets the union), everything else unmapped.
    want: Vec<u8>,
}

/// The fixed slots: four of 4 MiB, slot `J` at `APP_IMAGE + J * 4 MiB`.
const IMAGE_SLOTS: usize = APP_IMAGE_MAX / APP_IMAGE_STRIDE;

/// Process `k`'s slot in the staged-image area: where it starts (bytes
/// from `APP_IMAGE`) and how long it is.
///
/// * `slot=OFF+SIZE` on its command line (whole MiB): any part of the
///   16 MiB area, so one program of up to 16 MiB, or sixteen of 1 MiB.
/// * `image=J`: fixed slot `J` (copies of one program, such as a lambda
///   pool, share one staged image).
/// * Neither: fixed slot `k`, for the first four processes.
///
/// Boot refuses slots that overlap without being the same (`check_slots`),
/// so two processes share staged bytes only when they share a slot.
fn slot_of(k: usize) -> Option<(usize, usize)> {
    const MIB: usize = 1 << 20;
    if let Some(w) = cmd_word(k, "slot=") {
        let (off, size) = w.split_once('+')?;
        let (off, size) = (off.parse::<usize>().ok()?, size.parse::<usize>().ok()?);
        if size == 0 || off >= APP_IMAGE_MAX / MIB || size > APP_IMAGE_MAX / MIB - off {
            return None;
        }
        return Some((off.checked_mul(MIB)?, size.checked_mul(MIB)?));
    }
    let slot = cmd_word(k, "image=").and_then(|j| j.parse::<usize>().ok()).unwrap_or(k);
    (slot < IMAGE_SLOTS).then(|| (slot.saturating_mul(APP_IMAGE_STRIDE), APP_IMAGE_STRIDE))
}

/// Where process `k`'s program is staged.
fn image_base(k: usize) -> Option<usize> {
    slot_of(k).and_then(|(off, _)| off.checked_add(APP_IMAGE))
}

/// The bytes of process `k`'s slot (0: it has none).
fn slot_size(k: usize) -> usize {
    slot_of(k).map_or(0, |(_, size)| size)
}

/// The name of the slot process `k` runs from, for the envelope table:
/// its first MiB. Two processes have the same name exactly when they share
/// a slot, once `check_slots` has passed.
fn image_slot(k: usize) -> Option<usize> {
    slot_of(k).map(|(off, _)| off >> 20)
}

/// Stop the boot if two of the first `nproc` processes have slots that
/// overlap without being the same slot: a LOAD into one would then rewrite
/// part of the other's program.
fn check_slots(nproc: usize) {
    for a in 0..nproc {
        for b in 0..a {
            let (Some((ao, al)), Some((bo, bl))) = (slot_of(a), slot_of(b)) else { continue };
            let same = ao == bo && al == bl;
            let apart = ao.saturating_add(al) <= bo || bo.saturating_add(bl) <= ao;
            if !same && !apart {
                fatal(&format!(
                    "processes {b} and {a}: their image slots overlap ({}+{} MiB and {}+{} MiB)",
                    bo >> 20,
                    bl >> 20,
                    ao >> 20,
                    al >> 20
                ));
            }
        }
    }
}

/// Stop the boot if a tenant number is not what the operator wrote.
///
/// A tenant is the boundary for secrets (`/secrets/<tenant>/`), for the
/// tenant-wide caps and for whom a control task may load a program into, and
/// a process with no `tenant=` is a tenant of its own, numbered as the
/// process. So two command lines can put a process in a tenant without
/// either saying so: a `tenant=` that is not a number from 0 to 255 (it
/// would mean the process's own number), and a process with no `tenant=`
/// whose number another process names (the two would be one tenant).
fn check_tenants(nproc: usize) {
    for k in 0..nproc {
        if let Some(w) = cmd_word(k, "tenant=") {
            if w.parse::<u8>().is_err() {
                fatal(&format!("process {k}: tenant={w} is not a number from 0 to 255"));
            }
        }
    }
    for k in 0..nproc {
        if cmd_word(k, "tenant=").is_some() {
            continue;
        }
        let named_by = (0..nproc).find(|&j| cmd_word(j, "tenant=").is_some() && tenant_of(j) as usize == k);
        if let Some(j) = named_by {
            fatal(&format!(
                "process {k} names no tenant, so it is tenant {k}, and process {j} says tenant={k}: they would be one tenant without process {k}'s command line saying so (give it a tenant= of its own)"
            ));
        }
    }
}

/// Process `k`'s staged command line: text up to the first NUL, at most
/// `CMDLINE_MAX` bytes (its whole slot).
fn cmd_text(k: usize) -> Option<&'static str> {
    if k >= MAX_PROCS {
        return None;
    }
    // SAFETY: QEMU's loader (or zeroed RAM) backs each 4 KiB slot; the core only reads it.
    let raw = unsafe { core::slice::from_raw_parts((CMDLINE + k * CMDLINE_MAX) as *const u8, CMDLINE_MAX) };
    raw.split(|&c| c == 0).next().and_then(|t| core::str::from_utf8(t).ok())
}

/// The value of `name...` on process `k`'s staged command line.
/// Process `k`'s restart limit (`RESTARTS_EXIT`): its `restarts=N`, if it
/// has one. A value that is not a number stops the boot (`check_restarts`).
fn max_restarts(k: usize) -> Option<u64> {
    cmd_word(k, "restarts=").and_then(|w| w.parse().ok())
}

fn cmd_word(k: usize, name: &str) -> Option<String> {
    cmd_text(k)?.split_whitespace().find_map(|w| w.strip_prefix(name)).map(String::from)
}

/// `region=<MiB>`: the size of the process's raw disk region, for the core.
/// Only a number is the core's: any other `region=` word (an app's own
/// `region=/dev/region`, say) stays in the app's argv.
fn region_mib(w: &str) -> Option<u64> {
    let v = w.strip_prefix("region=")?;
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

/// Every value of `name...` on process `k`'s command line, in order.
fn cmd_words(k: usize, name: &str) -> Vec<String> {
    cmd_text(k).map_or(Vec::new(), |t| t.split_whitespace().filter_map(|w| w.strip_prefix(name)).map(String::from).collect())
}

/// The most bytes process `k`'s writable overlay may hold.
///
/// Overlay files live in the process's share of the core's heap (4 KiB
/// pieces, `src/pages.rs`), and running out of that share restarts the
/// process and loses its state. So by default the overlay may fill three
/// quarters of the share, leaving the rest for its sockets, descriptors and
/// tables: a full disk is `ENOSPC`, as a program expects, not a restart.
/// `disk=<KiB>` on the command line sets it explicitly (the operator's
/// choice, which may overcommit the share). The verified store clamps
/// either to `files::MAX_BYTES`.
///
/// A tenant's `tenant_disk=<KiB>` is split evenly among its processes, and
/// each gets the smaller of that and its own cap.
fn disk_cap(k: usize) -> u64 {
    let own = match cmd_word(k, "disk=").and_then(|v| v.parse::<u64>().ok()) {
        // In the heap (no scratch region): never over 16 MiB, as before.
        Some(kib) if scratch_bytes(k) == 0 => kib.saturating_mul(1024).min(files::SMALL_BYTES),
        Some(kib) => kib.saturating_mul(1024).min(scratch_bytes(k)),
        // With a scratch region, the files' bytes are there: it is the disk.
        None if scratch_bytes(k) != 0 => scratch_bytes(k),
        // In the heap: three quarters of its share, and never over 16 MiB.
        None => (rt::arena_use().get(k).map_or(0, |a| a.1) as u64 / 4 * 3).min(16 << 20),
    };
    match tenant_split(k, "tenant_disk=") {
        Some(kib) => own.min(kib.saturating_mul(1024)),
        None => own,
    }
}

/// Process `k`'s tenant: `tenant=T` on its command line, else its own number
/// (which no other process names: `check_tenants`).
fn tenant_of(k: usize) -> u8 {
    match DYN_TENANT.get(k).map(|a| a.load(Ordering::Acquire)) {
        Some(t) if t <= u8::MAX as u16 => t as u8,
        _ => cmd_word(k, "tenant=").and_then(|v| v.parse().ok()).unwrap_or(k as u8),
    }
}

/// The tenant a registry layer, or a builder or runner slot for its
/// current run, acts for (`u16::MAX`: the command line's).
static DYN_TENANT: [AtomicU16; MAX_IDS] = [const { AtomicU16::new(u16::MAX) }; MAX_IDS];

/// How many of the processes staged on the machine belong to tenant `t`.
fn tenant_size(t: u8) -> u64 {
    let mut n = 0u64;
    for j in 0..MAX_PROCS {
        if has_image(j) && tenant_of(j) == t {
            n = n.saturating_add(1);
        }
    }
    n
}

/// A tenant-wide cap `name<N>` (`tenant_tcp=`, `tenant_udp=`, `tenant_heap=`,
/// `tenant_disk=`), from the operator's command lines: the smallest value any
/// of the tenant's processes states, so no process can raise it.
fn tenant_word(t: u8, name: &str) -> Option<u64> {
    (0..MAX_PROCS)
        .filter(|&j| has_image(j) && tenant_of(j) == t)
        .filter_map(|j| cmd_word(j, name)?.parse::<u64>().ok())
        .min()
}

/// Process `k`'s even part of its tenant's cap `name`.
fn tenant_split(k: usize, name: &str) -> Option<u64> {
    let t = tenant_of(k);
    Some(tenant_word(t, name)? / tenant_size(t).max(1))
}

/// A process's memory when nothing asks for more or less: 128 MiB (two
/// units), what a Cloudflare Workers isolate or the smallest AWS Lambda
/// has. A clone slot has no units of its own (its template's window), so
/// this is what a template, and so each of its tenants, can address.
pub const DEFAULT_UNITS: u64 = 2;
const _: () = assert!(DEFAULT_UNITS * mmu::APP_SIZE == 128 << 20 && DEFAULT_UNITS <= mmu::MAX_UNITS);

/// How many 64 MiB units process `k` asks for: its signed manifest's
/// `mem_units` if it came in a bundle that sets it (the verified admit caps
/// it at `MAX_UNITS`), else `mem=<MiB>` on its command line, rounded up to
/// whole units; `DEFAULT_UNITS` (128 MiB) if neither. An ask over the most
/// one process may have (`mmu::MAX_UNITS`, 896 MiB) stops the boot.
fn mem_units(k: usize, grant: Option<&bundle::Admitted>) -> u64 {
    if let Some(n) = grant.map(|g| g.mem_units as u64).filter(|&n| n > 0) {
        return n.min(mmu::MAX_UNITS);
    }
    let Some(mib) = cmd_word(k, "mem=").and_then(|v| v.parse::<u64>().ok()) else { return DEFAULT_UNITS };
    let unit = mmu::APP_SIZE >> 20;
    let n = mib.div_ceil(unit).max(1);
    if n > mmu::MAX_UNITS {
        fatal(&format!("process {k}: mem={mib} is more than one process may have ({} MiB)", mmu::MAX_UNITS.wrapping_mul(unit)));
    }
    n
}

/// The device tree firmware left at the start of RAM (QEMU's is at most
/// 1 MiB, below the core's image).
fn dtb() -> &'static [u8] {
    // SAFETY: the core region is mapped from the first store on, and
    // nothing writes this MiB.
    unsafe { core::slice::from_raw_parts(mmu::CORE_START as *const u8, 0x10_0000) }
}

/// The end of the run of RAM the core's own memory is in, from the device
/// tree (`/memory`'s ranges, merged where they touch: QEMU has one range
/// from 0x4000_0000) or the UEFI memory map. `None` if there is neither, or no
/// run holds `CORE_START`.
fn ram_end() -> Option<u64> {
    ram_runs().into_iter().find(|&(s, e)| s <= mmu::CORE_START && mmu::CORE_START < e).map(|(_, e)| e)
}

/// All the RAM the firmware gives the core, as merged runs (start, end):
/// the UEFI memory map's usable memory (`hw::efi_usable`), or the device
/// tree's `/memory`. Empty if there is neither.
fn ram_runs() -> Vec<(u64, u64)> {
    let mut v = Vec::new();
    match hw::EfiMap::from_blob(dtb()) {
        Some(m) => m.each(|ty, s, e| {
            if hw::efi_usable(ty) {
                v.push((s, e));
            }
        }),
        None => {
            let _ = fdt::memory(dtb(), |a, s| v.push((a, a.saturating_add(s))));
        }
    }
    hw::merge_runs(&v)
}

/// The memory the device tree says firmware keeps for itself (its
/// reservations and `/reserved-memory`), as (start, end).
fn reserved_ranges() -> Vec<(u64, u64)> {
    let mut v = Vec::new();
    let _ = fdt::reserved(dtb(), |a, s| v.push((a, a.saturating_add(s))));
    v
}

/// The runs of the machine's units (`mmu::unit_pb`) that are free RAM:
/// whole units inside the firmware's RAM, none touching memory it keeps.
fn unit_runs() -> Vec<(u64, u64)> {
    hw::unit_runs(&ram_runs(), &reserved_ranges(), mmu::APP_PHYS0, mmu::APP_SIZE, mmu::TOTAL_UNITS)
}

/// Booted through UEFI: say what the firmware described, so that a first
/// boot on a new machine (an AWS Graviton instance, on its serial console)
/// shows everything needed to see why it went the way it did: each ACPI
/// table, and the memory map, merged into runs of one type, with what the
/// core makes of it.
fn describe_firmware() {
    let b = dtb();
    let Some(a) = hw::Acpi::from_blob(b) else { return };
    let oem = a.oem().unwrap_or([b'?'; 6]);
    println!("core: ACPI tables from {}:", core::str::from_utf8(&oem).unwrap_or("?").trim_end());
    a.each(|sig, len, id, ok| {
        let s = |x: &[u8]| alloc::string::String::from_utf8_lossy(x).into_owned();
        println!("core:   {} {len:>6} bytes  {}{}", s(sig), s(id).trim_end(), if ok { "" } else { "  (checksum wrong: not used)" });
    });
    let Some(m) = hw::EfiMap::from_blob(b) else {
        println!("core: no UEFI memory map from the loader");
        return;
    };
    if cfg!(target_arch = "x86_64") {
        println!("core: memory map from the loader (its E820 entries, as UEFI types: 7 free: the core's to use; 9-10 ACPI, others the firmware's):");
    } else {
        println!("core: UEFI memory map (types: 1-4 loader and boot services, 7 free: the core's to use; 5-6 runtime, 9-10 ACPI, 11 MMIO, others the firmware's):");
    }
    let mut run: Option<(u32, u64, u64)> = None;
    let mut lines = 0u32;
    let mut show = |r: (u32, u64, u64)| {
        if lines < 64 {
            println!("core:   type {:>2}  {:#012x}..{:#012x}  {:>8} KiB", r.0, r.1, r.2, r.2.saturating_sub(r.1) >> 10);
        }
        lines = lines.saturating_add(1);
    };
    m.each(|ty, s, e| match run {
        Some((t, rs, re)) if t == ty && re == s => run = Some((t, rs, e)),
        _ => {
            if let Some(r) = run.take() {
                show(r);
            }
            run = Some((ty, s, e));
        }
    });
    if let Some(r) = run {
        show(r);
    }
    if lines > 64 {
        println!("core:   ... {} more runs not shown", lines.saturating_sub(64));
    }
    let (lo, hi) = m.usable_split(0x1_0000_0000);
    println!("ok    memory map: {} MiB usable below 4 GiB, {} MiB above", lo >> 20, hi >> 20);
    match m.run_end(mmu::CORE_START) {
        Some(e) if e >= mmu::CORE_END => println!("ok    memory map: usable from {:#x} to {e:#x} without a gap: the core's memory, then process memory", mmu::CORE_START),
        _ => fatal(&format!("the UEFI memory map has no usable memory from {:#x} to {:#x}, where the core is", mmu::CORE_START, mmu::CORE_END)),
    }
}

/// Stop the boot if firmware keeps memory for itself (the tree's
/// reservations and `/reserved-memory`) inside the core's own memory,
/// `CORE_START..CORE_END`, or the RAM there is not RAM. Memory it keeps
/// elsewhere is simply not handed to processes (`unit_runs`).
fn check_reserved() {
    if let Some((a, e)) = reserved_ranges().into_iter().find(|&(a, e)| a < mmu::CORE_END && e > mmu::CORE_START) {
        fatal(&format!("the firmware keeps {a:#x}..{e:#x} for itself, inside the core's memory {:#x}..{:#x}", mmu::CORE_START, mmu::CORE_END));
    }
    if ram_end().is_some_and(|e| e < mmu::CORE_END) {
        fatal(&format!("the RAM at {:#x} ends before {:#x}: the core's memory is not all RAM", mmu::CORE_START, mmu::CORE_END));
    }
}

/// Where the staged programs start (a stage image, `images/mkstage.py`, or
/// QEMU's loader devices one by one): the rootfs tar slot, then the command
/// lines (`CMDLINE`), then the images (`APP_IMAGE`).
const STAGE_AT: usize = vfs::BASE_ADDR;
const _: () = assert!(STAGE_AT < CMDLINE && CMDLINE < APP_IMAGE && arch::HEAP.1 <= STAGE_AT);

/// Give every process its memory units, at boot: as many as each asks
/// (`mem_units`), within its tenant's `tenant_mem=<MiB>` if one is set, all
/// within the RAM QEMU gave the machine. The layout is the verified
/// `mmu::plan_units` (no two processes share a unit); anything that does not
/// fit stops the boot with what it would need.
fn plan_memory(images: &[Image]) -> Vec<(usize, u64, u64)> {
    let nproc = images.len();
    let mut sizes: Vec<u64> = Vec::new();
    for k in 0..nproc {
        // A clone slot has no units: its memory is its template's, and its
        // own pages come from the template's pool.
        sizes.push(if is_clone_slot(k) { 0 } else { mem_units(k, images.get(k).and_then(|im| im.grant.as_ref())) });
    }
    // What is planned: each process with units, then each template's pool
    // (`who`: the process, and whether it is its pool).
    let mut who: Vec<(usize, bool)> = Vec::new();
    let mut plan: Vec<u64> = Vec::new();
    for k in 0..nproc {
        if let Some(&n) = sizes.get(k).filter(|&&n| n > 0) {
            who.push((k, false));
            plan.push(n);
        }
    }
    // One pool per base template that has clones (`pool=` on it), shared
    // by its clones and layers and theirs.
    for k in 0..nproc {
        if is_template(k) && !is_clone_slot(k) && (0..nproc).any(|j| j != k && base_of(j) == k) {
            who.push((k, true));
            plan.push(POOL_UNITS.get(k).map_or(1, |a| a.load(Ordering::Relaxed)).max(1));
        }
    }
    let unit = mmu::APP_SIZE >> 20;
    for k in 0..nproc {
        let t = tenant_of(k);
        if let Some(cap) = tenant_word(t, "tenant_mem=") {
            let used = tenant_mib(&sizes, t);
            if used > cap {
                fatal(&format!("tenant {t}: its processes ask for {used} MiB, more than its tenant_mem={cap}"));
            }
        }
    }
    let mut runs = unit_runs();
    if runs.is_empty() {
        println!("core: no memory size from the firmware (device tree or UEFI memory map); assuming room for one unit per process");
        runs.push((0, (nproc as u64).min(mmu::TOTAL_UNITS)));
    }
    let free: u64 = runs.iter().fold(0u64, |a, &(lo, hi)| a.saturating_add(hi.saturating_sub(lo)));
    describe_memory(&runs, free);
    let Some(firsts) = mmu::plan_units(&plan, &runs) else {
        let want = plan.iter().fold(0u64, |a, &n| a.saturating_add(n));
        let largest = runs.iter().map(|&(lo, hi)| hi.saturating_sub(lo)).max().unwrap_or(0);
        fatal(&format!(
            "the processes ask for {} MiB of memory units, the machine has room for {} MiB ({} MiB in its largest run; QEMU -m {}M or more)",
            want.saturating_mul(unit),
            free.saturating_mul(unit),
            largest.saturating_mul(unit),
            want.saturating_mul(unit).saturating_add(128)
        ));
    };
    let mut pools: Vec<(usize, u64, u64)> = Vec::new();
    for ((&(k, pool), &first), &n) in who.iter().zip(firsts.iter()).zip(plan.iter()) {
        if pool {
            pools.push((k, first, n));
            continue;
        }
        if k >= MAX_PROCS {
            continue;
        }
        unsafe { (*core::ptr::addr_of_mut!(UNITS))[k % MAX_PROCS] = (first, n) };
        let pb = mmu::APP_PHYS0.saturating_add(first.saturating_mul(mmu::APP_SIZE));
        let pe = pb.saturating_add(n.saturating_mul(mmu::APP_SIZE));
        if pb >= 0x1_0000_0000 {
            println!("ok    memory: process {k}'s units are at {pb:#x}..{pe:#x}, above 4 GiB");
        } else if pe > 0x1_0000_0000 {
            println!("ok    memory: process {k}'s units are at {pb:#x}..{pe:#x}, {} MiB of them above 4 GiB", pe.saturating_sub(0x1_0000_0000) >> 20);
        }
        // Only a size that was asked for: the default is every process's.
        let from = if images.get(k).and_then(|im| im.grant.as_ref()).is_some_and(|g| g.mem_units > 0) {
            Some("signed manifest")
        } else {
            cmd_word(k, "mem=").map(|_| "mem=")
        };
        if let Some(from) = from {
            println!("ok    memory: process {k} has {} MiB ({n} unit{}, {from})", n.saturating_mul(unit), if n == 1 { "" } else { "s" });
        }
    }
    // Once per tenant: at its first process that states tenant_mem=.
    for k in 0..nproc {
        let t = tenant_of(k);
        if cmd_word(k, "tenant_mem=").is_none() || (0..k).any(|j| tenant_of(j) == t && cmd_word(j, "tenant_mem=").is_some()) {
            continue;
        }
        let used = tenant_mib(&sizes, t);
        println!("ok    memory: tenant {t} holds {used} MiB of its tenant_mem={} MiB", tenant_word(t, "tenant_mem=").unwrap_or(0));
    }
    pools
}

/// Say what RAM the firmware gave, and how much of it is process memory:
/// every free 64 MiB unit from the end of the core's memory up, below and
/// above 4 GiB. `report.py` and the nightly images' reports read this line.
fn describe_memory(runs: &[(u64, u64)], free: u64) {
    let ram = ram_runs();
    let total: u64 = ram.iter().fold(0u64, |a, &(s, e)| a.saturating_add(e.saturating_sub(s)));
    let high: u64 = ram.iter().fold(0u64, |a, &(s, e)| a.saturating_add(e.saturating_sub(s.max(0x1_0000_0000))));
    let unit_hi = |lo: u64, hi: u64| {
        let first_high = 0x1_0000_0000u64.saturating_sub(mmu::APP_PHYS0) / mmu::APP_SIZE;
        hi.saturating_sub(lo.max(first_high))
    };
    let free_high: u64 = runs.iter().fold(0u64, |a, &(lo, hi)| a.saturating_add(unit_hi(lo, hi)));
    let mib = |u: u64| u.saturating_mul(mmu::APP_SIZE >> 20);
    println!(
        "ok    resources: RAM {} MiB ({} MiB above 4 GiB) in {} run(s); process memory {} MiB ({} units, {} MiB of them above 4 GiB); the core keeps {} MiB",
        total >> 20,
        high >> 20,
        ram.len(),
        mib(free),
        free,
        mib(free_high),
        (mmu::CORE_END - mmu::CORE_START) >> 20
    );
    for &(lo, hi) in runs.iter().take(8) {
        println!(
            "core:   units {lo}..{hi}: {:#x}..{:#x}",
            mmu::APP_PHYS0.saturating_add(lo.saturating_mul(mmu::APP_SIZE)),
            mmu::APP_PHYS0.saturating_add(hi.saturating_mul(mmu::APP_SIZE))
        );
    }
}

/// Say how many of the cores the firmware lists are running (the MADT's
/// enabled GICC structures, or the device tree's `/cpus`): every one, or
/// as many as the core starts (`arch::MAX_CORES`).
fn describe_cpus(running: usize) {
    let listed = match hw::Acpi::from_blob(dtb()) {
        Some(a) => {
            // Arm's tables list GIC CPU interfaces, a PC's local APICs.
            let mut n = 0usize;
            a.cpus(|_| n = n.saturating_add(1));
            a.lapics(|_| n = n.saturating_add(1));
            n
        }
        None => fdt::cpus(dtb()),
    };
    if listed == 0 {
        println!("ok    resources: CPU {running} core(s) running (the firmware lists none)");
    } else if running >= listed {
        println!("ok    resources: CPU {running} of {listed} cores running: all of them");
    } else {
        println!(
            "core: resources: CPU {running} of {listed} cores running; the core starts at most {} (the rest stay off)",
            arch::MAX_CORES
        );
    }
}

/// What a PCI function is, from its ids and class code, for the report.
fn pci_what(vendor: u16, device: u16, class: u32) -> &'static str {
    match (vendor, device) {
        (0x1af4, 0x1000 | 0x1041) => "virtio network card",
        (0x1af4, 0x1001 | 0x1042) => "virtio disk",
        (0x1af4, 0x1005 | 0x1044) => "virtio entropy source",
        (0x1d0f, 0xec20 | 0xec21 | 0x0ec2) => "AWS ENA network card",
        _ => match class >> 8 {
            0x0108 => "NVMe disk controller",
            0x0700 => "serial port (16550)",
            0x0200 => "Ethernet controller",
            0x0604 => "PCI bridge",
            0x0600 => "host bridge",
            0x0100..=0x01ff => "storage controller",
            _ => "device",
        },
    }
}

/// The machine's IPv4 address, before the network is used: `ip=A.B.C.D/N`
/// (and `gw=A.B.C.D`, default the subnet's first address) on process 0's
/// command line; else, on QEMU, user networking's fixed 10.0.2.15/24 via
/// 10.0.2.2; else (an AWS instance), or with `ip=dhcp`, from DHCP. No
/// address on a machine that needs one ends the run.
fn net_address(d: &mut phy::VirtioNet) {
    let show = |a: [u8; 4]| format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]);
    let ip = cmd_word(0, "ip=");
    let gw = cmd_word(0, "gw=");
    match ip.as_deref() {
        Some(w) if w != "dhcp" => {
            let Some((a, n)) = dhcp::parse_cidr(w) else { fatal(&format!("ip={w} is not A.B.C.D/N")) };
            let first = (u32::from_be_bytes(a) & u32::MAX.checked_shl(32u32.saturating_sub(n as u32)).unwrap_or(0)).wrapping_add(1).to_be_bytes();
            let g = match gw.as_deref() {
                Some(g) => dhcp::parse_ip(g).unwrap_or_else(|| fatal(&format!("gw={g} is not A.B.C.D"))),
                None => first,
            };
            netstack::set_address(a, n, g);
            println!("ok    address: {}/{n}, gateway {} (ip=, gw=)", show(a), show(g));
        }
        None if hw::on_qemu() => {
            println!("ok    address: {}/24, gateway {} (QEMU user networking)", show(netstack::QEMU_IP), show(netstack::QEMU_GATEWAY));
        }
        _ => match dhcp::lease(d) {
            Ok(l) => {
                netstack::set_address(l.ip, l.prefix, l.gw);
                println!("ok    address: {}/{}, gateway {}, from DHCP (server {})", show(l.ip), l.prefix, show(l.gw), show(l.server));
            }
            Err(why) => fatal(&format!("network address: {why}")),
        },
    }
}

/// Say every function the core reaches on the PCI host: on bus 0, and
/// behind each root port (`hw::PciHost::function`, which sets the port up).
fn describe_pci() {
    let Some(host) = hw::pci_host() else { return };
    let mut bus = unsafe { hw::Bus::guest() };
    let mut n = 0usize;
    for slot in 0..32u8 {
        let Some((v, d, class, hdr)) = host.bus0_id(&mut bus, slot) else { continue };
        if class >> 8 == 0x0600 {
            continue;
        }
        if hdr == 1 {
            match host.function(&mut bus, slot) {
                Some(f) => {
                    let c = f.cfg_r32(&mut bus, 0x08) >> 8;
                    println!(
                        "ok    pci: 00:{slot:02x}.0 root port {v:04x}:{d:04x}, bus {:02x} behind it: {:02x}:00.0 {:04x}:{:04x} {} (class {c:06x})",
                        f.bus, f.bus, f.vendor, f.device, pci_what(f.vendor, f.device, c)
                    );
                    n = n.saturating_add(1);
                }
                None => println!("core: pci: 00:{slot:02x}.0 root port {v:04x}:{d:04x}, nothing the core reaches behind it"),
            }
        } else {
            println!("ok    pci: 00:{slot:02x}.0 {v:04x}:{d:04x} {} (class {class:06x})", pci_what(v, d, class));
            n = n.saturating_add(1);
        }
    }
    println!("ok    resources: PCI {n} device(s) reached (bus 0 and behind root ports)");
}

/// The MiB tenant `t`'s processes ask for, of `sizes` (units per process).
fn tenant_mib(sizes: &[u64], t: u8) -> u64 {
    let unit = mmu::APP_SIZE >> 20;
    let mut mib = 0u64;
    for j in 0..sizes.len() {
        if tenant_of(j) == t {
            mib = mib.saturating_add(sizes.get(j).copied().unwrap_or(0).saturating_mul(unit));
        }
    }
    mib
}

/// Is there an ELF image, or a bundle, staged for process `k`?
fn has_image(k: usize) -> bool {
    let Some(base) = image_base(k) else { return false };
    let img = unsafe { core::slice::from_raw_parts(base as *const u8, 64) };
    img.starts_with(b"\x7fELF\x02") || img.get(..8) == Some(&bundle::MAGIC[..])
}

fn le<const N: usize>(img: &[u8], o: usize) -> Option<[u8; N]> {
    img.get(o..o.checked_add(N)?)?.try_into().ok()
}

/// Parse and check process `k`'s staged image.
fn parse_image(k: usize) -> Result<Image, String> {
    let base = image_base(k).ok_or_else(|| format!("no image slot for process {k}"))?;
    let slot: &'static [u8] = unsafe { core::slice::from_raw_parts(base as *const u8, slot_size(k)) };
    let bad = |what: &str| format!("process {k}: {what}");
    // A signed bundle: the verified check (`bundle::admit`) decides, and
    // only the payload it vouches for is parsed as the ELF.
    let (img, grant) = if slot.starts_with(&bundle::MAGIC) {
        let Some(key) = RELEASE_KEY else { return Err(bad("bundle refused: this core has no release key")) };
        match bundle::admit(slot, &key, BUNDLE_LIMITS) {
            Ok(a) => {
                println!("ok    bundle: process {k}: HSS/LMS signature valid for the release key; version {}, heap {} KiB, memory {} units, ports {:?}, {} bytes", a.version, a.heap_kib, a.mem_units, a.ports, a.payload_len);
                let img = slot.get(a.payload_at..a.payload_at.saturating_add(a.payload_len)).ok_or_else(|| bad("bundle payload outside its slot"))?;
                (img, Some(a))
            }
            Err(why) => return Err(bad(&format!("bundle refused: {why:?}"))),
        }
    } else {
        // A core with a release key runs at boot only what that key signed.
        // A plain program in a slot is refused like a bundle with a bad
        // signature: started, it would run without any signature at all.
        if RELEASE_KEY.is_some() {
            return Err(bad("refused: not a signed bundle, and this core starts only what its release key signed"));
        }
        (slot, None)
    };
    image_from(img, grant).map_err(|why| bad(&why))
}

/// Check an image (verified: `elf::check`) and work out each page's final
/// permission. The same check runs at boot and for a control task's LOAD,
/// so nothing here may panic.
fn image_from(img: &'static [u8], grant: Option<bundle::Admitted>) -> Result<Image, String> {
    let (plan, want) = plan_of(img)?;
    let elf::Plan { entry, phdr, phent, phnum, image_end, segs } = plan;
    Ok(Image { img, entry, phdr, phent, phnum, image_end, segs, grant, want })
}

/// The checked plan of an image, and each page's final permission.
fn plan_of(img: &[u8]) -> Result<(elf::Plan, Vec<u8>), String> {
    let plan = elf::check(img).map_err(|why| format!("not a program this core loads ({why:?})"))?;
    let mut want = alloc::vec![mmu::P_NONE; mmu::UNIT_PAGES as usize];
    for s in &plan.segs {
        // elf::check: APP_START <= vaddr and vaddr + memsz <= APP_END.
        let lo = s.vaddr.saturating_sub(mmu::APP_START) / 4096;
        let hi = s.vaddr.saturating_add(s.memsz).saturating_sub(mmu::APP_START).div_ceil(4096);
        for i in lo..hi {
            let Some(w) = want.get_mut(i as usize) else { break };
            *w = match (*w, s.perm) {
                (mmu::P_NONE, p) => p,
                (a, b) if a == b => a,
                (mmu::P_R, b) | (b, mmu::P_R) => b,
                _ => return Err(format!("page {:#x} would be writable and executable (W^X)", mmu::APP_START.wrapping_add(i.wrapping_mul(4096)))),
            };
        }
    }
    Ok((plan, want))
}

/// Process `k`'s argv and, if given, the TCP ports it may bind
/// (`net=8080,8081` as the first word). Staged text, NUL-terminated.
/// A `heap=<KiB>` on process `k`'s command line: a smaller share of the
/// core's heap than the even split.
fn heap_kib(k: usize) -> Option<usize> {
    cmd_word(k, "heap=")?.parse().ok()
}

/// An `out=IP:PORT,...` word: the only destinations process `k` may open
/// outgoing TCP connections to (none without it). Each as `policy::dest`.
fn out_list(w: &str) -> Vec<u64> {
    w.split(',')
        .filter_map(|d| {
            let (ip, port) = d.split_once(':')?;
            let mut o = [0u8; 4];
            let mut it = ip.split('.');
            for b in o.iter_mut() {
                *b = it.next()?.parse().ok()?;
            }
            if it.next().is_some() {
                return None;
            }
            let port: u16 = port.parse().ok()?;
            Some((u32::from_be_bytes(o) as u64) << 16 | port as u64)
        })
        .collect()
}

fn cmdline(k: usize) -> (Vec<String>, Option<Vec<u16>>, Option<Vec<u64>>) {
    let mut words: Vec<String> = Vec::new();
    let mut ports = None;
    let mut outs = None;
    if let Some(text) = cmd_text(k) {
        let cap = !LINUX || text.split_whitespace().any(|w| w == "abi=cap");
        let mut first = true;
        for w in text.split_whitespace() {
            match w.strip_prefix("net=") {
                Some(list) if first => ports = Some(list.split(',').filter_map(|p| p.parse().ok()).collect()),
                _ if w.starts_with("out=") => outs = w.strip_prefix("out=").map(out_list),
                _ if w == "tcp=own" => {} // read by `load`: the app runs its own TCP; not part of its argv
                // A capability task's directories (`dirs_setup`); on a Linux
                // task `dir=` is the program's own argument (sqlrep, objstore).
                _ if w.starts_with("dir=") && cap => {}
                _ if w.starts_with("restarts=") || w.starts_with("backoff=") || w.starts_with("heap=") || w.starts_with("image=") || w.starts_with("slot=") || w.starts_with("scratch=") || w.starts_with("disk=") || w.starts_with("tenant_") || w.starts_with("vol=") || region_mib(w).is_some() || w.starts_with("env=") || w.starts_with("mem=") || w.starts_with("core=") || w.starts_with("lockstats=") || w.starts_with("netpoll=") || w.starts_with("yield_us=") || w.starts_with("task_cpu=") || w.starts_with("run_cpu_ms=") || w.starts_with("cpu_report_s=") || w.starts_with("ip=") || w.starts_with("gw=") || w.starts_with("deadline=") || w.starts_with("clock_us=") || w.starts_with("abi=") || w.starts_with("listen=") || w.starts_with("link=") || w.starts_with("template=") || w.starts_with("clone_of=") || w.starts_with("pool=") || w.starts_with("runs=") || w.starts_with("tenant=") || w.starts_with("reuse=") || w.starts_with("shared=") || w.starts_with("builder=") || w.starts_with("runner=") || w.starts_with("tenants=") || w.starts_with("idle_ms=") || w.starts_with("store=") => {} // read by `tenant_of`, `heap_kib`, `image_base`, `disk_cap`, `tenant_word`, the volumes, `load_app`, `homes`, `net_address`, `deadline_setup`
                _ => words.push(String::from(w)),
            }
            first = false;
        }
    }
    if words.is_empty() {
        words.push(String::from("app"));
    }
    (words, ports, outs)
}

/// Load process `k` (its address space must be the active one, with its
/// window open) and give it a fresh run: image, stack, brk and mmap state,
/// empty overlay, no sockets. `None` if a segment or the stack could not be
/// placed (the checks at boot mean it always can).
// What `load_app` relies on to keep `PageMap::set` inside its contract
// (lo <= hi <= the window's pages): a program and the stack lie in the first
// unit, which every window has, and that unit is UNIT_PAGES pages.
const _: () = assert!(
    elf::APP_END - mmu::APP_START == mmu::UNIT_PAGES * 4096
        && mmu::APP_SIZE == mmu::UNIT_PAGES * 4096
        && mmu::APP_START <= linux::STACK_BOTTOM
        && linux::STACK_BOTTOM <= linux::STACK_TOP
        && linux::STACK_TOP <= elf::APP_END
);

fn load_app(held: Held, k: usize, im: &Image) -> Option<(Ctx, linux::Proc)> {
    // The window is open read-write here (`open_window`): place the segments.
    for s in &im.segs {
        let bytes = im.img.get(s.off..s.off.checked_add(s.filesz)?)?;
        if !sys::load_segment(crate::cur_pm(), s.vaddr, s.memsz, bytes) {
            return None;
        }
        // Mapped read-write in the open window: clean it to the point of
        // unification, so that instruction fetches see what was written.
        arch::clean_dcache(s.vaddr, s.memsz);
    }
    // And the vDSO, unless the program put something on its page itself.
    // (A capability task gets none: it reads its clocks through the
    // capability ABI, and nothing of Linux is in its memory.)
    let vdso = !cap_only(k)
        && im.want.get(vdso::PAGE_INDEX as usize) == Some(&mmu::P_NONE)
        && vdso::image().is_some_and(|page| sys::load_segment(crate::cur_pm(), vdso::ADDR, 4096, &page));
    if vdso {
        arch::clean_dcache(vdso::ADDR, 4096);
    }
    // Then give every page its final permission, and the stack read-write.
    let pm = pm_of(k)?;
    let mut i = 0usize;
    while i < im.want.len().min(mmu::UNIT_PAGES as usize) {
        let p = im.want[i];
        let mut j = i + 1;
        while j < im.want.len().min(mmu::UNIT_PAGES as usize) && im.want[j] == p {
            j += 1;
        }
        pm.set(i as u64, j as u64, p.min(mmu::P_RX));
        i = j;
    }
    let (slo, shi) = ((linux::STACK_BOTTOM - mmu::APP_START) / 4096, (linux::STACK_TOP - mmu::APP_START) / 4096);
    pm.set(slo, shi, mmu::P_RW);
    if vdso {
        pm.set(vdso::PAGE_INDEX, vdso::PAGE_INDEX + 1, mmu::P_RX);
    }
    // The rest of a larger window is mmap area: nothing there until mmap.
    // Above it, the scratch region (if any) stays read-write: the core
    // keeps the overlay's bytes there.
    let all = pm.n_pages();
    let scratch = scratch_bytes(k).min(all.saturating_sub(mmu::UNIT_PAGES).saturating_mul(4096));
    let scratch_lo = all.saturating_sub(scratch / 4096);
    pm.set(mmu::UNIT_PAGES, scratch_lo, mmu::P_NONE);
    pm.set(scratch_lo, all, mmu::P_RW);
    install(k, 0, all);
    // Inner-shareable: no core may run stale instructions from this region.
    // The segments were written through the data cache (`arch::clean_dcache`
    // above has pushed them out to where instruction fetches look);
    // QEMU's own emulation has no caches and needs neither step.
    user::code_written();
    let (args, mut ports, outs) = cmdline(k);
    if let Some(g) = &im.grant {
        ports = Some(g.ports.clone()); // the signed manifest, not the command line
    }
    // A lambda's copies run their own TCP on their group's port.
    let own_tcp = cmd_word(k, "tcp=").as_deref() == Some("own") || args.iter().any(|a| a.starts_with("lambda="));
    let mut proc = linux::Proc::new(held, im.image_end, pm.window_end().saturating_sub(scratch), arch::now_us() ^ (k as u64) << 40, own_tcp, args, ports, outs, k as u8, tenant_of(k), disk_cap(k));
    for path in cmd_words(k, "env=") {
        // The names only, never the values: they may be secrets.
        match proc.load_env(&path) {
            Ok(n) => println!("core: process {k}: {n} environment variables from {path}"),
            Err(why) => println!("core: process {k}: environment file {path} not loaded: {why}"),
        }
    }
    if cap_only(k) {
        proc.grant_listeners(links::listeners_of(k as u8));
        proc.grant_dirs(dirs_of(k));
    }
    let sp = proc.initial_stack(held, im.phdr, im.phent, im.phnum, im.entry, vdso.then_some(vdso::ADDR))?;
    Some((Ctx::start(im.entry, sp), proc))
}

// ------------------------------------------------------------- syscalls --

mod nr {
    pub const EXIT: u64 = 0;
    pub const WRITE: u64 = 1;
    pub const RECV: u64 = 2;
    pub const SEND: u64 = 3;
    pub const INFO: u64 = 4;
    /// x86-64 only: the rate of the time stamp counter in kHz, which a
    /// program cannot read from the processor as it can on aarch64.
    #[cfg(target_arch = "x86_64")]
    pub const TSC_KHZ: u64 = 5;
    /// LOAD(target, image, len), Linux ABI (`svc #0`): a control task puts
    /// a new program into one of its own tenant's processes.
    pub const LOAD: u64 = 0x1200;
    /// LOGS(target, buf, len, cursor), Linux ABI: a control task reads one
    /// of its own tenant's processes' logs (`Core::logs`).
    pub const LOGS: u64 = 0x1201;
    /// STATS(target, buf, len), Linux ABI: a control task reads the state
    /// and counters of one of its own tenant's processes (`Core::stats`).
    pub const STATS: u64 = 0x1202;
    /// TNONCE(buf), Linux ABI: a control task gets a fresh 16-byte nonce for
    /// a registry tenant to sign a request for its log over (`Core::tnonce`).
    pub const TNONCE: u64 = 0x1203;
    /// TLOGS(req, req_len, buf, len), Linux ABI: a control task relays a
    /// registry tenant's signed request for its log (`Core::tlogs`).
    pub const TLOGS: u64 = 0x1204;
    /// TSHIP(line, buf, len, cursor), Linux ABI: the log shipper (or the
    /// tenant's own control task) reads registry tenant `line`'s log
    /// (`Core::tship`).
    pub const TSHIP: u64 = 0x1205;
    /// CODEWANT(buf, len): the code loader learns which registry tenants'
    /// code is wanted or held (`Core::codewant`). Capability ABI only.
    pub const CODEWANT: u64 = 0x1206;
    /// CODE(line, head, files, len): the code loader hands registry tenant
    /// `line` its code (`Core::code`). Capability ABI only.
    pub const CODE: u64 = 0x1207;
}

/// The fields of a STATS answer, 8 bytes each, little-endian, in order.
/// New fields go at the end; a caller with a shorter buffer gets a prefix.
pub const STATS_FIELDS: usize = 18;

// ---------------------------------------------------------- scratch disk --

/// A process's scratch region: the top `scratch=<MiB>` of its window, in
/// its own memory units. The bytes of its overlay files live there, in
/// 4 KiB blocks, instead of in the core's heap (`pages::Backing`), so the
/// scratch disk can be as large as the memory the process is given.
///
/// The region is mapped read-write in the process's window like the rest
/// of its memory (the core reaches it through the window, as it does every
/// byte of process memory), but lies above its mmap area, so `mmap` never
/// hands it out. The process can scribble on it: those are its own files'
/// bytes and nothing else. Which blocks are in use is recorded here, in the
/// core's memory, and what the files are (names, sizes, which block is
/// which) stays in the core's heap.
struct Scratch {
    /// The region's first address in the window, and its 4 KiB blocks.
    base: u64,
    blocks: usize,
    /// One bit per block: in use.
    used: Vec<u64>,
    /// Where to look for a free block next.
    hint: usize,
}

/// By process. Read and written only under the lock (`BKL`).
static mut SCRATCH: [Option<Scratch>; MAX_PROCS] = [const { None }; MAX_PROCS];

/// The bytes of process `k`'s scratch region (`scratch=<MiB>`; 0: none).
fn scratch_bytes(k: usize) -> u64 {
    cmd_word(k, "scratch=").and_then(|v| v.parse::<u64>().ok()).map_or(0, |mib| mib.saturating_mul(1 << 20))
}

/// Where process `k`'s scratch region starts in its window (`u64::MAX`: it
/// has none). Fixed at boot (`plan_scratch`).
fn scratch_base(k: usize) -> u64 {
    unsafe { (*core::ptr::addr_of!(SCRATCH)).get(k).and_then(|s| s.as_ref()).map_or(u64::MAX, |s| s.base) }
}

/// Set up each process's scratch region (after `plan_memory`): it must
/// leave the first unit, where the program, heap and stack are, alone.
fn plan_scratch(nproc: usize) {
    for k in 0..nproc.min(MAX_PROCS) {
        let bytes = scratch_bytes(k);
        if bytes == 0 {
            continue;
        }
        let window = units(k).1.saturating_mul(mmu::APP_SIZE);
        if bytes > window.saturating_sub(mmu::APP_SIZE) {
            fatal(&format!(
                "process {k}: scratch={} needs mem={} or more (the scratch region is in the process's own memory, above its first 64 MiB)",
                bytes >> 20,
                (bytes >> 20).saturating_add(64).div_ceil(64).saturating_mul(64)
            ));
        }
        let blocks = (bytes / 4096) as usize;
        let s = Scratch {
            base: mmu::APP_START.saturating_add(window).saturating_sub(bytes),
            blocks,
            used: alloc::vec![0u64; blocks.div_ceil(64)],
            hint: 0,
        };
        if let Some(slot) = unsafe { (*core::ptr::addr_of_mut!(SCRATCH)).get_mut(k) } {
            *slot = Some(s);
        }
        println!(
            "ok    scratch: process {k} keeps its files' bytes in {} MiB of its own memory (not in the core's heap); {} MiB of its window is left for the program",
            bytes >> 20,
            window.saturating_sub(bytes) >> 20
        );
    }
}

/// `pages::Backing::alloc`: a zeroed block from the running process's
/// scratch region. Under the lock, in a system call of that process, so its
/// window is the one mapped.
fn scratch_alloc() -> Option<(*mut u8, u8)> {
    let k = active();
    let s = unsafe { (*core::ptr::addr_of_mut!(SCRATCH)).get_mut(k)?.as_mut()? };
    let words = s.used.len();
    for step in 0..words {
        let w = (s.hint.wrapping_add(step)) % words.max(1);
        let Some(bits) = s.used.get_mut(w) else { continue };
        if *bits == u64::MAX {
            continue;
        }
        let bit = (!*bits).trailing_zeros() as usize;
        let i = w.saturating_mul(64).saturating_add(bit);
        if i >= s.blocks {
            continue;
        }
        *bits |= 1u64 << (bit % 64);
        s.hint = w;
        let at = s.base.saturating_add((i as u64).saturating_mul(4096)) as *mut u8;
        // SAFETY: block `i` of the region, which `load_app` mapped read-write
        // in `k`'s window, and `k`'s tables are the active ones.
        unsafe { core::ptr::write_bytes(at, 0, 4096) };
        return Some((at, k as u8));
    }
    None
}

/// `pages::Backing::live`: `owner`'s window is the one mapped on this core.
fn scratch_live(owner: u8) -> bool {
    active() == owner as usize
}

/// `pages::Backing::free`: the block is free again. Touches only the record.
fn scratch_free(at: *mut u8, owner: u8) {
    let Some(s) = (unsafe { (*core::ptr::addr_of_mut!(SCRATCH)).get_mut(owner as usize).and_then(|s| s.as_mut()) }) else { return };
    let Some(off) = (at as u64).checked_sub(s.base) else { return };
    let i = (off / 4096) as usize;
    if i >= s.blocks {
        return;
    }
    if let Some(bits) = s.used.get_mut(i / 64) {
        *bits &= !(1u64 << (i % 64));
    }
}

static SCRATCH_BACKING: pages::Backing = pages::Backing { alloc: scratch_alloc, live: scratch_live, free: scratch_free };

/// The bytes of log the core keeps per process.
const LOG_BYTES: usize = 32 * 1024;

/// A process's log: the last `LOG_BYTES` of what it wrote to stdout and
/// stderr, and the core's lines about it (each restart and why), in a ring
/// with no lock (`tlog::Ring`). It survives the process's restarts (that is
/// when it is most wanted). A runner or builder running for a registry
/// tenant writes to that tenant's log instead (`log_write`, `tlog.rs`).
static LOGS: [tlog::Ring<LOG_BYTES>; MAX_PROCS] = [const { tlog::Ring::new() }; MAX_PROCS];

/// Append `b` to process `k`'s log, from any core, with no lock.
pub fn proc_log(k: usize, b: &[u8]) {
    if let Some(l) = LOGS.get(k) {
        l.append(b);
    }
}

/// Bytes ever written to process `k`'s log.
fn log_total(k: usize) -> u64 {
    LOGS.get(k).map_or(0, |l| l.total())
}

/// Up to `max` bytes of process `k`'s log from byte `cursor` (or from the
/// oldest byte still kept, if that is later): where they start, and them.
/// From any core, with no lock.
fn log_read(k: usize, cursor: u64, max: usize) -> (u64, Vec<u8>) {
    match LOGS.get(k) {
        Some(l) => l.read(cursor, max),
        None => (cursor, Vec::new()),
    }
}

/// The registry tenant (its line in the file) and run slot `k` acts for
/// now, if it is a runner or builder running a registry layer.
fn acting_for(k: usize) -> Option<(usize, u64)> {
    match role(k) {
        ROLE_BUILDER => Some((registry::index_of(building(k)?)?, tlog::BUILD)),
        ROLE_RUNNER => {
            let t = template_of(k).filter(|&t| t >= MAX_PROCS)?;
            Some((registry::index_of(t)?, SLOT_RUN.get(k)?.load(Ordering::Acquire)))
        }
        _ => None,
    }
}

/// The run number of each runner's current run of a registry layer.
static SLOT_RUN: [AtomicU64; MAX_PROCS] = [const { AtomicU64::new(0) }; MAX_PROCS];

/// A line of the core's about slot `k`'s run: to the registry tenant's log
/// it runs for, else to its own.
fn core_note(k: usize, text: &str) {
    match acting_for(k) {
        Some((e, run)) => tlog::core_line(e, run, text),
        None => proc_log(k, format!("[core] {text}\n").as_bytes()),
    }
}
const EFAULT: u64 = u64::MAX;

const MAX_THREADS: usize = threads::MAX_THREADS;

/// Each thread's saved registers, by thread slot. A slot is touched by the
/// core its thread is running on (the verified table puts it on one core at
/// a time), or under the lock while the thread is on no core; so it lives
/// outside the locked core state.
static mut CTXS: [Ctx; MAX_THREADS] = [const { Ctx::ZERO }; MAX_THREADS];

/// Where a thread number that is not a slot (never: the verified table
/// hands out only slots below MAX_THREADS) would have its registers.
static mut NO_CTX: Ctx = Ctx::ZERO;

/// Thread `i`'s registers.
fn ctx(i: usize) -> &'static mut Ctx {
    unsafe {
        match (*core::ptr::addr_of_mut!(CTXS)).get_mut(i) {
            Some(c) => c,
            None => &mut *core::ptr::addr_of_mut!(NO_CTX),
        }
    }
}

/// The core's per-thread bookkeeping that the verified table does not need.
#[derive(Clone, Copy)]
struct Tinfo {
    /// CLONE_CHILD_CLEARTID / set_tid_address: zeroed and woken at exit.
    clear_tid: u64,
    /// Time at EL0 since the last syscall: the watchdog counts only the time
    /// the thread actually ran, not time spent waiting for its turn.
    cpu_us: u64,
    slice_start: u64,
    /// While waiting: when to give up (`u64::MAX`: never).
    deadline: u64,
    /// The wait is a sleep (no futex): a timeout is success, not ETIMEDOUT.
    sleeping: bool,
    /// Its last call would have blocked (`TNext::Retry`) when the core's
    /// progress count was this: it is not tried again until the count moves
    /// or `retry_at` passes (`u64::MAX`: not parked on a retry).
    retry_gen: u64,
    retry_at: u64,
    /// Since when it has been able to run without running (`u64::MAX`: it
    /// cannot, or the scheduler has not looked since it could): set when it
    /// is parked ready, else the first time the scheduler finds it able
    /// (`Sched::able_since`).
    ready_at: u64,
    /// Its last system call's number (for the report when a container
    /// runs out of thread slots).
    last_call: u64,
}
const TINFO0: Tinfo = Tinfo {
    clear_tid: 0,
    cpu_us: 0,
    slice_start: 0,
    deadline: u64::MAX,
    sleeping: false,
    retry_gen: u64::MAX,
    retry_at: 0,
    ready_at: u64::MAX,
    last_call: u64::MAX,
};

/// A thread whose call would block is tried again at least this often even
/// when nothing seems to have changed (a safety net for a missed event).
/// Every event that can unblock a call counts as progress (a call that
/// returns, anything the network poll takes in), and a call with a
/// deadline of its own gives it (`wait_deadline`), so this
/// is only ever the wait for an event that was missed. At 10 ms it woke an
/// idle machine a hundred times a second per waiting process.
const RECHECK_US: u64 = 100_000;

/// How a container ends once its last thread is off every core.
enum End {
    Restart(String),
    Exit(u64),
    /// A template froze itself (`Core::freeze`).
    Freeze,
}

/// A thread's syscall, done.
enum TNext {
    Ret(u64),
    /// Back to the end of the queue (`sched_yield`, or a call that would block: retried).
    Yield(u64),
    Retry,
    /// Now waiting (futex or sleep): its return value is already in place.
    Block,
    ExitThread(u64),
    ExitGroup(u64),
    /// A template freezes (`kill(getpid(), SIGSTOP)`, its only thread).
    Freeze,
}

/// Thread ids are slot + 1 (0 is not a tid).
fn tid(i: usize) -> u64 {
    (i as u64).saturating_add(1)
}

struct Process {
    /// Its staged image, checked at boot.
    image: Image,
    /// It runs its own TCP (`tcp=own` on its command line, or a lambda):
    /// the frames for its ports come to it (`netstack::own_take`).
    own_tcp: bool,
    /// The ports its record allows it (`linux::Proc::allowed_ports`), kept
    /// here for other cores (a lambda pool's group port is held with its
    /// leader's): the record itself is its own core's (`PROCS`).
    ports: Option<Vec<u16>>,
    last_fault: String,
    /// getpid: the tid of its first thread.
    pid: u64,
    /// A new program from its tenant's control task, loaded into its image
    /// slot: its core stops it and starts it again with it (`apply_load`).
    load_pending: Option<String>,
    /// Why it is ending (restart or exit), while its threads come off their
    /// core before its memory is wiped or released (`life::Phase::Ending`).
    ending: Option<End>,
    /// Where it is in its lifecycle, and its restart count, crash streak and
    /// trial (verified, `src/life.rs`).
    life: life::Life,
    /// A copy of a lambda task (`lambda=PORT`): it shares the port with the
    /// other copies of its task and tenant (a port group, verified
    /// `netown::Groups`), keeps its memory between requests, and is wiped
    /// only when it restarts.
    lambda: Option<u16>,
    /// Its tenant (`tenant=T`; its own number if not given).
    tenant: u8,
    /// Being reloaded (`life::Phase::Reloading`) and has said it waits for
    /// the blocks it took from its reserve segment to be freed, or for its
    /// memory to be wiped a few chunks at a time (`claim_step`: a core with
    /// nothing to run wipes the next chunk, `idle`, and the scheduler does
    /// it between threads, `chores`, once it has waited `WIPE_LATE_US`).
    heap_told: bool,
    /// The program it ran before the last LOAD, still in its image slot
    /// beside the current one (`Core::load`), for a rollback.
    prev_image: Option<Image>,
    /// Fuzz build only: coverage and the last call (`fuzz.rs`).
    #[cfg(feature = "fuzz")]
    fz: fuzz::ProcFuzz,
}

/// Everything the cores share but the scheduler's own state (`Sched`).
/// Held only under `BKL`.
struct Core {
    /// The network stack on the device, if QEMU gave us one.
    net: Option<netstack::NetStack>,
    procs: Vec<Process>,
    /// Verified, fixed at boot: each process's tenant, role and image slot;
    /// the gate for LOAD (`envelope::Envelopes::may_load`).
    env: envelope::Envelopes,
    /// Verified: the nonces given to control tasks for registry tenants'
    /// signed log requests, each good once (`logauth.rs`).
    nonces: logauth::Nonces,
    /// The GIC's number for the network card's interrupt line (`None`: no
    /// card, or a number this GIC does not have; idle cores then look at
    /// the card on a short timer, `NAP_US`).
    net_irq: Option<usize>,
    /// The network card's home core: the home of the first app that runs
    /// its own TCP, whose frames it takes in, or core 0. Only it looks at the
    /// card when it has nothing to run (`idle`) and is woken by the card
    /// when it sleeps (`sleep`); a busy core's calls look at the card on
    /// their way in, wherever they run.
    net_home: usize,
    /// Each template's registers where it froze (`Core::freeze`): where
    /// each of its clones' runs starts.
    frozen: Vec<Option<Ctx>>,
    /// Each template's record where it froze, taken off its core
    /// (`Core::frozen_now`): what each clone's record is made from, on any
    /// core (`linux::Proc::for_clone`).
    frozen_proc: Vec<Option<linux::Proc>>,
    /// The registry's layer store (`store=`), if it has one.
    store: Option<store::Store>,
}

/// The lock over the shared state (the device, the network stack, the
/// filesystem, the process records): a core holds it for a system call, for
/// starting and ending containers, and to look at the network when it has
/// nothing to run. `Core` can only be reached through the guard `BKL.lock()`
/// returns, so a core holds the lock whenever it touches shared state, and
/// never while its process runs at EL0: the compiler enforces both.
static BKL: rt::Locked<Core> = rt::Locked::new();

/// `BKL`, taken by the scheduler (`shared`). When the section ends it says
/// whether the loop has lifecycle work (`CHORES`), so no section can leave
/// that out of date.
struct Shared(rt::Guard<'static, Core>, u64);

impl core::ops::Deref for Shared {
    type Target = Core;
    fn deref(&self) -> &Core {
        &self.0
    }
}

impl core::ops::DerefMut for Shared {
    fn deref_mut(&mut self) -> &mut Core {
        &mut self.0
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.0.note_chores();
        if LOCKSTATS.load(Ordering::Relaxed) {
            lockstats_held(self.1);
        }
    }
}

/// Proof that this core holds `BKL`, for what the lock guards outside
/// `Core`: the entropy device and the volumes (the logs need none: `LOGS`).
/// The system call glue takes it to touch them (`entropy_locked`,
/// `crate::vol` through `sock.rs`). Made from a guard (`Core::held`,
/// `Big::held`), or at boot.
#[derive(Clone, Copy)]
pub struct Held(());

impl Held {
    /// # Safety
    /// Only while this core holds `BKL`, or at boot before any other core runs.
    pub unsafe fn assume() -> Held {
        Held(())
    }
}

impl Core {
    fn held(&self) -> Held {
        // SAFETY: `&self` is reached only through the guard (or at boot).
        unsafe { Held::assume() }
    }
}

/// `BKL` for one system call, taken only if the call needs it: a call that
/// touches nothing but its own process (its record in `PROCS`, its memory,
/// its threads) runs with no lock; one that reaches the network, the logs,
/// the entropy device or a volume takes the lock the first time it does
/// (`net`, `held`) and holds it to the end of the call.
pub struct Big {
    g: Option<Shared>,
    /// How long taking the lock waited (µs): not charged to the call's
    /// process as CPU (`cpu.rs`), since another core held it.
    waited_us: u64,
}

impl Drop for Big {
    fn drop(&mut self) {
        // The look before the lock was for this call's poll only.
        netstack::stale();
    }
}

impl Big {
    fn new() -> Big {
        Big { g: None, waited_us: 0 }
    }

    /// The lock, taken now if not yet (as everywhere in `run`, a core
    /// that cannot take it stops: `BKL` is set at boot, so it always can).
    fn take(&mut self) -> &mut Shared {
        if self.g.is_none() {
            let t0 = arch::now_us();
            let Some(g) = shared() else { halt() };
            self.waited_us = self.waited_us.saturating_add(arch::now_us().saturating_sub(t0));
            self.g = Some(g);
        }
        match self.g.as_mut() {
            Some(g) => g,
            None => halt(),
        }
    }

    /// The network stack (taking the lock), for a call that looks at the
    /// card (`NetStack::poll`). Before the lock, the card is
    /// looked at with none (`netstack::poll_card`: TCP segments go straight
    /// to their servers), so the call's own look under the lock is spared.
    pub fn net_polled(&mut self) -> &mut Option<netstack::NetStack> {
        // Only a look made here (or just before, `run`) spares the polls under
        // the lock; a call that already holds it looks under it.
        let mut moved = false;
        if self.g.is_none() && !netstack::fresh() {
            moved = netstack::poll_card();
            netstack::mark_fresh();
        }
        let net = &mut self.take().net;
        if let Some(n) = net.as_mut() {
            // What it handed on is progress, counted in this section (`run`).
            if moved {
                n.mark_moved();
            }
            // What it could not hand on (ARP, UDP, ICMP) is dealt with now,
            // whether or not the call polls.
            if netstack::stashed() {
                rt::as_core(|| n.poll());
            }
        }
        net
    }

    /// The network stack (taking the lock), for a call that does not look
    /// at the card.
    pub fn net(&mut self) -> &mut Option<netstack::NetStack> {
        &mut self.take().net
    }

    /// Proof of the lock (taking it).
    pub fn held(&mut self) -> Option<Held> {
        Some(self.take().held())
    }
}

/// Append to process `k`'s log, from a system call (no lock: `proc_log`);
/// or, for a runner or builder running for a registry tenant, to that
/// tenant's log, a line at a time (`tlog::write`).
pub fn log_write(k: usize, b: &[u8]) {
    match acting_for(k) {
        Some((e, run)) => tlog::write(k, e, run, b),
        None => proc_log(k, b),
    }
}

/// The entropy device, from a system call or a start: under the lock.
pub fn entropy_locked(_: Held, buf: &mut [u8], wait_us: u64) -> entropy::Fill {
    entropy::fill(buf, wait_us)
}

/// Thread `i` is off core `c` for good: in this core's own thread table, no
/// lock. `Some(k)` if it was container `k`'s last thread, which is then to
/// be finished (`Core::finish_quiet`, under `BKL`); `None` if others are
/// left, or the table says `i` is not on `c`.
fn reap_local(i: usize, c: usize) -> Option<usize> {
    let mut s = LOCAL.mine()?;
    let k = s.owner(i)?;
    if !s.threads.exit(i, c) {
        return None;
    }
    s.threads.quiet(k as u8).then_some(k)
}

/// Thread `i` of container `k` exits on core `c` (its own call):
/// CLONE_CHILD_CLEARTID zeroes its tid word and wakes a joiner. All in this
/// core's own state, so a thread that is not its container's last takes no
/// lock (a lambda's thread for each connection ends this way); `Some(k)` if
/// it was the last, to be finished under `BKL`.
fn exit_thread(i: usize, c: usize, k: usize) -> Option<usize> {
    let ct = LOCAL.mine().and_then(|s| s.tinfo.get(i).map(|t| t.clear_tid)).unwrap_or(0);
    if ct != 0 && ct % 4 == 0 && write_u32(ct, 0) {
        if let Some(mut s) = LOCAL.mine() {
            s.threads.wake(k as u8, ct, 1);
        }
    }
    reap_local(i, c)
}

fn shared() -> Option<Shared> {
    if !LOCKSTATS.load(Ordering::Relaxed) {
        return BKL.lock().map(|g| Shared(g, 0));
    }
    let t0 = arch::ticks();
    let g = BKL.lock()?;
    let t1 = arch::ticks();
    lockstats_waited(t1.saturating_sub(t0));
    Some(Shared(g, t1))
}

// ------------------------------------------------------------ lock stats --
// `lockstats=on` on any process's command line: how long the cores wait for
// and hold `BKL`, and which system calls hold it longest, printed every
// `LOCKSTATS_US` by core 0. For deciding what leaves the lock first
// (`PERCORE.md`, stage 3); off, it costs one relaxed load per section.

static LOCKSTATS: AtomicBool = AtomicBool::new(false);
const LOCKSTATS_US: u64 = 10_000_000;
/// The system call this core is making under `BKL` (`NO_CALL`: none).
static CUR_CALL: [percore::Padded<AtomicUsize>; arch::MAX_CORES] = [const { percore::Padded(AtomicUsize::new(NO_CALL)) }; arch::MAX_CORES];
const NO_CALL: usize = 511;
/// Per core: sections, timer counts waited, timer counts held.
static LOCK_CORE: [percore::Padded<[AtomicU64; 3]>; arch::MAX_CORES] =
    [const { percore::Padded([const { AtomicU64::new(0) }; 3]) }; arch::MAX_CORES];
/// Per system call number (`NO_CALL`: sections that are not a call): how
/// many, and timer counts held.
static LOCK_CALL: [[AtomicU64; 2]; 512] = [const { [const { AtomicU64::new(0) }; 2] }; 512];

/// A system call's row: Linux numbers below 400 as they are, the core's own
/// (`0x1000..`: an app's own TCP, `0x1100..`: the rings) from 400 and 500.
fn call_slot(nr: u64) -> usize {
    match nr {
        0..=399 => nr as usize,
        0x1000..=0x1063 => 400 + (nr - 0x1000) as usize,
        0x1100..=0x110a => 500 + (nr - 0x1100) as usize,
        _ => 399,
    }
}

fn lockstats_waited(t: u64) {
    if let Some(c) = LOCK_CORE.get(arch::core_id()) {
        c[0].fetch_add(1, Ordering::Relaxed);
        c[1].fetch_add(t, Ordering::Relaxed);
    }
}

fn lockstats_held(since: u64) {
    let t = arch::ticks().saturating_sub(since);
    let me = arch::core_id();
    if let Some(c) = LOCK_CORE.get(me) {
        c[2].fetch_add(t, Ordering::Relaxed);
    }
    let nr = CUR_CALL.get(me).map_or(NO_CALL, |n| n.load(Ordering::Relaxed)).min(NO_CALL);
    if let Some(e) = LOCK_CALL.get(nr) {
        e[0].fetch_add(1, Ordering::Relaxed);
        e[1].fetch_add(t, Ordering::Relaxed);
    }
}

/// Frame batches an app that runs its own TCP took without the lock since
/// the last print.
static OWN_TAKEN: AtomicU64 = AtomicU64::new(0);

/// Core 0, now and then: print the counts since the last print, and start again.
fn lockstats_print(ncores: usize) {
    println!(
        "lockstats: own-TCP frame batches taken without BKL: {}; frames dropped, inbox full: {}; heap blocks for a container away from its home: {}",
        OWN_TAKEN.swap(0, Ordering::Relaxed),
        netstack::INBOX_DROPS.swap(0, Ordering::Relaxed),
        rt::foreign()
    );
    let (gap, over) = netstack::look_gaps();
    println!(
        "lockstats: card looks: longest gap {} us, gaps over 2 ms {}; poll-timer looks {}, while waiting for the disk {}; frames in {}, out {}, not sent (no transmit buffer) {}, device faults {}",
        gap,
        over,
        POLL_TICKS.swap(0, Ordering::Relaxed),
        DISK_LOOKS.swap(0, Ordering::Relaxed),
        card::with(|d| d.stats.rx_frames).unwrap_or(0),
        card::with(|d| d.stats.tx_frames).unwrap_or(0),
        card::with(|d| d.stats.tx_dropped).unwrap_or(0),
        card::with(|d| d.stats.device_faults).unwrap_or(0)
    );
    let mut line = String::from("lockstats: naps per core (naps, ms asleep; ended by nap timer, wake SGI, tick, other):");
    for (c, e) in WAKE_STATS.iter().enumerate().take(ncores) {
        let g = |i: usize| e.get(i).map_or(0, |x| x.swap(0, Ordering::Relaxed));
        let (n, us) = (g(WS_NAPS), g(WS_ASLEEP_US));
        let (t, sgi, tick, other) = (g(WS_TIMER), g(WS_SGI), g(WS_TICK), g(WS_OTHER));
        line.push_str(&format!(" c{c} {n} {}; {t} {sgi} {tick} {other};", us / 1000));
    }
    println!("{line}");
    let mut line = String::from("lockstats: BKL per core (sections, waited ms, held ms):");
    for (c, e) in LOCK_CORE.iter().enumerate().take(ncores) {
        let n = e[0].swap(0, Ordering::Relaxed);
        let w = arch::ticks_ns(e[1].swap(0, Ordering::Relaxed)) / 1_000_000;
        let h = arch::ticks_ns(e[2].swap(0, Ordering::Relaxed)) / 1_000_000;
        line.push_str(&format!(" c{c} {n} {w} {h};"));
    }
    println!("{line}");
    let mut calls: Vec<(u64, u64, usize)> = Vec::new();
    for (nr, e) in LOCK_CALL.iter().enumerate() {
        let n = e[0].swap(0, Ordering::Relaxed);
        let t = e[1].swap(0, Ordering::Relaxed);
        if n > 0 {
            calls.push((t, n, nr));
        }
    }
    let mut line = String::from("lockstats: held longest by (call: count, ms):");
    // The ten longest, longest first (picked out by hand: the library's
    // sort has a panic `tools/panic_audit.py` cannot rule out).
    for _ in 0..10 {
        let Some(e) = calls.iter_mut().filter(|e| e.1 > 0).max_by_key(|e| e.0) else { break };
        let (t, n, nr) = *e;
        e.1 = 0; // printed
        let name = match nr {
            NO_CALL => String::from("not a call"),
            400..=499 => format!("{:#x}", 0x1000 + nr - 400),
            500..=510 => format!("{:#x}", 0x1100 + nr - 500),
            _ => format!("{nr}"),
        };
        line.push_str(&format!(" {name}: {n}, {};", arch::ticks_ns(t) / 1_000_000));
    }
    println!("{line}");
}

/// One core's scheduler: its own verified thread table, which holds the
/// threads of the processes pinned to it and no others, and their timing.
/// Each core has its own (`LOCAL`) and no other core ever reaches it, so it
/// takes no lock: a core chooses, enters, parks and preempts its threads,
/// and handles their futexes, without waiting for any other core. What
/// another core needs from it goes by request: a container to end
/// (`Process::load_pending`, `CHORES`), progress that may unblock a thread
/// here (`WANTS`, then a wake-up SGI).
struct Sched {
    /// Verified: its threads' states; one thread at a time on this core,
    /// under its task's page tables; only the tasks pinned here
    /// (`threads::ThreadTable::for_core`); futex wakes only within a
    /// container.
    threads: threads::ThreadTable,
    tinfo: Vec<Tinfo>,
}

static LOCAL: percore::PerCore<Sched> = percore::PerCore::new();

/// What every core reads and none changes after boot: each process's
/// tenant, its name in the log and its core (`homes`: every thread of the
/// process runs there and nowhere else). (The CPU caps are `cpu.rs`'s.)
struct Fixed {
    tenant: Vec<u8>,
    tags: Vec<String>,
    home: Vec<u8>,
}

static FIXED: percore::BootOnce<Fixed> = percore::BootOnce::new();

/// Each process's record (`linux::Proc`: its descriptors, sockets, files,
/// memory map and arguments), reached only by its own core, with no lock:
/// its system calls run there and nowhere else (`threads.rs`, `pinned`),
/// and so does its lifecycle (restarts, reloads, a new program), which is
/// done by its own core (`CHORES`). Core 0 fills them in at boot.
/// Each process's pid (the tid of its first thread), for getpid with no lock.
static PIDS: [AtomicU64; MAX_PROCS] = [const { AtomicU64::new(0) }; MAX_PROCS];

static PROCS: percore::PerProc<linux::Proc, MAX_PROCS> = percore::PerProc::new();

/// Process `k`'s record, on its own core. `None`, said as a failure, on
/// any other core or while it is already in use on this one: never two
/// cores, or two `&mut`, on one record.
fn proc_mut(k: usize) -> Option<percore::LocalGuard<'static, linux::Proc>> {
    let g = PROCS.mine(k, proc_home(k));
    if g.is_none() {
        println!("FAIL  core: process {k}'s record was asked for on core {}, its core is {} (or it is in use)", arch::core_id(), proc_home(k));
    }
    g
}

/// Give process `k` a new record; the ports it allows (`Process::ports`).
fn set_proc(k: usize, p: linux::Proc) -> Option<Vec<u16>> {
    let ports = p.allowed_ports().map(<[u16]>::to_vec);
    if let Some(mut g) = proc_mut(k) {
        *g = p;
    }
    ports
}

/// Process `k` is gone: its sockets and files go back.
fn teardown(net: &mut Option<netstack::NetStack>, k: usize) {
    if let Some(mut g) = proc_mut(k) {
        g.teardown(net);
    }
}

/// Process `k`'s core (for `links`).
pub fn home_of(k: u8) -> usize {
    proc_home(k as usize)
}

/// Process `k`'s core.
fn proc_home(k: usize) -> usize {
    FIXED.get().and_then(|f| f.home.get(k)).map_or(0, |&h| h as usize)
}

/// Is process `k` this core's?
fn is_mine(k: usize) -> bool {
    proc_home(k) == arch::core_id()
}

/// The cores that have a thread parked until the progress count moves
/// (`TNext::Retry`), one bit each. Set by the core itself when it parks one,
/// cleared by it when it finds none left (`Sched::next_due`); read by a core
/// that made progress, to wake only the napping cores it may help
/// (`wake_mask`). A core sets its bit before it says it naps, and the
/// waker reads it after it sees the nap, so no wake-up is lost.
static WANTS: AtomicU64 = AtomicU64::new(0);

/// Progress count: moves whenever a call finishes or the network does
/// something, so a thread whose call would block is only tried again once
/// something has happened that could unblock it. It moves under `BKL`, in
/// the same section as the change it counts, and a call that would block
/// reads it in its own section, so the count a thread parks on never
/// already includes the change it waits for.
static PROGRESS: AtomicU64 = AtomicU64::new(0);

/// How many cores run (0 to this, minus one). Set once at boot.
static NCORES: AtomicUsize = AtomicUsize::new(1);

/// Process `k` starts a new run (or has none): its CPU clock is 0 again.
fn new_run(k: usize) {
    cpu::new_run(k);
}

/// The cores with a container that waits for lifecycle work
/// (`Core::chores`): a restart after its backoff, its heap reserve, a
/// connection (a lambda), a new program from its tenant's control task.
/// One bit per core, the container's own: only that core does the work.
/// Set at the end of every section under `BKL` (`Shared`), read without it:
/// a core takes `BKL` at the top of its loop only when its bit is set.
static CHORES: AtomicU64 = AtomicU64::new(u64::MAX);

/// `Core::net_home`, for a core that has no lock: set at boot, before the
/// other cores run.
static NET_HOME: AtomicUsize = AtomicUsize::new(0);
/// The same for whether the machine has a network card, and the GIC number
/// of its interrupt line (`NO_IRQ`: none; idle cores then look at the card
/// on a short timer, `NAP_US`).
static NET_PRESENT: AtomicBool = AtomicBool::new(false);
static NET_IRQ: NetIrq = NetIrq(AtomicUsize::new(usize::MAX));
struct NetIrq(AtomicUsize);
impl NetIrq {
    fn load(&self, o: Ordering) -> Option<usize> {
        Some(self.0.load(o)).filter(|&i| i != usize::MAX)
    }
}
/// The idle core that has asked the network card for an interrupt and sleeps
/// until it comes (`NO_WATCHER`: none): one at a time (`sleep`).
static WATCHER: AtomicUsize = AtomicUsize::new(NO_WATCHER);
const NO_WATCHER: usize = usize::MAX;

/// What each process's lifecycle is waiting for, for its own core to read
/// with no lock when it has nothing to run (`sleep_free`): when its backoff
/// ends (`u64::MAX`: it is not backing off), and whether it is being
/// reloaded (`RELOAD_NONE`, `RELOAD_WAITS` for its heap reserve,
/// `RELOAD_WIPES` for its memory). Written at the end of every section
/// under `BKL` (`Core::note_chores`), from the records the lock guards; a
/// process's lifecycle changes only on its own core, or at a LOAD, which
/// sets `CHORES` for its core.
static LIFE_AT: [AtomicU64; MAX_PROCS] = [const { AtomicU64::new(u64::MAX) }; MAX_PROCS];
static LIFE_RELOAD: [AtomicU8; MAX_PROCS] = [const { AtomicU8::new(RELOAD_NONE) }; MAX_PROCS];
const RELOAD_NONE: u8 = 0;
const RELOAD_WAITS: u8 = 1;
const RELOAD_WIPES: u8 = 2;

/// When the next lifecycle work of this core's processes is due (as
/// `Core::due_procs`, from what `note_chores` published), and whether one
/// is being wiped (that work needs `BKL`: `idle`).
fn life_due(now: u64) -> (u64, bool) {
    let n = FIXED.get().map_or(0, |f| f.home.len()).min(MAX_PROCS);
    let mut due = u64::MAX;
    let mut wiping = false;
    for k in (0..n).filter(|&k| is_mine(k)) {
        due = due.min(LIFE_AT.get(k).map_or(u64::MAX, |a| a.load(Ordering::Acquire)));
        match LIFE_RELOAD.get(k).map_or(RELOAD_NONE, |a| a.load(Ordering::Acquire)) {
            RELOAD_WIPES => {
                wiping = true;
                due = due.min(now);
            }
            RELOAD_WAITS => due = due.min(now.saturating_add(NAP_US)),
            _ => {}
        }
    }
    (due, wiping)
}

/// The napping cores that core `c`'s progress may give a thread to run: one
/// with a thread parked until progress (`WANTS`), or with lifecycle work
/// waiting (`CHORES`, a lambda's connection, say). A core that is busy sees
/// the progress when its turn ends. No wake-up is lost: a core counts as
/// napping before it looks for work for the last time (`sleep`,
/// `nap_short`), and the count moved before this looks at who naps.
fn wake_mask(c: usize) -> u64 {
    let ncores = NCORES.load(Ordering::Relaxed).min(arch::MAX_CORES);
    let mut asleep = 0u64;
    for (j, n) in NAPPING.iter().enumerate().take(ncores) {
        if j != c && n.load(Ordering::SeqCst) {
            asleep |= 1 << j; // j < MAX_CORES = 64
        }
    }
    if asleep == 0 {
        return 0;
    }
    asleep & (WANTS.load(Ordering::SeqCst) | CHORES.load(Ordering::SeqCst))
}

/// The tenant process `k`'s CPU is charged to now: for a registry runner
/// or builder, the registry tenant whose layer it runs (`DYN_TENANT`), else
/// its own (`Fixed::tenant`, read once at boot: no command line parsed in
/// the scheduler).
fn bill_tenant(k: usize) -> u8 {
    match DYN_TENANT.get(k).map(|a| a.load(Ordering::Acquire)) {
        Some(t) if t <= u8::MAX as u16 => t as u8,
        _ => FIXED.get().and_then(|f| f.tenant.get(k)).copied().unwrap_or(k as u8),
    }
}

/// Has process `k`, or the tenant it acts for, used this window's CPU?
fn cpu_spent(k: usize, now: u64) -> bool {
    cpu::spent(k, bill_tenant(k), now)
}

/// Process `k` used `user_us` at EL0 and `core_us` in the core (ending at
/// `now`), for tenant `t`: count it for the process and the tenant, and
/// against their caps (`cpu.rs`).
fn cpu_charge(k: usize, t: u8, user_us: u64, core_us: u64, now: u64) {
    let crossed = cpu::charge(k, t, user_us, core_us, now);
    if crossed.tenant && cpu::tenant_cap(t).0 == 1 {
        println!(
            "core: tenant {t} used its tenant_cpu= part of a {} ms window ({} ms) for the first time; its threads wait for the next window",
            CPU_WINDOW_US / 1000,
            cpu::tenant_cap(t).1 / 1000
        );
    }
    if crossed.task && cpu::task_cap(k).0 == 1 {
        println!(
            "core: process {k} (tenant {t}) used its task_cpu= part of a {} ms window ({} ms) for the first time; its threads wait for the next window",
            CPU_WINDOW_US / 1000,
            cpu::task_cap(k).1 / 1000
        );
    }
}

/// The names the usage report gives tenant `t`: its registry tenants'.
fn tenant_names(t: u8) -> String {
    let mut out = String::new();
    if let Some(r) = registry::get() {
        for e in r.entries.iter().filter(|e| e.tenant == t) {
            out.push_str(if out.is_empty() { " (" } else { ", " });
            out.push_str(&e.name);
        }
    }
    if !out.is_empty() {
        out.push(')');
    }
    out
}

/// `cpu_report_s=`: how often core 0 prints the usage report, µs (0: only
/// at power-off).
static CPU_REPORT_US: AtomicU64 = AtomicU64::new(60_000_000);

/// Never: the scheduler's state is set before any core runs `run`.
fn halt() -> ! {
    // What this core said last is not left in the console's ring.
    arch::flush();
    loop {
        arch::wait_for_interrupt();
    }
}

impl Sched {
    /// Thread `i`'s container (`None`: `i` is not a thread slot).
    fn owner(&self, i: usize) -> Option<usize> {
        self.threads.get(i).map(|t| t.owner as usize)
    }

    /// Is thread `i` running on core `c` (and not dying there)?
    fn runs_on(&self, i: usize, c: usize) -> bool {
        self.threads.get(i).is_some_and(|t| matches!(t.st, threads::St::Running(x) if x == c))
    }

    /// The thread slots in use. Process k's threads are only ever in slots
    /// [k * PER_PROC, (k + 1) * PER_PROC) (`spawn_in`), so the slots past
    /// the last process are never used: no need to look at them.
    fn slots(&self) -> usize {
        FIXED.get().map_or(0, |f| f.tenant.len()).saturating_mul(threads::PER_PROC).min(MAX_THREADS)
    }

    /// Process `k`'s home core.
    fn home(&self, k: usize) -> usize {
        proc_home(k)
    }

    /// Thread `i`'s core: its process's, the one the verified table has it
    /// pinned to.
    fn thread_home(&self, i: usize) -> usize {
        self.owner(i).map_or(0, |k| self.home(k))
    }

    /// If thread `i` can run at `now`, since when: a ready one (stamped when
    /// it was parked, or now if the scheduler had not looked since it
    /// could), one parked on a call whose progress count has moved (stamped
    /// likewise) or whose recheck is due, a waiting one whose deadline has
    /// passed.
    fn able_since(&mut self, i: usize, progress: u64, now: u64) -> Option<u64> {
        let st = self.threads.get(i)?.st;
        let t = self.tinfo.get_mut(i)?;
        match st {
            threads::St::Ready if t.retry_gen == progress => (t.retry_at <= now).then_some(t.retry_at),
            threads::St::Ready => {
                if t.ready_at == u64::MAX {
                    t.ready_at = now;
                }
                Some(t.ready_at)
            }
            threads::St::Waiting(_) => (t.deadline <= now).then_some(t.deadline),
            _ => None,
        }
    }

    /// The thread core `c` should run at time `now`, looking from slot
    /// `from` round-robin: the first of its own (its process is pinned to
    /// `c`) that can run, made ready if it was waiting (`take`). A core
    /// never runs another core's threads, even when it is idle and that one
    /// is busy: the verified table would refuse it (`threads::dispatch`),
    /// and a process scales out by running more copies of it, not more
    /// cores under one.
    fn pick(&mut self, c: usize, from: usize, now: u64) -> Option<usize> {
        let n = self.slots();
        if n == 0 {
            return None;
        }
        let progress = PROGRESS.load(Ordering::SeqCst);
        for j in 0..n {
            let i = (from % n + j) % n;
            let Some(th) = self.threads.get(i) else { continue };
            let k = th.owner as usize;
            if self.home(k) != c || cpu_spent(k, now) {
                continue; // another core's, or it or its tenant has used this window's CPU
            }
            if self.able_since(i, progress, now).is_some() && self.take(i) {
                return Some(i);
            }
        }
        None
    }

    /// Make thread `i`, which `pick` found able to run, ready: a waiting
    /// one whose deadline passed times out (a sleep with success, anything
    /// else with ETIMEDOUT). False if the table refuses.
    fn take(&mut self, i: usize) -> bool {
        let Some(th) = self.threads.get(i) else { return false };
        if !matches!(th.st, threads::St::Waiting(_)) {
            return true;
        }
        let sleeping = self.tinfo.get(i).is_some_and(|t| t.sleeping);
        let cap = cap_only(th.owner as usize);
        if !self.threads.timeout(i) {
            return false;
        }
        ctx(i).set_ret(if sleeping {
            0
        } else if cap {
            linux::cap::timed_out()
        } else {
            -linux::ETIMEDOUT as u64
        });
        true
    }

    /// Can a thread of core `c` other than `i` run at `now` (`pick` would
    /// find one)?
    fn other_able(&mut self, i: usize, c: usize, now: u64) -> bool {
        let progress = PROGRESS.load(Ordering::SeqCst);
        for j in 0..self.slots() {
            if j == i {
                continue;
            }
            let Some(th) = self.threads.get(j) else { continue };
            let k = th.owner as usize;
            if self.home(k) != c || cpu_spent(k, now) {
                continue;
            }
            if self.able_since(j, progress, now).is_some() {
                return true;
            }
        }
        false
    }

    /// Thread `i` of container `k`, whose call just returned on core `c`
    /// and which is still running there, goes on: `pick`, looking from `i`
    /// once `i` was parked, would choose it first (it is ready and last ran
    /// here), unless it or its tenant has used this window's CPU. So it is
    /// not parked, chosen and placed again.
    fn goes_on(&mut self, i: usize, c: usize, k: usize, now: u64) -> bool {
        self.runs_on(i, c) && !cpu_spent(k, now)
    }

    /// When the next thing core `c` could run is due, if nothing happens
    /// first: one of its own threads that can run (now), its own threads'
    /// timeouts and rechecks, a new CPU window for a tenant that used its
    /// share.
    /// (A container's restart after its backoff, or one waiting for its
    /// heap reserve, is `Core::due_procs`.) Everything else that makes work
    /// is an event that wakes a sleeping core: progress (`wake_mask`) or the
    /// network card's interrupt (`sleep`).
    fn next_due(&mut self, c: usize, now: u64) -> u64 {
        let mut due = u64::MAX;
        let progress = PROGRESS.load(Ordering::SeqCst);
        // Is a thread here still parked until progress? If not, this core
        // no longer needs waking for it (`WANTS`).
        let parked = (0..self.slots()).any(|i| {
            self.threads.get(i).is_some_and(|th| matches!(th.st, threads::St::Ready) && self.home(th.owner as usize) == c)
                && self.tinfo.get(i).is_some_and(|t| t.retry_gen != u64::MAX)
        });
        if !parked {
            WANTS.fetch_and(!(1u64 << (c % arch::MAX_CORES)), Ordering::SeqCst);
        }
        let mut capped = false;
        for i in 0..self.slots() {
            let Some(th) = self.threads.get(i) else { continue };
            let k = th.owner as usize;
            if self.home(k) != c {
                continue;
            }
            if cpu_spent(k, now) {
                capped = true;
                continue; // the next window covers it
            }
            let Some(t) = self.tinfo.get(i) else { continue };
            match th.st {
                threads::St::Ready if t.retry_gen == progress => due = due.min(t.retry_at),
                threads::St::Ready => return now,
                threads::St::Waiting(_) => due = due.min(t.deadline),
                _ => {}
            }
        }
        if capped {
            due = due.min(cpu::next_window(now));
        }
        due
    }
}

enum Next {
    Resume(u64),
    Exit(u64),
}

/// The core's own five calls (`svc #1`), for the native app. RECV, SEND and
/// INFO hand over the raw device, so they work only for the one process of a
/// machine that runs a single process (the native app owns the device).
/// With more than one, any of them could take frames meant for another
/// container and send frames as anybody (found by fuzz.sh).
fn native_syscall(net: &mut Option<netstack::NetStack>, p: &Process, sole: bool, n: u64, a: [u64; 3]) -> Next {
    Next::Resume(match n {
        nr::EXIT => return Next::Exit(a[0]),
        nr::RECV | nr::SEND | nr::INFO if !sole => EFAULT,
        nr::WRITE => match sys::read_user(crate::cur_pm(), a[0], a[1].min(4096)) {
            Some(bytes) => {
                rt::console(|| bytes.iter().copied().for_each(arch::putc));
                bytes.len() as u64
            }
            None => EFAULT,
        },
        nr::RECV | nr::SEND | nr::INFO => match net.as_mut() {
            None => EFAULT,
            Some(net) => native_net(net, p, n, a),
        },
        #[cfg(target_arch = "x86_64")]
        nr::TSC_KHZ => arch::timer_hz() / 1000,
        _ => EFAULT,
    })
}

/// RECV, SEND and INFO on the device (the caller checked they are allowed).
fn native_net(net: &mut netstack::NetStack, p: &Process, n: u64, a: [u64; 3]) -> u64 {
    match n {
        nr::RECV if !user_can(a[0], a[1], true) => EFAULT,
        nr::RECV => match rt::as_core(|| card::with(|d| d.recv_frame()).flatten()) {
            None => 0,
            Some(f) if sys::write_user(crate::cur_pm(), a[0], a[1], &f) => f.len() as u64,
            Some(_) => EFAULT, // dropped: the app's buffer is not app memory or too small
        },
        // A bad buffer is EFAULT; longer than a frame is refused before
        // anything is copied onto the core's heap.
        nr::SEND if !user_can(a[0], a[1], false) => EFAULT,
        nr::SEND if a[1] > net::FRAME_MAX as u64 => 1,
        nr::SEND => match sys::read_user(crate::cur_pm(), a[0], a[1]) {
            Some(f) => {
                if card::send(&f) {
                    0
                } else {
                    1
                }
            }
            None => EFAULT,
        },
        _ => {
            // INFO: MAC, restarts, device faults, the last fault (63 bytes).
            let mut info = [0u8; 88];
            let msg = p.last_fault.as_bytes();
            let parts: [&[u8]; 4] = [
                &card::mac(),
                &p.life.restarts().to_le_bytes(),
                &card::with(|d| d.stats.device_faults).unwrap_or(0).to_le_bytes(),
                msg.get(..63).unwrap_or(msg),
            ];
            for (at, part) in [0usize, 8, 16, 24].into_iter().zip(parts) {
                for (d, s) in info.iter_mut().skip(at).zip(part) {
                    *d = *s;
                }
            }
            if sys::write_user(crate::cur_pm(), a[0], a[1], &info) { 0 } else { EFAULT }
        }
    }
}

impl Core {
    /// "app" with one process, "app[k]" with several.
    fn tag(&self, k: usize) -> String {
        let mut apps = self.procs.iter();
        if apps.next().is_some() && apps.next().is_none() { String::from("app") } else { format!("app[{k}]") }
    }

    /// When the next container's restart after its backoff is due, or a
    /// look at one waiting for its heap reserve (after `NAP_US`).
    fn due_procs(&self, now: u64) -> u64 {
        let mut due = u64::MAX;
        for p in (0..self.procs.len()).filter(|&k| is_mine(k) && !clone_idle(k)).filter_map(|k| self.procs.get(k)) {
            match p.life.phase() {
                life::Phase::Backoff(t) => due = due.min(t),
                life::Phase::Reloading(Some(_)) => due = due.min(now),
                life::Phase::Reloading(None) => due = due.min(now.saturating_add(NAP_US)),
                _ => {}
            }
        }
        due
    }

    /// Say how much CPU process `k` used, and how often its tenant ran out.
    fn cpu_report(&self, k: usize) {
        let Some(p) = self.procs.get(k) else { return };
        let n = cpu::tenant_cap(p.tenant).0;
        let (user, core) = cpu::task_total(k);
        let own = match cpu::task_cap(k) {
            (_, 0) => String::new(),
            (m, _) => format!("; it ran out of its own (task_cpu=) in {m} windows"),
        };
        println!(
            "core: process {k} (tenant {}) used {} ms of CPU ({} ms of it in the core); its tenant ran out of CPU in {n} windows{own}",
            p.tenant,
            user.saturating_add(core) / 1000,
            core / 1000
        );
    }

    /// Container `k`, this core's, ends: none of its threads runs again.
    /// They are all on this core (pinned), so none is at EL0 now; the last
    /// one off the core finishes the job.
    fn end_proc(&mut self, k: usize, end: End) {
        if let Some(mut s) = LOCAL.mine() {
            s.threads.kill(k as u8);
        }
        if let Some(p) = self.procs.get_mut(k) {
            if p.life.end() {
                p.ending = Some(end);
            }
        }
    }

    /// Thread `i` is off core `c` for good (it exited, or its container is
    /// ending). If it was the container's last thread, finish the container:
    /// only now may its memory be wiped or handed back. (If the table says
    /// `i` is not on `c`, which the callers rule out, nothing happens.)
    fn reap(&mut self, i: usize, c: usize, code: u64) {
        if let Some(k) = reap_local(i, c) {
            self.finish_quiet(k, code);
        }
    }

    /// Container `k`'s last thread is off its core: it ends as it was told
    /// to (`ending`), or by exiting with `code`.
    fn finish_quiet(&mut self, k: usize, code: u64) {
        let end = self.procs.get_mut(k).and_then(|p| p.ending.take()).unwrap_or(End::Exit(code));
        self.finish(k, end);
    }

    /// Thread `i` on core `c` takes its whole container down (fault,
    /// watchdog, exit_group).
    fn fail(&mut self, i: usize, c: usize, end: End) {
        let Some(k) = LOCAL.mine().and_then(|s| s.owner(i)) else { return };
        self.end_proc(k, end);
        self.reap(i, c, 0);
    }

    /// Container `k` has no thread left anywhere.
    fn finish(&mut self, k: usize, end: End) {
        // A layer that froze keeps its pages: its clones start from them.
        if is_clone_slot(k) && !(is_template(k) && matches!(end, End::Freeze)) {
            return self.clone_end(k, end);
        }
        match end {
            End::Freeze => self.frozen_now(k),
            End::Restart(why) => self.restart(k, why),
            End::Exit(0) => {
                let tag = self.tag(k);
                let Some(p) = self.procs.get_mut(k) else { return };
                // Verified: only with no thread of it left. (A lambda copy is
                // a long-running process like any other: done when it exits.)
                let quiet = LOCAL.mine().is_some_and(|s| p.life.exited(&s.threads, k as u8));
                if !quiet {
                    println!("FAIL  core: {tag} exited with threads left; not finished");
                    return;
                }
                let r = p.life.restarts();
                release_chunks(k);
                teardown(&mut self.net, k);
                if self.procs.iter().all(|p| p.life.is_done()) {
                    let (i, o) = card::with(|d| (d.stats.rx_frames, d.stats.tx_frames)).unwrap_or((0, 0));
                    println!(
                        "core: heap: the most one call allocated was {} KiB (reserve segment {} KiB)",
                        rt::op_peak() >> 10,
                        rt::HEAP_SEG >> 10
                    );
                    self.cpu_report(k);
                    if let Some(irq) = self.net_irq {
                        println!("core: idle: the network card's interrupt ({} {irq}) woke a sleeping core {} times", intc::NAME, NET_WAKES.load(Ordering::Relaxed));
                    }
                    clone_report();
                    cpu::report(true, &tenant_names);
                    println!("core: {tag} exited normally after {r} restarts; {i} frames in, {o} out; powering off");
                    arch::exit(0)
                }
                println!("core: {tag} exited normally after {r} restarts");
                self.cpu_report(k);
            }
            End::Exit(code) => self.restart(k, format!("panicked (exit code {code})")),
        }
    }

    /// Start container `k`'s first thread with registers `c`, on this core,
    /// its own. False if it has no free thread slot (it has none running, so
    /// it always has), or if it is another core's (never: its lifecycle work
    /// is done by its own core).
    fn first_thread(&mut self, k: usize, c: Ctx) -> bool {
        if !is_mine(k) {
            println!("FAIL  core: process {k}'s first thread would start on core {}, not its own core {}", arch::core_id(), proc_home(k));
            return false;
        }
        let Some(mut s) = LOCAL.mine() else { return false };
        self.first_thread_in(&mut s, k, c)
    }

    /// The same in scheduler `s`, the one of `k`'s core.
    fn first_thread_in(&mut self, s: &mut Sched, k: usize, c: Ctx) -> bool {
        let i = {
            let Some(i) = s.threads.spawn_in(k as u8) else { return false };
            *ctx(i) = c;
            if let Some(t) = s.tinfo.get_mut(i) {
                *t = TINFO0;
            }
            i
        };
        if let Some(p) = self.procs.get_mut(k) {
            p.pid = tid(i);
            if let Some(x) = PIDS.get(k) {
                x.store(tid(i), Ordering::Relaxed);
            }
            p.life.begin_run(arch::now_us());
        }
        true
    }

    /// Process `k` is gone: say why, reload it, start it again. Its sockets
    /// and files go back to the core first. Called only once no thread of it
    /// is left (`threads.quiet`). If it cannot be started again (it always
    /// can: the image was checked at boot), it stays stopped, with its
    /// memory and cores released; nothing else is disturbed.
    fn restart(&mut self, k: usize, why: String) {
        let tag = self.tag(k);
        let now = arch::now_us();
        let Some(p) = self.procs.get_mut(k) else { return };
        // Verified (`life.rs`): only with no thread of it left; never past
        // `restarts=N`; the backoff after a crash loop; the rollback of a
        // program on trial.
        let has_prev = p.prev_image.is_some();
        let d = match LOCAL.mine() {
            Some(s) => p.life.restart(&s.threads, k as u8, now, has_prev),
            None => return,
        };
        let wait = match d.what {
            life::Restart::NotQuiet => {
                println!("FAIL  core: {tag} {why}; not restarted: threads of it are left");
                return;
            }
            life::Restart::NoneLeft => {
                let m = p.life.max_restarts().unwrap_or(u64::MAX);
                println!(
                    "core: {tag} {why}; no restarts left (restarts={m}, {} made): ending the run with exit code {RESTARTS_EXIT}",
                    p.life.restarts()
                );
                arch::exit(RESTARTS_EXIT);
            }
            life::Restart::Now => 0,
            life::Restart::After(at) => at.saturating_sub(now).max(1),
        };
        let rolled_back = d.rolled_back;
        if rolled_back {
            if let Some(mut old) = p.prev_image.take() {
                // The envelope stays with the process, whichever program runs.
                old.grant = p.image.grant.take();
                p.image = old;
            }
        }
        if rolled_back {
            println!(
                "core: {tag} {why}; its new program ended early {TRIAL_CRASHES} times in a row: rolled back to the previous program (restart #{})",
                p.life.restarts()
            );
        } else if wait == 0 {
            println!("core: {tag} {why}; restarting it (restart #{})", p.life.restarts());
        } else {
            println!(
                "core: {tag} {why}; crash loop ({} quick crashes in a row): restart #{} in {} ms",
                p.life.streak(),
                p.life.restarts(),
                wait / 1000
            );
        }
        proc_log(k, b"[core] ");
        proc_log(k, why.as_bytes());
        if rolled_back {
            proc_log(k, b"; the new program ended early 3 times in a row: rolled back to the previous program\n");
        } else if wait == 0 {
            proc_log(k, b"; restarting it\n");
        } else {
            proc_log(k, format!("; crash loop: restarting it in {} ms\n", wait / 1000).as_bytes());
        }
        // The text is the core's, not the container's: keep it out of the
        // container's arena, which is reset for the next run.
        let prev = rt::op_begin(rt::CORE);
        p.last_fault = String::from(why.as_str());
        rt::op_end(prev);
        drop(why);
        teardown(&mut self.net, k);
        // Its files, sockets and tables go back to the heap now.
        p.ports = set_proc(k, linux::Proc::stopped(k as u8));
        new_run(k);
        // Its memory goes back to the table and is handed over again, wiped:
        // the new run sees nothing the old one left behind.
        release_chunks(k);
        if wait != 0 {
            // Its memory and heap are already back; the scheduler reloads it
            // when the time comes (`retry_backoffs`).
            return;
        }
        self.reload(k);
    }

    /// Restart the processes whose backoff is over.
    fn retry_backoffs(&mut self) {
        let now = arch::now_us();
        for k in (0..self.procs.len()).filter(|&k| is_mine(k)) {
            let Some(p) = self.procs.get_mut(k) else { continue };
            if p.life.due(now) {
                self.reload(k);
            }
        }
    }

    /// Restart the containers waiting for their reserve segment, if it is
    /// empty now.
    fn retry_heap_waits(&mut self) {
        let now = arch::now_us();
        for k in (0..self.procs.len()).filter(|&k| is_mine(k)) {
            // One whose memory is being wiped is left to the idle cores
            // (`wipe_some`) until it is late: a wipe between every two
            // threads stretched every request it overlapped.
            let late = |p: &Process| p.life.wipe_since().is_none_or(|t| now.saturating_sub(t) >= WIPE_LATE_US);
            let reloading = |p: &Process| matches!(p.life.phase(), life::Phase::Reloading(_));
            if self.procs.get(k).is_some_and(|p| reloading(p) && late(p)) {
                self.reload(k);
            }
        }
    }

    /// A core has nothing to run: wipe the next chunk of a restarting
    /// container's memory. False if none is being wiped.
    fn wipe_some(&mut self) -> bool {
        // The one that started first: it is closest to done, and a request
        // waiting for a copy of a lambda gets one soonest.
        let Some(k) = (0..self.procs.len())
            .filter(|&k| is_mine(k))
            .filter_map(|k| self.procs.get(k).and_then(|p| p.life.wipe_since()).map(|t| (t, k)))
            .min()
            .map(|(_, k)| k)
        else {
            return false;
        };
        self.reload(k);
        true
    }

    /// The scheduler's lifecycle work (`CHORES`): containers waiting for
    /// their heap reserve, restarts whose backoff is over, new programs.
    /// True if one of them started (its first thread may
    /// be another core's to run). Rare, so kept out of `run`'s loop: inlined
    /// there, LLVM merged one of its bounds checks (verified, `netown`) with
    /// one of `run`'s, and the merged branch has no source line for
    /// `tools/panic_audit.py` to place.
    /// Also true if it moved something on the network (counted as
    /// progress), so the cores with work from it are woken.
    #[inline(never)]
    fn chores(&mut self) -> bool {
        let waiting = |core: &Core| {
            let waits = |p: &Process| p.life.waits();
            (0..core.procs.len()).filter(|&k| is_mine(k) && core.procs.get(k).is_some_and(waits)).fold(0usize, |n, _| n.saturating_add(1))
        };
        let before = waiting(self);
        for k in 0..self.procs.len() {
            if is_mine(k) && self.procs.get(k).is_some_and(|p| p.load_pending.is_some()) {
                self.apply_load(k);
            }
        }
        if self.procs.iter().any(|p| matches!(p.life.phase(), life::Phase::Reloading(_))) {
            self.retry_heap_waits();
        }
        if self.procs.iter().any(|p| matches!(p.life.phase(), life::Phase::Backoff(_))) {
            self.retry_backoffs();
        }
        // A frame taken in on the way (for an app, say) is progress, as in a
        // call or `idle`. Uncounted, a thread parked until something
        // changes (the app the frame is for) could wait for its own timer
        // instead.
        let moved = self.net.as_mut().is_some_and(|n| n.take_moved());
        if moved {
            PROGRESS.fetch_add(1, Ordering::SeqCst);
        }
        waiting(self) < before || moved
    }

    /// Say whether the loop has lifecycle work (`CHORES`): at the end of
    /// every section under `BKL` (`Shared`).
    fn note_chores(&self) {
        let mut mask = 0u64;
        for k in 0..self.procs.len() {
            let Some(p) = self.procs.get(k) else { continue };
            if (p.life.waits() && !clone_idle(k)) || p.load_pending.is_some() {
                mask |= 1u64 << (proc_home(k) % arch::MAX_CORES);
            }
            let (at, reload) = match p.life.phase() {
                life::Phase::Backoff(t) => (t, RELOAD_NONE),
                life::Phase::Reloading(Some(_)) => (u64::MAX, RELOAD_WIPES),
                life::Phase::Reloading(None) => (u64::MAX, RELOAD_WAITS),
                _ => (u64::MAX, RELOAD_NONE),
            };
            if let (Some(a), Some(r)) = (LIFE_AT.get(k), LIFE_RELOAD.get(k)) {
                a.store(at, Ordering::Release);
                r.store(reload, Ordering::Release);
            }
        }
        CHORES.store(mask, Ordering::SeqCst);
    }

    /// Load container `k` again and start it. Only once its reserve segment
    /// is empty (`rt::reserve_clear`): until then it waits (still
    /// `Reloading`, retried by the scheduler), so every run starts with a
    /// whole segment. Only while it is to be reloaded and has no thread left
    /// anywhere (verified, `life::Life::may_load`).
    fn reload(&mut self, k: usize) {
        if is_clone_slot(k) {
            return self.respawn(k);
        }
        let tag = self.tag(k);
        let held = self.held();
        let Some(p) = self.procs.get_mut(k) else { return };
        if !LOCAL.mine().is_some_and(|s| p.life.may_load(&s.threads, k as u8)) {
            return;
        }
        if !rt::reserve_clear(k) {
            if !p.heap_told {
                println!("core: {tag} waits for the heap it borrowed to be freed before it restarts");
            }
            p.heap_told = true;
            return;
        }
        // Its memory, wiped a chunk or so per pass of the scheduler, so
        // the other containers run in between (`claim_step`).
        let claimed = match claim_step(k) {
            Claim::More => {
                p.heap_told = true;
                p.life.wiping(arch::now_us());
                return;
            }
            Claim::Done => true,
            Claim::Refused => false,
        };
        p.heap_told = false;
        // Nothing of its old run is left (teardown freed it): start on a fresh arena.
        rt::arena_reset_if_idle(k);
        let prev = rt::op_begin(k);
        let mut why = "";
        let loaded = if activate(k) {
            open_window(k);
            if claimed {
                let l = load_app(held, k, &p.image);
                if l.is_none() {
                    why = "loading its image failed";
                }
                l
            } else {
                why = "its memory chunks were not free";
                None
            }
        } else {
            why = "no address space";
            None
        };
        // A start that does not fit its own share is not a start.
        let spilled = rt::op_end(prev);
        let loaded = if spilled {
            why = "its start needed more heap than its share";
            None
        } else {
            loaded
        };
        let started = match loaded {
            Some((c, proc)) => {
                p.ports = set_proc(k, proc);
                new_run(k);
                let ok = self.first_thread(k, c);
                if !ok {
                    why = "no free thread slot";
                }
                ok
            }
            None => false,
        };
        let Some(p) = self.procs.get_mut(k) else { return };
        if !started {
            p.ports = set_proc(k, linux::Proc::stopped(k as u8));
            new_run(k);
            println!("FAIL  core: {tag} could not be restarted ({why}); it stays stopped");
            p.life.failed();
            release_chunks(k);
            return;
        }
        p.life.started();
        if p.own_tcp {
            // What waited for its last run goes; it takes its group's
            // connections again once it listens.
            // SAFETY: on k's own core, before its first thread runs.
            unsafe { netstack::own_reset(k as u8) };
        }
    }
}

// ------------------------------------------------- clones (unverified glue) --
//
// A template (`template=NAME`, with `pool=MiB`) is a process that sets
// itself up (a Python interpreter with its imports done) and then freezes:
// `kill(getpid(), SIGSTOP)` with no other thread of it left. It never runs
// again, and its memory is never written again: its units stay its own
// (nothing releases or wipes them) and no LOAD may replace it.
//
// A clone slot (`clone_of=NAME`, with `runs=N` to stop after N runs) runs
// from a copy-on-write image of it (verified, `src/clones.rs`): each run
// starts where the template froze, with the template's registers, memory
// and memory map, and a record of its own (`linux::Proc::for_clone`: fresh
// descriptors, generator and capabilities). It owns only the pages it
// writes, frames of its own pool (`src/frames.rs`, units no process was
// given; `pool=` on the template sets each slot's). When the run ends (exit, fault, watchdog), its frames go
// back and the slot starts the next run from the frozen state again.
//
// A clone slot lives on the core its `core=` names, or its template's
// (`homes`). Its pool and page map are that core's alone: no lock. What it
// shares with its template's other slots, on any core, does not change
// once the template froze: the template's page map and units (read only),
// and its registers and record (`Core::frozen`, `frozen_proc`, under the
// lock).
// Arm only (the x86 tables have no copy-on-write descriptors yet).

const NO_TEMPLATE: u8 = u8::MAX;
/// A clone slot's template (`clone_of=`), or `NO_TEMPLATE`. Set at boot.
static CLONE_OF: [AtomicU8; MAX_IDS] = [const { AtomicU8::new(NO_TEMPLATE) }; MAX_IDS];
/// A template's pool, in units (`pool=`; 0: not a template). Set at boot.
static POOL_UNITS: [AtomicU64; MAX_IDS] = [const { AtomicU64::new(0) }; MAX_IDS];
/// A template has frozen: its clones may run.
static FROZEN: [AtomicBool; MAX_IDS] = [const { AtomicBool::new(false) }; MAX_IDS];
/// The runs a clone slot has left (`runs=N`; `u64::MAX`: no limit).
static RUNS_LEFT: [AtomicU64; MAX_PROCS] = [const { AtomicU64::new(u64::MAX) }; MAX_PROCS];
/// Where an on-demand clone slot is (`clone_take`): parked, asked for a
/// run, or running one. A slot of a capability template is on demand:
/// it starts a run only when a connection comes for it. Any other slot
/// starts its next run as soon as the last ends.
const SLOT_PARKED: u8 = 0;
const SLOT_WANTED: u8 = 1;
const SLOT_RUNNING: u8 = 2;
static SLOT_STATE: [AtomicU8; MAX_PROCS] = [const { AtomicU8::new(SLOT_PARKED) }; MAX_PROCS];
/// A clone's write the pool could not back (`cow_prep`): its run ends
/// when the call that made it returns.
static POOL_OUT: [AtomicBool; MAX_PROCS] = [const { AtomicBool::new(false) }; MAX_PROCS];
/// The page pools (verified, `frames.rs`): one for each base template
/// (`base_of`), shared by every clone slot and layer that starts from it,
/// on any core, under its own lock (a leaf). Each frame has one owner, the
/// slot it backs; what one slot gives back the next may take, filled
/// before it is mapped (`clones::cow`). So an idle tenant's pages are
/// back for the busy ones.
static POOLS: [rt::Locked<frames::Pool>; MAX_PROCS] = [const { rt::Locked::new() }; MAX_PROCS];
/// How many frames of its pool each slot holds now, and the most it may
/// (`pool=` on a layer: the most each of its clones may hold; else the
/// pool's size).
static HELD: [AtomicU64; MAX_PROCS] = [const { AtomicU64::new(0) }; MAX_PROCS];

/// Clone slot `k`'s pool, locked.
fn pool_of(k: usize) -> Option<rt::Guard<'static, frames::Pool>> {
    POOLS.get(base_of(k))?.lock()
}

/// The most frames clone slot `k` may hold at once: its template's
/// `pool=` if that template is a layer, else no more than the pool has.
fn quota(k: usize) -> u64 {
    // A builder: its layer's `layer=`.
    if let Some(s) = building(k) {
        return registry::entry_of(s).map_or(u64::MAX, |e| e.layer_mib.saturating_mul(256));
    }
    match template_of(k).and_then(|t| QUOTA.get(t)).map(|a| a.load(Ordering::Relaxed)) {
        Some(q) if q > 0 => q,
        _ => u64::MAX,
    }
}

/// Each layer's `pool=`, in frames (0: none): the most each of its clones
/// may hold. `pool=` is in MiB, 256 frames each.
static QUOTA: [AtomicU64; MAX_IDS] = [const { AtomicU64::new(0) }; MAX_IDS];

/// A slot's part in a registry (`registry.rs`): none, a builder of
/// tenants' layers (`builder=RUNTIME`), or a runner of their requests
/// (`runner=RUNTIME`).
const ROLE_NONE: u8 = 0;
const ROLE_BUILDER: u8 = 1;
const ROLE_RUNNER: u8 = 2;
static ROLE: [AtomicU8; MAX_PROCS] = [const { AtomicU8::new(ROLE_NONE) }; MAX_PROCS];
/// The layer id a builder is building (`NO_TEMPLATE`: none).
static BUILDING: [AtomicU8; MAX_PROCS] = [const { AtomicU8::new(NO_TEMPLATE) }; MAX_PROCS];
/// The runtime a builder or runner serves (its `builder=`/`runner=`).
static ROLE_BASE: [AtomicU8; MAX_PROCS] = [const { AtomicU8::new(NO_TEMPLATE) }; MAX_PROCS];
/// The layer, and the layer's generation (`registry::gen`), a runner's
/// page map was made from: another, and the next run makes a new map.
static PM_FROM: [AtomicU8; MAX_PROCS] = [const { AtomicU8::new(NO_TEMPLATE) }; MAX_PROCS];
static PM_GEN: [AtomicU64; MAX_PROCS] = [const { AtomicU64::new(0) }; MAX_PROCS];

fn role(k: usize) -> u8 {
    ROLE.get(k).map_or(ROLE_NONE, |a| a.load(Ordering::Relaxed))
}

/// The layer id builder `k` is building.
fn building(k: usize) -> Option<usize> {
    let s = BUILDING.get(k)?.load(Ordering::Acquire);
    (s != NO_TEMPLATE).then_some(s as usize)
}

/// Whose frames slot `k`'s run holds in its pool: a builder's are its
/// layer's id (they stay with the layer once it freezes), any other's its own.
fn owner_id(k: usize) -> u16 {
    building(k).unwrap_or(k) as u16
}
/// One page per core for `cow_fill`'s copy (the core has no map of RAM:
/// it reaches a frame only through a window).
#[repr(C, align(4096))]
struct Bounce([u8; 4096]);
static mut BOUNCE: [Bounce; arch::MAX_CORES] = [const { Bounce([0; 4096]) }; arch::MAX_CORES];
/// Builder `k`'s layer this run was read from the store (`Core::layer_load`).
static FROM_STORE: [AtomicBool; MAX_PROCS] = [const { AtomicBool::new(false) }; MAX_PROCS];
/// Set while a core fills a frame from the store (`Core::layer_load`):
/// its `cow_fill` takes the bounce page as it is.
static RESTORING: [AtomicBool; arch::MAX_CORES] = [const { AtomicBool::new(false) }; arch::MAX_CORES];

/// Fill page `i` of the active clone `k` (a builder) with `bytes` (4 KiB),
/// as a frame of its own (verified `clones::cow`, within its quota). False
/// if it has no frame left, or the page is its own already.
fn restore_page(k: usize, i: u64, bytes: &[u8]) -> bool {
    let c = arch::core_id() % arch::MAX_CORES;
    let Some(pm) = pm_of(k) else { return false };
    if bytes.len() != 4096 || pm.own.is_empty() || i >= pm.n_pages() || pm.own_at(i) != mmu::NO_FRAME {
        return false;
    }
    let held = HELD.get(k).map_or(0, |a| a.load(Ordering::Relaxed));
    if held >= quota(k) {
        return false;
    }
    let Some(mut pool) = pool_of(k) else { return false };
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), core::ptr::addr_of_mut!(BOUNCE[c]) as *mut u8, 4096);
    }
    let Some(flag) = RESTORING.get(c) else { return false };
    flag.store(true, Ordering::Relaxed);
    let mut fill = clones::Fill::new(pm.n_pages());
    let ok = clones::cow(pm, &mut pool, owner_id(k), i, &mut fill);
    flag.store(false, Ordering::Relaxed);
    drop(pool);
    if ok {
        if let Some(a) = HELD.get(k) {
            a.store(held.saturating_add(1), Ordering::Relaxed);
        }
    }
    ok
}

/// Clone counters, for the log at power-off and `clone.sh`: runs ended,
/// spawn and discard time (µs, all runs), pages copied, runs' own time (µs).
const CS_RUNS: usize = 0;
const CS_SPAWN_US: usize = 1;
const CS_DISCARD_US: usize = 2;
const CS_PAGES: usize = 3;
const CS_RUN_US: usize = 4;
const CS_PEAK: usize = 5;
/// From a connection's `clone_take` to its slot's core starting the run.
const CS_WAKE_US: usize = 6;
/// The whole of `clone_end`: the run's links and sockets dropped, its
/// frames back to the pool, the slot parked.
const CS_END_US: usize = 7;
/// Runs started on demand (`clone_take`), for `CS_WAKE_US`'s average.
const CS_TAKES: usize = 8;
static CLONE_STATS: [AtomicU64; 9] = [const { AtomicU64::new(0) }; 9];
/// When each slot was last taken (`clone_take`), in µs.
static TAKEN_AT: [AtomicU64; MAX_PROCS] = [const { AtomicU64::new(0) }; MAX_PROCS];

fn clone_stat(what: usize, n: u64) {
    if let Some(a) = CLONE_STATS.get(what) {
        a.fetch_add(n, Ordering::Relaxed);
    }
}

/// Clone slot `k`'s template.
fn template_of(k: usize) -> Option<usize> {
    let t = CLONE_OF.get(k)?.load(Ordering::Relaxed);
    (t != NO_TEMPLATE).then_some(t as usize)
}

/// Clone slot `k`'s template (for `links`).
pub fn template_of_slot(k: u8) -> Option<u8> {
    template_of(k as usize).and_then(|t| u8::try_from(t).ok())
}

/// How many connections one run of template `t`'s clones may take
/// (`reuse=N`; 1, a fresh clone for each, if not given).
pub fn reuse_of(t: usize) -> u32 {
    REUSE.get(t).map_or(1, |a| a.load(Ordering::Relaxed).max(1))
}

/// `reuse=` of each template (0: not given).
static REUSE: [core::sync::atomic::AtomicU32; MAX_IDS] = [const { core::sync::atomic::AtomicU32::new(0) }; MAX_IDS];

/// The process whose units clone slot `k`'s window is (its template's,
/// or for a layer's clone the base the layers start from); `k` itself for
/// any other process.
fn base_of(k: usize) -> usize {
    let mut b = k;
    // A chain of templates is at most MAX_PROCS long (each a process).
    for _ in 0..MAX_PROCS {
        match template_of(b) {
            Some(t) => b = t,
            None => break,
        }
    }
    b
}

fn is_clone_slot(k: usize) -> bool {
    template_of(k).is_some()
}

/// Task `k` has one thread (on this core, where all of a task's threads
/// are): it may freeze.
pub fn only_thread(k: u8) -> bool {
    LOCAL.mine().is_some_and(|s| (0..s.slots()).filter(|&j| s.threads.get(j).is_some_and(|t| t.owner == k && !matches!(t.st, threads::St::Free))).fold(0usize, |n, _| n.saturating_add(1)) == 1)
}

pub fn is_template(k: usize) -> bool {
    POOL_UNITS.get(k).is_some_and(|a| a.load(Ordering::Relaxed) > 0)
}

fn is_frozen(k: usize) -> bool {
    FROZEN.get(k).is_some_and(|a| a.load(Ordering::Acquire))
}

/// Clone slot `k` starts a run only when asked (`clone_take`): its
/// template is a capability task, whose runs serve connections. A layer
/// (a clone slot that is a template too) runs once, as soon as its
/// template has frozen, to set itself up; so does a slot with `runs=`
/// its runs, one after another (a batch, `guest/clone.sh`).
fn on_demand(k: usize) -> bool {
    role(k) == ROLE_RUNNER || (template_of(k).is_some_and(cap_only) && !is_template(k) && role(k) == ROLE_NONE && !is_batch(k))
}

/// `runs=` on clone slot `k`: its runs start as soon as its template has
/// frozen, not on demand.
static BATCH: [AtomicBool; MAX_PROCS] = [const { AtomicBool::new(false) }; MAX_PROCS];

fn is_batch(k: usize) -> bool {
    BATCH.get(k).is_some_and(|a| a.load(Ordering::Relaxed))
}

/// `shared=1` on template `k`: other tenants' layers may start from it.
static SHARED: [AtomicBool; MAX_IDS] = [const { AtomicBool::new(false) }; MAX_IDS];

fn is_shared(k: usize) -> bool {
    SHARED.get(k).is_some_and(|a| a.load(Ordering::Relaxed))
}

/// Clone slot `k` has nothing for the scheduler to do: its template has
/// not frozen (the freeze starts it, `frozen_now`), or it is on demand
/// and nobody asked for a run. Its core then neither looks at it in its
/// lifecycle work nor wakes for it.
fn clone_idle(k: usize) -> bool {
    let Some(t) = template_of(k) else { return false };
    let wanted = SLOT_STATE.get(k).is_some_and(|s| s.load(Ordering::Acquire) == SLOT_WANTED);
    // A builder runs only when given a layer to build (`build_next`).
    !is_frozen(t) || ((on_demand(k) || role(k) == ROLE_BUILDER) && !wanted)
}

/// A connection came for template `t`'s listener: start a run of one of
/// its parked clone slots for it (one on core `prefer` if one is parked),
/// and say which (the connection is then
/// queued on that slot's copy of the listener, `links::copy_of`). `None`
/// when every slot is busy or `t` has not frozen: the caller refuses the
/// connection (the gateway's 503).
///
/// May be called on any core (`links::connect` holds the link table's
/// lock; a registry layer's run is counted under the registry's id lock,
/// taken after it, a leaf): the slot is claimed with one compare-and-swap, and its own core starts the run in its lifecycle work
/// (`Core::respawn`), woken for it here.
pub fn clone_take(t: usize, prefer: usize) -> Option<usize> {
    if !is_frozen(t) {
        return None;
    }
    let n = FIXED.get().map_or(0, |f| f.home.len()).min(MAX_PROCS);
    let park = |k: usize| SLOT_STATE.get(k).is_some_and(|s| s.compare_exchange(SLOT_PARKED, SLOT_WANTED, Ordering::AcqRel, Ordering::Relaxed).is_ok());
    let k = if t >= MAX_PROCS {
        // A registry tenant that has used its CPU cap for this window gets
        // no new run: its connection waits in the backlog (`links::drain`
        // in the next window, `registry_sweep`, or when a run ends), and
        // runners stay free for the other tenants.
        let tn = tenant_of(t);
        if cpu::tenant_capped(tn) {
            if cpu::tenant_spent(tn, arch::now_us()) {
                return None;
            }
            // Nor one past the runs its cap is worth (`cpu::max_runs`): the
            // runs of all its layers under way, counted under the link
            // table's lock as this one is.
            if registry::runs_of_tenant(tn) >= cpu::max_runs(tn) {
                return None;
            }
        }
        // A registry tenant's layer: any parked runner of its runtime, one
        // whose map is already of this layer first (no new map to make),
        // on core `prefer` first. Bound to the layer for this run.
        let base = base_of(t);
        let runner = |k: usize| role(k) == ROLE_RUNNER && ROLE_BASE.get(k).is_some_and(|b| b.load(Ordering::Relaxed) as usize == base);
        // The run is counted from here (verified `regids::take`: only on a
        // layer that is built and not being dropped), and its generation
        // read under the same lock.
        let gen = registry::take(t)?;
        let warm = |k: usize| PM_FROM.get(k).is_some_and(|a| a.load(Ordering::Relaxed) as usize == t) && PM_GEN.get(k).is_some_and(|a| a.load(Ordering::Relaxed) == gen);
        let Some(k) = (0..n)
            .find(|&k| runner(k) && warm(k) && proc_home(k) == prefer && park(k))
            .or_else(|| (0..n).find(|&k| runner(k) && warm(k) && park(k)))
            .or_else(|| (0..n).find(|&k| runner(k) && proc_home(k) == prefer && park(k)))
            .or_else(|| (0..n).find(|&k| runner(k) && park(k)))
        else {
            registry::put_back(t);
            return None;
        };
        if let Some(a) = CLONE_OF.get(k) {
            a.store(t as u8, Ordering::Release); // t < MAX_IDS <= 255
        }
        if let Some(a) = DYN_TENANT.get(k) {
            a.store(tenant_of(t) as u16, Ordering::Release);
        }
        // Its output goes to the tenant's log, as this run (`tlog.rs`).
        if let (Some(a), Some(e)) = (SLOT_RUN.get(k), registry::index_of(t)) {
            a.store(tlog::next_run(e), Ordering::Release);
        }
        // Its CPU cap and limit for this run are the tenant's own, where
        // its line gives them (the slot is parked: none of its threads runs).
        let e = registry::entry_of(t);
        cpu::bind(k, e.and_then(|e| e.task_cpu).map(cpu::budget_of), e.and_then(|e| e.run_cpu_ms).map(|ms| ms.saturating_mul(1000)));
        k
    } else {
        let claim = |k: usize| template_of(k) == Some(t) && on_demand(k) && park(k);
        // A slot on core `prefer` first (the caller's: the gateway on core N
        // gets a clone on core N), then any.
        (0..n).find(|&k| proc_home(k) == prefer && claim(k)).or_else(|| (0..n).find(|&k| claim(k)))?
    };
    if let Some(a) = TAKEN_AT.get(k) {
        a.store(arch::now_us(), Ordering::Relaxed);
    }
    let home = proc_home(k) % arch::MAX_CORES;
    let bit = 1u64 << home;
    CHORES.fetch_or(bit, Ordering::SeqCst);
    if home != arch::core_id() {
        send_wake(bit);
    }
    Some(k)
}

/// Read the templates and clone slots off the command lines (boot, before
/// `plan_memory`). Stops the boot on anything it cannot honour.
fn clone_setup(nproc: usize) {
    let unit = mmu::APP_SIZE >> 20;
    for k in 0..nproc.min(MAX_PROCS) {
        let Some(name) = cmd_word(k, "template=") else {
            if cmd_word(k, "pool=").is_some() || cmd_word(k, "reuse=").is_some() {
                fatal(&format!("process {k}: pool= or reuse= without template="));
            }
            continue;
        };
        if let Some(w) = cmd_word(k, "reuse=") {
            match w.parse::<u32>() {
                Ok(n) if n > 0 => {
                    if let Some(a) = REUSE.get(k) {
                        a.store(n, Ordering::Relaxed);
                    }
                }
                _ => fatal(&format!("process {k}: reuse={w} is not a number of connections (1 or more)")),
            }
        }
        if cfg!(not(target_arch = "aarch64")) {
            fatal(&format!("process {k}: template={name}: clones are Arm only"));
        }
        // A template that is also a clone (`clone_of=`) is a layer: it
        // starts from its template's state, sets itself up further, and
        // freezes again; its own clones start from there.
        if scratch_bytes(k) > 0 || cmd_word(k, "tcp=").is_some() || cmd_word(k, "lambda=").is_some() {
            fatal(&format!("process {k}: template={name}: a template has no scratch region, TCP of its own or lambda port (yet)"));
        }
        match cmd_word(k, "shared=").as_deref() {
            None | Some("0") => {}
            Some("1") => {
                // Its memory is read by every tenant that layers on it: a
                // runtime, set up from public files, never a tenant's.
                if cmd_text(k).is_some_and(|t| t.contains("/secrets")) {
                    fatal(&format!("process {k}: template={name} shared=1: a shared template reads no tenant's secrets"));
                }
                // Nor takes any tenant's connections: its layers listen.
                if !cmd_words(k, "listen=").is_empty() {
                    fatal(&format!("process {k}: template={name} shared=1: a shared template does not listen (its layers do, listen= on each)"));
                }
                if let Some(a) = SHARED.get(k) {
                    a.store(true, Ordering::Relaxed);
                }
            }
            Some(w) => fatal(&format!("process {k}: shared={w}: 1 (other tenants' layers may start from it) or 0")),
        }
        if (0..k).any(|j| cmd_word(j, "template=").as_deref() == Some(name.as_str())) {
            fatal(&format!("process {k}: template={name}: two templates of that name"));
        }
        let mib = match cmd_word(k, "pool=").map(|v| v.parse::<u64>()) {
            None => unit,
            Some(Ok(m)) if m > 0 => m,
            Some(_) => fatal(&format!("process {k}: pool= is not a number of MiB")),
        };
        let n = mib.div_ceil(unit);
        if n > mmu::MAX_UNITS {
            fatal(&format!("process {k}: pool={mib} is more than {} MiB", mmu::MAX_UNITS.wrapping_mul(unit)));
        }
        if let Some(a) = POOL_UNITS.get(k) {
            a.store(n, Ordering::Relaxed);
        }
        // On a layer, pool= is also the most each of its clones may hold.
        if cmd_word(k, "clone_of=").is_some() {
            if let Some(a) = QUOTA.get(k) {
                a.store(mib.saturating_mul(256), Ordering::Relaxed);
            }
        }
    }
    for k in 0..nproc.min(MAX_PROCS) {
        let Some(name) = cmd_word(k, "clone_of=") else {
            if cmd_word(k, "runs=").is_some() {
                fatal(&format!("process {k}: runs= without clone_of="));
            }
            continue;
        };
        let Some(t) = (0..nproc).find(|&j| cmd_word(j, "template=").as_deref() == Some(name.as_str())) else {
            fatal(&format!("process {k}: clone_of={name}: no process is template={name}"))
        };
        if cmd_word(k, "mem=").is_some() || scratch_bytes(k) > 0 || cmd_word(k, "tcp=").is_some() || cmd_word(k, "lambda=").is_some() {
            fatal(&format!("process {k}: clone_of={name}: a clone has its template's memory, and no scratch region, TCP of its own or lambda port"));
        }
        // A clone takes its template's listeners (a copy each, `links_setup`);
        // a layer listens on its own (`listen=`, its clones take copies of
        // those), since its template is a runtime no tenant's traffic
        // reaches (`shared=1` templates do not listen).
        if !cmd_words(k, "listen=").is_empty() && !is_template(k) {
            fatal(&format!("process {k}: clone_of={name}: a clone takes its template's listeners (listen= is for a template, or a layer: template= too)"));
        }
        // It runs its template's code, so the template's ABI: a capability
        // template's clones are capability tasks too (`abi=cap` on both).
        if cap_only(k) != cap_only(t) {
            fatal(&format!("process {k}: clone_of={name}: a clone has its template's ABI (abi=cap on both or neither)"));
        }
        // Its template's memory holds its template's tenant's data (its
        // environment may hold that tenant's secrets).
        // Its template's memory holds its template's tenant's data, unless
        // that is a shared runtime (`shared=1`), which another tenant's
        // layer may start from (and then hold its own data, on top).
        if tenant_of(k) != tenant_of(t) && !(is_shared(t) && is_template(k)) {
            fatal(&format!("process {k}: clone_of={name}: a clone is its template's tenant (tenant={} here, {} there), unless that template is shared=1 and this is a layer (template=)", tenant_of(k), tenant_of(t)));
        }
        if is_template(k) && cmd_word(k, "runs=").is_some() {
            fatal(&format!("process {k}: clone_of={name} template=: a layer runs once, to set up (no runs=)"));
        }
        if let Some(w) = cmd_word(k, "runs=") {
            match w.parse::<u64>() {
                Ok(n) if n > 0 => {
                    if let Some(a) = RUNS_LEFT.get(k) {
                        a.store(n, Ordering::Relaxed);
                    }
                    if let Some(a) = BATCH.get(k) {
                        a.store(true, Ordering::Relaxed);
                    }
                }
                _ => fatal(&format!("process {k}: runs={w} is not a number of runs")),
            }
        }
        if let Some(a) = CLONE_OF.get(k) {
            a.store(t as u8, Ordering::Relaxed); // t < MAX_PROCS <= 256
        }
    }
    // A registry's builders and runners (`registry.rs`): clone slots of a
    // shared runtime with a tenants file, bound to a tenant's layer per run.
    for k in 0..nproc.min(MAX_PROCS) {
        let (r, name) = match (cmd_word(k, "builder="), cmd_word(k, "runner=")) {
            (None, None) => continue,
            (Some(n), None) => (ROLE_BUILDER, n),
            (None, Some(n)) => (ROLE_RUNNER, n),
            _ => fatal(&format!("process {k}: builder= or runner=, not both")),
        };
        let Some(t) = (0..nproc).find(|&j| cmd_word(j, "template=").as_deref() == Some(name.as_str())) else {
            fatal(&format!("process {k}: {}={name}: no process is template={name}", if r == ROLE_BUILDER { "builder" } else { "runner" }))
        };
        if cmd_word(t, "tenants=").is_none() || !is_shared(t) || is_clone_slot(t) {
            fatal(&format!("process {k}: template {name} is not a shared runtime with a tenants file (shared=1 tenants=PATH)"));
        }
        if cmd_word(k, "clone_of=").is_some() || cmd_word(k, "template=").is_some() || !cmd_words(k, "listen=").is_empty() || cmd_word(k, "mem=").is_some() || cmd_word(k, "runs=").is_some() {
            fatal(&format!("process {k}: a builder or runner takes its layer, listener and memory from the registry (no clone_of=, template=, listen=, mem= or runs=)"));
        }
        if !cap_only(k) || !cap_only(t) {
            fatal(&format!("process {k}: a builder or runner, and its runtime, are capability tasks (abi=cap)"));
        }
        if tenant_of(k) != tenant_of(t) {
            fatal(&format!("process {k}: a builder or runner is its runtime's tenant until it is given a layer (tenant={})", tenant_of(t)));
        }
        if let Some(a) = ROLE.get(k) {
            a.store(r, Ordering::Relaxed);
        }
        if let Some(a) = ROLE_BASE.get(k) {
            a.store(t as u8, Ordering::Relaxed);
        }
        if let Some(a) = CLONE_OF.get(k) {
            a.store(t as u8, Ordering::Relaxed);
        }
        // A builder freezes (`task_freeze`) as each layer does.
        if r == ROLE_BUILDER {
            if let Some(a) = POOL_UNITS.get(k) {
                a.store(1, Ordering::Relaxed);
            }
        }
    }
    for k in (0..nproc.min(MAX_PROCS)).filter(|&k| is_template(k) && role(k) == ROLE_NONE) {
        let clones = (0..nproc).filter(|&j| template_of(j) == Some(k)).fold(0usize, |n, _| n.saturating_add(1));
        let pool = POOL_UNITS.get(k).map_or(0, |a| a.load(Ordering::Relaxed)).saturating_mul(unit);
        let pages = if is_clone_slot(k) {
            let mib = cmd_word(k, "pool=").unwrap_or_default();
            format!("each holding at most {mib} MiB of its own at once, from its base's shared pool")
        } else {
            format!("their own pages, and their layers', from a {pool} MiB pool they share")
        };
        let how = if cap_only(k) { "task_freeze" } else { "kill(getpid(), SIGSTOP)" };
        println!("ok    template: process {k} freezes itself ({how}); {clones} clone slot(s) run from a copy-on-write image of it, {pages} (verified)");
    }
}

/// The verified gate on whose memory each process starts from
/// (`src/sharing.rs`), on the state the core runs them by: their
/// templates (`CLONE_OF`), roles, tenants, ABIs and `shared=1`, after the
/// checks above (which say what is wrong in more words).
fn sharing_check(nproc: usize) {
    let ps: Vec<sharing::Proc> = (0..nproc.min(MAX_PROCS))
        .map(|k| sharing::Proc {
            template: cmd_word(k, "template=").is_some(),
            shared: is_shared(k),
            clone_of: template_of(k).unwrap_or(sharing::NO),
            tenant: tenant_of(k),
            cap: cap_only(k),
            listens: !cmd_words(k, "listen=").is_empty(),
            secrets: cmd_text(k).is_some_and(|t| t.as_bytes().windows(8).any(|w| w == b"/secrets")),
            role: role(k),
            tenants_file: cmd_word(k, "tenants=").is_some(),
        })
        .collect();
    if let Err((k, why)) = sharing::check(&ps) {
        let what = match why {
            sharing::Why::Shared => "a shared template reads no secrets and does not listen",
            sharing::Why::Tenants => "the registry's runtime is a shared capability template, no clone",
            sharing::Why::TwoRegistries => "one registry a machine",
            sharing::Why::Template => "a clone's template is another process, a template, with its ABI",
            sharing::Why::Tenant => "a clone is its template's tenant, unless that template is shared and the clone is a layer",
            sharing::Why::Listens => "only a layer among clones listens",
            sharing::Why::Role => "a builder or runner is a capability clone of the registry's runtime, no template or listener",
        };
        fatal(&format!("process {k}: {what} (verified rule, src/sharing.rs)"));
    }
    if ps.iter().any(|p| p.clone_of != sharing::NO) {
        println!("ok    sharing: each process starts only from its own tenant's memory, or from a shared runtime that reads no secrets and takes no connections (verified rules)");
    }
}

/// Read the tenants file of the shared runtime that has one (`tenants=PATH`,
/// `registry.rs`), at boot. One registry a machine.
fn registry_setup(nproc: usize) {
    let mut base = None;
    for k in 0..nproc.min(MAX_PROCS) {
        let Some(path) = cmd_word(k, "tenants=") else { continue };
        if !is_shared(k) || is_clone_slot(k) || !cap_only(k) {
            fatal(&format!("process {k}: tenants={path}: only on a shared capability runtime (abi=cap template= shared=1)"));
        }
        if base.is_some() {
            fatal(&format!("process {k}: tenants={path}: one registry a machine"));
        }
        base = Some((k, path));
    }
    let Some((base, path)) = base else { return };
    let fs = vfs::Vfs::new(0, tenant_of(base));
    let path = vfs::normalize(&path);
    let text = match fs.stat(&path) {
        Some(st) if !st.dir && st.size <= 1 << 20 => fs.read(&path, 0, st.size as usize).and_then(|b| String::from_utf8(b).ok()),
        _ => None,
    };
    let Some(text) = text else { fatal(&format!("process {base}: tenants={path}: not a readable text file of at most 1 MiB")) };
    let entries = match registry::parse(&text) {
        Ok(e) => e,
        Err(why) => fatal(&format!("process {base}: tenants={path}: {why}")),
    };
    // A registry tenant has no process of its own: its number, and its
    // name, are no staged process's.
    for e in &entries {
        if let Some(k) = (0..nproc).find(|&k| tenant_of(k) == e.tenant) {
            fatal(&format!("process {base}: tenants={path}: {} is tenant {}, as process {k} is (a registry tenant has no process of its own)", e.name, e.tenant));
        }
        if let Some(k) = (0..nproc).find(|&k| cmd_words(k, "listen=").contains(&e.name)) {
            fatal(&format!("process {base}: tenants={path}: process {k} listens on {}", e.name));
        }
        for (host, _) in &e.dirs {
            if !vfs::Vfs::new(0, e.tenant).stat(host).is_some_and(|st| st.dir) {
                fatal(&format!("process {base}: tenants={path}: {}: {host} is not a directory it can see", e.name));
            }
        }
    }
    let idle_ms = match cmd_word(base, "idle_ms=").map(|v| v.parse::<u64>()) {
        None => 30_000,
        Some(Ok(n)) if n > 0 => n,
        Some(_) => fatal(&format!("process {base}: idle_ms= is not a number of milliseconds")),
    };
    // `store=<MiB>`: a disk region the layers are saved to (`store.rs`).
    for k in (0..nproc).filter(|&k| k != base && cmd_word(k, "store=").is_some()) {
        fatal(&format!("process {k}: store= is only for the runtime that holds the registry (tenants=)"));
    }
    match cmd_word(base, "store=").map(|v| v.parse::<u64>()) {
        None => {}
        Some(Ok(n)) if n > 0 && n <= 1 << 20 => STORE_MIB.store(n, Ordering::Relaxed),
        Some(_) => fatal(&format!("process {base}: store= is not a number of MiB (1 to 1048576)")),
    }
    let role_n = |r: u8| (0..nproc).filter(|&k| role(k) == r && ROLE_BASE.get(k).is_some_and(|b| b.load(Ordering::Relaxed) as usize == base)).fold(0usize, |n, _| n.saturating_add(1));
    let (builders, runners) = (role_n(ROLE_BUILDER), role_n(ROLE_RUNNER));
    if builders == 0 || runners == 0 {
        fatal(&format!("process {base}: tenants={path}: a registry needs a builder (builder=NAME) and a runner (runner=NAME)"));
    }
    println!(
        "ok    registry: {} tenants in {path}, none loaded: each layer built on its first request (by {builders} builder slot(s)), its requests run by {runners} runner slot(s) shared by all, dropped after {idle_ms} ms idle; at most {} loaded at once",
        entries.len(),
        MAX_IDS - MAX_PROCS
    );
    // A log per tenant, kept while the machine runs (`tlog.rs`).
    tlog::setup(entries.len());
    println!("ok    registry: a {} KiB log for each tenant, its runs' output alone (not the runners' logs)", tlog::TENANT_LOG / 1024);
    // Tenants whose code comes from object storage (`code=`): the machine's
    // code loader fetches it, and the core holds it in the loader's share of
    // the heap, so that share is the budget for all of them.
    if entries.iter().any(|e| e.code.is_some()) {
        let loaders: Vec<usize> = (0..nproc).filter(|&k| cmd_words(k, "role=").iter().any(|w| w == "loader")).collect();
        let Some(&l) = loaders.first() else { fatal(&format!("process {base}: tenants={path}: code= needs the machine's code loader (a process with role=loader)")) };
        let kib = heap_kib(l).unwrap_or(0) as u64;
        let budget = kib.saturating_mul(1024).saturating_mul(3) / 4;
        if budget < 1 << 20 {
            fatal(&format!("process {l}: the code loader needs heap= of at least 1366 KiB: the code it hands over is held in its share"));
        }
        registry::CODE_BUDGET.store(budget, Ordering::Relaxed);
        let n = entries.iter().filter(|e| e.code.is_some()).fold(0usize, |n, _| n.saturating_add(1));
        println!("ok    registry: {n} tenants' code from object storage, fetched by process {l} (the code loader) on a tenant's first request; up to {} KiB held for all of them", budget / 1024);
    }
    let failed_at = entries.iter().map(|_| AtomicU64::new(0)).collect();
    let want_at = entries.iter().map(|_| AtomicU64::new(0)).collect();
    let has_code = entries.iter().map(|_| core::sync::atomic::AtomicBool::new(false)).collect();
    registry::set(registry::Registry { base, entries, idle_us: idle_ms.saturating_mul(1000), failed_at, want_at, has_code });
}

/// `b` in 4 KiB pieces (the last one shorter, if it is): as
/// `b.chunks(4096)`, which the panic audit cannot always see is never
/// asked for pieces of 0 bytes once the compiler keeps it out of line.
fn pages_of(b: &[u8]) -> impl Iterator<Item = &[u8]> {
    (0..b.len().div_ceil(4096)).filter_map(move |i| b.get(i.saturating_mul(4096)..i.saturating_add(1).saturating_mul(4096).min(b.len())))
}

/// `store=` of the registry's runtime, in MiB (0: no layer store).
static STORE_MIB: AtomicU64 = AtomicU64::new(0);

/// The layer store, once the disk is up (boot): `None` if none was asked for.
fn store_setup() -> Option<store::Store> {
    let mib = STORE_MIB.load(Ordering::Relaxed);
    if mib == 0 {
        return None;
    }
    let r = registry::get()?;
    let bytes = vol::region_size(store::STORE_K)?;
    match store::Store::new(bytes, r.entries.len()) {
        Some(st) => {
            println!("ok    registry: layer store digests: {}", store::sha_setup());
            println!(
                "ok    registry: layer store of {mib} MiB on the disk, {} KiB a tenant; a layer is saved after its first build and loaded from there after it is dropped, each {} KiB of it checked against a SHA-256 digest kept in memory (the disk is not trusted)",
                st.slot / 1024,
                store::GROUP / 1024
            );
            Some(st)
        }
        None => {
            println!("core: registry: store={mib} gives each of {} tenants less than {} KiB; no layer store", r.entries.len(), store::GROUP / 1024);
            None
        }
    }
}

/// A connection came for registry tenant `name` (`links::connect`, under
/// the link table's lock), which has no layer: give it an id, set the id up
/// as a layer of the runtime, and ask a builder for it. The id, which the
/// caller makes the listener's owner; `None` if no tenant is called `name`
/// or no id is free.
pub fn registry_load(name: &str) -> Option<usize> {
    let r = registry::get()?;
    let s = registry::claim(name)?;
    let e = registry::entry_of(s)?;
    let base = r.base;
    CLONE_OF.get(s)?.store(base as u8, Ordering::Release);
    POOL_UNITS.get(s)?.store(1, Ordering::Release);
    CAP_ONLY.get(s)?.store(true, Ordering::Release);
    REUSE.get(s)?.store(e.reuse, Ordering::Release);
    QUOTA.get(s)?.store(e.pool_mib.saturating_mul(256), Ordering::Release);
    DYN_TENANT.get(s)?.store(e.tenant as u16, Ordering::Release);
    FROZEN.get(s)?.store(false, Ordering::Release);
    build_next();
    Some(s)
}

/// Start a parked builder on the next layer waiting for one, if both exist.
/// Lock-free (called under the link table's lock, and by a builder's core).
fn build_next() {
    let Some(r) = registry::get() else { return };
    let n = FIXED.get().map_or(0, |f| f.home.len()).min(MAX_PROCS);
    for k in (0..n).filter(|&k| role(k) == ROLE_BUILDER && ROLE_BASE.get(k).is_some_and(|b| b.load(Ordering::Relaxed) as usize == r.base)) {
        let Some(st) = SLOT_STATE.get(k) else { continue };
        if st.compare_exchange(SLOT_PARKED, SLOT_WANTED, Ordering::AcqRel, Ordering::Relaxed).is_err() {
            continue;
        }
        let Some(s) = registry::start_build() else {
            st.store(SLOT_PARKED, Ordering::Release);
            return;
        };
        if let Some(a) = BUILDING.get(k) {
            a.store(s as u8, Ordering::Release);
        }
        if let Some(a) = DYN_TENANT.get(k) {
            a.store(tenant_of(s) as u16, Ordering::Release);
        }
        let bit = 1u64 << (proc_home(k) % arch::MAX_CORES);
        CHORES.fetch_or(bit, Ordering::SeqCst);
        if proc_home(k) != arch::core_id() {
            send_wake(bit);
        }
    }
}

/// Make each template's pool (boot, after `plan_memory`, before the other
/// cores run): from units `plan_memory` gave no process, checked apart
/// from every process's units (`frames::apart_from`).
fn pools_setup(nproc: usize, at: &[(usize, u64, u64)]) {
    let plan: Vec<(u64, u64)> = (0..nproc).map(units).filter(|&(_, n)| n > 0).collect();
    for &(k, first, n) in at {
        if !frames::apart_from(first, n, &plan) {
            fatal(&format!("process {k}: its pool overlaps a process's memory"));
        }
        let Some(pool) = frames::Pool::new(first, n) else { fatal(&format!("process {k}: its pool is past the machine's units")) };
        if let Some(slot) = POOLS.get(k) {
            slot.set(pool);
        }
        let pb = mmu::APP_PHYS0.saturating_add(first.saturating_mul(mmu::APP_SIZE));
        println!("ok    memory: process {k}'s pool is {} frames of 4 KiB at {pb:#x}, apart from every process's units (verified), shared by every clone and layer that starts from it", n.saturating_mul(mmu::UNIT_PAGES));
    }
}

/// The trusted step of a copy-on-write fault (`clones::Fill::copy`): fill
/// machine frame `g` with what page `i` of the active clone's window holds
/// now (its template's page, mapped read-only). The core has no map of RAM,
/// so the page is read into this core's bounce page through the window,
/// the window's descriptor for page `i` is pointed at frame `g`
/// read-write, and the bytes are written back through it. `clones::cow`
/// then gives the page that frame (`set_own`), whose descriptor is this
/// same one (`install` finds nothing to change). False, with nothing
/// changed, for anything but a page of a clone's window and a frame below
/// `MAX_GFRAMES`.
pub fn cow_fill(i: u64, g: u32) -> bool {
    let k = active();
    let (Some(t), Some(l3)) = (template_of(k), l3_addr(k)) else { return false };
    let pages = units(base_of(t)).1.saturating_mul(mmu::UNIT_PAGES);
    if i >= pages || g as u64 >= mmu::MAX_GFRAMES {
        return false;
    }
    let c = arch::core_id() % arch::MAX_CORES;
    // i < pages <= MAX_UNITS * UNIT_PAGES: inside the window.
    let va = mmu::APP_START.wrapping_add(i.wrapping_mul(4096));
    // g < MAX_GFRAMES: below PA_LIMIT.
    let d = mmu::APP_PHYS0.wrapping_add((g as u64).wrapping_mul(4096)) | mmu::PG_RW;
    // A layer loaded from the store (`Core::layer_load`): the bounce page
    // holds the page's bytes already, checked against their digest.
    let restoring = RESTORING.get(c).is_some_and(|a| a.load(Ordering::Relaxed));
    unsafe {
        let b = core::ptr::addr_of_mut!(BOUNCE[c]) as *mut u8;
        if !restoring {
            core::ptr::copy_nonoverlapping(va as *const u8, b, 4096);
        }
        core::ptr::write_volatile((l3 as *mut u64).add(i as usize), d);
        user::inval_page(va);
        core::ptr::copy_nonoverlapping(b as *const u8, va as *mut u8, 4096);
    }
    true
}

/// Page `i` of clone `k` (its window active on this core) is one it may
/// write (`P_RW`): give it a frame of its own if it is still the
/// template's (`clones::cow`, verified) and install it. True if the page is
/// now its own. A write fault (`fault`) on a page that is already its own
/// is not a copy-on-write fault: false.
fn clone_cow(k: usize, i: u64, fault: bool) -> bool {
    let Some(t) = template_of(k) else { return false };
    let Some(pm) = pm_of(k) else { return false };
    if pm.own.is_empty() || i >= pm.n_pages() || pm.perm.get(i as usize) != Some(&mmu::P_RW) {
        return false;
    }
    if pm.own_at(i) != mmu::NO_FRAME {
        return !fault;
    }
    let held = HELD.get(k).map_or(0, |a| a.load(Ordering::Relaxed));
    if held >= quota(k) {
        return false;
    }
    let Some(mut pool) = pool_of(k) else { return false };
    let mut fill = clones::Fill::new(pm.n_pages());
    if !clones::cow(pm, &mut pool, owner_id(k), i, &mut fill) {
        return false;
    }
    let used = pool.frames().saturating_sub(pool.free_frames());
    drop(pool);
    if let Some(a) = HELD.get(k) {
        a.store(held.saturating_add(1), Ordering::Relaxed);
    }
    install(k, i, i.saturating_add(1));
    clone_stat(CS_PAGES, 1);
    if let Some(p) = CLONE_STATS.get(CS_PEAK) {
        p.fetch_max(used, Ordering::Relaxed);
    }
    true
}

/// Before the core writes `[addr, addr + len)` of the active process
/// (`sys.rs`, after the verified check that the process could write it
/// itself): if it is a clone, every page of the range becomes its own
/// first, since the template's are mapped read-only, to the core as well.
/// False if the pool has no frame left: the write is not made, and the
/// clone's run ends when its call returns (`POOL_OUT`).
pub fn cow_prep(addr: u64, len: usize) -> bool {
    let k = active();
    if len == 0 || !is_clone_slot(k) {
        return true;
    }
    let lo = addr.saturating_sub(mmu::APP_START) / 4096;
    let hi = addr.saturating_add((len as u64).wrapping_sub(1)).saturating_sub(mmu::APP_START) / 4096;
    for i in lo..=hi {
        if !clone_cow(k, i, false) {
            if let Some(o) = POOL_OUT.get(k) {
                o.store(true, Ordering::Relaxed);
            }
            return false;
        }
    }
    true
}

/// Up to this many pages of its own, a clone's discard installs them one
/// by one; more, and the whole window is installed at once.
const DISCARD_FEW: usize = 64;

/// Clone `k`'s run is over: every frame of its own goes back to its
/// template's pool and its map is the template's again (verified,
/// `clones::discard`), installed.
fn clone_discard(k: usize) {
    let Some(t) = template_of(k) else { return };
    let t0 = arch::now_us();
    let (Some(pm), Some(tpl)) = (pm_of(k), pm_of(t)) else { return };
    // The pages that were its own: only their descriptors change (to the
    // template's again). A short list is installed page by page, rather
    // than every descriptor of the window compared.
    let n = pm.n_pages();
    let mut own: Vec<u64> = Vec::new();
    let mut i = 0u64;
    while i < n && own.len() <= DISCARD_FEW {
        if pm.own_at(i) != mmu::NO_FRAME {
            own.push(i);
        }
        i = i.saturating_add(1);
    }
    {
        let Some(mut pool) = pool_of(k) else { return };
        clones::discard(pm, &mut pool, owner_id(k), tpl);
    }
    if let Some(a) = HELD.get(k) {
        a.store(0, Ordering::Relaxed);
    }
    if own.len() <= DISCARD_FEW {
        for &i in &own {
            install(k, i, i.saturating_add(1));
        }
    } else {
        install(k, 0, n);
    }
    clone_stat(CS_DISCARD_US, arch::now_us().saturating_sub(t0));
}

/// Say what the clones did (at power-off).
fn clone_report() {
    let get = |w: usize| CLONE_STATS.get(w).map_or(0, |a| a.load(Ordering::Relaxed));
    let runs = get(CS_RUNS);
    if runs == 0 {
        return;
    }
    let per = |w: usize| get(w).checked_div(runs).unwrap_or(0);
    let wake = get(CS_WAKE_US).checked_div(get(CS_TAKES)).unwrap_or(0);
    println!(
        "core: clones: {runs} runs; per run on average: woken {wake} us after its connection, spawn {} us, run {} us, end {} us (discard {} us), {} pages copied on write; at most {} pool frames in use at once",
        per(CS_SPAWN_US),
        per(CS_RUN_US),
        per(CS_END_US),
        per(CS_DISCARD_US),
        per(CS_PAGES),
        get(CS_PEAK)
    );
}

impl Core {
    /// Template `k`'s one thread `i`, on core `c`, froze it
    /// (`kill(getpid(), SIGSTOP)`): its registers as they are, the call
    /// returning 0, are where every clone starts.
    fn freeze(&mut self, i: usize, c: usize, k: usize) {
        let mut snap = ctx(i).copy();
        snap.set_ret(0);
        if let Some(f) = self.frozen.get_mut(k) {
            *f = Some(snap);
        }
        self.fail(i, c, End::Freeze);
    }

    /// Template `k` has no thread left after freezing: it is done, and its
    /// clones on this core start.
    fn frozen_now(&mut self, k: usize) {
        let tag = self.tag(k);
        let Some(p) = self.procs.get_mut(k) else { return };
        // Verified: only with no thread of it left.
        if !LOCAL.mine().is_some_and(|s| p.life.exited(&s.threads, k as u8)) {
            println!("FAIL  core: {tag} froze with threads left; not frozen");
            return;
        }
        // Its record leaves its core (`PROCS` is per core): the clones, on
        // any core, are made from it under the lock.
        let rec = proc_mut(k).map(|mut g| core::mem::replace(&mut *g, linux::Proc::stopped(k as u8)));
        if let Some(s) = building(k) {
            return self.built(k, s, rec);
        }
        if let Some(f) = self.frozen_proc.get_mut(k) {
            *f = rec;
        }
        if let Some(a) = FROZEN.get(k) {
            a.store(true, Ordering::Release);
        }
        // The connections that came while it set up: to its clones.
        links::drain();
        let (mapped, rw) = pm_of(k).map_or((0, 0), |pm| {
            pm.perm.iter().fold((0u64, 0u64), |(m, w), &p| (m.saturating_add((p != mmu::P_NONE) as u64), w.saturating_add((p == mmu::P_RW) as u64)))
        });
        // A layer: the pages it made its own on top of its template's.
        let own = pm_of(k).filter(|pm| pm.is_clone_map()).map(|pm| (0..pm.n_pages()).filter(|&i| pm.own_at(i) != mmu::NO_FRAME).fold(0u64, |n, _| n.saturating_add(1)));
        let layer = own.map_or(String::new(), |n| format!(" (a layer: {n} of them its own, on top of its template's)"));
        println!("ok    template: {tag} froze after {} ms: {mapped} pages mapped, {rw} of them writable{layer}; its clones start from here", arch::now_us().saturating_sub(p.life.run_start()) / 1000);
        for j in 0..self.procs.len() {
            if template_of(j) == Some(k) && is_mine(j) {
                self.reload(j);
            }
        }
    }

    /// Builder `k` froze layer `s` (its record `rec`): the layer's registers,
    /// record and page map move to `s` (its frames are `s`'s already,
    /// `owner_id`), runners may run it, and the builder waits for the next.
    fn built(&mut self, k: usize, s: usize, rec: Option<linux::Proc>) {
        let tag = self.tag(k);
        // How long the build took (or the load), before the save adds to it.
        let ms = self.procs.get(k).map_or(0, |p| arch::now_us().saturating_sub(p.life.run_start()) / 1000);
        rt::as_core(|| self.layer_save(k, s, rec.as_ref()));
        let snap = self.frozen.get_mut(k).and_then(|f| f.take());
        if let Some(f) = self.frozen.get_mut(s) {
            *f = snap;
        }
        // The record and page map were made in the builder's arena, which
        // its next builds use: the layer's copies live in the core's own
        // (`rt::as_core`), as long as the layer does. The record is the
        // part a clone's is made from (`for_clone`): its memory map, its
        // arguments and environment, its descriptors, listeners kept.
        let held = self.held();
        let rec = rec.map(|r| rt::as_core(|| r.for_clone(held, 0, false, None, None, k as u8, tenant_of(s), 0, Some)));
        if let Some(f) = self.frozen_proc.get_mut(s) {
            *f = rec;
        }
        let pm = pm_take(k).map(|pm| rt::as_core(|| mmu::PageMap { pbs: pm.pbs.clone(), perm: pm.perm.clone(), own: pm.own.clone(), low: pm.low.clone() }));
        let own = pm.as_ref().map_or(0, |pm| (0..pm.n_pages()).filter(|&i| pm.own_at(i) != mmu::NO_FRAME).fold(0u64, |n, _| n.saturating_add(1)));
        pm_put(s, pm);
        if let Some(a) = FROZEN.get(s) {
            a.store(true, Ordering::Release);
        }
        if let Some(a) = registry::LAST_US.get(s) {
            a.store(arch::now_us(), Ordering::Relaxed);
        }
        registry::built(s);
        // The connections that came while it was built (or loaded).
        links::drain();
        let name = registry::entry_of(s).map_or("?", |e| e.name.as_str());
        let how = if FROM_STORE.get(k).is_some_and(|a| a.load(Ordering::Relaxed)) { "read from the store" } else { "built" };
        println!("ok    registry: {name} (tenant {}) loaded: its layer {how} by {tag} in {ms} ms, {own} pages of its own ({} KiB) on top of the runtime's; its requests run on any runner", tenant_of(s), own.saturating_mul(4));
        tlog::flush(k);
        core_note(k, &format!("layer {how} in {ms} ms, {} KiB of its own", own.saturating_mul(4)));
        self.builder_free(k);
    }

    /// Builder `k` is done with its layer (built, or failed): back to
    /// parked, then on to the next waiting, if any.
    fn builder_free(&mut self, k: usize) {
        if let Some(a) = HELD.get(k) {
            a.store(0, Ordering::Relaxed);
        }
        if let Some(a) = FROM_STORE.get(k) {
            a.store(false, Ordering::Relaxed);
        }
        if let Some(a) = BUILDING.get(k) {
            a.store(NO_TEMPLATE, Ordering::Release);
        }
        if let Some(a) = DYN_TENANT.get(k) {
            a.store(u16::MAX, Ordering::Release);
        }
        let tag = self.tag(k);
        let Some(p) = self.procs.get_mut(k) else { return };
        // Verified: only with no thread of it left.
        if !LOCAL.mine().is_some_and(|s| p.life.load(&s.threads, k as u8)) {
            println!("FAIL  core: {tag} (a builder) ended with threads left; not started again");
            return;
        }
        if let Some(st) = SLOT_STATE.get(k) {
            st.store(SLOT_PARKED, Ordering::Release);
        }
        build_next();
    }

    /// Save layer `s`, which builder `k` just froze (its record `rec`), to
    /// the layer store (`store.rs`), if there is one and the layer is not
    /// in it already: its header, then each page of its own, read through
    /// the builder's window. The digest of each group stays here.
    fn layer_save(&mut self, k: usize, s: usize, rec: Option<&linux::Proc>) {
        let Some(e) = registry::index_of(s) else { return };
        let Some(st) = self.store.as_ref() else { return };
        // Saved already, unless from other code (a tenant's new code from
        // object storage replaces its layer, and the saved one with it).
        let code = registry::layer_code(s).map_or([0u8; 32], |c| c.sha256);
        if user::SAVED_LEN == 0 || st.saved.get(e).is_none_or(|x| x.as_ref().is_some_and(|x| x.code == code)) {
            return;
        }
        let name = registry::entry_of(s).map_or("?", |e| e.name.as_str());
        let (Some(snap), Some(rec), Some(pm)) = (self.frozen.get(k).and_then(|f| f.as_ref()), rec, pm_of(k)) else { return };
        let t0 = arch::now_us();
        let Some(fds) = rec.saved_fds(&links::listeners_of(s as u8)) else {
            println!("core: registry: {name}'s layer not saved: it holds a descriptor a saved layer cannot (a link, or a poll under way)");
            return;
        };
        let (brk, reserved) = rec.saved_mm();
        let n = pm.n_pages();
        let own: Vec<bool> = (0..n).map(|i| pm.own_at(i) != mmu::NO_FRAME).collect();
        let idx: Vec<u64> = (0..n).filter(|&i| pm.own_at(i) != mmu::NO_FRAME).collect();
        let Some(hdr) = store::header(&snap.saved(), brk, &reserved, &fds, &pm.perm, &own) else { return };
        let hdr_len = hdr.len() as u64;
        let pages = idx.len() as u64;
        let len = hdr_len.saturating_add(pages.saturating_mul(4096));
        if len > st.slot {
            println!("core: registry: {name}'s layer not saved: {} KiB, more than a tenant's {} KiB of the store", len / 1024, st.slot / 1024);
            return;
        }
        if !activate(k) {
            return;
        }
        let at = st.at(e);
        let mut sums = Vec::new();
        let mut hash_us = 0u64;
        for g in 0..store::groups(len) {
            let glen = store::group_len(len, g);
            let mut buf: Vec<u8> = Vec::with_capacity(glen as usize);
            let first = g.saturating_mul(store::GROUP) / 4096;
            for b in first..first.saturating_add(glen / 4096) {
                let lo = b.saturating_mul(4096);
                let page = if lo < hdr_len {
                    hdr.get(lo as usize..lo.saturating_add(4096) as usize).map(|p| p.to_vec())
                } else {
                    idx.get(b.saturating_sub(hdr_len / 4096) as usize).and_then(|&i| sys::read_user(pm, mmu::APP_START.saturating_add(i.saturating_mul(4096)), 4096))
                };
                let Some(page) = page else {
                    println!("core: registry: {name}'s layer not saved: a page of its own is not readable (unmapped since it was written)");
                    return;
                };
                buf.extend_from_slice(&page);
            }
            let tb = arch::now_us();
            sums.push(store::digest(&buf));
            hash_us = hash_us.saturating_add(arch::now_us().saturating_sub(tb));
            let mut fill = |o: u64, dst: &mut [u8]| match buf.get(o as usize..(o as usize).saturating_add(dst.len())) {
                Some(src) => {
                    for (d, s) in dst.iter_mut().zip(src) {
                        *d = *s;
                    }
                    true
                }
                None => false,
            };
            let r = vol::region_io(store::STORE_K, at.saturating_add(g.saturating_mul(store::GROUP)), glen, vol::Io::Write(&mut fill));
            if r != glen as i64 {
                println!("core: registry: {name}'s layer not saved: the disk write failed ({r})");
                return;
            }
        }
        if let Some(x) = self.store.as_mut().and_then(|st| st.saved.get_mut(e)) {
            *x = Some(store::Saved { hdr_len, len, sums, pages, code });
        }
        println!("ok    registry: {name}'s layer saved to the store: {pages} pages of its own and a {} KiB header in {} us ({hash_us} us of it hashing)", hdr_len / 1024, arch::now_us().saturating_sub(t0));
    }

    /// Builder `k` starts on layer `s`, which the store holds: fill its
    /// fresh window (a clone of the runtime `t`, every page the runtime's)
    /// from the store, each group checked against its digest before any of
    /// it is used. The layer's header and the registers its thread resumes
    /// with (`like`'s mode, at its freeze call: `Ctx::from_saved`). `None`,
    /// with the window as it was, if the store does not hold it whole; the
    /// layer is then built as if it had never been saved.
    fn layer_load(&mut self, k: usize, s: usize, t: usize, like: &Ctx) -> Option<(store::Header, Ctx)> {
        let e = registry::index_of(s)?;
        let st = self.store.as_ref()?;
        let saved = st.saved.get(e)?.as_ref()?;
        let at = st.at(e);
        let (hdr_len, len, pages) = (saved.hdr_len, saved.len, saved.pages);
        let n = {
            let pm = pm_of(k)?;
            if pm.own.is_empty() || (0..pm.n_pages()).any(|i| pm.own_at(i) != mmu::NO_FRAME) {
                return None;
            }
            pm.n_pages()
        };
        let tp = self.frozen_proc.get(t)?.as_ref()?;
        let listeners = links::listeners_of(s as u8);
        // The directories a builder grants the layer before its table is
        // restored (`grant_dirs`): what its paths are checked against.
        let dirs: Vec<(String, String)> = registry::entry_of(s).map_or(Vec::new(), layer_dirs);
        let dirs = dirs.as_slice();
        let name = registry::entry_of(s).map_or("?", |e| e.name.as_str());
        // A layer saved from other code than this id was claimed with is
        // not loaded back: it is built again from the new.
        let code = registry::layer_code(s).map_or([0u8; 32], |c| c.sha256);
        if saved.code != code {
            return None;
        }
        let t0 = arch::now_us();
        let mut head: Vec<u8> = Vec::new();
        let mut loaded: Option<(store::Header, Ctx)> = None;
        let mut next = 0usize;
        let mut why = "";
        // Time spent reading the disk, and checking digests.
        let (mut read_us, mut hash_us) = (0u64, 0u64);
        'groups: for g in 0..store::groups(len) {
            let glen = store::group_len(len, g);
            let mut buf = alloc::vec![0u8; glen as usize];
            let mut put = |o: u64, src: &[u8]| match buf.get_mut(o as usize..(o as usize).saturating_add(src.len())) {
                Some(d) => {
                    for (d, s) in d.iter_mut().zip(src) {
                        *d = *s;
                    }
                    true
                }
                None => false,
            };
            let ta = arch::now_us();
            if vol::region_io(store::STORE_K, at.saturating_add(g.saturating_mul(store::GROUP)), glen, vol::Io::Read(&mut put)) != glen as i64 {
                why = "the disk could not be read";
                break;
            }
            let tb = arch::now_us();
            let sum = store::digest(&buf);
            read_us = read_us.saturating_add(tb.saturating_sub(ta));
            hash_us = hash_us.saturating_add(arch::now_us().saturating_sub(tb));
            if saved.sums.get(g as usize) != Some(&sum) {
                why = "what the disk gave back is not what was saved (a digest did not match)";
                break;
            }
            let first = g.saturating_mul(store::GROUP) / 4096;
            let end = first.saturating_add(glen / 4096);
            for (b, blk) in (first..end).zip(pages_of(&buf)) {
                if b.saturating_mul(4096) < hdr_len {
                    head.extend_from_slice(blk);
                    if head.len() as u64 == hdr_len {
                        let h = store::parse(&head, n, mmu::P_RX).filter(|h| h.own.len() as u64 == pages);
                        let fits = h.as_ref().and_then(|h| {
                            let c = Ctx::from_saved(&h.ctx, like)?;
                            (tp.mm_fits(h.brk, &h.reserved) && tp.fds_fit(&h.fds, &listeners, dirs)).then_some(c)
                        });
                        match (h, fits) {
                            (Some(h), Some(c)) => loaded = Some((h, c)),
                            _ => {
                                why = "its header does not fit this runtime";
                                break 'groups;
                            }
                        }
                    }
                    continue;
                }
                let Some(&i) = loaded.as_ref().and_then(|(h, _)| h.own.get(next)) else {
                    why = "more pages than its header says";
                    break 'groups;
                };
                if !restore_page(k, i, blk) {
                    why = "its pool, or its layer= quota, has no frame left";
                    break 'groups;
                }
                next = next.saturating_add(1);
            }
        }
        if why.is_empty() && loaded.as_ref().is_none_or(|(h, _)| next != h.own.len()) {
            why = "fewer pages than its header says";
        }
        // Every page's permission as the layer left it, then its thread's
        // first instruction must be the freeze call it froze at.
        if why.is_empty() {
            if let (Some(pm), Some((h, _))) = (pm_of(k), loaded.as_ref()) {
                let mut lo = 0u64;
                for &(p, run) in &h.perm {
                    let hi = lo.saturating_add(run).min(n);
                    pm.set(lo, hi, p);
                    lo = hi;
                }
            }
            install(k, 0, n);
            let pc = loaded.as_ref().map_or(0, |(_, c)| c.pc());
            let insn = pm_of(k).and_then(|pm| sys::read_user(pm, pc, 4)).and_then(|w| w.try_into().ok()).map(u32::from_le_bytes);
            if insn != Some(user::FREEZE_INSN) {
                why = "its thread would not resume at its freeze call";
            }
        }
        if why.is_empty() {
            println!(
                "ok    registry: {name} loaded from the store: {next} pages of its own in {} us ({read_us} us reading the disk, {hash_us} us checking digests), each group checked against its digest; its thread resumes at its freeze call",
                arch::now_us().saturating_sub(t0)
            );
            return loaded;
        }
        println!("core: registry: {name} not loaded from the store ({why}); built again instead");
        if let Some(x) = self.store.as_mut().and_then(|st| st.saved.get_mut(e)) {
            *x = None;
        }
        // Its frames back to the pool, its map the runtime's again.
        if let (Some(pm), Some(bpm), Some(mut pool)) = (pm_of(k), pm_of(base_of(k)), pool_of(k)) {
            clones::discard(pm, &mut pool, owner_id(k), bpm);
        }
        if let Some(a) = HELD.get(k) {
            a.store(0, Ordering::Relaxed);
        }
        install(k, 0, n);
        None
    }

    /// Layer id `s` is dropped (idle, or its build failed; its listener
    /// already retired, so no run of it starts): its frames back to the
    /// runtime's pool (verified `clones::discard`, as its owner), its state
    /// gone, the id free. The frames it gave back.
    fn layer_drop(&mut self, s: usize) -> u64 {
        let mut freed = 0u64;
        if let Some(mut pm) = pm_take(s) {
            let base = base_of(s);
            freed = (0..pm.n_pages()).filter(|&i| pm.own_at(i) != mmu::NO_FRAME).fold(0u64, |n, _| n.saturating_add(1));
            if let (Some(bpm), Some(mut pool)) = (pm_of(base), POOLS.get(base).and_then(|p| p.lock())) {
                clones::discard(&mut pm, &mut pool, s as u16, bpm);
            }
        }
        if let Some(f) = self.frozen.get_mut(s) {
            *f = None;
        }
        if let Some(f) = self.frozen_proc.get_mut(s) {
            *f = None;
        }
        for (a, v) in [(&POOL_UNITS, 0u64), (&QUOTA, 0)] {
            if let Some(a) = a.get(s) {
                a.store(v, Ordering::Release);
            }
        }
        if let Some(a) = FROZEN.get(s) {
            a.store(false, Ordering::Release);
        }
        if let Some(a) = CAP_ONLY.get(s) {
            a.store(false, Ordering::Release);
        }
        if let Some(a) = DYN_TENANT.get(s) {
            a.store(u16::MAX, Ordering::Release);
        }
        if let Some(a) = CLONE_OF.get(s) {
            a.store(NO_TEMPLATE, Ordering::Release);
        }
        registry::layer_code_release(s);
        registry::release(s);
        freed
    }

    /// Drop each registry layer no run has used for its runtime's
    /// `idle_ms=` (core 0, every 100 ms: `registry::sweep_due`).
    fn registry_sweep(&mut self) {
        let Some(r) = registry::get() else { return };
        let now = arch::now_us();
        // A tenant held back by its CPU cap (`clone_take`) may have a new
        // window: its waiting connections go on to runs now.
        if r.entries.iter().any(|e| cpu::tenant_capped(e.tenant)) {
            links::drain();
        }
        let last_of = |s: usize| registry::LAST_US.get(s).map_or(now, |a| a.load(Ordering::Relaxed));
        let unused = |s: usize| registry::state(s) == registry::READY && registry::refs(s) == 0;
        // Every id taken when a tenant needed one: the layer unused for
        // longest goes now, idle long enough or not.
        // (Unless one is free by now: a claim that failed just before the
        // last drop asked too.)
        let full = !registry::any_free();
        let asked = registry::PRESSURE.swap(0, Ordering::Relaxed);
        let fresh = asked != 0 && asked > registry::EVICTED_US.load(Ordering::Relaxed);
        let lru = if fresh && full { (MAX_PROCS..MAX_IDS).filter(|&s| unused(s)).min_by_key(|&s| last_of(s)) } else { None };
        for s in MAX_PROCS..MAX_IDS {
            if !unused(s) {
                continue;
            }
            let last = last_of(s);
            // Newer code came for its tenant: it goes as soon as it is unused.
            let stale = registry::STALE.get(s).is_some_and(|a| a.load(Ordering::Relaxed));
            if now.saturating_sub(last) < r.idle_us && lru != Some(s) && !stale {
                continue;
            }
            // No run starts once its listener is gone (`retire` checks under
            // the lock that runs are counted under).
            if !links::retire(s as u8, false) {
                continue;
            }
            // From here no run of it starts (verified `regids::drop_start`:
            // only with none under way).
            if !registry::drop_start(s, false) {
                continue;
            }
            let name = registry::entry_of(s).map_or(String::new(), |e| e.name.clone());
            let pages = self.layer_drop(s);
            if lru == Some(s) {
                registry::EVICTED_US.store(arch::now_us(), Ordering::Relaxed);
            }
            let why = if stale {
                String::from("replaced: new code came for it, and no run uses the old layer")
            } else if now.saturating_sub(last) < r.idle_us {
                String::from("dropped to make room for another (every id taken)")
            } else {
                format!("idle for {} ms", now.saturating_sub(last) / 1000)
            };
            println!("ok    registry: {name} {why}: its layer dropped, {pages} pages back to the runtime's pool; its next request loads it again");
        }
    }

    /// Clone slot `k`'s run ended (`end`): it is discarded, and the next
    /// run starts at once.
    fn clone_end(&mut self, k: usize, end: End) {
        let tag = self.tag(k);
        let now = arch::now_us();
        let why = match end {
            End::Exit(0) => None,
            End::Exit(code) => Some(format!("exited with code {code}")),
            End::Restart(why) => Some(why),
            End::Freeze => Some(String::from("tried to freeze")),
        };
        // The line it left open, then the core's (to the registry tenant's
        // log, for a runner or builder running for one).
        tlog::flush(k);
        if let Some(why) = &why {
            println!("core: {tag} (a clone) {why}; its run is discarded");
            core_note(k, &format!("{why}; the run is discarded"));
        }
        let Some(p) = self.procs.get_mut(k) else { return };
        clone_stat(CS_RUNS, 1);
        clone_stat(CS_RUN_US, now.saturating_sub(p.life.run_start()));
        // One more run for the tenant it ran for (a request, for a runner).
        cpu::run_ended(bill_tenant(k));
        // Every 1024th run, so a run that never powers off (a server) still
        // says what its clones cost.
        if CLONE_STATS.get(CS_RUNS).is_some_and(|a| a.load(Ordering::Relaxed) % 1024 == 0) {
            clone_report();
        }
        if let Some(r) = RUNS_LEFT.get(k) {
            // Only this core changes it (the slot's own).
            let n = r.load(Ordering::Relaxed);
            if n != u64::MAX {
                r.store(n.saturating_sub(1), Ordering::Relaxed);
            }
        }
        teardown(&mut self.net, k);
        p.ports = set_proc(k, linux::Proc::stopped(k as u8));
        new_run(k);
        clone_discard(k);
        if let Some(o) = POOL_OUT.get(k) {
            o.store(false, Ordering::Relaxed);
        }
        // A builder whose layer ended before it froze: the tenant is not
        // loaded (its listener goes; the next request tries again), and
        // the builder goes on to the next.
        if let Some(s) = building(k) {
            let name = registry::entry_of(s).map_or("?", |e| e.name.as_str());
            println!("core: registry tenant {name}: its layer ended before it froze; not loaded, and refused for {} s", registry::RETRY_US / 1_000_000);
            core_note(k, &format!("its layer ended before it froze: not loaded, and its requests are refused for {} s", registry::RETRY_US / 1_000_000));
            registry::failed(s);
            links::retire(s as u8, true);
            if registry::drop_start(s, true) {
                self.layer_drop(s);
            }
            clone_stat(CS_END_US, arch::now_us().saturating_sub(now));
            return self.builder_free(k);
        }
        // A runner's run of a registry layer is over: the layer may be
        // dropped once idle (`registry_sweep`).
        if role(k) == ROLE_RUNNER {
            if let Some(t) = template_of(k) {
                if let Some(a) = registry::LAST_US.get(t) {
                    a.store(arch::now_us(), Ordering::Relaxed);
                }
                registry::put_back(t);
            }
        }
        clone_stat(CS_END_US, arch::now_us().saturating_sub(now));
        // Parked until the next connection asks for it (`clone_take`): the
        // oldest waiting, if any (`links::drain`), so it starts again now.
        if let Some(s) = SLOT_STATE.get(k) {
            s.store(SLOT_PARKED, Ordering::Release);
        }
        links::drain();
        // Verified: only with no thread of it left.
        if !LOCAL.mine().is_some_and(|s| p.life.load(&s.threads, k as u8)) {
            println!("FAIL  core: {tag} (a clone) ended with threads left; not started again");
            return;
        }
        // A layer that ended without freezing is not tried again: its
        // clones have nothing to start from (`respawn` stops them).
        if is_template(k) {
            println!("FAIL  core: {tag} (a layer) ended before it froze; its clones do not run");
            p.life.failed();
            self.power_off_if_done(k);
            return;
        }
        self.reload(k);
    }

    /// Start clone slot `k`'s next run, once its template has frozen
    /// (until then it waits, `Reloading`). Done once it has made its runs
    /// (`runs=`), or if its template exited without freezing.
    fn respawn(&mut self, k: usize) {
        let tag = self.tag(k);
        let held = self.held();
        let Some(t) = template_of(k) else { return };
        let tpl_done = self.procs.get(t).is_some_and(|p| p.life.is_done());
        let Some(p) = self.procs.get_mut(k) else { return };
        if !LOCAL.mine().is_some_and(|s| p.life.may_load(&s.threads, k as u8)) {
            return;
        }
        let no_runs = RUNS_LEFT.get(k).is_some_and(|r| r.load(Ordering::Relaxed) == 0);
        if no_runs || (tpl_done && !is_frozen(t)) {
            p.life.failed();
            if no_runs {
                println!("core: {tag} (a clone of process {t}) made its runs");
            } else {
                println!("core: {tag}: its template (process {t}) ended without freezing; no clone runs");
            }
            self.power_off_if_done(k);
            return;
        }
        if !is_frozen(t) || clone_idle(k) || !rt::reserve_clear(k) {
            return;
        }
        // A builder given no layer yet (`build_next` sets it after the
        // slot is claimed): the next pass.
        if role(k) == ROLE_BUILDER && building(k).is_none() {
            return;
        }
        let Some(snap) = self.frozen.get(t).and_then(|f| f.as_ref()).map(|c| c.copy()) else { return };
        let t0 = arch::now_us();
        if on_demand(k) {
            clone_stat(CS_TAKES, 1);
            clone_stat(CS_WAKE_US, t0.saturating_sub(TAKEN_AT.get(k).map_or(t0, |a| a.load(Ordering::Relaxed))));
        }
        rt::arena_reset_if_idle(k);
        let mut why = "";
        // A runner whose map is another layer's (or an older tenant's at
        // this id): it holds no frame between runs (`clone_discard`), so the
        // map goes, and a new one is made from this run's layer.
        if role(k) == ROLE_RUNNER {
            let gen = registry::gen(t);
            let same = PM_FROM.get(k).is_some_and(|a| a.load(Ordering::Relaxed) as usize == t) && PM_GEN.get(k).is_some_and(|a| a.load(Ordering::Relaxed) == gen);
            if !same {
                drop(pm_take(k));
                if let (Some(a), Some(b)) = (PM_FROM.get(k), PM_GEN.get(k)) {
                    a.store(t as u8, Ordering::Relaxed);
                    b.store(gen, Ordering::Relaxed);
                }
            }
        }
        if !activate(k) {
            why = "no address space";
        } else if pm_of(k).is_none() {
            // Its first run: a map of its own, every page the template's.
            let pm = match (pm_of(t), pool_of(k)) {
                // A layer's clone: below its own pages, the layer's.
                (Some(tpl), Some(pool)) if tpl.is_clone_map() => Some(clones::spawn_layer(tpl, &pool, owner_id(k))),
                (Some(tpl), Some(pool)) => Some(clones::spawn(tpl, &pool, owner_id(k))),
                _ => None,
            };
            match pm {
                Some(pm) => {
                    let n = pm.n_pages();
                    pm_put(k, Some(pm));
                    install(k, 0, n);
                }
                None => why = "no page map or pool",
            }
        }
        // A builder whose layer the store holds: its window filled from
        // there, its thread resuming where the layer froze.
        let mut loaded: Option<(store::Header, Ctx)> = None;
        if why.is_empty() && role(k) == ROLE_BUILDER {
            if let Some(s) = building(k) {
                loaded = rt::as_core(|| self.layer_load(k, s, t, &snap));
            }
        }
        if let Some(a) = FROM_STORE.get(k) {
            a.store(loaded.is_some(), Ordering::Relaxed);
        }
        let prev = rt::op_begin(k);
        let (args, ports, outs) = cmdline(k);
        let mut restore_failed = false;
        let proc = if why.is_empty() {
            self.frozen_proc.get(t).and_then(|f| f.as_ref()).map(|tp| {
                let mut p = tp.for_clone(held, arch::now_us() ^ (k as u64) << 40, false, ports, outs, k as u8, tenant_of(k), disk_cap(k), |li| links::copy_of(li, k as u8));
                // A registry tenant's code from object storage (`code=`):
                // the code its layer id was claimed with, for the builder
                // and for every run of the layer.
                if let Some(code) = registry::layer_code(building(k).unwrap_or(t)) {
                    p.mount_code(code.tree.clone());
                }
                // A layer sets itself up for its tenant: from its own
                // command line (`args_get` again after its template's
                // freeze returns), taking its own listeners.
                if let Some(e) = building(k).and_then(|s| registry::entry_of(s).map(|e| (s, e))) {
                    // A builder: the registry's line for the tenant, the
                    // listener its connections made for it.
                    let (s, e) = e;
                    p.become_layer(e.args.clone(), links::listeners_of(s as u8));
                    p.grant_dirs(layer_dirs(e));
                    for path in &e.env {
                        if let Err(why) = p.load_env(path) {
                            println!("core: {} (a layer, by builder {k}): environment file {path} not loaded: {why}", e.name);
                        }
                    }
                    // Loaded from the store: its memory map and descriptors
                    // as it froze (both checked to fit by `layer_load`).
                    if let Some((h, _)) = loaded.as_ref() {
                        if !(p.restore_mm(h.brk, h.reserved.clone()) && p.restore_fds(&h.fds, &links::listeners_of(s as u8))) {
                            restore_failed = true;
                        }
                    }
                } else if is_template(k) {
                    p.become_layer(args, links::listeners_of(k as u8));
                    p.grant_dirs(dirs_of(k));
                    // And its own environment files on top of its
                    // template's (`environ_get` again), read in its own
                    // tenant's view: they may hold that tenant's secrets.
                    for path in cmd_words(k, "env=") {
                        if let Err(why) = p.load_env(&path) {
                            println!("core: process {k} (a layer): environment file {path} not loaded: {why}");
                        }
                    }
                }
                p
            })
        } else {
            None
        };
        if rt::op_end(prev) {
            why = "its start needed more heap than its share";
        }
        if restore_failed {
            why = "its saved layer's memory map or descriptors did not fit";
        }
        let snap = match loaded {
            Some((_, c)) => c,
            None => snap,
        };
        let started = match proc {
            Some(proc) if why.is_empty() => {
                if let Some(p) = self.procs.get_mut(k) {
                    p.ports = set_proc(k, proc);
                }
                new_run(k);
                let ok = self.first_thread(k, snap);
                if !ok {
                    why = "no free thread slot";
                }
                ok
            }
            _ => {
                if why.is_empty() {
                    why = "its template has no record";
                }
                false
            }
        };
        let Some(p) = self.procs.get_mut(k) else { return };
        if !started {
            p.ports = set_proc(k, linux::Proc::stopped(k as u8));
            new_run(k);
            println!("FAIL  core: {tag} (a clone) could not start a run ({why}); it stays stopped");
            p.life.failed();
            self.power_off_if_done(k);
            return;
        }
        p.life.started();
        if let Some(s) = SLOT_STATE.get(k) {
            s.store(SLOT_RUNNING, Ordering::Release);
        }
        clone_stat(CS_SPAWN_US, arch::now_us().saturating_sub(t0));
    }

    /// Every process is done: say so and power off (with success).
    fn power_off_if_done(&mut self, k: usize) {
        if !self.procs.iter().all(|p| p.life.is_done()) {
            return;
        }
        clone_report();
        self.cpu_report(k);
        cpu::report(true, &tenant_names);
        println!("core: every process is done; powering off");
        arch::exit(0)
    }
}

// ------------------------------------------------- threads (unverified glue) --

const CLONE_VM: u64 = 0x100;
const CLONE_SIGHAND: u64 = 0x800;
const CLONE_THREAD: u64 = 0x1_0000;
const CLONE_SETTLS: u64 = 0x8_0000;
const CLONE_PARENT_SETTID: u64 = 0x10_0000;
const CLONE_CHILD_CLEARTID: u64 = 0x20_0000;
const CLONE_CHILD_SETTID: u64 = 0x100_0000;
/// The "address" a sleeping thread waits on: not 4-aligned, so no futex call
/// can name it.
const SLEEP: u64 = u64::MAX;

fn err(e: i64) -> TNext {
    TNext::Ret(e.wrapping_neg() as u64)
}

fn read_u32(addr: u64) -> Option<u32> {
    abi::read_u32(cur_pm(), addr)
}

fn write_u32(addr: u64, v: u32) -> bool {
    abi::write_u32(cur_pm(), addr, v)
}

/// The most app memory one step of `read_user_large` copies.
const COPY_PIECE: u64 = 64 * 1024;

/// `len` bytes of the calling app's memory at `addr`, for a call that takes
/// more than the heap is sure to have (LOAD: a whole program). The buffer is
/// asked for in a way that can fail, and from the caller's own arena alone
/// (`rt::arena_only`): if that cannot hold it the answer is ENOMEM, where
/// an ordinary allocation of more than a reserve segment would stop the
/// machine, and one taken from the reserve could leave too little of it for
/// the rest of the call. It is then filled in
/// pieces through the verified `sys::read_user` (EFAULT if the app could not
/// read some of it itself).
fn read_user_large(addr: u64, len: u64) -> Result<Vec<u8>, i64> {
    let mut bytes: Vec<u8> = Vec::new();
    let Ok(want) = usize::try_from(len) else { return Err(linux::ENOMEM) };
    if crate::rt::arena_only(|| bytes.try_reserve_exact(want)).is_err() {
        return Err(linux::ENOMEM);
    }
    let mut off = 0u64;
    while off < len {
        let n = (len - off).min(COPY_PIECE);
        let Some(at) = addr.checked_add(off) else { return Err(linux::EFAULT) };
        let Some(piece) = sys::read_user(cur_pm(), at, n) else { return Err(linux::EFAULT) };
        // Within the capacity reserved above: this does not allocate.
        bytes.extend_from_slice(&piece);
        off = off.saturating_add(n);
    }
    Ok(bytes)
}

/// A `struct timespec` in the app's memory, in microseconds (rounded up,
/// saturating); verified decoding (`abi.rs`).
fn read_ts(addr: u64) -> Result<u64, i64> {
    abi::read_timespec_us(cur_pm(), addr)
}

/// A futex count: INT_MAX (or anything negative as an int) means everyone.
fn count(v: u64) -> usize {
    (v as u32 as i32).max(0) as usize
}

impl Core {
    /// The control task's calls (LOAD, LOGS, STATS), under `BKL`.
    fn control_call(&mut self, k: usize, n: u64, a: [u64; 6]) -> Option<TNext> {
        Some(match n {
            nr::LOAD => self.load(k, a),
            nr::LOGS => self.logs(k, a),
            nr::STATS => self.stats(k, a),
            nr::TNONCE => self.tnonce(k, a),
            nr::TLOGS => self.tlogs(k, a),
            nr::TSHIP => self.tship(k, a),
            nr::CODEWANT => self.codewant(k, a),
            nr::CODE => self.code(k, a),
            _ => return None,
        })
    }

    /// LOAD(target, image, len) from process `k`: put the program `image`
    /// (`len` bytes of `k`'s memory) into process `target` and restart it
    /// with it. The core does not ask who made or signed the image: that is
    /// the caller's business (a tenant's control task checks its tenant's
    /// own signature at EL0). It checks only that
    ///   * `k` may load into `target` (verified `envelope::may_load`: `k` is
    ///     its tenant's control task, `target` a workload of the same tenant
    ///     with a staged-image slot of its own), and
    ///   * the image is a program that fits the target's window (verified
    ///     `elf::check`, then the same W^X page check as at boot).
    /// Then the image goes into `target`'s own slot, and `target` restarts
    /// from it, with the envelope boot gave it: its region (wiped through
    /// the verified chunk table, as on every restart), its ports and its
    /// heap share. A restart after a crash reloads the new image too.
    /// Returns 0, or -EPERM, -EFAULT, -E2BIG, -ENOEXEC.
    /// LOGS(target, buf, len, cursor) from process `k`: copy process
    /// `target`'s log from byte `cursor` into `buf`, as an 8-byte
    /// little-endian start (the cursor of the first byte given: later than
    /// asked if those bytes have scrolled out) and then up to `len - 8`
    /// bytes. Returns how many bytes it wrote, 8 when there is nothing new.
    /// Only for the caller's tenant's control task, and only for that
    /// tenant's processes (verified gate, `may_read_log_exec`).
    fn logs(&mut self, k: usize, a: [u64; 6]) -> TNext {
        const EPERM: i64 = 1;
        let (t, buf, len, cursor) = (a[0], a[1], a[2], a[3]);
        let tgt = if t < MAX_PROCS as u64 { t as usize } else { usize::MAX };
        if !self.env.may_read_log_exec(k, tgt) {
            println!("core: process {k} may not read process {t}'s log: refused (verified gate: only its tenant's control task, only that tenant's processes)");
            return err(EPERM);
        }
        if len < 8 {
            return err(linux::EINVAL);
        }
        if !user_can(buf, len, true) {
            return err(linux::EFAULT);
        }
        let max = (len.saturating_sub(8)).min(LOG_BYTES as u64) as usize;
        let (start, bytes) = log_read(tgt, cursor, max);
        let mut out = Vec::with_capacity(bytes.len().saturating_add(8));
        out.extend_from_slice(&start.to_le_bytes());
        out.extend_from_slice(&bytes);
        if !sys::write_user(cur_pm(), buf, out.len() as u64, &out) {
            return err(linux::EFAULT);
        }
        TNext::Ret(out.len() as u64)
    }

    /// TNONCE(buf) from process `k`: a fresh 16-byte nonce into `buf`, good
    /// for one TLOGS by `k` within `logauth::TTL_US`. Returns 16. Only for a
    /// control task (`-EPERM` otherwise), so nobody else fills the table.
    fn tnonce(&mut self, k: usize, a: [u64; 6]) -> TNext {
        const EPERM: i64 = 1;
        if !matches!(self.env.role(k), Some(envelope::Role::Control)) {
            println!("core: process {k} asked for a log nonce: refused (only a control task relays log requests)");
            return err(EPERM);
        }
        let buf = a[0];
        if !user_can(buf, 16, true) {
            return err(linux::EFAULT);
        }
        let mut n = [0u8; 16];
        if !matches!(entropy_locked(self.held(), &mut n, entropy::CALL_WAIT_US), entropy::Fill::Done) {
            return err(linux::EAGAIN);
        }
        self.nonces.give(k as u8, u128::from_le_bytes(n), arch::now_us());
        if !sys::write_user(cur_pm(), buf, 16, &n) {
            return err(linux::EFAULT);
        }
        TNext::Ret(16)
    }

    /// TLOGS(req, req_len, buf, len) from process `k`: registry tenant
    /// NAME's log, for request `req` (`logauth.rs`: "LABTLG01", a nonce,
    /// a cursor, NAME, and the tenant's signature over those). Written to
    /// `buf` as LOGS writes a process's: an 8-byte start, then up to
    /// `len - 8` bytes from the cursor. Returns the bytes written.
    ///
    /// The verified gate (`envelope::may_read_tenant_log_exec`): `k` is a
    /// control task, and either of NAME's own tenant number, or the request
    /// is signed by the key on NAME's line (`key=`) over a nonce the core
    /// gave `k` (TNONCE) and nobody has used (`logauth::authorize`, which
    /// spends it whatever the answer). `-EPERM` otherwise; `-ENOENT` for no
    /// tenant called NAME; `-EINVAL` for a malformed request.
    // Kept apart (not inlined into `control_call`): its gate's bounds
    // check stays at its own line in the debug info, where the panic
    // audit finds it in verified code (`tools/panic_audit.py`).
    #[inline(never)]
    fn tlogs(&mut self, k: usize, a: [u64; 6]) -> TNext {
        const EPERM: i64 = 1;
        const ENOENT: i64 = 2;
        let (req, req_len, buf, len) = (a[0], a[1], a[2], a[3]);
        if req_len <= logauth::HDR as u64 || req_len > 64 * 1024 || len < 8 {
            return err(linux::EINVAL);
        }
        if !user_can(req, req_len, false) || !user_can(buf, len, true) {
            return err(linux::EFAULT);
        }
        let Some(b) = sys::read_user(cur_pm(), req, req_len) else { return err(linux::EFAULT) };
        let Some(n) = logauth::parse(&b) else { return err(linux::EINVAL) };
        let Some(name) = b.get(logauth::NAME_AT..logauth::NAME_AT.saturating_add(n)) else { return err(linux::EINVAL) };
        let Some((line, e)) = registry::find(name) else { return err(ENOENT) };
        let mine = self.env.tenant(k) == Some(e.tenant);
        // Another tenant's control task: only with the tenant's signature,
        // over a nonce it was given (spent now, whatever the answer).
        let signed = !mine && e.key.is_some_and(|key| logauth::authorize(&mut self.nonces, k as u8, &b, &key, arch::now_us()));
        if !self.env.may_read_tenant_log_exec(k, e.tenant, signed) {
            println!("core: process {k} may not read registry tenant {}'s log: refused (verified gate: a control task, of that tenant or with a request signed by its key over an unused nonce)", e.name);
            return err(EPERM);
        }
        let cursor = b.get(24..32).and_then(|c| c.try_into().ok()).map_or(0, u64::from_le_bytes);
        let max = (len.saturating_sub(8)).min(tlog::TENANT_LOG as u64) as usize;
        let (start, bytes) = tlog::read(line, cursor, max);
        let mut out = Vec::with_capacity(bytes.len().saturating_add(8));
        out.extend_from_slice(&start.to_le_bytes());
        out.extend_from_slice(&bytes);
        if !sys::write_user(cur_pm(), buf, out.len() as u64, &out) {
            return err(linux::EFAULT);
        }
        TNext::Ret(out.len() as u64)
    }

    /// TSHIP(line, buf, len, cursor) from process `k`: the log of the
    /// registry tenant on line `line` of the tenants file (from 0), from
    /// byte `cursor`, into `buf`: an 8-byte start (the cursor of the first
    /// byte given), the tenant's name in 64 bytes (zero-padded), then up to
    /// `len - 72` bytes. Returns the bytes written; `-ENOENT` past the last
    /// line, so a caller finds every tenant by counting up.
    ///
    /// The verified gate, unsigned (`envelope::may_read_tenant_log_exec`
    /// with `signed` false): the machine's log shipper (`role=logship`), or
    /// a control task of the tenant's own number. `-EPERM` otherwise.
    // Kept apart (not inlined into `control_call`): its gate's bounds
    // check stays at its own line in the debug info, where the panic
    // audit finds it in verified code (`tools/panic_audit.py`).
    #[inline(never)]
    fn tship(&mut self, k: usize, a: [u64; 6]) -> TNext {
        const EPERM: i64 = 1;
        const ENOENT: i64 = 2;
        const HEAD: u64 = 8 + 64;
        let (line, buf, len, cursor) = (a[0], a[1], a[2], a[3]);
        let Some(e) = registry::get().and_then(|r| r.entries.get(usize::try_from(line).unwrap_or(usize::MAX))) else { return err(ENOENT) };
        if !self.env.may_read_tenant_log_exec(k, e.tenant, false) {
            println!("core: process {k} may not ship registry tenant {}'s log: refused (verified gate: the log shipper, or that tenant's control task)", e.name);
            return err(EPERM);
        }
        if len < HEAD {
            return err(linux::EINVAL);
        }
        if !user_can(buf, len, true) {
            return err(linux::EFAULT);
        }
        let max = (len.saturating_sub(HEAD)).min(tlog::TENANT_LOG as u64) as usize;
        let (start, bytes) = tlog::read(line as usize, cursor, max);
        let mut out = Vec::with_capacity(bytes.len().saturating_add(HEAD as usize));
        out.extend_from_slice(&start.to_le_bytes());
        let mut name = [0u8; 64];
        for (d, &c) in name.iter_mut().zip(e.name.as_bytes()) {
            *d = c;
        }
        out.extend_from_slice(&name);
        out.extend_from_slice(&bytes);
        if !sys::write_user(cur_pm(), buf, out.len() as u64, &out) {
            return err(linux::EFAULT);
        }
        TNext::Ret(out.len() as u64)
    }

    /// CODEWANT(buf, len) from process `k`: a record for each registry
    /// tenant whose code comes from object storage (`code=`), as many whole
    /// ones as fit in `len` (`capabi::nr::CODE_REC` bytes each: its line,
    /// flags, the version and SHA-256 of the code held, its name). Returns
    /// the bytes written. Only the code loader (verified gate,
    /// `envelope::may_install_code_exec`); `-EPERM` otherwise.
    #[inline(never)]
    fn codewant(&mut self, k: usize, a: [u64; 6]) -> TNext {
        const EPERM: i64 = 1;
        const REC: usize = 4 + 4 + 8 + 32 + 64;
        if !self.env.may_install_code_exec(k) {
            println!("core: process {k} asked which tenants' code is wanted: refused (verified gate: only the code loader)");
            return err(EPERM);
        }
        let (buf, len) = (a[0], a[1]);
        if !user_can(buf, len, true) {
            return err(linux::EFAULT);
        }
        let Some(r) = registry::get() else { return TNext::Ret(0) };
        let mut out: Vec<u8> = Vec::new();
        for i in 0..r.entries.len() {
            let Some(e) = r.entries.get(i).filter(|e| e.code.is_some()) else { continue };
            if out.len().saturating_add(REC) as u64 > len {
                break;
            }
            let held = registry::code_of(i);
            let wanted = held.is_none() && r.want_at.get(i).is_some_and(|w| w.load(Ordering::Relaxed) != 0);
            let flags: u32 = u32::from(wanted) | if held.is_some() { 2 } else { 0 };
            out.extend_from_slice(&u32::try_from(i).unwrap_or(u32::MAX).to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&held.as_ref().map_or(0, |c| c.version).to_le_bytes());
            out.extend_from_slice(&held.as_ref().map_or([0u8; 32], |c| c.sha256));
            let mut name = [0u8; 64];
            for (d, &c) in name.iter_mut().zip(e.name.as_bytes()) {
                *d = c;
            }
            out.extend_from_slice(&name);
        }
        if !sys::write_user(cur_pm(), buf, out.len() as u64, &out) {
            return err(linux::EFAULT);
        }
        TNext::Ret(out.len() as u64)
    }

    /// CODE(line, head, files, len) from process `k`: registry tenant
    /// `line`'s code, from object storage: `head` its version and SHA-256
    /// (40 bytes), `files` the records `vfs::Tree::parse` takes. The
    /// tenant's next layer is built from it, and one built from other code
    /// is dropped once no run uses it (`registry::install`, `STALE`).
    /// Only the code loader (verified gate, `may_install_code_exec`):
    /// `-EPERM`; `-ENOENT` for a line without `code=`; `-EINVAL` for
    /// malformed files; `-ENOMEM` over the code budget.
    #[inline(never)]
    fn code(&mut self, k: usize, a: [u64; 6]) -> TNext {
        const EPERM: i64 = 1;
        const ENOENT: i64 = 2;
        const ENOMEM: i64 = 12;
        if !self.env.may_install_code_exec(k) {
            println!("core: process {k} tried to hand over a tenant's code: refused (verified gate: only the code loader)");
            return err(EPERM);
        }
        let (line, head, files, len) = (a[0], a[1], a[2], a[3]);
        let Some(i) = usize::try_from(line).ok() else { return err(ENOENT) };
        let Some(e) = registry::get().and_then(|r| r.entries.get(i)) else { return err(ENOENT) };
        if e.code.is_none() {
            return err(ENOENT);
        }
        if len > registry::CODE_BUDGET.load(Ordering::Relaxed) {
            return err(ENOMEM);
        }
        if !user_can(head, 40, false) || !user_can(files, len, false) {
            return err(linux::EFAULT);
        }
        let Some(h) = sys::read_user(cur_pm(), head, 40) else { return err(linux::EFAULT) };
        let version = h.get(..8).and_then(|b| b.try_into().ok()).map_or(0, u64::from_le_bytes);
        let Some(sha256) = h.get(8..40).and_then(|b| <[u8; 32]>::try_from(b).ok()) else { return err(linux::EINVAL) };
        let Some(b) = sys::read_user(cur_pm(), files, len) else { return err(linux::EFAULT) };
        let Some(tree) = vfs::Tree::parse(&b) else {
            println!("core: registry tenant {}: the code loader handed over malformed files: refused", e.name);
            return err(linux::EINVAL);
        };
        drop(b);
        let size = tree.size();
        if !registry::install(i, registry::Code { version, sha256, tree: alloc::sync::Arc::new(tree) }) {
            println!("core: registry tenant {}: its code ({} KiB) does not fit the code budget: refused", e.name, size / 1024);
            return err(ENOMEM);
        }
        let hx: String = sha256.iter().take(6).map(|x| format!("{x:02x}")).collect();
        println!("ok    registry: {}'s code version {version} ({} KiB, sha256 {hx}...) from object storage; its next layer is built from it", e.name, size / 1024);
        TNext::Ret(0)
    }

    /// STATS(target, buf, len) from process `k`: write process `target`'s
    /// state and counters into `buf`, `STATS_FIELDS` words (or as many as
    /// fit in `len`), and return the bytes written. The same gate as LOGS:
    /// only the caller's tenant's control task, only that tenant's
    /// processes (verified, `may_read_log_exec`).
    ///
    /// The words: state (0 running, 1 waiting to restart after a crash
    /// loop, 2 waiting for heap, 3 exited, 4 unused (a lambda waiting for a
    /// connection, when they ran per connection), 5 stopped: could not be
    /// restarted), restarts, quick
    /// crashes in a row, rollbacks, µs since this run started, CPU µs this
    /// run, CPU µs since boot, memory bytes, heap bytes in use, heap share
    /// bytes, log bytes written, 0 (lambda connections served, when they
    /// ran per connection), windows in
    /// which its tenant ran out of CPU, the tenant's CPU cap in µs per
    /// 100 ms window (0: none), CPU µs since boot spent in the core on its
    /// behalf (part of the CPU µs since boot), its tenant's CPU µs since
    /// boot (all its processes, and the runs of its registry layers), windows
    /// in which the process ran out of its own cap (`task_cpu=`), and that
    /// cap in µs per window (0: none). The CPU counts include the time in
    /// the core (`cpu.rs`).
    fn stats(&mut self, k: usize, a: [u64; 6]) -> TNext {
        const EPERM: i64 = 1;
        let (t, buf, len) = (a[0], a[1], a[2]);
        let tgt = if t < MAX_PROCS as u64 { t as usize } else { usize::MAX };
        if !self.env.may_read_log_exec(k, tgt) {
            println!("core: process {k} may not read process {t}'s state: refused (verified gate: only its tenant's control task, only that tenant's processes)");
            return err(EPERM);
        }
        let Some(p) = self.procs.get(tgt) else { return err(EPERM) };
        let now = arch::now_us();
        let state = match p.life.phase() {
            life::Phase::Backoff(_) => 1,
            life::Phase::Reloading(_) => 2,
            life::Phase::Done if p.last_fault.is_empty() => 3,
            life::Phase::Done => 5,
            life::Phase::Running | life::Phase::Ending => 0,
        };
        let up = if state == 0 && p.life.run_start() != 0 { now.saturating_sub(p.life.run_start()) } else { 0 };
        let (heap_used, heap_share) = rt::arena_use().get(tgt).copied().unwrap_or((0, 0));
        let (throttled, budget) = cpu::tenant_cap(p.tenant);
        let (user, core) = cpu::task_total(tgt);
        let (tu, tc) = cpu::tenant_total(p.tenant);
        let (task_throttled, task_budget) = cpu::task_cap(tgt);
        let log_total = log_total(tgt);
        let words: [u64; STATS_FIELDS] = [
            state,
            p.life.restarts(),
            p.life.streak() as u64,
            p.life.rollbacks(),
            up,
            cpu::run_us(tgt),
            user.saturating_add(core),
            units(tgt).1.saturating_mul(mmu::APP_SIZE),
            heap_used as u64,
            heap_share as u64,
            log_total,
            0,
            throttled,
            budget,
            core,
            tu.saturating_add(tc),
            task_throttled,
            task_budget,
        ];
        let mut out = Vec::with_capacity(STATS_FIELDS.saturating_mul(8));
        for w in words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        let n = (len as usize).min(out.len()) & !7;
        if n == 0 {
            return err(linux::EINVAL);
        }
        let Some(part) = out.get(..n) else { return err(linux::EINVAL) };
        if !sys::write_user(cur_pm(), buf, n as u64, part) {
            return err(linux::EFAULT);
        }
        TNext::Ret(n as u64)
    }

    fn load(&mut self, k: usize, a: [u64; 6]) -> TNext {
        const EPERM: i64 = 1;
        const E2BIG: i64 = 7;
        const ENOEXEC: i64 = 8;
        let (t, addr, len) = (a[0], a[1], a[2]);
        let tgt = if t < MAX_PROCS as u64 { t as usize } else { usize::MAX };
        if !self.env.may_load_exec(k, tgt) {
            println!("core: process {k} may not load into process {t}: refused (verified gate: only its tenant's control task, only into that tenant's own workloads)");
            return err(EPERM);
        }
        // A template's memory is its clones' (and they run from it): never
        // replaced. Nor is a clone slot's: it runs its template.
        if is_template(tgt) || is_clone_slot(tgt) {
            println!("core: process {k} may not load into process {t}: it is a template or a clone");
            return err(EPERM);
        }
        let Some(base) = image_base(tgt) else { return err(EPERM) };
        // Its slot's size: the room for the new program (and the old one).
        let slot_len = slot_size(tgt);
        if len == 0 || len > slot_len as u64 {
            return err(E2BIG);
        }
        // Copy first, then check the copy: the caller's other threads
        // cannot change what was checked. (From the caller's heap share: if
        // the share cannot hold it, ENOMEM, and nothing has changed.)
        let bytes = match read_user_large(addr, len) {
            Ok(b) => b,
            Err(e) => return err(e),
        };
        let (plan, want) = match plan_of(&bytes) {
            Ok(x) => x,
            Err(why) => {
                println!("core: process {k}: LOAD into process {tgt} refused: {why}");
                return err(ENOEXEC);
            }
        };
        // The slot is `tgt`'s alone (verified), and no EL0 task maps it. It
        // holds the running program; the new one goes beside it if there
        // is room (after it, else before it), so the old one can come back
        // (`restart`). Whatever was kept from an earlier LOAD is given up
        // first: the new program may land on it.
        let n = bytes.len();
        let (cur_off, cur_len) = match self.procs.get_mut(tgt) {
            Some(p) => {
                p.prev_image = None;
                // What a load reads of the running program: its segments'
                // bytes (a staged image's slice is its whole slot).
                let used = p.image.segs.iter().map(|sg| sg.off.saturating_add(sg.filesz)).max().unwrap_or(0);
                ((p.image.img.as_ptr() as usize).saturating_sub(base), used.min(p.image.img.len()))
            }
            None => return err(EPERM),
        };
        let after = cur_off.saturating_add(cur_len).saturating_add(4095) & !4095;
        let (off, keep) = if after <= slot_len && n <= slot_len.saturating_sub(after) {
            (after, true)
        } else if n <= cur_off {
            (0, true)
        } else {
            (0, false)
        };
        if off > slot_len || n > slot_len.saturating_sub(off) {
            return err(E2BIG); // never: `n <= slot_len`, and `off` was chosen to fit
        }
        let at = base.saturating_add(off);
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), at as *mut u8, n) };
        let img: &'static [u8] = unsafe { core::slice::from_raw_parts(at as *const u8, n) };
        drop(bytes);
        // The target keeps its envelope: a signed manifest's grant stays.
        let grant = self.procs.get_mut(tgt).and_then(|p| p.image.grant.take());
        // The plan was made from the copy, and the slot now holds the same bytes.
        let elf::Plan { entry, phdr, phent, phnum, image_end, segs } = plan;
        let image = Image { img, entry, phdr, phent, phnum, image_end, segs, grant, want };
        let tenant = self.env.tenant(k).unwrap_or(0);
        // The reason belongs to the core, not to either container's arena.
        let prev = rt::op_begin(rt::CORE);
        let why = format!("got a new program ({n} bytes) from tenant {tenant}'s control task (process {k})");
        rt::op_end(prev);
        let Some(p) = self.procs.get_mut(tgt) else { return err(EPERM) };
        let old = core::mem::replace(&mut p.image, image);
        p.prev_image = keep.then_some(old);
        p.life.new_program(keep);
        println!("ok    control: process {k} (tenant {tenant}'s control task) loaded a {n}-byte program into process {tgt}; it restarts with it, in the envelope boot gave it");
        if keep {
            println!("ok    control: process {tgt}'s previous program stays in its slot: the core rolls back to it if the new one ends early {TRIAL_CRASHES} times in a row");
        } else {
            println!("core: process {tgt}'s image slot has no room to keep its previous program beside the new one: no rollback for this update");
        }
        // Its threads are its core's to stop: here, at once; on another
        // core, by that core, asked through its lifecycle work (`CHORES`,
        // set before the wake-up so the woken core sees it).
        p.load_pending = Some(why);
        if is_mine(tgt) {
            self.apply_load(tgt);
        } else {
            let h = proc_home(tgt) % arch::MAX_CORES;
            CHORES.fetch_or(1u64 << h, Ordering::SeqCst);
            intc::sgi(1 << h, WAKE_SGI);
        }
        TNext::Ret(0)
    }

    /// Container `k`, this core's, got a new program from its tenant's
    /// control task (`load`): its threads that are not on this core go now;
    /// one on it (a call that returned and goes on) is marked dying, and is
    /// the last one off, which finishes the restart.
    fn apply_load(&mut self, k: usize) {
        let Some(why) = self.procs.get_mut(k).and_then(|p| p.load_pending.take()) else { return };
        let Core { net, procs, .. } = self;
        let Some(p) = procs.get_mut(k) else { return };
        // Verified (`life.rs`): reloaded at once only with no thread of it
        // left; otherwise it ends first.
        let quiet = match LOCAL.mine() {
            Some(mut s) => {
                s.threads.kill(k as u8);
                p.life.load(&s.threads, k as u8)
            }
            None => false,
        };
        if quiet {
            // (Otherwise `restart` logs why, when its last thread is off.)
            proc_log(k, b"[core] ");
            proc_log(k, why.as_bytes());
            proc_log(k, b"\n");
            // Nothing of it is on a core (it was waiting or sleeping, exited,
            // waits for a connection or for its heap): drop what it holds
            // and load it afresh, as a restart does.
            teardown(net, k);
            p.ports = set_proc(k, linux::Proc::stopped(k as u8));
            new_run(k);
            p.ending = None;
            release_chunks(k);
            // Now `Reloading` (its wipe, if one was under way, starts
            // again): the scheduler reloads it (`retry_heap_waits`).
            drop(why);
        } else {
            p.ending = Some(End::Restart(why));
        }
    }
}

/// The calls that are about threads, or that need to know which thread
/// is calling (thread `i` of container `k`, on core `c`). Everything
/// else goes to the Linux layer (`None`). With no lock: each takes this
/// core's scheduler (`LOCAL`) for the lines that change a thread, and a
/// process's threads are all on this core, so a futex wake cannot slip
/// in between another thread's read and its wait.
fn thread_syscall(i: usize, c: usize, k: usize, n: u64, a: [u64; 6]) -> Option<TNext> {
    let k = u8::try_from(k).ok()?;
    Some(match n {
        220 => clone_thread(i, k, a),
        93 => TNext::ExitThread(a[0]),
        94 => TNext::ExitGroup(a[0]),
        // kill(getpid() or 0, SIGSTOP) from a template: it freezes, if it
        // is its only thread (else EBUSY).
        129 if is_template(k as usize) && a[1] == 19 && (a[0] == 0 || Some(a[0]) == PIDS.get(k as usize).map(|p| p.load(Ordering::Relaxed))) => {
            if only_thread(k) { TNext::Freeze } else { err(16) }
        }
        96 => {
            if let Some(mut s) = LOCAL.mine() {
                if let Some(t) = s.tinfo.get_mut(i) {
                    t.clear_tid = a[0];
                }
            }
            TNext::Ret(tid(i))
        }
        178 => TNext::Ret(tid(i)),
        172 => TNext::Ret(PIDS.get(k as usize).map_or(0, |p| p.load(Ordering::Relaxed))),
        124 => TNext::Yield(0),
        168 => {
            // getcpu: which core this thread is on.
            if (a[0] != 0 && !write_u32(a[0], c as u32)) || (a[1] != 0 && !write_u32(a[1], 0)) {
                err(linux::EFAULT)
            } else {
                TNext::Ret(0)
            }
        }
        98 => futex(i, c, k, a),
        // arch_prctl: a thread's own pointer (the FS base), as the C
        // library sets it at start. Linux refuses an address that is not
        // a program's (EPERM); any other code is EINVAL.
        #[cfg(target_arch = "x86_64")]
        abi_x86::ARCH_PRCTL => match a[0] {
            abi_x86::ARCH_SET_FS if a[1] >> 47 != 0 => TNext::Ret(-1i64 as u64),
            abi_x86::ARCH_SET_FS => {
                ctx(i).set_tls(a[1]);
                TNext::Ret(0)
            }
            abi_x86::ARCH_GET_FS if abi::write_u64(cur_pm(), a[1], ctx(i).tls()) => TNext::Ret(0),
            abi_x86::ARCH_GET_FS => err(linux::EFAULT),
            _ => err(linux::EINVAL),
        },
        101 => nanosleep(i, c, a[0], false),
        115 => nanosleep(i, c, a[2], a[1] & 1 != 0), // clock_nanosleep; TIMER_ABSTIME
        _ => return None,
    })
}

/// clone(flags, stack, parent_tid, tls, child_tid): a new thread in the
/// caller's container, sharing its memory. No fork: a new process is
/// a new container.
/// How many times each process has been told it has no free thread slot
/// (reported the first few times only).
static SLOTS_FULL: [AtomicUsize; MAX_PROCS] = [const { AtomicUsize::new(0) }; MAX_PROCS];

/// Process `k` asked for a thread with all its slots in use: one line on
/// what each of its threads is doing (its state and its last call).
fn slots_full_report(s: &Sched, k: u8) {
    let Some(n) = SLOTS_FULL.get(k as usize) else { return };
    if n.fetch_add(1, Ordering::Relaxed) >= 3 {
        return;
    }
    let mut line = String::new();
    let base = (k as usize).saturating_mul(threads::PER_PROC);
    for i in base..base.saturating_add(threads::PER_PROC) {
        let Some(t) = s.threads.get(i) else { continue };
        if t.owner != k {
            continue;
        }
        let call = s.tinfo.get(i).map_or(u64::MAX, |x| x.last_call);
        let st = match t.st {
            threads::St::Free => continue,
            threads::St::Ready => String::from("ready"),
            threads::St::Running(c) => format!("on{c}"),
            threads::St::Waiting(u64::MAX) => String::from("asleep"),
            threads::St::Waiting(a) => format!("futex@{a:x}"),
            threads::St::Dying(_) => String::from("dying"),
        };
        let _ = core::fmt::Write::write_fmt(&mut line, format_args!(" {}:{st}/{call}", tid(i)));
    }
    println!("FAIL  core: process {k} has no free thread slot for clone (EAGAIN); its threads (tid:state/last call):{line}");
}

fn clone_thread(i: usize, k: u8, a: [u64; 6]) -> TNext {
    let f = a[0];
    let need = CLONE_VM | CLONE_SIGHAND | CLONE_THREAD;
    if f & need != need {
        return err(linux::ENOSYS);
    }
    if a[1] == 0 || a[1] % user::CLONE_STACK_ALIGN != 0 {
        return err(linux::EINVAL);
    }
    if (f & CLONE_PARENT_SETTID != 0 && !user_can(a[2], 4, true))
        || (f & (CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID) != 0 && !user_can(a[4], 4, true))
    {
        return err(linux::EFAULT);
    }
    // The child is ready as soon as `spawn_in` returns: its registers, its
    // timing and its tid words are all in place before this core chooses
    // again. It runs here: the table pins its process to this core.
    let Some(mut s) = LOCAL.mine() else {
        println!("FAIL  core: process {k}: clone with this core's scheduler taken; EAGAIN");
        return err(linux::EAGAIN);
    };
    let Some(j) = s.threads.spawn_in(k) else {
        // This container's thread slots are all in use: say what they are
        // doing (the first few times a run of it hits this).
        slots_full_report(&s, k);
        return err(linux::EAGAIN);
    };
    let mut child = ctx(i).copy();
    child.set_ret(0);
    child.set_sp(a[1]);
    if f & CLONE_SETTLS != 0 {
        child.set_tls(a[3]);
    }
    *ctx(j) = child;
    if let Some(t) = s.tinfo.get_mut(j) {
        *t = Tinfo { clear_tid: if f & CLONE_CHILD_CLEARTID != 0 { a[4] } else { 0 }, ..TINFO0 };
    }
    if f & CLONE_PARENT_SETTID != 0 {
        write_u32(a[2], tid(j) as u32);
    }
    if f & CLONE_CHILD_SETTID != 0 {
        write_u32(a[4], tid(j) as u32);
    }
    drop(s);
    TNext::Ret(tid(j))
}

/// futex(uaddr, op, val, timeout | val2, uaddr2, val3), private or not
/// (a container's threads share one address space, so it is the same).
fn futex(i: usize, c: usize, k: u8, a: [u64; 6]) -> TNext {
    let (uaddr, op, val) = (a[0], a[1] & 0x7f, a[2] as u32);
    if uaddr % 4 != 0 {
        return err(linux::EINVAL);
    }
    match op {
        // FUTEX_WAIT (relative timeout), FUTEX_WAIT_BITSET (absolute).
        0 | 9 => {
            if op == 9 && a[5] as u32 == 0 {
                return err(linux::EINVAL);
            }
            let deadline = if a[3] == 0 {
                u64::MAX
            } else {
                match read_ts(a[3]) {
                    Ok(t) if op == 0 => abi::deadline(arch::now_us(), t),
                    Ok(t) => t, // the clocks count from boot (clock_gettime)
                    Err(e) => return err(e),
                }
            };
            // Read and block in one go on this core: every thread that
            // could wake it is a thread of this process, so on this core,
            // which does one call at a time.
            match read_u32(uaddr) {
                None => err(linux::EFAULT),
                Some(v) if v != val => err(linux::EAGAIN),
                Some(_) => block(i, c, uaddr, deadline, false),
            }
        }
        // FUTEX_WAKE, FUTEX_WAKE_BITSET (every waiter matches any bitset).
        1 | 10 => TNext::Ret(LOCAL.mine().map_or(0, |mut s| s.threads.wake(k, uaddr, count(a[2]))) as u64),
        // FUTEX_REQUEUE, FUTEX_CMP_REQUEUE.
        3 | 4 => {
            if a[4] % 4 != 0 {
                return err(linux::EINVAL);
            }
            if op == 4 {
                match read_u32(uaddr) {
                    None => return err(linux::EFAULT),
                    Some(v) if v != a[5] as u32 => return err(linux::EAGAIN),
                    Some(_) => {}
                }
            }
            let Some(mut s) = LOCAL.mine() else { return TNext::Ret(0) };
            let w = s.threads.wake(k, uaddr, count(a[2]));
            let m = s.threads.requeue(k, uaddr, a[4], count(a[3]));
            TNext::Ret((w as u64).saturating_add(m as u64))
        }
        _ => err(linux::ENOSYS),
    }
}

/// nanosleep / clock_nanosleep: wait on nothing until the time is up.
fn nanosleep(i: usize, c: usize, req: u64, absolute: bool) -> TNext {
    let t = match read_ts(req) {
        Ok(t) => t,
        Err(e) => return err(e),
    };
    let deadline = if absolute { t } else { abi::deadline(arch::now_us(), t) };
    block(i, c, SLEEP, deadline, true)
}

/// Thread `i`, running on core `c`, waits on `addr` until `deadline`.
/// (The verified table refuses only if `i` is not running on `c`, which
/// it is, since this is its system call; the call would then just
/// return EAGAIN.)
fn block(i: usize, c: usize, addr: u64, deadline: u64, sleeping: bool) -> TNext {
    let Some(mut s) = LOCAL.mine() else { return err(linux::EAGAIN) };
    // Its return value first: once it waits, another core may time it
    // out (with a return value of its own) and run it.
    ctx(i).set_ret(0);
    if !s.threads.wait(i, c, addr) {
        return err(linux::EAGAIN);
    }
    if let Some(t) = s.tinfo.get_mut(i) {
        t.deadline = deadline;
        t.sleeping = sleeping;
    }
    TNext::Block
}

/// Each process's core, where all its threads run (it is pinned there in the
/// verified table, `threads::pin`):
/// `core=N` on its command line (the core number modulo the cores this
/// machine has); else the next core in turn, so containers spread over the cores. Said in the
/// log when there is more than one core.
fn homes(core: &Core, ncores: usize) -> Vec<u8> {
    let n = core.procs.len();
    let ncores = ncores.clamp(1, arch::MAX_CORES);
    let asked = |k: usize| -> Option<usize> {
        let w = cmd_word(k, "core=")?;
        match w.parse::<usize>() {
            Ok(c) => Some(c),
            Err(_) => fatal(&format!("process {k}: core={w} is not a core number")),
        }
    };
    let mut home = alloc::vec![0u8; n];
    let mut next = 0usize;
    for k in 0..n {
        let h = match asked(k) {
            Some(c) => c,
            None => {
                next = next.saturating_add(1);
                next - 1
            }
        };
        if let Some(x) = home.get_mut(k) {
            *x = h.checked_rem(ncores).unwrap_or(0) as u8; // ncores <= MAX_CORES = 64
        }
    }
    // A clone slot runs on the core its `core=` names, or else on its
    // template's. It needs nothing of the template's core: its pool is its
    // own, and the template's page map and record are not changed again
    // once it froze.
    for k in 0..n {
        if let Some(h) = template_of(k).filter(|_| asked(k).is_none()).and_then(|t| home.get(t).copied()) {
            if let Some(x) = home.get_mut(k) {
                *x = h;
            }
        }
    }
    if ncores > 1 {
        for k in 0..n {
            let h = home.get(k).copied().unwrap_or(0);
            let why = match asked(k) {
                Some(c) if c != h as usize => format!(" (core={c} on a machine of {ncores} cores)"),
                Some(_) => String::from(" (core=)"),
                None => String::new(),
            };
            println!("ok    home: {} (process {k}) on core {h}{why}", core.tag(k));
        }
    }
    home
}

/// `abi=cap` on a process's command line: it may use only the capability
/// ABI (`svc #2`, `guest/cap.rs`, `CAPABI.md`): WASI preview 1's calls on
/// the descriptors it holds. Any other system call stops it before the call
/// is read (the verified gate, `src/capgate.rs`). Set once at boot.
static CAP_ONLY: [AtomicBool; MAX_IDS] = [const { AtomicBool::new(false) }; MAX_IDS];

/// Whether this core has the Linux layer at all (the `linux` feature):
/// the Linux system calls (`linux.rs`, `sock.rs`, `vfs.rs`) and the native
/// calls. Without it every task is a capability task, the gate below can
/// answer nothing but the capability ABI (or stop the task), and the code
/// of the other two layers is never reached, so it is not in the binary.
pub const LINUX: bool = cfg!(feature = "linux");

/// Is process `k` limited to the capability ABI (`abi=cap`)? Every
/// process is, on a core without the Linux layer.
pub fn cap_only(k: usize) -> bool {
    !LINUX || CAP_ONLY.get(k).is_some_and(|a| a.load(Ordering::Relaxed))
}

/// A word a capability task may not have: it asks for something only the
/// Linux calls give (a raw disk region). Its own TCP (`tcp=own`, a lambda
/// port, the ports of `net=` and `out=`) it has through the network
/// descriptor (`net_open`), as the shared gateway does.
fn not_for_cap(w: &str) -> bool {
    region_mib(w).is_some()
}

fn abi_setup(nproc: usize) {
    for k in 0..nproc.min(MAX_PROCS) {
        // Without the Linux layer a task needs no `abi=`: the capability ABI
        // is all there is (a signed bundle has no command line at all).
        let said = match cmd_word(k, "abi=") {
            None if LINUX => continue,
            None => false,
            Some(w) if w != "cap" => fatal(&format!("process {k}: abi={w}: the one value is `cap` (only the capability ABI)")),
            Some(_) => true,
        };
        let text = cmd_text(k).unwrap_or_default();
        if let Some(bad) = text.split_whitespace().find(|t| not_for_cap(t)) {
            fatal(&format!("process {k}: abi=cap with {bad}: a capability task has no Linux calls to use it"));
        }
        if let Some(a) = CAP_ONLY.get(k) {
            a.store(true, Ordering::Relaxed);
        }
        if !said {
            println!("ok    abi: process {k} is a capability task (this core has no Linux layer): any other system call stops it");
            continue;
        }
        println!("ok    abi: process {k} may use only the capability ABI (abi=cap): any other system call stops it");
    }
}

/// `dir=HOST::GUEST:ro`: a directory of the task's view of the filesystem
/// (HOST), granted read-only as a preopened descriptor named GUEST
/// (`cap.rs`: `path_open` and the file calls beneath it, never above).
/// `(HOST normalized, GUEST)`, or `None` if the word is not of that form.
pub fn parse_dir(w: &str) -> Option<(String, String)> {
    // Bytes, not `str` patterns: it runs at every start (`load_app`), and
    // the substring searcher has panic sites the audit cannot close.
    let two = |p: &str| p.as_bytes().windows(2).position(|x| x == b"::");
    let at = two(w)?;
    let (host, rest) = (w.get(..at)?, w.get(at.checked_add(2)?..)?);
    let guest = rest.strip_suffix(":ro")?;
    let ok = |p: &str| p.starts_with('/') && p.len() <= 1024 && !p.bytes().any(|c| c == 0) && two(p).is_none();
    (ok(host) && ok(guest)).then(|| (vfs::normalize(host), String::from(guest)))
}

/// The directories a registry tenant's layer is granted: its `dir=` words,
/// and its code from object storage (`code=GUEST`) at `vfs::CODE_ROOT`.
fn layer_dirs(e: &registry::Entry) -> Vec<(String, String)> {
    let mut d = e.dirs.clone();
    if let Some(g) = &e.code {
        d.push((String::from(vfs::CODE_ROOT), g.clone()));
    }
    d
}

/// Task `k`'s directories (`dir=`, checked at boot by `dirs_setup`).
fn dirs_of(k: usize) -> Vec<(String, String)> {
    if !cap_only(k) {
        return Vec::new();
    }
    cmd_words(k, "dir=").iter().filter_map(|w| parse_dir(w)).collect()
}

/// Check every `dir=` at boot: on a capability task, read-only (`:ro`,
/// the only kind yet), and a directory in its tenant's view.
fn dirs_setup(nproc: usize) {
    for k in 0..nproc.min(MAX_PROCS) {
        // A Linux task's `dir=` is its program's own argument.
        if !cap_only(k) {
            continue;
        }
        for w in cmd_words(k, "dir=") {
            let Some((host, guest)) = parse_dir(&w) else {
                fatal(&format!("process {k}: dir={w}: give HOST::GUEST:ro, both absolute (read-only directories only, yet)"))
            };
            if !vfs::Vfs::new(0, tenant_of(k)).stat(&host).is_some_and(|st| st.dir) {
                fatal(&format!("process {k}: dir={w}: {host} is not a directory it can see"));
            }
            println!("ok    dir: process {k} reads {host} as {guest} (read-only, nothing above it)");
        }
    }
}

/// `listen=NAME` on a capability task's command line: a listener it takes
/// connections from (`sock_accept` on a preopened descriptor, in the order
/// of the words); `link=NAME` on other capability tasks' command lines: the
/// tasks that may open connections to it (the HTTP gateway, `link_connect`). Each name is listened on
/// once. It is linked to by one task, or by the copies of one gateway: a
/// port group (`lambda=PORT`, one tenant), typically one copy per core.
/// `links.rs`.
fn links_setup(nproc: usize) {
    let mut ls: Vec<links::Listener> = Vec::new();
    for k in 0..nproc.min(MAX_PROCS) {
        for name in cmd_words(k, "listen=") {
            if !cap_only(k) {
                fatal(&format!("process {k}: listen={name} is for a capability task (abi=cap)"));
            }
            if name.is_empty() || name.len() > 64 || ls.iter().any(|l| l.name == name) {
                fatal(&format!("process {k}: listen={name}: a listener's name is 1 to 64 bytes, and each is listened on once"));
            }
            ls.push(links::Listener::new(name, k as u8));
        }
    }
    // The copies of one gateway: one tenant, one shared port.
    let group = |k: usize| (tenant_of(k), cmd_word(k, "lambda=").and_then(|p| p.parse::<u16>().ok()));
    // `link=@RUNTIME`: the gateway may connect to every tenant of that
    // runtime's registry (`registry.rs`), each by its name.
    let mut registry_relays: Vec<u8> = Vec::new();
    for k in 0..nproc.min(MAX_PROCS) {
        for name in cmd_words(k, "link=") {
            // Only a capability task opens links (the gateway:
            // `link_connect`), so no Linux call reaches a tenant's handler;
            // and not one whose memory another task starts from, or that
            // starts from another's: a link end is never in a template's or
            // clone's table (verified, `captab::Caps::for_clone`).
            if !cap_only(k) {
                fatal(&format!("process {k}: link={name} is for a capability task (abi=cap): the gateway"));
            }
            if cmd_word(k, "template=").is_some() || cmd_word(k, "clone_of=").is_some() || cmd_word(k, "runner=").is_some() || cmd_word(k, "builder=").is_some() {
                fatal(&format!("process {k}: link={name}: a template, clone, builder or runner accepts connections, it does not open them"));
            }
            if let Some(rt) = name.strip_prefix('@') {
                let ok = (0..nproc).any(|j| cmd_word(j, "template=").as_deref() == Some(rt) && cmd_word(j, "tenants=").is_some());
                if !ok {
                    fatal(&format!("process {k}: link={name}: no runtime template={rt} with a tenants file (tenants=)"));
                }
                if let Some(&j) = registry_relays.first() {
                    let (gj, gk) = (group(j as usize), group(k));
                    if gj.1.is_none() || gj != gk {
                        fatal(&format!("process {k}: link={name}: process {j} links to it too, and they are not copies of one task sharing a port (lambda=PORT, the same tenant)"));
                    }
                }
                registry_relays.push(k as u8);
                println!("ok    link: process {k} may open connections to the tenants of registry {rt}, each loaded on its first");
                continue;
            }
            match ls.iter_mut().find(|l| l.name == name) {
                Some(l) if l.owner as usize == k => fatal(&format!("process {k}: link={name}: a task does not link to its own listener")),
                Some(l) => {
                    if l.relays.contains(&(k as u8)) {
                        fatal(&format!("process {k}: link={name} twice"));
                    }
                    if let Some(&j) = l.relays.first() {
                        let (gj, gk) = (group(j as usize), group(k));
                        if gj.1.is_none() || gj != gk {
                            fatal(&format!("process {k}: link={name}: process {j} links to it too, and they are not copies of one task sharing a port (lambda=PORT, the same tenant)"));
                        }
                    }
                    l.relays.push(k as u8);
                    println!("ok    link: process {k} may open connections to listener {name} of process {}", l.owner);
                }
                None => fatal(&format!("process {k}: link={name}: no task listens on {name} (listen=)")),
            }
        }
    }
    if let Some(l) = ls.iter().find(|l| l.relays.is_empty()) {
        fatal(&format!("process {}: listen={}: no task links to it (link=)", l.owner, l.name));
    }
    // Each clone slot of a template that listens has a copy of each of its
    // listeners, owned by the slot: a run takes its connection from its
    // own copy (`links::copy_of`), queued there by `clone_take`'s caller.
    let mut copies: Vec<links::Listener> = Vec::new();
    for k in 0..nproc.min(MAX_PROCS) {
        let Some(t) = cmd_word(k, "clone_of=").and_then(|name| (0..nproc).find(|&j| cmd_word(j, "template=").as_deref() == Some(name.as_str()))) else { continue };
        for l in ls.iter().filter(|l| l.owner as usize == t) {
            let mut c = links::Listener::new(l.name.clone(), k as u8);
            c.relays = l.relays.clone();
            c.left = Some(0);
            copies.push(c);
        }
    }
    // Each registry runner has one copy, named for the layer it runs.
    for k in 0..nproc.min(MAX_PROCS) {
        if cmd_word(k, "runner=").is_some() {
            let mut c = links::Listener::new(String::new(), k as u8);
            c.relays = registry_relays.clone();
            c.left = Some(0);
            c.runner = true;
            copies.push(c);
        }
    }
    ls.extend(copies);
    links::setup(ls, registry_relays);
}

/// `clock_us=<N>` on a process's command line: it reads the time only to
/// N microseconds (1 to 1_000_000). Cache-timing attacks on another tenant
/// (and on the core) need a clock that tells a cache hit from a miss, tens
/// of nanoseconds apart; the counter EL0 can otherwise read ticks every 1
/// to 40 ns. With `clock_us=` the process's reads of the counter
/// (CNTVCT_EL0, CNTPCT_EL0 and the frequency) trap to the core, which
/// answers with the counter rounded down to N microseconds; `clock_gettime`,
/// `gettimeofday` and the vDSO (which then always makes the system call)
/// are rounded the same way, and `clock_getres` says N. Time never goes
/// backwards and stays the machine's time. Its threads share one core
/// (`threads.rs`: never on two cores at once), so a thread counting in a
/// loop is no finer clock: it runs only when the others do not. A tenant
/// can still average many coarse readings, so this makes an attack slower
/// and noisier rather than impossible; tenants that must not leak through
/// the caches at all need cores of their own (`cores_apart`). On x86-64
/// only the system calls and the vDSO are rounded: the TSC stays readable.
static CLOCK_US: [AtomicU64; MAX_PROCS] = [const { AtomicU64::new(0) }; MAX_PROCS];

/// Process `k`'s clock resolution in microseconds, 0 for none (`clock_us=`).
pub fn clock_res(k: usize) -> u64 {
    CLOCK_US.get(k).map_or(0, |a| a.load(Ordering::Relaxed))
}

/// `us` rounded down to a multiple of `res` (no change for 0 or 1).
pub fn coarse(us: u64, res: u64) -> u64 {
    if res > 1 { us - us % res } else { us }
}

fn clock_setup(nproc: usize) {
    for k in 0..nproc.min(MAX_PROCS) {
        let Some(w) = cmd_word(k, "clock_us=") else { continue };
        let n = match w.parse::<u64>() {
            Ok(n) if (1..=1_000_000).contains(&n) => n,
            _ => fatal(&format!("process {k}: clock_us={w} is not a number of microseconds from 1 to 1000000")),
        };
        if let Some(a) = CLOCK_US.get(k) {
            a.store(n, Ordering::Relaxed);
        }
        println!("ok    clock: process {k} reads the time to {n} µs (clock_us=): its counter reads trap to the core, and every clock it has is rounded down to {n} µs");
    }
}

/// Which tenants share a core. A core runs its processes one after another,
/// so two tenants on one core share what the processor keeps between them:
/// its caches, its TLB (flushed at every switch) and its predictors (each
/// process has a predictor context of its own, `user::switch_tables`, and
/// the branch history is cleared on every entry into the core,
/// `user::init`). Of those, the caches cannot be emptied at a switch at
/// any reasonable cost, and timing them is how one tenant can learn what
/// another touches. So the boot log says where tenants share a core, and a
/// tenant that must not share one says `tenant_cores=own` on any of its
/// command lines: the boot stops if one of its processes is at home on a
/// core with another tenant's (place them with `core=`). Cores share the
/// last-level cache and the memory bus all the same: only a machine of its
/// own keeps a tenant from those.
fn cores_apart(home: &[u8]) {
    let live = |j: usize| has_image(j) && j < home.len();
    // The tenants that say tenant_cores=own; the tenants on a core: a bit per tenant.
    let mut own = [false; 256];
    for j in (0..MAX_PROCS).filter(|&j| live(j)) {
        if let Some(v) = cmd_word(j, "tenant_cores=") {
            if v != "own" {
                fatal(&format!("process {j}: tenant_cores={v}: the one value is `own` (no other tenant on its processes' cores)"));
            }
            own[tenant_of(j) as usize] = true;
        }
    }
    // "1, 2": the tenants marked in `set`, in order.
    let list = |set: &[bool; 256]| {
        let mut out = String::new();
        for t in 0..256usize {
            if set.get(t) == Some(&true) {
                if !out.is_empty() {
                    out.push_str(", ");
                }
                out.push_str(&format!("{t}"));
            }
        }
        out
    };
    let count = |set: &[bool; 256]| set.iter().fold(0usize, |n, &b| n.saturating_add(b as usize));
    for c in 0..arch::MAX_CORES {
        let mut on = [false; 256];
        for j in (0..MAX_PROCS).filter(|&j| live(j) && home.get(j).is_some_and(|&h| h as usize == c)) {
            on[tenant_of(j) as usize] = true;
        }
        if count(&on) < 2 {
            continue;
        }
        if let Some(t) = (0..256).find(|&t| on[t] && own[t]) {
            fatal(&format!("tenant {t} says tenant_cores=own, and core {c} is home to processes of tenants {}: give them cores of their own with core=", list(&on)));
        }
        println!(
            "note  core {c} runs processes of tenants {} one after another: they share its caches (tenant_cores=own on a tenant, and core=, keep it apart)",
            list(&on)
        );
    }
    let n = count(&own);
    if n > 0 {
        println!("ok    cores: tenant{} {} share{} no core with another tenant (tenant_cores=own)", if n > 1 { "s" } else { "" }, list(&own), if n > 1 { "" } else { "s" });
    }
}

// ----------------------------------------------------------------- main ---

#[no_mangle]
extern "C" fn guest_main() -> ! {
    let console = arch::console_init();
    println!("core: verified isolation core, running inside the VM");
    if let Some(c) = console {
        println!("ok    console: {c}");
    }
    println!("ok    machine: {}", if hw::on_qemu() { arch::MACHINE } else { "booted through UEFI, not QEMU's -M virt" });
    match user::cpu_setup() {
        Ok(level) => println!("ok    level: {level}"),
        Err(why) => fatal(&why),
    }
    println!("ok    clock: {}", arch::timer_init());
    match arch::rtc_init() {
        0 => println!("core: no real-time clock; CLOCK_REALTIME counts from boot"),
        s => println!("ok    wall clock: {}, {s} s since the epoch at boot", arch::RTC),
    }
    describe_firmware();
    check_reserved();
    if !has_image(0) {
        fatal("no ELF image staged for process 0");
    }
    let nproc = (0..MAX_PROCS).take_while(|&k| has_image(k)).count();
    check_slots(nproc);
    check_tenants(nproc);
    clock_setup(nproc);
    abi_setup(nproc);
    dirs_setup(nproc);
    links_setup(nproc);
    clone_setup(nproc);
    registry_setup(nproc);
    sharing_check(nproc);
    deadline_setup();
    for k in 0..nproc {
        if let Some(w) = cmd_word(k, "restarts=").filter(|w| w.parse::<u64>().is_err()) {
            fatal(&format!("process {k}: restarts={w} is not a number of restarts"));
        }
        if let Some(m) = max_restarts(k) {
            println!("ok    restarts: process {k} may restart {m} times; the next crash ends the run (exit {RESTARTS_EXIT})");
        }
    }
    for k in 0..MAX_PROCS {
        if let (Some(w), None) = (cmd_word(k, "slot="), slot_of(k)) {
            fatal(&format!("process {k}: slot={w} is not OFF+SIZE in whole MiB inside the {} MiB image area", APP_IMAGE_MAX >> 20));
        }
    }
    for k in 0..nproc {
        if let (Some(_), Some((off, size))) = (cmd_word(k, "slot="), slot_of(k)) {
            println!("ok    image: process {k} runs from its own slot, {} MiB at {:#x}", size >> 20, APP_IMAGE.saturating_add(off));
        }
    }
    let mut images = Vec::new();
    for k in 0..nproc {
        match parse_image(k) {
            Ok(im) => images.push(im),
            Err(why) => fatal(&why),
        }
    }
    let pools = plan_memory(&images);
    pools_setup(nproc, &pools);
    plan_scratch(nproc);
    pages::set_backing(&SCRATCH_BACKING);
    mmu_on(nproc);
    println!("ok    MMU on: verified page tables, one address space per process ({nproc}); each may touch only its own memory units ({} MiB each), page by page as its page map says (4 KiB pages, W^X)", mmu::APP_SIZE >> 20);
    println!("ok    speculation: {}", user::init());
    intc::msi_init();
    let bus = unsafe { hw::Bus::guest() };
    let mut alloc = hw::DmaAlloc::guest_ram();
    let dev = match phy::VirtioNet::new(bus, &mut alloc) {
        Ok((d, what)) => {
            println!("ok    device up: {what} network device, owned by the core");
            Some(d)
        }
        Err(phy::Err::NoDevice) => {
            println!("core: no network device; native RECV/SEND/INFO will fail");
            None
        }
        Err(e) => {
            // Say what is on the bus, and what the card's registers say,
            // before the run ends: a card that fails on real hardware
            // leaves nothing else to go on.
            describe_pci();
            if matches!(e, phy::Err::EnaInit(_)) {
                if let Some(r) = phy::ena_report(unsafe { hw::Bus::guest() }, &mut alloc) {
                    println!("core: {r}");
                }
            }
            fatal(&format!("network card init failed: {}", e.describe()))
        }
    };
    let mut dev = dev;
    if let Some(d) = dev.as_mut() {
        net_address(d);
    }
    let vols: Vec<Option<u64>> = (0..nproc).map(|k| cmd_word(k, "vol=").and_then(|v| v.parse().ok())).collect();
    let mut regions: Vec<Option<u64>> = (0..nproc).map(|k| cmd_text(k).and_then(|t| t.split_whitespace().find_map(region_mib))).collect();
    // The layer store's region: at a number no process has.
    let store_mib = STORE_MIB.load(Ordering::Relaxed);
    if store_mib > 0 {
        regions.resize(store::STORE_K.saturating_add(1), None);
        if let Some(r) = regions.get_mut(store::STORE_K) {
            *r = Some(store_mib);
        }
    }
    match vol::init(&mut alloc, &vols, &regions) {
        Ok(what) => println!("ok    volumes: {what}; each in its own region (verified layout), /data saved on fsync, /dev/region read and written in place"),
        Err(why) if vols.iter().chain(regions.iter()).any(|v| v.is_some()) => fatal(why),
        Err(_) => {}
    }
    match entropy::init(&mut alloc) {
        entropy::Source::Device => println!("ok    entropy: virtio-rng, getrandom is seeded by the host"),
        entropy::Source::Cpu(name) => println!("ok    entropy: no virtio-rng; getrandom comes from the CPU's own generator ({name})"),
        entropy::Source::None => println!("core: no virtio-rng device and no CPU generator; getrandom is NOT cryptographically secure"),
    }
    describe_pci();
    watchdog_init();
    println!("ok    scheduler: {TICK_HZ} Hz preemption, a thread gives way at a call after {YIELD_US} us when another can run (unless yield_us= says otherwise), watchdog: a process must make a syscall every {} s of CPU time", WATCHDOG_US / 1_000_000);

    let Some(l1) = root_addr(0) else { fatal("no level-1 table for process 0") };
    // As many as the GIC can wake: a GICv2 reaches eight.
    let ncores = arch::start_secondaries(intc::max_cores(), l1);
    println!("ok    smp: {ncores} core(s) running ({}), each with its MMU on; secondaries join the pool", arch::CPU_ON);
    describe_cpus(ncores);
    let mut net = dev.map(|d| {
        card::install(d);
        netstack::NetStack::new()
    });
    if let Some(n) = net.as_mut() {
        if !n.handle_selftest() {
            fatal("UDP port ownership self-test failed");
        }
        println!("ok    udp ports: a UDP port an app holds for its own UDP is granted to no other process, and only its holder gives it back");
        if !n.egress_selftest() {
            fatal("app egress self-test failed");
        }
        println!("ok    app egress: an app that runs its own TCP and UDP may send only ARP, TCP from its own ports or its group's, and UDP from its own UDP ports, which the core fragments when larger than a frame (verified)");
    }
    if net.is_some() {
        if !netstack::NetStack::udp_selftest() {
            fatal("UDP self-test failed");
        }
        println!("ok    udp: the core parses and builds UDP/IP with the verified code (self-test: every flipped bit refused)");
    }
    // The core's own tables, before the heap is split: each process's
    // chunk table, from a layout checked to give no two processes a chunk.
    let ranges: Vec<(usize, usize)> =
        (0..nproc).map(|k| region_chunks(k)).map(|r| (r.start, r.end.saturating_sub(r.start))).collect();
    if !chunks::all_apart(&ranges) {
        fatal("two processes' memory regions overlap");
    }
    for (k, &(first, n)) in ranges.iter().enumerate() {
        let Some(t) = chunks::Region::new(first, n) else { fatal("a process's memory region is past the machine's chunks") };
        // SAFETY: boot, on core 0, with no other core released.
        if let Some(slot) = unsafe { REGIONS.boot(k) } {
            *slot = Some(t);
        }
    }
    drop(ranges);
    // Split the heap: the core keeps what it has used and CORE_HEAP more,
    // then the reserve, then one share per container (`rt::partition`).
    // A registry's layers keep their page maps and records in the core's
    // share (`Core::built`): about 170 KiB each for a 64 MiB window, 320
    // KiB for the default 128 MiB.
    let layers = registry::get().map_or(0, |r| {
        let each = LAYER_HEAP.saturating_add(LAYER_HEAP_UNIT.saturating_mul(units(r.base).1.max(1) as usize));
        (MAX_IDS - MAX_PROCS).saturating_mul(each)
    });
    if !rt::partition(CORE_HEAP.saturating_add(layers), nproc, arch::core_id) {
        fatal("the heap is too small to give each container its share");
    }
    for k in 0..nproc {
        let (kib, from) = match images.get(k).and_then(|im| im.grant.as_ref()) {
            Some(g) => (Some(g.heap_kib as usize), "signed manifest"),
            None => (heap_kib(k), "heap="),
        };
        if let Some(kib) = kib {
            if rt::limit(k, kib.saturating_mul(1024)) {
                println!("ok    heap: process {k} is limited to {kib} KiB of the core's heap ({from})");
            } else {
                println!("core: process {k}: {kib} KiB ({from}) is more than its share; it keeps its share");
            }
        }
        if let Some(kib) = tenant_split(k, "tenant_heap=") {
            if rt::limit(k, (kib as usize).saturating_mul(1024)) {
                println!("ok    heap: process {k} is limited to {kib} KiB of the core's heap (its part of tenant {}'s tenant_heap=)", tenant_of(k));
            }
        }
        let cap = disk_cap(k).min(files::MAX_BYTES);
        println!("ok    disk: process {k} may hold {} KiB of files in its overlay", cap >> 10);
    }
    let shares = rt::arena_use();
    println!(
        "ok    heap: each container has its own {} KiB share of the core's heap, the core {} KiB, plus a {} KiB reserve segment each (verified)",
        shares[0].1 >> 10,
        shares[rt::CORE].1 >> 10,
        rt::HEAP_SEG >> 10
    );
    // The network card's interrupt wakes an idle core (`sleep`).
    // Its receive queue's interrupt: the queue's own MSI-X vector, or the
    // device's INTx line.
    let net_int = net.as_ref().map(|n| n.queue_interrupt(net::RXQ));
    // An SPI the distributor has, or an LPI through the ITS.
    let net_irq = net_int
        .map(|(i, _)| i as usize)
        .filter(|&i| (32..gic_lines().min(1020)).contains(&i) || intc::has_its() && hw::its_event(i as u32).is_some());
    if let (Some(irq), Some((_, edge))) = (net_irq, net_int) {
        gic_spi_init(irq, edge);
        let how = if edge { "MSI-X vector" } else { "interrupt" };
        println!("ok    idle: the network card's home core is woken by its {how} ({} {irq}) when it sleeps, not a 0.5 ms timer", intc::NAME);
    }
    let mut core = Core {
        net,
        procs: Vec::new(),
        env: match envelope::Envelopes::new(Vec::new(), Vec::new(), Vec::new()) {
            Some(e) => e,
            None => fatal("no envelope table"),
        },
        nonces: logauth::Nonces::new(),
        net_irq,
        net_home: 0,
        frozen: Vec::new(),
        frozen_proc: Vec::new(),
        store: store_setup(),
    };
    NCORES.store(ncores, Ordering::Relaxed);
    let mut firsts: Vec<(usize, Ctx)> = Vec::new();
    let mut roles: Vec<envelope::Role> = Vec::new();
    // A bounded range, not enumerate(): its counter cannot overflow, so
    // the panic audit has nothing to prove (enumerate's add is checked).
    let nimages = images.len();
    for (k, image) in (0..nimages).zip(images) {
        core.frozen.push(None);
        core.frozen_proc.push(None);
        if let Some(t) = template_of(k) {
            // A clone slot: nothing to load; it waits for its template to
            // freeze (`Core::respawn`).
            // SAFETY: boot, on core 0, with no other core released.
            if let Some(slot) = unsafe { PROCS.boot(k) } {
                *slot = Some(linux::Proc::stopped(k as u8));
            }
            roles.push(envelope::Role::Workload);
            core.procs.push(Process {
                image,
                own_tcp: false,
                ports: None,
                last_fault: String::new(),
                pid: 0,
                load_pending: None,
                ending: None,
                life: life::Life::new(None, true),
                lambda: None,
                tenant: tenant_of(k),
                heap_told: false,
                prev_image: None,
                #[cfg(feature = "fuzz")]
                fz: Default::default(),
            });
            let runs = RUNS_LEFT.get(k).map_or(u64::MAX, |r| r.load(Ordering::Relaxed));
            let runs = if runs == u64::MAX { String::from("no limit") } else { format!("{runs} runs") };
            println!("ok    clone: process {k} runs clones of process {t} ({runs}), each from where it froze, each run discarded after");
            continue;
        }
        if !activate(k) {
            fatal("no address space for a process");
        }
        open_window(k);
        // SAFETY: boot, on core 0, with no other core released.
        let claimed = unsafe { REGIONS.boot(k) }.and_then(|t| t.as_mut()).is_some_and(|t| claim_region(t, k));
        if !claimed {
            fatal("a process's memory chunks are taken");
        }
        let prev = rt::op_begin(k);
        // SAFETY: boot, on core 0, with no other core released.
        let loaded = load_app(unsafe { Held::assume() }, k, &image);
        if rt::op_end(prev) {
            fatal("a process's start does not fit its share of the heap");
        }
        let Some((c, proc)) = loaded else { fatal("a process image does not fit its window") };
        println!("ok    process {k} loaded at {}, entry {:#x}", arch::USER, c.pc());
        let own_tcp = proc.own_tcp;
        let ports = proc.allowed_ports().map(<[u16]>::to_vec);
        let lambda = proc.arg("lambda").and_then(|v| v.parse::<u16>().ok());
        let tenant_arg = cmd_word(k, "tenant=").and_then(|v| v.parse::<u8>().ok());
        roles.push(match proc.arg("role") {
            Some("control") => envelope::Role::Control,
            Some("logship") => envelope::Role::Shipper,
            Some("loader") => envelope::Role::Loader,
            _ => envelope::Role::Workload,
        });
        // Its record is its core's from here on (`PROCS`); core 0 sets it
        // now, before any other core runs.
        // SAFETY: boot, on core 0, with no other core released.
        if let Some(slot) = unsafe { PROCS.boot(k) } {
            *slot = Some(proc);
        }
        core.procs.push(Process {
            image,
            own_tcp,
            ports: ports.clone(),
            last_fault: String::new(),
            pid: 0,
            load_pending: None,
            ending: None,
            life: life::Life::new(
                max_restarts(k),
                cfg!(feature = "fuzz") || cmd_word(k, "backoff=").as_deref() == Some("off"),
            ),
            lambda: None,
            tenant: k as u8,
            heap_told: false,
            prev_image: None,
            #[cfg(feature = "fuzz")]
            fz: Default::default(),
        });
        if let Some(t) = tenant_arg {
            if let Some(p) = core.procs.get_mut(k) {
                p.tenant = t;
            }
        }
        if let Some(port) = lambda {
            if let Some(p) = core.procs.get_mut(k) {
                p.lambda = Some(port);
            }
        }
        // Started once every process is pinned to its core (`homes`).
        firsts.push((k, c));
        if own_tcp && core.net.is_some() {
            println!("ok    own tcp: process {k} runs its own TCP; the frames for its ports come to it, and it may send only from them (verified check)");
        }
    }
    let tenants: Vec<u8> = core.procs.iter().map(|p| p.tenant).collect();
    // The envelope table: who is whose control task, and the slot each
    // process runs from. Fixed from here on.
    let slots: Vec<Option<u8>> = (0..core.procs.len()).map(|k| image_slot(k).map(|s| s as u8)).collect();
    for (k, r) in roles.iter().enumerate() {
        if matches!(r, envelope::Role::Loader) {
            println!("ok    loader: process {k} hands registry tenants' code from object storage to the core; it may read no log and load nothing (verified gate)");
        }
        if matches!(r, envelope::Role::Shipper) {
            println!("ok    logship: process {k} ships the registry tenants' logs; it may read no process's log and load nothing (verified gate)");
        }
        if matches!(r, envelope::Role::Control) {
            let t = tenants.get(k).copied().unwrap_or(0);
            let mine: Vec<usize> = (0..core.procs.len())
                .filter(|&j| j != k && tenants.get(j) == Some(&t) && matches!(roles.get(j), Some(envelope::Role::Workload)))
                .collect();
            println!("ok    control: process {k} is tenant {t}'s control task; it may load programs into its tenant's processes {mine:?} and no others (verified gate)");
        }
    }
    core.env = match envelope::Envelopes::new(tenants.clone(), roles, slots) {
        Some(e) => e,
        None => fatal("envelope table"),
    };
    // CPU caps (`cpu.rs`): per tenant, all its processes and the runs of
    // its registry layers together, and per task.
    let mut capped: Vec<u8> = Vec::new();
    for &t in &tenants {
        if capped.contains(&t) {
            continue;
        }
        let Some(pct) = tenant_word(t, "tenant_cpu=") else { continue };
        if pct == 0 {
            fatal(&format!("tenant {t}: tenant_cpu=0 would never run it"));
        }
        let budget_us = cpu::budget_of(pct);
        cpu::set_tenant_cap(t, budget_us);
        capped.push(t);
        println!(
            "ok    cpu: tenant {t} may use {pct}% of one core ({} ms of every {} ms), all its processes together",
            budget_us / 1000,
            CPU_WINDOW_US / 1000
        );
    }
    if let Some(r) = registry::get() {
        for e in &r.entries {
            if capped.contains(&e.tenant) {
                continue;
            }
            let Some(pct) = r.entries.iter().filter(|x| x.tenant == e.tenant).filter_map(|x| x.tenant_cpu).min() else { continue };
            let budget_us = cpu::budget_of(pct);
            cpu::set_tenant_cap(e.tenant, budget_us);
            capped.push(e.tenant);
            println!(
                "ok    cpu: registry tenant {}{} may use {pct}% of one core ({} ms of every {} ms), all its requests together",
                e.tenant,
                tenant_names(e.tenant),
                budget_us / 1000,
                CPU_WINDOW_US / 1000
            );
        }
    }
    for k in 0..core.procs.len().min(MAX_PROCS) {
        // Its own command line's, else its template's (a clone slot).
        let word = |name: &str| cmd_word(k, name).or_else(|| template_of(k).filter(|&t| t < MAX_PROCS).and_then(|t| cmd_word(t, name)));
        let num = |name: &str| match word(name).map(|v| v.parse::<u64>()) {
            None => 0,
            Some(Ok(n)) if n > 0 => n,
            Some(_) => fatal(&format!("process {k}: {name} is not a number above 0")),
        };
        let (pct, ms) = (num("task_cpu="), num("run_cpu_ms="));
        cpu::set_task_own(k, cpu::budget_of(pct), ms.saturating_mul(1000));
        if pct != 0 {
            println!("ok    cpu: process {k} may use {pct}% of one core ({} ms of every {} ms) on its own (task_cpu=)", cpu::budget_of(pct) / 1000, CPU_WINDOW_US / 1000);
        }
        if ms != 0 {
            println!("ok    cpu: a run of process {k} ends once it has used {ms} ms of CPU (run_cpu_ms=)");
        }
    }
    if let Some((k, v)) = (0..core.procs.len()).find_map(|k| cmd_word(k, "cpu_report_s=").map(|v| (k, v))) {
        match v.parse::<u64>() {
            Ok(n) if n <= 86_400 => CPU_REPORT_US.store(n.saturating_mul(1_000_000), Ordering::Relaxed),
            _ => fatal(&format!("process {k}: cpu_report_s={v}: give a number of seconds from 0 to 86400")),
        }
    }
    match CPU_REPORT_US.load(Ordering::Relaxed) / 1_000_000 {
        0 => println!("ok    cpu: the usage report (CPU per tenant since boot) only at power-off"),
        n => println!("ok    cpu: the usage report (CPU per tenant since boot) every {n} s, for each tenant whose count moved"),
    }
    // Per-tenant caps on UDP sockets, summed over the tenant's processes.
    // (TCP sockets are in the apps' own memory, under their heap shares.)
    for k in 0..MAX_PROCS {
        if cmd_word(k, "conns=").is_some() {
            fatal(&format!("process {k}: conns= is gone with netd: an app's connections are in its own memory (give it more with mem=)"));
        }
    }
    let mut caps: Vec<(u8, netstack::TenantCaps)> = Vec::new();
    for &t in &tenants {
        if caps.iter().any(|(u, _)| *u == t) {
            continue;
        }
        if tenant_word(t, "tenant_tcp=").is_some() {
            fatal(&format!("tenant {t}: tenant_tcp= is gone with netd: an app's TCP sockets are in its own memory, under its heap share (tenant_heap=, mem=)"));
        }
        let c = netstack::TenantCaps { udp: tenant_word(t, "tenant_udp=") };
        if let Some(v) = c.udp {
            println!("ok    tenant {t}: its {} processes hold at most {v} UDP sockets together (tenant_udp=)", tenant_size(t));
            caps.push((t, c));
        }
    }
    let home = homes(&core, ncores);
    cores_apart(&home);
    // Each container's heap arena belongs to its home core from now on: only
    // that core allocates from it with no lock (`rt::set_home`).
    for (k, &h) in home.iter().enumerate() {
        rt::set_home(k, h as usize);
    }
    let first_own = (0..core.procs.len()).find(|&k| core.procs.get(k).is_some_and(|p| p.own_tcp));
    core.net_home = first_own.and_then(|k| home.get(k)).map_or(0, |&h| h as usize);
    NET_HOME.store(core.net_home, Ordering::Relaxed);
    NET_PRESENT.store(core.net.is_some(), Ordering::Relaxed);
    // `netpoll=on` on any process's command line: the card's interrupt is
    // not used, as with a card that has none (an ENA), so the polled paths
    // (`POLL_US`) can be tried under QEMU.
    if core.net_irq.is_some() && (0..core.procs.len()).any(|k| cmd_text(k).is_some_and(|t| t.split_whitespace().any(|w| w == "netpoll=on"))) {
        core.net_irq = None;
        println!("ok    net: netpoll=on: the card's interrupt is not used");
    }
    NET_IRQ.0.store(core.net_irq.unwrap_or(usize::MAX), Ordering::Relaxed);
    // From here on a line the UART cannot take at once waits in a ring
    // instead of holding the core (`arch::con_buffer`): emptied as cores
    // look for work (`sleep`, `poll_tick`, `disk_waiting`).
    arch::con_buffer(true);
    println!("ok    console: buffered; a core no longer waits for the UART while it has room in a 64 KiB ring");
    if polls_card(core.net_home) {
        println!("ok    net: the card has no interrupt: core {} looks at it every {} us while a thread runs, and every {} us when idle", core.net_home, POLL_US, NAP_US);
    }
    if ncores > 1 && core.net.is_some() {
        let with = if first_own.is_some() { ", with the first app that runs its own TCP" } else { "" };
        println!("ok    home: the network card on core {}{with}", core.net_home);
    }
    // The registry's layers have frozen state too (`registry.rs`), at ids
    // past the processes'.
    while core.frozen.len() < MAX_IDS {
        core.frozen.push(None);
        core.frozen_proc.push(None);
    }
    // Each core's own scheduler: its verified thread table pins exactly the
    // processes whose home it is, before any of their threads exists, so
    // from then on their threads run there only (`ThreadTable::for_core`).
    let pins: Vec<usize> = home.iter().map(|&h| h as usize).collect();
    for k in 0..core.procs.len() {
        let Some(t) = cmd_text(k) else { continue };
        if let Some(v) = t.split_whitespace().find_map(|w| w.strip_prefix("yield_us=")) {
            match v.parse::<u64>() {
                Ok(us) if us <= TICK_US => {
                    YIELD.store(us, Ordering::Relaxed);
                    println!("ok    scheduler: yield_us={us} (process {k}): a thread gives way at a call after {us} us, not {YIELD_US}");
                }
                _ => fatal(&format!("process {k}: yield_us={v}: give a number of microseconds from 0 to {TICK_US}")),
            }
        }
    }
    if (0..core.procs.len()).any(|k| cmd_text(k).is_some_and(|t| t.split_whitespace().any(|w| w == "lockstats=on"))) {
        LOCKSTATS.store(true, Ordering::Relaxed);
        println!("ok    lockstats: the big lock's waits and holds, and the calls that hold it longest, every {} s", LOCKSTATS_US / 1_000_000);
    }
    for c in 0..ncores.min(arch::MAX_CORES) {
        let sched = Sched { threads: threads::ThreadTable::for_core(&pins, c), tinfo: alloc::vec![TINFO0; MAX_THREADS] };
        // SAFETY: no other core is released yet, and no guard exists.
        match unsafe { LOCAL.boot(c) } {
            Some(slot) => *slot = Some(sched),
            None => fatal("no scheduler for a core"),
        }
    }
    let tags = (0..core.procs.len()).map(|k| core.tag(k)).collect();
    FIXED.set(Fixed { tenant: tenants.clone(), tags, home });
    for (k, c) in firsts {
        // SAFETY: as above; the guard-free reference ends with this call.
        let Some(Some(s)) = (unsafe { LOCAL.boot(proc_home(k)) }) else { fatal("no scheduler for a process's core") };
        if !core.first_thread_in(s, k, c) {
            fatal("no thread slot for a process");
        }
    }
    // The clone slots wait to be loaded (verified `Life::load`: with no
    // thread of theirs anywhere) until their template freezes.
    for k in (0..core.procs.len()).filter(|&k| is_clone_slot(k)) {
        // SAFETY: as above.
        let Some(Some(s)) = (unsafe { LOCAL.boot(proc_home(k)) }) else { fatal("no scheduler for a process's core") };
        if !core.procs.get_mut(k).is_some_and(|p| p.life.load(&s.threads, k as u8)) {
            fatal("a clone slot could not wait for its template");
        }
    }
    if let Some(n) = core.net.as_mut() {
        n.set_tenants(tenants);
        n.set_tenant_caps(caps);
        // The lambda pools: the copies of one task and tenant share its port.
        let port_of: Vec<u16> = core.procs.iter().map(|p| p.lambda.unwrap_or(0)).collect();
        let allowed: Vec<Option<Vec<u16>>> = core.procs.iter().map(|p| p.ports.clone()).collect();
        for k in n.set_groups(&port_of, &allowed) {
            fatal(&format!("process {k}: its lambda port could not be held for its pool (taken, or not on its net= list)"));
        }
        for (k, p) in core.procs.iter().enumerate() {
            let (Some(port), Some(g)) = (p.lambda, n.group_of(k as u8)) else { continue };
            println!("ok    lambda: process {k} is a copy of lambda task {g} on port {port}: the core spreads the port's connections over the copies (verified: one tenant), each keeps its memory between requests");
        }
    }
    println!("ok    memory: each process's units came from the verified chunk table, wiped before they were handed over (again on every restart)");
    println!("ok    smp: {ncores} core(s), each process pinned to one (verified): its threads run there only, one at a time, with its own page tables");
    BKL.set(core);
    {
        let _g = BKL.lock();
        arch::release_secondaries(secondary);
    }
    run(0)
}

/// A secondary core, released by core 0: its MMU is already on (with process
/// 0's tables, whose core half is the same in every process's tables).
extern "C" fn secondary(c: usize) -> ! {
    let _ = user::init();
    gic_cpu_init();
    run(c)
}

/// Start a thread's turn on this core (`now`, from `now_us`): stop the nap
/// timer if a nap left it running, acknowledge what is pending (a tick that
/// fell due while the core worked is set again a whole period ahead:
/// `irq_drain`), and set the tick a whole period ahead again once a
/// quarter of a period has gone by since it was last set.
///
/// The tick is this core's one preemption timer, and the core runs with
/// interrupts masked, so a tick that falls due while the core works stays
/// pending until a thread is entered and ends that thread's turn at once.
/// That is right when the work was the thread's own call. It is wrong when
/// the work was for another container: restarting one wipes its region, tens
/// of milliseconds under QEMU, so on a one-core machine a container in a
/// crash loop took every turn of the thread after it in the ring, which ran
/// only by accident (seconds late: `guest/backoff.sh`, one core). The nap
/// timer of a nap that ended early would end the turn the same way (twice
/// a request on four cores).
///
/// Each is looked at before anything is written: whether an interrupt is
/// pending is a read of the core's own ISR_EL1, whether the nap timer runs
/// is `NAP_ARMED`, and when the tick falls due is `TICK_DUE`. Under QEMU
/// every timer write and GIC access is emulated under QEMU's one big lock,
/// and doing them at every switch made a futex handoff between two threads
/// on one core 8 times slower (8 to 67 us a round trip). A busy core now
/// sets its tick at most once every 2.5 ms instead of at every switch, and
/// a thread still starts with at least three quarters of a period, so one
/// that blocks within 7.5 ms is never preempted.
fn turn_start(now: u64) {
    let c = arch::core_id();
    if NAP_ARMED.get(c).is_some_and(|armed| armed.load(Ordering::Relaxed)) {
        nap_stop();
    }
    if arch::irq_pending() {
        irq_drain();
    }
    let due = TICK_DUE.get(c).map_or(0, |d| d.load(Ordering::Relaxed));
    if due < now.saturating_add(TICK_US - TICK_US / 4) {
        tick_arm();
    }
}

/// Acknowledge whatever woke an idle core that has no process to enter
/// (with one, the pending interrupt is taken at EL0 instead).
fn irq_drain() {
    loop {
        let iar = intc::ack();
        let id = intc::intid(iar);
        if intc::spurious(id) {
            return; // nothing pending
        }
        if LOCKSTATS.load(Ordering::Relaxed) {
            wake_stat(
                match id {
                    TICK_IRQ => WS_TICK,
                    NAP_IRQ => WS_TIMER,
                    WAKE_SGI => WS_SGI,
                    _ => WS_OTHER,
                },
                1,
            );
        }
        match id {
            TICK_IRQ => tick_arm(),
            NAP_IRQ => nap_stop(),
            _ => {}
        }
        intc::eoi(iar);
    }
}

/// Core `c` has nothing to run: if it is the network card's home core, let
/// the network move (the calls waiting on it are not being retried); sleep
/// if it did not (`sleep`). No lock, unless a frame came that needs the
/// stack (ARP, UDP, ICMP: `netstack::stashed`) or a restarting container's
/// memory is to be wiped.
fn idle(c: usize) {
    let mut moved = false;
    if c == NET_HOME.load(Ordering::Relaxed) && NET_PRESENT.load(Ordering::Relaxed) {
        // Outside any call: a look before is never fresh here. TCP segments
        // go straight to their servers; the card is another core's for the
        // moment if it is sending (`None`): the next look takes these.
        netstack::stale();
        moved = netstack::poll_card_if_free().unwrap_or(false);
        if netstack::stashed() {
            let Some(mut g) = shared() else { return };
            if let Some(n) = g.net.as_mut() {
                rt::as_core(|| n.poll());
                n.take_moved();
            }
            progressed(Some(g), c);
            return;
        }
    }
    if moved {
        progressed(None, c);
        return;
    }
    if life_due(arch::now_us()).1 {
        let Some(mut g) = shared() else { return };
        if g.wipe_some() {
            return;
        }
    }
    sleep(c);
}

/// Core `c` moved something outside a call: the network took in a frame.
/// Count it, and wake the napping cores that now have a thread to run (a
/// TCP server's home core, say), once the lock (`g`, if it held it) is let go.
fn progressed(g: Option<Shared>, c: usize) {
    PROGRESS.fetch_add(1, Ordering::SeqCst);
    let mask = wake_mask(c);
    drop(g);
    send_wake(mask);
}

/// Core `c` has nothing to run and the network did not move: sleep, with no
/// lock, until another core makes progress that gives it a thread to run
/// (`Sched::wake_mask`) or a nap ends: until the next thing here is due
/// (`next_due`, `life_due`), at most `IDLE_US`, with the scheduler tick off.
/// The network card's home core (`NET_HOME`, the only one that looks at the
/// card) first asks the card for an interrupt, so a frame wakes it at once;
/// if the card has none, it naps `NAP_US` instead, to look at the card as
/// often as before.
/// What it reads is its own (its thread table) or published for it
/// (`life_due`, `NET_HOME`). Progress and lifecycle work made by other cores
/// after this look see the mark that this core naps (`wake_mask`), and are
/// looked at once more after the mark, so none is missed. If a frame came
/// in just as the watcher was about to sleep, it was taken in and counted
/// as progress, and the core does not sleep.
fn sleep(c: usize) {
    let Some(me) = NAPPING.get(c) else { return };
    let bit = 1u64 << (c % arch::MAX_CORES);
    let now = arch::now_us();
    let net = NET_PRESENT.load(Ordering::Relaxed);
    let home = c == NET_HOME.load(Ordering::Relaxed);
    let irq = NET_IRQ.load(Ordering::Relaxed).filter(|_| net);
    // Console bytes the UART had no room for: sent now, as far as it
    // takes them; if some still wait, a short nap, to send more soon.
    let console = arch::con_drain();
    let watch = home && WATCHER.load(Ordering::SeqCst) == NO_WATCHER && irq.is_some() && !console;
    let long = (watch || !home || !net) && !console;
    // The progress count and chores this sleep is decided on: looked at
    // again once this core counts as napping (below).
    let seen = PROGRESS.load(Ordering::SeqCst);
    let chores = CHORES.load(Ordering::SeqCst) & bit;
    // A thread that became able to run since this core last chose (another
    // core's progress) is due now: no sleep.
    let threads = LOCAL.mine().map_or(now, |mut s| s.next_due(c, now));
    let until = if long { life_due(now).0.min(threads).min(now.saturating_add(IDLE_US)) } else { threads.min(now.saturating_add(NAP_US)) };
    if until <= now {
        return;
    }
    let mut watching = None;
    if let (true, Some(irq)) = (watch, irq) {
        // Ask the card for an interrupt, then look once more: a frame
        // that came before the card saw the request is found here.
        match netstack::watch_card() {
            netstack::Watch::On => {}
            netstack::Watch::Came => {
                if netstack::stashed() {
                    let Some(mut g) = shared() else { return };
                    if let Some(n) = g.net.as_mut() {
                        rt::as_core(|| n.poll());
                        n.take_moved();
                    }
                    progressed(Some(g), c);
                } else {
                    progressed(None, c);
                }
                return;
            }
            // Another core has the card, so that look could not be made:
            // no sleep on a frame that may already wait there. Nothing
            // moved either: this core looks again at once (`idle`).
            netstack::Watch::Busy => return,
        }
        gic_watch(irq, Some(c));
        WATCHER.store(c, Ordering::SeqCst);
        watching = Some(irq);
    }
    let us = until.saturating_sub(now);
    me.store(true, Ordering::SeqCst);
    // Progress moves with no lock (a core that hands a frame to a process's
    // ring), so look once more now that this core counts as napping:
    // progress made before this look is seen here; progress made after it
    // sees the mark and wakes this core (`wake_mask`).
    if PROGRESS.load(Ordering::SeqCst) != seen || CHORES.load(Ordering::SeqCst) & bit != chores {
        me.store(false, Ordering::SeqCst);
        if let Some(irq) = watching {
            gic_watch(irq, None);
            card::quiet();
            gic_clear(irq);
            WATCHER.store(NO_WATCHER, Ordering::SeqCst);
        }
        return;
    }
    if long {
        nap_long(us);
    } else {
        nap(us);
    }
    // Awake: no more wake-ups for this sleep.
    me.store(false, Ordering::SeqCst);
    if let Some(irq) = watching {
        // Off before anything is acknowledged: its line may still be high.
        gic_watch(irq, None);
    }
    irq_drain();
    if let Some(irq) = watching {
        if gic_pending(irq) {
            NET_WAKES.fetch_add(1, Ordering::Relaxed);
        }
        // No more interrupts from the card, its line low, then nothing
        // pending: the line never reaches a core that is running a thread.
        card::quiet();
        gic_clear(irq);
        WATCHER.store(NO_WATCHER, Ordering::SeqCst);
    }
}

/// The thread core `c` would run next would block at once, and nothing
/// else here can run: nap until another core makes progress (a call that
/// finishes, the network: `wake_mask`) or `NAP_US` passes. `seen` is the
/// progress count when the core chose to nap: the core counts as napping
/// before it looks at the count again, so progress made in between is not
/// missed either.
fn nap_short(c: usize, seen: u64) {
    let Some(me) = NAPPING.get(c) else { return };
    me.store(true, Ordering::SeqCst);
    if PROGRESS.load(Ordering::SeqCst) == seen {
        nap(NAP_US);
    }
    me.store(false, Ordering::SeqCst);
    irq_drain();
}

/// Core `c`'s scheduler: run the threads placed on it, round robin, and
/// handle their traps. Every change of a thread's state goes through the
/// core's own verified thread table (`LOCAL`, no lock); a system call runs
/// under `BKL`. Choosing, entering, parking and preempting a thread take no
/// lock, so they never wait for another core, and a call that returns
/// goes straight back to its thread (`Sched::goes_on`).
fn run(c: usize) -> ! {
    let mut cur = 0;
    // The thread this core last ran, if its turn goes on: its call returned
    // and nothing else has happened here since.
    let mut going = None;
    // When the turn of the thread on this core began (`YIELD_US`), or when
    // it was last found alone with work here.
    let mut turn_at = 0u64;
    let mut yielded = None;
    let mut seen = [false; MAX_PROCS];
    // That thread and its container while it is still on this core: it was
    // not parked, and goes on without being chosen and placed again unless
    // `pick` would now choose another.
    let mut resume: Option<(usize, usize)> = None;
    // The cores to wake for the progress this core made, woken once
    // its scheduler is let go (a GIC write: slow under QEMU).
    let mut wake = 0u64;
    // This core's scheduler, kept from the end of one trap to the choice of
    // the next thread.
    let mut held: Option<percore::LocalGuard<'static, Sched>> = None;
    let mut stats_at = arch::now_us().saturating_add(LOCKSTATS_US);
    let mut drain_at = 0u64;
    let mut cpu_report_at = match CPU_REPORT_US.load(Ordering::Relaxed) {
        0 => 0,
        us => arch::now_us().saturating_add(us),
    };
    loop {
        let same_turn = going.take();
        if LOCKSTATS.load(Ordering::Relaxed) {
            if let Some(n) = CUR_CALL.get(c) {
                n.store(NO_CALL, Ordering::Relaxed);
            }
            if c == 0 && arch::now_us() >= stats_at {
                stats_at = arch::now_us().saturating_add(LOCKSTATS_US);
                lockstats_print(NCORES.load(Ordering::Relaxed));
            }
        }
        // The CPU usage report (`cpu_report_s=`): on core 0.
        if c == 0 && cpu_report_at != 0 && arch::now_us() >= cpu_report_at {
            cpu_report_at = arch::now_us().saturating_add(CPU_REPORT_US.load(Ordering::Relaxed));
            drop(held.take());
            cpu::report(false, &tenant_names);
        }
        // The registry's idle sweep: on core 0, under `BKL`.
        if c == 0 && registry::sweep_due(arch::now_us()) {
            drop(held.take());
            if let Some(mut g) = shared() {
                g.registry_sweep();
            }
        }
        if CHORES.load(Ordering::Acquire) & (1u64 << (c % arch::MAX_CORES)) != 0 {
            // Its lifecycle work: under `BKL`, with its scheduler let go.
            drop(held.take());
            send_wake(core::mem::take(&mut wake));
            if let Some(mut g) = shared() {
                if g.chores() {
                    // A container started: its home core may nap.
                    let mask = wake_mask(c);
                    drop(g);
                    send_wake(mask);
                }
            }
        }
        // One reading of the clock per turn: for the choice, and (nothing
        // slow happens in between) as the start of the chosen thread's slice.
        let mut now = arch::now_us();
        // The console's ring, a few bytes at most every millisecond, so a
        // core that never idles still lets its lines out
        // (`arch::con_drain`; nothing to do costs two loads).
        if now >= drain_at {
            drain_at = now.saturating_add(POLL_US);
            arch::con_drain();
        }
        let Some(mut s) = held.take().or_else(|| LOCAL.mine()) else { halt() };
        let mut chosen = None;
        if let Some((i, k)) = resume.take() {
            // Its turn has been long: it gives way if another thread here
            // can run (looked at once a `YIELD_US`, not at every call).
            let long = now.saturating_sub(turn_at) >= YIELD.load(Ordering::Relaxed);
            let give_way = long && s.other_able(i, c, now);
            if long && !give_way {
                turn_at = now;
            }
            if !give_way && s.goes_on(i, c, k, now) {
                chosen = Some((i, k));
            } else if s.threads.park(i, c) {
                if let Some(t) = s.tinfo.get_mut(i) {
                    t.ready_at = now;
                }
                cur = (i + 1) % MAX_THREADS; // round robin, from the next
            } else {
                // Its container ended (on another core) since its call
                // returned: it is dying here.
                drop(s);
                send_wake(core::mem::take(&mut wake));
                if let Some(mut g) = shared() {
                    g.reap(i, c, 0);
                }
                cur = (i + 1) % MAX_THREADS;
                continue;
            }
        }
        let (i, k) = match chosen {
            Some(ik) => ik,
            None => {
                let Some(i) = s.pick(c, cur, now) else {
                    drop(s);
                    send_wake(core::mem::take(&mut wake));
                    idle(c);
                    // It looked at the network, or slept: whatever last
                    // found nothing is tried at once.
                    yielded = None;
                    continue;
                };
                let progress = PROGRESS.load(Ordering::SeqCst);
                if yielded == Some(i) && s.tinfo.get(i).is_some_and(|t| t.retry_gen == progress) {
                    // It would block, its recheck is due, and nothing else here
                    // can run: sleep until another core makes progress or a
                    // short nap ends, then retry. (If progress was made since
                    // it parked, which another core can do before this one
                    // parks it, it is retried at once.)
                    let seen_progress = progress;
                    drop(s);
                    send_wake(core::mem::take(&mut wake));
                    yielded = None;
                    nap_short(c, seen_progress);
                    continue;
                }
                yielded = None;
                cur = i;
                if let Some(t) = s.tinfo.get_mut(i) {
                    t.retry_gen = u64::MAX;
                }
                let Some(k) = s.owner(i) else { continue };
                // Install its task's tables on this core (recorded in the verified
                // table first, then TTBR0), then put it here: `dispatch` refuses a
                // core whose tables are another task's.
                if !s.threads.install(c, k as u8) || !activate(k) || !s.threads.dispatch(i, c) {
                    // No thread is on this core between two of them, and `pick`
                    // chose a ready one, so none of these refuses; if one did,
                    // look further.
                    cur = (i + 1) % MAX_THREADS;
                    continue;
                }
                (i, k)
            }
        };
        // The next thread to look at, round robin (i < MAX_THREADS).
        let after = (i + 1) % MAX_THREADS;
        if c != 0 && k < MAX_PROCS && !seen[k % MAX_PROCS] {
            seen[k % MAX_PROCS] = true;
            let tag = FIXED.get().and_then(|f| f.tags.get(k)).map_or("app", |t| t.as_str());
            println!("ok    smp: core {c} runs {tag} (process {k}) at {} with its own page tables", arch::USER);
            now = arch::now_us(); // printing took a while
        }
        // When this turn starts, and when the thread's vDSO clock should
        // make the system call instead, so that the watchdog sees a thread
        // that reads the clock (`vdso::CHECKIN_US`). Written for every turn:
        // no thread reads another's.
        let checkin = s.tinfo.get_mut(i).map_or(0, |t| {
            t.slice_start = now;
            t.ready_at = u64::MAX;
            now.saturating_add(vdso::CHECKIN_US.saturating_sub(t.cpu_us))
        });
        drop(s);
        send_wake(core::mem::take(&mut wake));
        // Its own tables, whatever this core did since it placed it: a call
        // may have loaded another container through that one's tables
        // (`reload`). The same `k` was activated when it was placed, so this
        // cannot refuse; if it did, the thread would not run here.
        if !activate(k) {
            if let Some(mut s) = LOCAL.mine() {
                s.threads.park(i, c);
            }
            cur = after;
            continue;
        }
        // A process with a coarse clock (`clock_us=`): its counter reads
        // trap, and its vDSO always makes the system call.
        let res = clock_res(k);
        user::counter_access(res == 0);
        arch::set_checkin(if res == 0 { checkin } else { 0 });
        if same_turn != Some(i) {
            turn_start(now);
            turn_at = now;
        }
        if let Some(left) = cpu::left(k, bill_tenant(k), now) {
            cap_arm(left, now);
        }
        let polling = polls_card(c);
        if polling {
            poll_arm();
        }
        let trap = unsafe { user::enter(ctx(i)) };
        // Only the poll timer ended the turn: the thread goes on (below),
        // once the card has been looked at.
        let mut poll_only = false;
        if matches!(trap, user::Trap::Irq) {
            let id = irq_ack();
            if polling && id == Some(NAP_IRQ) {
                poll_only = true;
                if poll_tick() {
                    PROGRESS.fetch_add(1, Ordering::SeqCst);
                    wake |= wake_mask(c);
                }
            }
        }
        let now = arch::now_us();
        // The trap, in this core's scheduler.
        let Some(mut s) = LOCAL.mine() else { halt() };
        if s.threads.get(i).is_some_and(|t| matches!(t.st, threads::St::Dying(_))) {
            // Its container ended (on another core) while it ran.
            drop(s);
            if let Some(mut g) = shared() {
                g.reap(i, c, 0);
            }
            cur = after;
            continue;
        }
        let (cpu_us, ran) = match s.tinfo.get_mut(i) {
            Some(t) => {
                let ran = now.saturating_sub(t.slice_start);
                t.cpu_us = t.cpu_us.saturating_add(ran);
                (t.cpu_us, ran)
            }
            None => (0, 0),
        };
        // Charged to the tenant it acts for now (a runner's: the registry
        // tenant whose request it runs), and so is the call it makes, if
        // that is why it trapped (below).
        let payer = bill_tenant(k);
        cpu_charge(k, payer, ran, 0, now);
        if let Some((used, limit)) = cpu::over_limit(k) {
            drop(s);
            if let Some(mut g) = shared() {
                g.fail(i, c, End::Restart(format!("used {} ms of CPU in this run, over its run_cpu_ms= of {} ms", used / 1000, limit / 1000)));
            }
            cur = after;
            continue;
        }
        let call_start = now;
        if poll_only && cpu_us <= WATCHDOG_US {
            // Not its tick: its turn goes on (it gives way to another
            // thread here that can run once its turn is long, `YIELD_US`).
            held = Some(s);
            resume = Some((i, k));
            going = Some(i);
            cur = i;
            continue;
        }
        if matches!(trap, user::Trap::Irq) {
            cur = after; // preemption: round robin
            if cpu_us > WATCHDOG_US {
                drop(s);
                if let Some(mut g) = shared() {
                    g.fail(i, c, End::Restart(format!("hung: no syscall for {} s", WATCHDOG_US / 1_000_000)));
                }
            } else {
                // It had its turn; it waits for its next one here, on its
                // own core.
                s.threads.park(i, c);
                if let Some(t) = s.tinfo.get_mut(i) {
                    t.ready_at = now;
                }
                held = Some(s);
            }
            continue;
        }
        if let user::Trap::Fault(f) = &trap {
            // A read of the counter by a process with a coarse clock: the
            // core answers it, rounded (`clock_us=`), and the thread goes
            // on. Like a system call, it shows the watchdog the thread is
            // not hung.
            if let (Some((rt, which)), true) = (user::counter_read(f), res > 0) {
                ctx(i).answer_read(rt, user::counter_value(which, res));
                if let Some(t) = s.tinfo.get_mut(i) {
                    t.cpu_us = 0;
                }
                held = Some(s);
                resume = Some((i, k));
                going = Some(i);
                cur = i;
                continue;
            }
            // A clone's first write to a page that is still its template's:
            // the page becomes its own (verified `clones::cow`), and the
            // write is made again. Not a sign of life for the watchdog.
            if let Some(a) = user::cow_write(f).filter(|_| is_clone_slot(k)) {
                if a >= mmu::APP_START && clone_cow(k, a.wrapping_sub(mmu::APP_START) / 4096, true) {
                    held = Some(s);
                    resume = Some((i, k));
                    going = Some(i);
                    cur = i;
                    continue;
                }
            }
            drop(s);
            let mut why = user::describe(f, ctx(i).pc());
            // The log of a fault says what the core knew of it: the
            // registers, and what its page map and the table the processor
            // walks held for the page at that moment.
            let more = user::detail(f, ctx(i));
            if !more.is_empty() {
                why = format!("{why} [{more}]");
            }
            if let Some(a) = user::fault_addr(f) {
                let off = a.wrapping_sub(mmu::APP_START) / 4096;
                let walked = l3_addr(active()).filter(|_| a >= mmu::APP_START && off < cur_pm().n_pages()).map(|t| unsafe { core::ptr::read_volatile((t as *const u64).add(off as usize)) });
                why = format!("{why} [page map: {}, descriptor {}]", page_perm(a), walked.map_or(String::from("none"), |d| format!("{d:#x}")));
            }
            if user::fault_addr(f).is_some() {
                why = format!("{why} [last memory and thread calls: {}]", syslog_recent(k, 24));
            }
            if let Some(mut g) = shared() {
                g.fail(i, c, End::Restart(why));
            }
            cur = after;
            continue;
        }
        if let Some(t) = s.tinfo.get_mut(i) {
            t.cpu_us = 0;
        }
        drop(s);
        // Which layer answers the call (verified, `capgate.rs`): Linux (what
        // musl emits), the core's own five calls, or the capability ABI. A
        // task limited to the capability ABI (`abi=cap`) is stopped by any
        // other call, before a single argument is read.
        let svc = match trap {
            user::Trap::Call(n) => n,
            _ => 0,
        };
        let layer = capgate::gate(cap_only(k), svc);
        if matches!(layer, capgate::Layer::Stop) {
            if let Some(mut g) = shared() {
                g.fail(i, c, End::Restart(format!("abi=cap: a system call outside the capability ABI (ABI {svc}, number {}), refused unread", ctx(i).call().0)));
            }
            cur = after;
            continue;
        }
        let linux_abi = LINUX && matches!(layer, capgate::Layer::Linux);
        // The call's number and arguments (not a copy of every register).
        // A new call: no look at the card is fresh for it yet (one that
        // ended without its `Big` being dropped leaves none behind).
        netstack::stale();
        let (nr, a) = ctx(i).call();
        // An app that runs its own TCP taking its frames: with no lock, from
        // its ring (`netstack::Inbox`): the ring's consumer side, and the
        // memory of this process, which only its own core changes; not
        // counted as progress (it makes no work for any other thread). If none waits, it looks at the card
        // (no lock); frames that need the stack send the call on under the
        // lock (`own_call`), which deals with them first.
        #[cfg(not(feature = "fuzz"))]
        if linux_abi && nr == 0x1004 && netstack::is_own(k as u8) {
            // Safety: this is a call of process k, on its own core c.
            let mut r = unsafe { linux::own_batch(k as u8, a[0], a[1]) };
            if r == 0 {
                if netstack::poll_card() {
                    PROGRESS.fetch_add(1, Ordering::SeqCst);
                    send_wake(wake_mask(c));
                }
                if !netstack::stashed() {
                    // Safety: as above.
                    r = unsafe { linux::own_batch(k as u8, a[0], a[1]) };
                } else {
                    r = -1; // on under the lock
                }
            }
            if r != -1 {
                let t = arch::now_us();
                cpu_charge(k, payer, 0, t.saturating_sub(call_start), t);
                if LOCKSTATS.load(Ordering::Relaxed) {
                    OWN_TAKEN.fetch_add(1, Ordering::Relaxed);
                }
                ctx(i).set_ret(r as u64);
                resume = Some((i, k));
                going = Some(i);
                cur = i;
                continue;
            }
            netstack::mark_fresh();
        }
        // An app that runs its own TCP waiting on its descriptors (an epoll
        // wait, or a capability task's poll_oneoff): it looks at the card
        // first, with no lock, so its frames reach it even when no other
        // call does.
        #[cfg(not(feature = "fuzz"))]
        if ((linux_abi && nr == 22) || (matches!(layer, capgate::Layer::Cap) && nr == linux::cap::nr::POLL_ONEOFF)) && netstack::is_own(k as u8) {
            if netstack::poll_card() {
                PROGRESS.fetch_add(1, Ordering::SeqCst);
                send_wake(wake_mask(c));
            }
            netstack::mark_fresh();
        }
        // The call: with no lock unless it needs one (`Big`). Its own
        // process's record is this core's (`PROCS`), and so are its threads.
        if LOCKSTATS.load(Ordering::Relaxed) {
            if let Some(n) = CUR_CALL.get(c) {
                n.store(call_slot(nr), Ordering::Relaxed);
            }
        }
        if LOCAL.mine().is_none_or(|mut s| {
            if let Some(t) = s.tinfo.get_mut(i) {
                t.last_call = nr;
            }
            !s.runs_on(i, c)
        }) {
            // Its container ended since it trapped: it is dying here, and its
            // call is not made.
            if let Some(mut g) = shared() {
                g.reap(i, c, 0);
            }
            cur = after;
            continue;
        }
        let mut big = Big::new();
        // Fuzz build: every call under the lock (the fuzz state is in `Core`).
        #[cfg(feature = "fuzz")]
        big.take();
        // The call works for container k: what it allocates comes from k's
        // share of the heap (`rt::op_begin`, `src/heap.rs`).
        let prev = rt::op_begin(k);
        // The progress count before the call looks at anything: a call that
        // would block parks on this one. Progress moves with no lock (a core
        // that hands a frame to this process's ring), so one read after the
        // call could already count the very frame the call did not see, and
        // nothing would wake its thread before its recheck.
        let before = PROGRESS.load(Ordering::SeqCst);
        // When a call that would block must be tried again anyway (an epoll
        // or entropy wait).
        let mut hint = u64::MAX;
        let next = if linux_abi {
            // Fuzz build: the fuzz calls, and coverage around every other call.
            #[cfg(feature = "fuzz")]
            if let Some(r) = big.take().procs.get_mut(k).and_then(|p| fuzz::before(&mut p.fz, nr, a)) {
                rt::op_end(prev);
                ctx(i).set_ret(r as u64);
                resume = Some((i, k));
                going = Some(i);
                continue;
            }
            let n = match thread_syscall(i, c, k, nr, a) {
                Some(n) => n,
                None if matches!(nr, nr::LOAD | nr::LOGS | nr::STATS | nr::TNONCE | nr::TLOGS | nr::TSHIP) => {
                    big.take().control_call(k, nr, a).unwrap_or(err(linux::ENOSYS))
                }
                None => match proc_mut(k) {
                    Some(mut pr) => {
                        // Its CPU time, for clock_gettime.
                        pr.cpu_us = cpu::run_us(k);
                        match pr.syscall(&mut big, nr, a) {
                            linux::Out::Ret(r) => TNext::Ret(r as u64),
                            linux::Out::Exit(code) => TNext::ExitGroup(code),
                            linux::Out::Yield => {
                                hint = pr.wait_deadline();
                                TNext::Retry
                            }
                        }
                    }
                    None => err(linux::ENOSYS),
                },
            };
            #[cfg(feature = "fuzz")]
            let n = match big.take().procs.get_mut(k) {
                None => n,
                Some(p) => {
                    let f = &mut p.fz;
                    fuzz::after_call(f);
                    match n {
                        TNext::Retry if fuzz::give_up(f) => TNext::Ret(-4i64 as u64), // EINTR
                        TNext::Retry => n,
                        TNext::Block if f.on() => {
                            // A fuzzing thread's futex wait or sleep ends soon, whatever it asked.
                            if let Some(mut s) = LOCAL.mine() {
                                if let Some(t) = s.tinfo.get_mut(i) {
                                    t.deadline = t.deadline.min(arch::now_us().saturating_add(fuzz::BLOCK_US));
                                }
                            }
                            n
                        }
                        _ => {
                            fuzz::not_blocked(f);
                            n
                        }
                    }
                }
            };
            if let TNext::Ret(r) = &n {
                syslog_note(k, i, nr, a, *r);
            }
            n
        } else if !LINUX || matches!(layer, capgate::Layer::Cap) {
            // Without the Linux layer the gate gave Cap (Stop was handled
            // above), so this is the only layer there is.
            let (n, h) = linux::cap::call(&mut big, i, c, k, nr, a);
            hint = h;
            n
        } else {
            let Core { net, procs, .. } = &mut **big.take();
            // Verified gate: the raw device only on a single-process machine.
            let sole = netown::device_call_allowed(procs.len());
            match procs.get(k).map(|p| native_syscall(net, p, sole, nr, [a[0], a[1], a[2]])) {
                Some(Next::Resume(r)) => TNext::Ret(r),
                Some(Next::Exit(code)) => TNext::ExitGroup(code),
                None => TNext::Ret(EFAULT),
            }
        };
        // The call's time in the core, less any wait for the lock, is the
        // process's CPU too: charged before anything below can end its run
        // (and its slot be given to another tenant).
        let t = arch::now_us();
        cpu_charge(k, payer, 0, t.saturating_sub(call_start).saturating_sub(big.waited_us), t);
        if rt::op_end(prev) {
            // Its share ran out and the call finished on its reserve segment:
            // it ends now and restarts once that segment is free again.
            big.take().fail(i, c, End::Restart(String::from("used up its share of the core's heap")));
            drop(big);
            wake_others(c);
            cur = after;
            continue;
        }
        if POOL_OUT.get(k).is_some_and(|o| o.swap(false, Ordering::Relaxed)) {
            // A clone's write its template's pool could not back
            // (`cow_prep`): the write was not made, and the run ends.
            big.take().fail(i, c, End::Restart(String::from("its template's pool has no free page for a write")));
            drop(big);
            wake_others(c);
            cur = after;
            continue;
        }
        // A call that took the lock polled the network on its way in. If
        // that moved anything (a frame handed to a TCP server, a datagram
        // queued for a process), the threads parked until something changes
        // have work, whatever this call itself returned. The count moves
        // here, in the same section as what the call did. A call that took
        // no lock changed only its own process, whose threads are all here.
        let moved = big.g.as_mut().and_then(|g| g.net.as_mut()).is_some_and(|n| n.take_moved());
        let progressed = moved || !matches!(next, TNext::Retry);
        if progressed {
            PROGRESS.fetch_add(1, Ordering::SeqCst);
        }
        // A call that would block: the count it parks on, and its own
        // deadline, if it has one (an epoll or entropy wait). The count is
        // the one read before the call (`before`), so anything that moved
        // since, here or on another core, has it tried again; if the network
        // moved during this very call it is tried once more in any case,
        // after the others.
        let parked_on = if matches!(next, TNext::Retry) {
            let p = PROGRESS.load(Ordering::SeqCst);
            (if moved { p.wrapping_sub(1) } else { before }, hint)
        } else {
            (u64::MAX, u64::MAX)
        };
        match next {
            TNext::ExitThread(code) => {
                if let Some(k) = exit_thread(i, c, k) {
                    big.take().finish_quiet(k, code);
                }
            }
            TNext::ExitGroup(code) => big.take().fail(i, c, End::Exit(code)),
            TNext::Freeze => big.take().freeze(i, c, k),
            _ => {}
        }
        #[cfg(feature = "fuzz")]
        if let (Some(s), Some(g)) = (LOCAL.mine(), big.g.as_ref()) {
            fuzz::after_trap(g, &s, k, i, c);
        }
        drop(big);
        // After the call, in this core's scheduler.
        let Some(mut s) = LOCAL.mine() else { halt() };
        if progressed {
            wake |= wake_mask(c);
        }
        cur = after;
        match next {
            // Gone, or waiting (and another core may already have woken it
            // and be running it): this core is done with it.
            TNext::ExitThread(_) | TNext::ExitGroup(_) | TNext::Freeze | TNext::Block => {}
            _ if !s.runs_on(i, c) => {
                // Its container ended (on another core) during the call: it
                // is dying here.
                drop(s);
                send_wake(core::mem::take(&mut wake));
                if let Some(mut g) = shared() {
                    g.reap(i, c, 0);
                }
                continue;
            }
            TNext::Ret(r) => {
                ctx(i).set_ret(r);
                // Its turn goes on: it stays on this core.
                resume = Some((i, k));
                going = Some(i);
                cur = i;
            }
            TNext::Yield(r) => {
                ctx(i).set_ret(r);
                s.threads.park(i, c);
                if let Some(t) = s.tinfo.get_mut(i) {
                    t.ready_at = arch::now_us();
                }
            }
            TNext::Retry => {
                // Would block: retry the same call after the others have had
                // a turn.
                ctx(i).redo_call();
                s.threads.park(i, c);
                // Parked until the progress count moves past the one it read:
                // a core that moves it wakes this one if it naps.
                WANTS.fetch_or(1u64 << (c % arch::MAX_CORES), Ordering::SeqCst);
                if let Some(t) = s.tinfo.get_mut(i) {
                    t.retry_gen = parked_on.0;
                    t.retry_at = arch::now_us().saturating_add(RECHECK_US).min(parked_on.1);
                    t.ready_at = u64::MAX;
                }
                yielded = if moved { None } else { Some(i) };
            }
        }
        held = Some(s);
    }
}
