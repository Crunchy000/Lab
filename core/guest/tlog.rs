//! Logs: the ring the core keeps a log in, and the logs of registry tenants
//! (`README.md`, "Per-tenant logs").
//!
//! A process's log is a ring of its own (`LOGS` in `core.rs`). A tenant of
//! a shared runtime (a line of its registry file) has no process: its
//! requests run in runner slots shared by every tenant, and its layer is
//! built in a builder slot. So the core keeps a log per registry tenant
//! (per line of the file, for as long as the machine runs: dropping an idle
//! layer keeps it), and everything a runner or builder writes while it runs
//! for that tenant, and the core's lines about those runs, go there and not
//! into the slot's own log, which the runtime's tenant can read.
//!
//! Each line gets the wall-clock time and the run it came from:
//!
//! ```text
//! 2026-12-13T15:36:33.123Z run 17: GET /orders 200
//! 2026-12-13T15:36:33.130Z run 17: [core] exited with code 1; the run is discarded
//! 2026-12-13T15:36:30.002Z build: loading /app/main.js
//! ```
//!
//! Runs are numbered per tenant from 1, in the order they started; `build`
//! is the run that builds its layer. A slot gathers its bytes into lines
//! (`LINE` at most), so two runs of a tenant on two cores never cut into
//! each other's lines; a line still open when a run ends is written then.
//! A slot's line is always written to the tenant it was gathered for
//! before the slot gathers for another, so no byte crosses tenants.
//!
//! Unverified core code. Who may read a tenant's log is the verified gate
//! `envelope::may_read_tenant_log`, behind TLOGS (`Core::tlogs`).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use crate::percore::BootOnce;
use crate::rt::SpinLock;

/// A log: the last `N` bytes written to it. `total` counts every byte ever
/// written, so a reader's cursor names a byte for good: what has scrolled
/// out is skipped, never repeated.
///
/// No lock: a writer claims its range of byte numbers with one `fetch_add`,
/// writes the bytes, then waits for the writers before it to finish (rare:
/// two cores writing one log at once) and moves `total` past its range
/// (release). A reader reads `total` (acquire), copies, and then drops from
/// the front whatever a writer may have overwritten meanwhile (anything
/// `claimed` has passed by more than the ring's size), so it never returns
/// a byte that is not the one its number names.
pub struct Ring<const N: usize> {
    buf: [AtomicU8; N],
    /// Bytes claimed by writers, ever; and bytes written, ever (`total`
    /// trails `claimed` while a write is under way).
    claimed: AtomicU64,
    total: AtomicU64,
}

impl<const N: usize> Ring<N> {
    pub const fn new() -> Ring<N> {
        Ring { buf: [const { AtomicU8::new(0) }; N], claimed: AtomicU64::new(0), total: AtomicU64::new(0) }
    }

    /// Append `b`, from any core, with no lock.
    pub fn append(&self, b: &[u8]) {
        let n = b.len() as u64;
        let start = self.claimed.fetch_add(n, Ordering::Relaxed);
        for (i, &c) in b.iter().enumerate() {
            if let Some(d) = self.buf.get((start.wrapping_add(i as u64) % N as u64) as usize) {
                d.store(c, Ordering::Relaxed);
            }
        }
        // In order: after every writer that claimed bytes before these.
        while self.total.load(Ordering::Acquire) != start {
            core::hint::spin_loop();
        }
        self.total.store(start.wrapping_add(n), Ordering::Release);
    }

    /// Bytes ever written.
    pub fn total(&self) -> u64 {
        self.total.load(Ordering::Acquire)
    }

    /// Up to `max` bytes from byte `cursor` (or from the oldest byte still
    /// kept, if that is later): where they start, and them. From any core,
    /// with no lock.
    pub fn read(&self, cursor: u64, max: usize) -> (u64, Vec<u8>) {
        let total = self.total.load(Ordering::Acquire);
        let first = total.saturating_sub(N as u64);
        let start = cursor.max(first).min(total);
        let n = (total.saturating_sub(start) as usize).min(max);
        let mut v = Vec::with_capacity(n);
        let mut at = start;
        for _ in 0..n {
            v.push(self.buf.get((at % N as u64) as usize).map_or(0, |d| d.load(Ordering::Relaxed)));
            at = at.wrapping_add(1);
        }
        // What a writer may have overwritten while we copied: dropped.
        core::sync::atomic::fence(Ordering::Acquire);
        let kept = self.claimed.load(Ordering::Relaxed).saturating_sub(N as u64);
        let skip = (kept.saturating_sub(start) as usize).min(v.len());
        (start.wrapping_add(skip as u64), v.get(skip..).map(|s| s.to_vec()).unwrap_or_default())
    }
}

/// The bytes of log the core keeps per registry tenant.
pub const TENANT_LOG: usize = 64 * 1024;

/// The longest line: a longer one is cut into lines of this many bytes.
const LINE: usize = 512;

/// The run number of a layer's build.
pub const BUILD: u64 = 0;

/// Each registry tenant's log and its runs so far, by line of the file.
struct Tenant {
    log: Box<Ring<TENANT_LOG>>,
    runs: AtomicU64,
}

static TENANTS: BootOnce<Vec<Tenant>> = BootOnce::new();

/// Make a log for each of `n` registry tenants (boot, on core 0, before
/// the heap is split: the logs are the core's).
pub fn setup(n: usize) {
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        // SAFETY: every field is an atomic integer, for which all zero
        // bytes are a valid value (0).
        let log = unsafe { Box::<Ring<TENANT_LOG>>::new_zeroed().assume_init() };
        v.push(Tenant { log, runs: AtomicU64::new(0) });
    }
    TENANTS.set(v);
}

fn tenant(e: usize) -> Option<&'static Tenant> {
    TENANTS.get()?.get(e)
}

/// A new run for tenant `e`: its number, from 1.
pub fn next_run(e: usize) -> u64 {
    tenant(e).map_or(0, |t| t.runs.fetch_add(1, Ordering::Relaxed).saturating_add(1))
}

/// Bytes ever written to tenant `e`'s log.
pub fn total(e: usize) -> u64 {
    tenant(e).map_or(0, |t| t.log.total())
}

/// Up to `max` bytes of tenant `e`'s log from byte `cursor` (`Ring::read`).
pub fn read(e: usize, cursor: u64, max: usize) -> (u64, Vec<u8>) {
    match tenant(e) {
        Some(t) => t.log.read(cursor, max),
        None => (cursor, Vec::new()),
    }
}

/// One slot's line being gathered: for which tenant and run, and its bytes.
struct Pending {
    lock: SpinLock,
    /// The tenant it is for (`usize::MAX`: none yet), its run, and the
    /// line so far; read and written under `lock` only.
    tenant: core::cell::UnsafeCell<usize>,
    run: core::cell::UnsafeCell<u64>,
    len: core::cell::UnsafeCell<usize>,
    buf: core::cell::UnsafeCell<[u8; LINE]>,
}

// SAFETY: every field but `lock` is reached only while `lock` is held.
unsafe impl Sync for Pending {}

const SLOTS: usize = crate::mmu::MAX_PROCS as usize;

static PENDING: [Pending; SLOTS] = [const {
    Pending {
        lock: SpinLock::new(),
        tenant: core::cell::UnsafeCell::new(usize::MAX),
        run: core::cell::UnsafeCell::new(0),
        len: core::cell::UnsafeCell::new(0),
        buf: core::cell::UnsafeCell::new([0; LINE]),
    }
}; SLOTS];

/// The days since 1970-01-01 as a civil date (Howard Hinnant's algorithm).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe.saturating_add(era.saturating_mul(400)).saturating_add((m <= 2) as i64);
    (y, m, d)
}

/// `2026-12-13T15:36:33.123Z run 17: ` (or `build: `) for wall-clock time
/// `us` since the epoch.
fn prefix(us: u64, run: u64) -> alloc::string::String {
    let secs = us / 1_000_000;
    let (y, m, d) = civil((secs / 86_400) as i64);
    let s = secs % 86_400;
    let ms = (us / 1000) % 1000;
    let what = if run == BUILD { alloc::string::String::from("build") } else { alloc::format!("run {run}") };
    alloc::format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{ms:03}Z {what}: ", s / 3600, s / 60 % 60, s % 60)
}

/// Write one line (`text`, without its newline) to tenant `e`'s log.
fn line(e: usize, run: u64, text: &[u8]) {
    let Some(t) = tenant(e) else { return };
    let mut b = prefix(crate::arch::wall_us(), run).into_bytes();
    b.extend_from_slice(text);
    b.push(b'\n');
    t.log.append(&b);
}

/// Slot `k`'s gathered line goes out (with the lock held).
///
/// SAFETY: the caller holds `p.lock`.
unsafe fn flush_locked(p: &Pending) {
    let (e, run, len) = unsafe { (*p.tenant.get(), *p.run.get(), &mut *p.len.get()) };
    if *len != 0 {
        let buf = unsafe { &*p.buf.get() };
        line(e, run, buf.get(..*len).unwrap_or(&[]));
        *len = 0;
    }
}

/// Slot `k` wrote `b` to stdout or stderr while it ran for tenant `e`, in
/// run `run`: gathered into lines for its log.
pub fn write(k: usize, e: usize, run: u64, b: &[u8]) {
    let Some(p) = PENDING.get(k) else { return };
    p.lock.lock();
    // SAFETY: under `p.lock`.
    unsafe {
        // A line gathered for another tenant or run goes to that one first.
        if *p.tenant.get() != e || *p.run.get() != run {
            flush_locked(p);
            *p.tenant.get() = e;
            *p.run.get() = run;
        }
        for &c in b {
            if c == b'\n' {
                // An empty line is a line too.
                let len = *p.len.get();
                if len == 0 {
                    line(e, run, b"");
                } else {
                    flush_locked(p);
                }
                continue;
            }
            let len = &mut *p.len.get();
            if let Some(d) = (*p.buf.get()).get_mut(*len) {
                *d = c;
                *len = len.saturating_add(1);
            }
            if *len >= LINE {
                flush_locked(p);
            }
        }
    }
    p.lock.unlock();
}

/// Slot `k`'s run is over: the line it left open, if any, goes out.
pub fn flush(k: usize) {
    let Some(p) = PENDING.get(k) else { return };
    p.lock.lock();
    // SAFETY: under `p.lock`.
    unsafe { flush_locked(p) };
    p.lock.unlock();
}

/// A line of the core's about tenant `e`'s run `run` (`[core] ...`).
pub fn core_line(e: usize, run: u64, text: &str) {
    let mut b = Vec::with_capacity(text.len().saturating_add(7));
    b.extend_from_slice(b"[core] ");
    b.extend_from_slice(text.as_bytes());
    line(e, run, &b);
}
