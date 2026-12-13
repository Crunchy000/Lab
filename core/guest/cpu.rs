//! CPU accounting and caps, per tenant and per task (`README.md`, "CPU
//! accounting and caps").
//!
//! **What is counted.** Each turn a thread has at EL0, and each system call
//! the core answers for it (from the trap to the answer, less any wait for
//! the big lock), is charged to the task the thread is in and to the tenant
//! that task acts for at that moment: its command line's `tenant=`, or, for
//! a registry runner or builder, the registry tenant whose layer it runs
//! (`DYN_TENANT` in `core.rs`). So a runtime shared by many tenants charges
//! each request to the tenant it serves, not to the runtime's own tenant.
//! Counted per task: this run (what `CLOCK_PROCESS_CPUTIME_ID` reads) and
//! since boot (EL0 and core apart); per tenant: since boot (EL0 and core
//! apart) and the runs of its clones and layers that ended.
//!
//! **Caps.** Both levels are a percent of one core per window of
//! `WINDOW_US`: `tenant_cpu=` for all of a tenant's tasks together,
//! `task_cpu=` for each task on its own (for a registry tenant, each run of
//! its layer). A task whose own cap, or whose tenant's, is used up for the
//! window is not scheduled until the next one. A registry tenant that has
//! used its cap is not given a new run either, nor one past `max_runs` at
//! once (`clone_take` in `core.rs`), so its requests wait in the backlog
//! instead of holding runners that other tenants could use.
//! `run_cpu_ms=` is not a rate: a run that has used that much CPU in all
//! ends (a request's run is discarded, a process restarts).
//!
//! Every count is an atomic: each core adds what its own threads used, with
//! no lock. A cap's count of its window is one word (the window's number
//! and the µs used in it), changed by compare-and-swap, so a new window
//! never loses a charge made at the same moment on another core.
//!
//! Unverified scheduler code (tested by `guest/cpu.sh` and
//! `guest/cpu-registry.sh`).

use core::sync::atomic::{AtomicU64, Ordering};

use crate::percore::Padded;

/// The length of a cap's window.
pub const WINDOW_US: u64 = 100_000;

const TENANTS: usize = 256;
const TASKS: usize = crate::MAX_PROCS;
const USED: u64 = 0xffff_ffff;

/// A budget of µs per window and what was used in the current one.
pub struct Cap {
    /// µs per window; 0: no cap.
    budget_us: AtomicU64,
    /// The window (`now / WINDOW_US`, its low 32 bits) in the high word,
    /// the µs used in it in the low word.
    state: AtomicU64,
    /// Windows in which the budget ran out.
    throttled: AtomicU64,
}

fn window(now: u64) -> u64 {
    (now / WINDOW_US) & USED
}

impl Cap {
    const fn new() -> Cap {
        Cap { budget_us: AtomicU64::new(0), state: AtomicU64::new(0), throttled: AtomicU64::new(0) }
    }

    fn used(&self, now: u64) -> u64 {
        let s = self.state.load(Ordering::Relaxed);
        if s >> 32 == window(now) {
            s & USED
        } else {
            0
        }
    }

    fn spent(&self, now: u64) -> bool {
        let b = self.budget_us.load(Ordering::Relaxed);
        b != 0 && self.used(now) >= b
    }

    /// Add `us` to the window `now` is in. True if this used up the budget
    /// (the first charge that reached it in this window).
    fn charge(&self, us: u64, now: u64) -> bool {
        let b = self.budget_us.load(Ordering::Relaxed);
        if b == 0 {
            return false;
        }
        let w = window(now);
        let mut cur = self.state.load(Ordering::Relaxed);
        loop {
            let used = if cur >> 32 == w { cur & USED } else { 0 };
            let now_used = used.saturating_add(us).min(USED);
            match self.state.compare_exchange_weak(cur, (w << 32) | now_used, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => {
                    let crossed = used < b && now_used >= b;
                    if crossed {
                        self.throttled.fetch_add(1, Ordering::Relaxed);
                    }
                    return crossed;
                }
                Err(x) => cur = x,
            }
        }
    }

    fn set(&self, budget_us: u64) {
        self.budget_us.store(budget_us, Ordering::Relaxed);
        self.state.store(0, Ordering::Relaxed);
    }
}

struct Tenant {
    cap: Cap,
    user_us: AtomicU64,
    core_us: AtomicU64,
    runs: AtomicU64,
    /// What the last usage report said (`report`).
    reported_us: AtomicU64,
}

struct Task {
    cap: Cap,
    /// This run, EL0 and core.
    run_us: AtomicU64,
    user_us: AtomicU64,
    core_us: AtomicU64,
    /// `run_cpu_ms=` in µs for the current run (0: none).
    limit_us: AtomicU64,
    /// The task's own `task_cpu=` and `run_cpu_ms=` from boot, which a
    /// registry tenant's own values replace for the runs of its layer.
    own_budget_us: AtomicU64,
    own_limit_us: AtomicU64,
}

static TENANT: [Padded<Tenant>; TENANTS] = [const {
    Padded(Tenant { cap: Cap::new(), user_us: AtomicU64::new(0), core_us: AtomicU64::new(0), runs: AtomicU64::new(0), reported_us: AtomicU64::new(0) })
}; TENANTS];

static TASK: [Padded<Task>; TASKS] = [const {
    Padded(Task {
        cap: Cap::new(),
        run_us: AtomicU64::new(0),
        user_us: AtomicU64::new(0),
        core_us: AtomicU64::new(0),
        limit_us: AtomicU64::new(0),
        own_budget_us: AtomicU64::new(0),
        own_limit_us: AtomicU64::new(0),
    })
}; TASKS];

/// A percent of one core as µs per window (`pct` above 0).
pub fn budget_of(pct: u64) -> u64 {
    pct.saturating_mul(WINDOW_US / 100).min(USED)
}

/// Boot: tenant `t` may use `budget_us` per window, all its tasks together.
pub fn set_tenant_cap(t: u8, budget_us: u64) {
    if let Some(x) = TENANT.get(t as usize) {
        x.cap.set(budget_us);
    }
}

/// Boot: task `k`'s own `task_cpu=` and `run_cpu_ms=` (0: none), in µs.
pub fn set_task_own(k: usize, budget_us: u64, limit_us: u64) {
    if let Some(x) = TASK.get(k) {
        x.own_budget_us.store(budget_us, Ordering::Relaxed);
        x.own_limit_us.store(limit_us, Ordering::Relaxed);
        x.cap.set(budget_us);
        x.limit_us.store(limit_us, Ordering::Relaxed);
    }
}

/// Task `k` (parked) is given a run for another tenant: its cap starts
/// again, at that tenant's own values where it has them (in µs), else the
/// task's own.
pub fn bind(k: usize, budget_us: Option<u64>, limit_us: Option<u64>) {
    if let Some(x) = TASK.get(k) {
        x.cap.set(budget_us.unwrap_or(x.own_budget_us.load(Ordering::Relaxed)));
        x.limit_us.store(limit_us.unwrap_or(x.own_limit_us.load(Ordering::Relaxed)), Ordering::Relaxed);
    }
}

/// Task `k` starts a new run (or has none): its run's clock is 0 again.
pub fn new_run(k: usize) {
    if let Some(x) = TASK.get(k) {
        x.run_us.store(0, Ordering::Relaxed);
    }
}

/// A run of task `k`, for tenant `t`, ended (a clone's or a layer's): one
/// more for the tenant's count.
pub fn run_ended(t: u8) {
    if let Some(x) = TENANT.get(t as usize) {
        x.runs.fetch_add(1, Ordering::Relaxed);
    }
}

/// What a charge used up, if anything (for the log, the first time).
pub struct Crossed {
    pub tenant: bool,
    pub task: bool,
}

/// Task `k`, acting for tenant `t`, used `user_us` at EL0 and `core_us` in
/// the core, up to `now`.
pub fn charge(k: usize, t: u8, user_us: u64, core_us: u64, now: u64) -> Crossed {
    let us = user_us.saturating_add(core_us);
    let mut out = Crossed { tenant: false, task: false };
    if let Some(x) = TASK.get(k) {
        x.run_us.fetch_add(us, Ordering::Relaxed);
        x.user_us.fetch_add(user_us, Ordering::Relaxed);
        x.core_us.fetch_add(core_us, Ordering::Relaxed);
        out.task = x.cap.charge(us, now);
    }
    if let Some(x) = TENANT.get(t as usize) {
        x.user_us.fetch_add(user_us, Ordering::Relaxed);
        x.core_us.fetch_add(core_us, Ordering::Relaxed);
        out.tenant = x.cap.charge(us, now);
    }
    out
}

/// Has task `k`, or tenant `t` it acts for, used its CPU for the window
/// `now` is in?
pub fn spent(k: usize, t: u8, now: u64) -> bool {
    TASK.get(k).is_some_and(|x| x.cap.spent(now)) || tenant_spent(t, now)
}

/// Has tenant `t` used its CPU for the window `now` is in?
pub fn tenant_spent(t: u8, now: u64) -> bool {
    TENANT.get(t as usize).is_some_and(|x| x.cap.spent(now))
}

/// How much more task `k`, acting for tenant `t`, may run in the window
/// `now` is in before a cap stops it (`None`: no cap). The scheduler ends
/// its turn then (`cap_arm` in `core.rs`), not at the next tick, so a cap
/// under one tick a window holds.
pub fn left(k: usize, t: u8, now: u64) -> Option<u64> {
    let of = |c: &Cap| {
        let b = c.budget_us.load(Ordering::Relaxed);
        (b != 0).then(|| b.saturating_sub(c.used(now)))
    };
    let task = TASK.get(k).and_then(|x| of(&x.cap));
    let tenant = TENANT.get(t as usize).and_then(|x| of(&x.cap));
    match (task, tenant) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Does tenant `t` have a cap?
pub fn tenant_capped(t: u8) -> bool {
    TENANT.get(t as usize).is_some_and(|x| x.cap.budget_us.load(Ordering::Relaxed) != 0)
}

/// The most runs a registry tenant with a cap may have at once: as many
/// as the cores its cap is worth, rounded up (one for a cap of 1 to 100%).
/// More could only wait for its CPU while holding a runner another tenant
/// could use. No cap: no bound here.
pub fn max_runs(t: u8) -> u64 {
    match TENANT.get(t as usize).map_or(0, |x| x.cap.budget_us.load(Ordering::Relaxed)) {
        0 => u64::MAX,
        b => b.div_ceil(WINDOW_US).max(1),
    }
}

/// The start of the window after the one `now` is in.
pub fn next_window(now: u64) -> u64 {
    (now / WINDOW_US).saturating_add(1).saturating_mul(WINDOW_US)
}

/// Task `k`'s run has used more than its `run_cpu_ms=`: (used, limit), µs.
pub fn over_limit(k: usize) -> Option<(u64, u64)> {
    let x = TASK.get(k)?;
    let limit = x.limit_us.load(Ordering::Relaxed);
    let used = x.run_us.load(Ordering::Relaxed);
    (limit != 0 && used > limit).then_some((used, limit))
}

/// Task `k`'s CPU in this run, µs.
pub fn run_us(k: usize) -> u64 {
    TASK.get(k).map_or(0, |x| x.run_us.load(Ordering::Relaxed))
}

/// Task `k`'s CPU since boot, µs: (at EL0, in the core).
pub fn task_total(k: usize) -> (u64, u64) {
    TASK.get(k).map_or((0, 0), |x| (x.user_us.load(Ordering::Relaxed), x.core_us.load(Ordering::Relaxed)))
}

/// Task `k`'s cap: windows it ran out in, and its budget per window (µs;
/// 0, 0: no cap).
pub fn task_cap(k: usize) -> (u64, u64) {
    TASK.get(k).map_or((0, 0), |x| (x.cap.throttled.load(Ordering::Relaxed), x.cap.budget_us.load(Ordering::Relaxed)))
}

/// Tenant `t`'s CPU since boot, µs: (at EL0, in the core).
pub fn tenant_total(t: u8) -> (u64, u64) {
    TENANT.get(t as usize).map_or((0, 0), |x| (x.user_us.load(Ordering::Relaxed), x.core_us.load(Ordering::Relaxed)))
}

/// Tenant `t`'s cap: windows it ran out in, and its budget per window (µs;
/// 0, 0: no cap).
pub fn tenant_cap(t: u8) -> (u64, u64) {
    TENANT.get(t as usize).map_or((0, 0), |x| (x.cap.throttled.load(Ordering::Relaxed), x.cap.budget_us.load(Ordering::Relaxed)))
}

/// Runs of tenant `t`'s clones and layers that ended.
pub fn tenant_runs(t: u8) -> u64 {
    TENANT.get(t as usize).map_or(0, |x| x.runs.load(Ordering::Relaxed))
}

/// The usage report: one line for each tenant whose CPU moved since the
/// last report (or every tenant that used any, `all`), named by `name`.
/// For billing, the totals since boot are what count; the lines are
/// cumulative, so a missed line loses nothing.
pub fn report(all: bool, name: &dyn Fn(u8) -> alloc::string::String) {
    for t in 0..=u8::MAX {
        let Some(x) = TENANT.get(t as usize) else { continue };
        let (user, core) = (x.user_us.load(Ordering::Relaxed), x.core_us.load(Ordering::Relaxed));
        let total = user.saturating_add(core);
        let last = x.reported_us.swap(total, Ordering::Relaxed);
        if total == 0 || (!all && total == last) {
            continue;
        }
        let (throttled, budget) = (x.cap.throttled.load(Ordering::Relaxed), x.cap.budget_us.load(Ordering::Relaxed));
        let cap = if budget == 0 { alloc::string::String::from("no cap") } else { alloc::format!("cap {}% ran out in {throttled} windows", budget / (WINDOW_US / 100)) };
        println!(
            "cpu: usage tenant {t}{} cpu_us {total} user_us {user} core_us {core} runs {} ({cap})",
            name(t),
            x.runs.load(Ordering::Relaxed)
        );
    }
}
