//! Verified process lifecycle: when a container may be reloaded, when it is
//! restarted, and how long it waits first.
//!
//! Each container is in one phase at a time:
//!
//! ```text
//!            end                quiet: restart                 backoff over
//! Running ──────► Ending ───────────────────────► Backing off ─────────────┐
//!    │  ▲            │ quiet: restart now                                  │
//!    │  │            ▼                                                     ▼
//!    │  └──────── Reloading (memory being wiped, heap waited for) ◄────────┘
//!    │  started       │  ▲   started (lambda)
//!    │                ▼  │ quiet: served its connection
//!    │               Held (a lambda waiting for a connection) ── go ──► Running
//!    └─ quiet: exited ──► Done
//! ```
//!
//! Proven here:
//!
//! * **Reloaded only once quiet.** A container enters `Reloading` only from
//!   a call that has just asked the verified thread table (`threads.rs`)
//!   whether it has any thread left, in any state, and was told none, or
//!   from `Backing off`, which is entered the same way. `may_load` (asked
//!   before the core wipes or loads its memory) is true only in `Reloading`
//!   and only when the thread table says it is still quiet. So no thread of
//!   the old run can still be running while its memory is wiped or reused.
//! * **A crash loop waits.** A restart after a quick crash waits
//!   `backoff_us(streak)`: nothing for the first `FREE_RESTARTS` quick
//!   crashes in a row, then 1 s doubling to at most 60 s (unless
//!   `backoff=off`). It goes to `Backing off` until then, and `due` lets it
//!   go on only once the time has come.
//! * **Never past `restarts=N`.** `restarts` never exceeds the limit (the
//!   invariant `wf`); a crash with none left is `NoneLeft`, and changes
//!   nothing (the core ends the run).
//! * **Rollback.** A program that came by LOAD and ends early
//!   `TRIAL_CRASHES` times in a row is rolled back to the previous one, if
//!   the slot kept it, and its crash streak starts over.
//!
//! Trusted (`guest/core.rs`): that the core asks `may_load` before it wipes
//! or loads a container's memory, and starts its first thread only after
//! `started` or `go`.

#![allow(unused_imports)]

use crate::threads::{ThreadTable, MAX_THREADS};
use vstd::prelude::*;

verus! {

/// Quick crashes in a row that restart at once.
pub const FREE_RESTARTS: u32 = 3;
pub const BACKOFF_BASE_US: u64 = 1_000_000;
pub const BACKOFF_MAX_US: u64 = 60_000_000;
/// A run shorter than this is a quick crash.
pub const QUICK_US: u64 = 2_000_000;
/// A program that came by LOAD is on trial for this long.
pub const TRIAL_US: u64 = 10_000_000;
/// Early ends in a row of a program on trial before it is rolled back.
pub const TRIAL_CRASHES: u32 = 3;

#[derive(Clone, Copy)]
pub enum Phase {
    /// Its threads may run.
    Running,
    /// Ending (killed, a new program, or a fault): waiting for its threads
    /// to come off their core.
    Ending,
    /// Crashing in a loop: reload it at this time (µs since boot).
    Backoff(u64),
    /// Quiet, to be loaded again: its memory is being wiped (since this
    /// time, once the wipe has started) or its heap waited for.
    Reloading(Option<u64>),
    /// A lambda task, loaded, waiting for its next connection.
    Held,
    /// Exited normally, or could not be started again.
    Done,
}

/// `BACKOFF_BASE_US` doubled `n` times, at most `BACKOFF_MAX_US`.
pub open spec fn doubled(n: nat) -> nat
    decreases n,
{
    if n == 0 {
        BACKOFF_BASE_US as nat
    } else {
        let d = 2 * doubled((n - 1) as nat);
        if d < BACKOFF_MAX_US { d } else { BACKOFF_MAX_US as nat }
    }
}

/// How long to wait before a restart after `streak` quick crashes in a row.
pub open spec fn backoff(streak: u32) -> nat {
    if streak <= FREE_RESTARTS {
        0
    } else {
        let n = (streak - FREE_RESTARTS - 1) as nat;
        doubled(if n < 16 { n } else { 16 })
    }
}

proof fn lemma_doubled_bounds(n: nat)
    ensures BACKOFF_BASE_US <= doubled(n) <= BACKOFF_MAX_US,
    decreases n,
{
    if n > 0 {
        lemma_doubled_bounds((n - 1) as nat);
    }
}

pub fn backoff_us(streak: u32) -> (r: u64)
    ensures
        r == backoff(streak),
        r <= BACKOFF_MAX_US,
        streak <= FREE_RESTARTS ==> r == 0,
        streak > FREE_RESTARTS ==> r >= BACKOFF_BASE_US,
{
    if streak <= FREE_RESTARTS {
        return 0;
    }
    let n = streak - FREE_RESTARTS - 1;
    let n = if n < 16 { n } else { 16 };
    let mut w: u64 = BACKOFF_BASE_US;
    let mut i: u32 = 0;
    while i < n
        invariant
            i <= n <= 16,
            w == doubled(i as nat),
            w <= BACKOFF_MAX_US,
        decreases n - i,
    {
        let d = 2 * w;
        w = if d < BACKOFF_MAX_US { d } else { BACKOFF_MAX_US };
        i += 1;
    }
    proof { lemma_doubled_bounds(n as nat); }
    w
}

/// What a restart does.
#[derive(Clone, Copy)]
pub enum Restart {
    /// Threads of it are left (or it was not running): nothing changed.
    NotQuiet,
    /// `restarts=N` reached: nothing changed; the core ends the run.
    NoneLeft,
    /// Load it again now (`Reloading`).
    Now,
    /// Load it again once this many µs have passed (`Backing off`).
    After(u64),
}

/// A restart's outcome: what to do, and whether its program goes back to
/// the previous one (the caller swaps the images).
pub struct Decision {
    pub what: Restart,
    pub rolled_back: bool,
}

pub struct Life {
    phase: Phase,
    restarts: u64,
    max_restarts: Option<u64>,
    no_backoff: bool,
    /// Quick crashes in a row.
    streak: u32,
    /// When the current run started (µs since boot; 0: a new program, so
    /// the next end does not count as a quick crash).
    run_start: u64,
    /// The program came by LOAD and has not yet run for `TRIAL_US`.
    trial: bool,
    trial_crashes: u32,
    rollbacks: u64,
}

pub open spec fn quiet(t: ThreadTable, k: u8) -> bool {
    forall|j: int| 0 <= j < MAX_THREADS ==> !#[trigger] t.owns(j, k)
}

impl Life {
    pub closed spec fn wf(&self) -> bool {
        self.max_restarts matches Some(m) ==> self.restarts <= m
    }

    pub closed spec fn phase_spec(&self) -> Phase {
        self.phase
    }

    pub closed spec fn restarts_spec(&self) -> u64 {
        self.restarts
    }

    pub closed spec fn max_spec(&self) -> Option<u64> {
        self.max_restarts
    }

    pub closed spec fn streak_spec(&self) -> u32 {
        self.streak
    }

    pub closed spec fn no_backoff_spec(&self) -> bool {
        self.no_backoff
    }

    /// A container at boot: a lambda waits for its first connection; any
    /// other is started by boot.
    pub fn new(lambda: bool, max_restarts: Option<u64>, no_backoff: bool) -> (l: Life)
        ensures
            l.wf(),
            l.phase_spec() == (if lambda { Phase::Held } else { Phase::Running }),
            l.restarts_spec() == 0,
    {
        Life {
            phase: if lambda { Phase::Held } else { Phase::Running },
            restarts: 0,
            max_restarts,
            no_backoff,
            streak: 0,
            run_start: 0,
            trial: false,
            trial_crashes: 0,
            rollbacks: 0,
        }
    }

    pub fn phase(&self) -> (p: Phase)
        ensures p == self.phase_spec(),
    {
        self.phase
    }

    pub fn restarts(&self) -> (r: u64)
        ensures r == self.restarts_spec(),
    {
        self.restarts
    }

    pub fn max_restarts(&self) -> Option<u64> {
        self.max_restarts
    }

    /// When the current run started (0: not since its last program came).
    pub fn run_start(&self) -> u64 {
        self.run_start
    }

    pub fn streak(&self) -> u32 {
        self.streak
    }

    pub fn rollbacks(&self) -> u64 {
        self.rollbacks
    }

    pub fn is_done(&self) -> (r: bool)
        ensures r == (self.phase_spec() is Done),
    {
        matches!(self.phase, Phase::Done)
    }

    /// Waiting for the core's lifecycle work: to be reloaded, its backoff
    /// to end, or a connection.
    pub fn waits(&self) -> bool {
        matches!(self.phase, Phase::Reloading(_) | Phase::Backoff(_) | Phase::Held)
    }

    /// Its first thread starts (at boot, after `started`, or after `go`):
    /// the run is timed from here.
    pub fn begin_run(&mut self, now: u64)
        requires old(self).wf(),
        ensures
            final(self).wf(),
            final(self).phase_spec() == old(self).phase_spec(),
            final(self).restarts_spec() == old(self).restarts_spec(),
    {
        self.run_start = if now == 0 { 1 } else { now };
    }

    /// It is to end (fault, watchdog, `exit_group`, a new program while its
    /// threads run). True if this is the first end asked for.
    pub fn end(&mut self) -> (r: bool)
        requires old(self).wf(),
        ensures
            final(self).wf(),
            final(self).restarts_spec() == old(self).restarts_spec(),
            r == (old(self).phase_spec() is Running),
            r ==> final(self).phase_spec() is Ending,
            !r ==> *final(self) == *old(self),
    {
        if matches!(self.phase, Phase::Running) {
            self.phase = Phase::Ending;
            true
        } else {
            false
        }
    }

    /// Its last thread is off and it crashed or was ended: restart it, now
    /// or after its backoff. `has_prev`: its slot kept the previous program.
    pub fn restart(&mut self, t: &ThreadTable, k: u8, now: u64, has_prev: bool) -> (d: Decision)
        requires
            old(self).wf(),
            t.wf(),
        ensures
            final(self).wf(),
            match d.what {
                Restart::NotQuiet => !quiet(*t, k) || !(old(self).phase_spec() is Running || old(self).phase_spec() is Ending),
                Restart::NoneLeft => (old(self).max_spec() matches Some(m) && old(self).restarts_spec() == m)
                    || old(self).restarts_spec() == u64::MAX,
                Restart::Now => quiet(*t, k) && final(self).phase_spec() == Phase::Reloading(None)
                    && final(self).restarts_spec() == old(self).restarts_spec() + 1,
                Restart::After(at) => quiet(*t, k) && final(self).phase_spec() == Phase::Backoff(at)
                    && final(self).restarts_spec() == old(self).restarts_spec() + 1
                    && !final(self).no_backoff_spec()
                    && at as int == if now as int + backoff(final(self).streak_spec()) > u64::MAX { u64::MAX as int }
                       else { now as int + backoff(final(self).streak_spec()) },
            },
            d.what is NotQuiet || d.what is NoneLeft ==> *final(self) == *old(self),
            (d.what is Now) ==> final(self).no_backoff_spec() || backoff(final(self).streak_spec()) == 0,
            d.rolled_back ==> has_prev && final(self).streak_spec() == 0,
    {
        if !(matches!(self.phase, Phase::Running) || matches!(self.phase, Phase::Ending)) {
            return Decision { what: Restart::NotQuiet, rolled_back: false };
        }
        if !t.quiet(k) {
            return Decision { what: Restart::NotQuiet, rolled_back: false };
        }
        if let Some(m) = self.max_restarts {
            if self.restarts >= m {
                return Decision { what: Restart::NoneLeft, rolled_back: false };
            }
        }
        if self.restarts == u64::MAX {
            // Never (`restarts=N` or 2^64 crashes): treat as none left.
            return Decision { what: Restart::NoneLeft, rolled_back: false };
        }
        self.restarts = self.restarts + 1;
        let ran = if now >= self.run_start { now - self.run_start } else { 0 };
        let quick = self.run_start != 0 && ran < QUICK_US;
        self.streak = if quick { if self.streak < u32::MAX { self.streak + 1 } else { u32::MAX } } else { 1 };
        // A program on trial: count the runs that end early, and go back to
        // the previous program after too many.
        let mut rolled_back = false;
        if self.trial && self.run_start != 0 {
            if ran < TRIAL_US {
                self.trial_crashes = if self.trial_crashes < u32::MAX { self.trial_crashes + 1 } else { u32::MAX };
            } else {
                self.trial = false;
            }
            if self.trial && self.trial_crashes >= TRIAL_CRASHES {
                self.trial = false;
                if has_prev {
                    self.rollbacks = if self.rollbacks < u64::MAX { self.rollbacks + 1 } else { u64::MAX };
                    self.streak = 0;
                    rolled_back = true;
                }
            }
        }
        let wait = if self.no_backoff { 0 } else { backoff_us(self.streak) };
        if wait == 0 {
            self.phase = Phase::Reloading(None);
            Decision { what: Restart::Now, rolled_back }
        } else {
            let at = if now <= u64::MAX - wait { now + wait } else { u64::MAX };
            self.phase = Phase::Backoff(at);
            Decision { what: Restart::After(at), rolled_back }
        }
    }

    /// Its backoff is over: reload it. False (nothing changed) if it is not
    /// backing off, or not yet.
    pub fn due(&mut self, now: u64) -> (r: bool)
        requires old(self).wf(),
        ensures
            final(self).wf(),
            final(self).restarts_spec() == old(self).restarts_spec(),
            r == (old(self).phase_spec() matches Phase::Backoff(at) && now >= at),
            r ==> final(self).phase_spec() == Phase::Reloading(None),
            !r ==> *final(self) == *old(self),
    {
        if let Phase::Backoff(at) = self.phase {
            if now >= at {
                self.phase = Phase::Reloading(None);
                return true;
            }
        }
        false
    }

    /// Its last thread is off after a normal exit. A lambda goes back to be
    /// reloaded for its next connection; anything else is done.
    pub fn exited(&mut self, t: &ThreadTable, k: u8, lambda: bool) -> (r: bool)
        requires
            old(self).wf(),
            t.wf(),
        ensures
            final(self).wf(),
            final(self).restarts_spec() == old(self).restarts_spec(),
            r == (quiet(*t, k) && (old(self).phase_spec() is Running || old(self).phase_spec() is Ending)),
            r ==> final(self).phase_spec() == (if lambda { Phase::Reloading(None) } else { Phase::Done }),
            !r ==> *final(self) == *old(self),
    {
        if !(matches!(self.phase, Phase::Running) || matches!(self.phase, Phase::Ending)) {
            return false;
        }
        if !t.quiet(k) {
            return false;
        }
        self.phase = if lambda { Phase::Reloading(None) } else { Phase::Done };
        true
    }

    /// A new program from its tenant's control task (`keep`: the previous
    /// one stays in the slot, for a rollback). Its old crash loop is over.
    pub fn new_program(&mut self, keep: bool)
        requires old(self).wf(),
        ensures
            final(self).wf(),
            final(self).phase_spec() == old(self).phase_spec(),
            final(self).restarts_spec() == old(self).restarts_spec(),
            final(self).streak_spec() == 0,
    {
        self.trial = keep;
        self.trial_crashes = 0;
        self.streak = 0;
        self.run_start = 0;
    }

    /// Load it again with its new program: at once if no thread of it is
    /// left (from any phase: its backoff, its wait for a connection, or its
    /// being done are over), else it ends first and is restarted when its
    /// last thread is off. True if it is to be reloaded now.
    pub fn load(&mut self, t: &ThreadTable, k: u8) -> (r: bool)
        requires
            old(self).wf(),
            t.wf(),
        ensures
            final(self).wf(),
            final(self).restarts_spec() == old(self).restarts_spec(),
            r == quiet(*t, k),
            r ==> final(self).phase_spec() == Phase::Reloading(None),
            !r && old(self).phase_spec() is Running ==> final(self).phase_spec() is Ending,
            !r && !(old(self).phase_spec() is Running) ==> *final(self) == *old(self),
    {
        if t.quiet(k) {
            self.phase = Phase::Reloading(None);
            true
        } else {
            self.end();
            false
        }
    }

    /// May the core wipe and load its memory now? Only while it is to be
    /// reloaded, and only with no thread of it left anywhere.
    pub fn may_load(&self, t: &ThreadTable, k: u8) -> (r: bool)
        requires t.wf(),
        ensures r ==> self.phase_spec() is Reloading && quiet(*t, k),
    {
        matches!(self.phase, Phase::Reloading(_)) && t.quiet(k)
    }

    /// The wipe of its memory has begun (and is not done): when, for
    /// `WIPE_LATE_US`.
    pub fn wiping(&mut self, now: u64)
        requires old(self).wf(),
        ensures
            final(self).wf(),
            final(self).restarts_spec() == old(self).restarts_spec(),
            old(self).phase_spec() == Phase::Reloading(None) ==> final(self).phase_spec() == Phase::Reloading(Some(now)),
            old(self).phase_spec() != Phase::Reloading(None) ==> *final(self) == *old(self),
    {
        if let Phase::Reloading(None) = self.phase {
            self.phase = Phase::Reloading(Some(now));
        }
    }

    /// When the wipe of its memory began, if one is under way.
    pub fn wipe_since(&self) -> Option<u64> {
        match self.phase {
            Phase::Reloading(s) => s,
            _ => None,
        }
    }

    /// Loaded again: a lambda waits for a connection, anything else runs.
    /// False (nothing changed) if it was not being reloaded.
    pub fn started(&mut self, lambda: bool) -> (r: bool)
        requires old(self).wf(),
        ensures
            final(self).wf(),
            final(self).restarts_spec() == old(self).restarts_spec(),
            r == (old(self).phase_spec() is Reloading),
            r ==> final(self).phase_spec() == (if lambda { Phase::Held } else { Phase::Running }),
            !r ==> *final(self) == *old(self),
    {
        if matches!(self.phase, Phase::Reloading(_)) {
            self.phase = if lambda { Phase::Held } else { Phase::Running };
            true
        } else {
            false
        }
    }

    /// A lambda copy got its connection: it runs.
    pub fn go(&mut self) -> (r: bool)
        requires old(self).wf(),
        ensures
            final(self).wf(),
            r == (old(self).phase_spec() is Held),
            r ==> final(self).phase_spec() is Running,
            !r ==> *final(self) == *old(self),
    {
        if matches!(self.phase, Phase::Held) {
            self.phase = Phase::Running;
            true
        } else {
            false
        }
    }

    /// Loading it failed: it stays stopped.
    pub fn failed(&mut self)
        requires old(self).wf(),
        ensures
            final(self).wf(),
            old(self).phase_spec() is Reloading ==> final(self).phase_spec() is Done,
            !(old(self).phase_spec() is Reloading) ==> *final(self) == *old(self),
    {
        if matches!(self.phase, Phase::Reloading(_)) {
            self.phase = Phase::Done;
        }
    }
}

} // verus!
