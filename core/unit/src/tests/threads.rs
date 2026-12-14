//! `threads.rs`: which thread runs where, which task's page tables each
//! core holds, and who may wake whom.
//!
//! Proven (ASSURANCE.md): at most one thread on a core; every thread on a
//! core belongs to the task whose page tables that core holds; every task is
//! pinned to one core and its threads run there only, so two threads of one
//! task are never on cores at once; a task is pinned only while it has no
//! thread; a core's tables change only with no thread on it; a task's threads come from its
//! own `PER_PROC` slots; `wake` and `requeue` touch only the caller's threads
//! waiting on exactly that address; after `kill` no thread of the task is
//! ever dispatched again; `quiet` is exact.
//!
//! Added here: the same against a plain model of the scheduler's states,
//! with the two isolation invariants checked after every step.

use crate::support::{cases, Rng};
use crate::threads::*;

/// A thread's state, in a form that can be compared and printed.
#[derive(Clone, Copy, PartialEq, Debug)]
enum S {
    Free,
    Ready,
    Running(usize),
    Waiting(u64),
    Dying(usize),
}

fn state(t: &ThreadTable, i: usize) -> S {
    match t.get(i).expect("a slot of the table").st {
        St::Free => S::Free,
        St::Ready => S::Ready,
        St::Running(c) => S::Running(c),
        St::Waiting(a) => S::Waiting(a),
        St::Dying(c) => S::Dying(c),
    }
}

/// A thread of `owner`, running on core `c` (which is given its tables).
/// The task is pinned to `c` if it has no thread yet.
fn running(t: &mut ThreadTable, owner: u8, c: usize) -> usize {
    if t.quiet(owner) {
        assert!(t.pin(owner, c), "task {owner} has no thread: it can be pinned");
    }
    assert_eq!(t.pinned_to(owner), Some(c), "task {owner} is pinned to core {c}");
    let i = t.spawn_in(owner).expect("a free slot");
    assert!(t.install(c, owner), "core {c} is free to take task {owner}'s tables");
    assert!(t.dispatch(i, c));
    i
}

/// A thread of `owner` waiting on `addr` (it ran on core `c` to get there).
fn waiting(t: &mut ThreadTable, owner: u8, c: usize, addr: u64) -> usize {
    let i = running(t, owner, c);
    assert!(t.wait(i, c, addr));
    i
}

// ------------------------------------------------------------------ slots --

#[test]
fn a_task_has_its_own_thread_slots_and_no_more() {
    let mut t = ThreadTable::new();
    let mine: Vec<usize> = (0..PER_PROC).map(|_| t.spawn_in(3).expect("a free slot")).collect();
    assert_eq!(mine, (3 * PER_PROC..4 * PER_PROC).collect::<Vec<_>>(), "its own range, lowest first");
    assert_eq!(t.spawn_in(3), None, "one thread more than PER_PROC");
    // Another task's threads are not used up by it.
    for owner in [0u8, 2, 4, (PROCS - 1) as u8] {
        assert_eq!(t.spawn_in(owner), Some(owner as usize * PER_PROC), "task {owner}");
    }
    assert!(mine.iter().all(|&i| state(&t, i) == S::Ready));
}

#[test]
fn a_task_that_does_not_exist_gets_no_thread() {
    let mut t = ThreadTable::new();
    for owner in [PROCS as u8, PROCS as u8 + 1, 255] {
        assert_eq!(t.spawn_in(owner), None, "task {owner}");
    }
    assert!((0..MAX_THREADS).all(|i| state(&t, i) == S::Free));
    assert!(t.get(MAX_THREADS).is_none(), "and there is no slot past the table");
}

/// A restart relies on this: the first thread of a task that has ended and
/// been reaped is its first slot again.
#[test]
fn a_restarted_task_gets_its_first_thread_back() {
    let mut t = ThreadTable::new();
    let first = running(&mut t, 2, 0);
    let _second = t.spawn_in(2).expect("a free slot");
    t.kill(2);
    assert!(t.exit(first, 0), "the core it ran on reaps it");
    assert!(t.quiet(2));
    assert_eq!(t.spawn_in(2), Some(first));
}

// ------------------------------------------------------------------ cores --

/// The memory a thread can reach is whatever the page tables on its core
/// map. So a thread is put only on a core that holds its own task's.
#[test]
fn a_thread_runs_only_on_a_core_holding_its_own_tasks_page_tables() {
    let mut t = ThreadTable::new();
    assert!(t.pin(1, 0) && t.pin(2, 0), "two tasks sharing core 0");
    let i = t.spawn_in(1).expect("a free slot");
    assert!(!t.dispatch(i, 0), "a core with no task's tables yet");
    assert!(t.install(0, 2));
    assert!(!t.dispatch(i, 0), "a core holding another task's tables");
    assert_eq!(state(&t, i), S::Ready);
    assert!(t.install(0, 1));
    assert!(t.dispatch(i, 0));
    assert_eq!(state(&t, i), S::Running(0));
}

#[test]
fn a_core_runs_one_thread_at_a_time() {
    let mut t = ThreadTable::new();
    let a = running(&mut t, 1, 0);
    let b = t.spawn_in(1).expect("a free slot");
    assert!(!t.dispatch(b, 0), "a second thread, even of the same task");
    assert!(!t.dispatch(a, 1), "and a running thread is not put on a second core");
    assert!(t.park(a, 0));
    assert!(t.dispatch(b, 0), "once the first has stepped off, the second runs there");
    assert_eq!((state(&t, a), state(&t, b)), (S::Ready, S::Running(0)));
}

/// Only a ready thread is put on a core: one waiting on a futex stays
/// waiting until it is woken, though its core is free and holds its tables.
/// (A planted bug that dispatched any thread but a free one survived every
/// test until December 2026.)
#[test]
fn a_waiting_thread_is_not_dispatched_until_it_is_woken() {
    let mut t = ThreadTable::new();
    let i = waiting(&mut t, 1, 0, 0x1000);
    assert_eq!(state(&t, i), S::Waiting(0x1000));
    assert!(!t.dispatch(i, 0), "a waiting thread was put on its own core");
    assert_eq!(state(&t, i), S::Waiting(0x1000));
    assert_eq!(t.wake(1, 0x1000, 1), 1);
    assert_eq!(state(&t, i), S::Ready);
    assert!(t.dispatch(i, 0), "once woken it runs");
}

// ------------------------------------------------------------------- pins --

/// No multicore threading: a task's threads all run on the one core it is
/// pinned to, so its state is only ever worked on there, one thread at a time.
#[test]
fn a_tasks_threads_run_only_on_the_core_it_is_pinned_to() {
    let mut t = ThreadTable::new();
    let a = running(&mut t, 1, 0);
    let b = t.spawn_in(1).expect("a free slot");
    assert!(!t.install(1, 1), "another core may not even take its tables");
    for c in [1, 2, MAX_CORES - 1] {
        assert!(!t.dispatch(b, c), "a second thread of a running task, on core {c}");
    }
    assert_eq!(state(&t, b), S::Ready);
    assert!(t.park(a, 0));
    assert!(!t.dispatch(a, 1), "nor is a parked one moved to an idle core");
    assert!(t.pin(2, 1) && t.install(1, 2), "core 1 is free for a task of its own");
    assert!(!t.dispatch(b, 1), "a core holding another task's tables");
    assert!(t.dispatch(b, 0));
}

/// Each core keeps its own table, built from the machine's one pinning: a
/// task is pinned in its own core's table and in no other, so only its core
/// ever runs it, and no core needs another's table (or a lock).
#[test]
fn each_cores_table_holds_only_the_tasks_pinned_to_it() {
    let home = vec![0usize, 1, 0, 2, 1, MAX_CORES + 5];
    let mut tables: Vec<ThreadTable> = (0..3).map(|c| ThreadTable::for_core(&home, c)).collect();
    for (c, t) in tables.iter().enumerate() {
        for o in 0..PROCS {
            let want = if o < home.len() && home[o] == c { Some(c) } else { None };
            assert_eq!(t.pinned_to(o as u8), want, "core {c}'s table, task {o}");
        }
        assert!((0..MAX_THREADS).all(|i| state(t, i) == S::Free));
    }
    // Task 3 is core 2's: it runs there, and the other tables refuse it.
    for c in 0..3 {
        let t = &mut tables[c];
        let i = t.spawn_in(3).expect("a free slot");
        for d in [0, 1, 2] {
            let ok = c == 2 && d == 2;
            assert_eq!(t.install(d, 3) && t.dispatch(i, d), ok, "table {c}, core {d}");
        }
    }
    assert!(ThreadTable::for_core(&home, MAX_CORES - 1).pinned_to(5).is_none(), "a home past the cores pins nothing");
}

#[test]
fn a_task_is_pinned_only_while_it_has_no_thread() {
    let mut t = ThreadTable::new();
    assert_eq!(t.pinned_to(3), None, "nothing is pinned at first");
    let i = t.spawn_in(3).expect("a free slot");
    assert!(!t.install(0, 3), "a task that is not pinned has no core");
    assert!(!t.dispatch(i, 0));
    assert!(!t.pin(3, 1), "a ready thread: too late to pin");
    t.kill(3);
    assert!(t.pin(3, 1), "with none left it may be pinned");
    let a = running(&mut t, 3, 1);
    assert!(!t.pin(3, 2), "a running thread holds its pin");
    t.kill(3);
    assert_eq!(state(&t, a), S::Dying(1));
    assert!(!t.pin(3, 2), "and so does a dying one, until its core reaps it");
    assert!(t.exit(a, 1));
    assert!(t.pin(3, 2), "a task with no thread may move to another core");
    assert_eq!(t.pinned_to(3), Some(2));
    for (o, c) in [(PROCS as u8, 0), (255, 0), (1, MAX_CORES), (1, usize::MAX)] {
        assert!(!t.pin(o, c), "pin({o}, {c})");
    }
    assert_eq!(t.pinned_to(PROCS as u8), None);
}

/// With a thread on the core, new tables would be someone else's memory
/// under that thread.
#[test]
fn a_cores_page_tables_change_only_when_no_thread_is_on_it() {
    let mut t = ThreadTable::new();
    let a = running(&mut t, 1, 0);
    assert!(t.pin(2, 0), "task 2 shares core 0");
    assert!(!t.install(0, 2), "a thread is running there");
    assert!(t.pin(4, 1) && t.install(1, 4), "another core is not affected");
    assert!(t.park(a, 0));
    assert!(t.install(0, 2), "once it has stepped off");
    assert!(!t.dispatch(a, 0), "and now the core is not the old thread's any more");
    // Killed while running: still on the core until the core reaps it.
    let b = running(&mut t, 3, 2);
    t.kill(3);
    assert_eq!(state(&t, b), S::Dying(2));
    assert!(t.pin(5, 2));
    assert!(!t.install(2, 5), "a dying thread is still there");
    assert!(t.exit(b, 2));
    assert!(t.install(2, 5));
}

#[test]
fn a_core_that_does_not_exist_runs_nothing() {
    let mut t = ThreadTable::new();
    for c in [MAX_CORES, MAX_CORES + 1, usize::MAX] {
        assert!(!t.pin(1, c), "core {c}");
    }
    assert!(t.pin(1, MAX_CORES - 1), "the last core that does exist");
    let i = t.spawn_in(1).expect("a free slot");
    for c in [MAX_CORES, MAX_CORES + 1, usize::MAX] {
        assert!(!t.install(c, 1), "core {c}");
        assert!(!t.dispatch(i, c));
    }
    assert!(t.install(MAX_CORES - 1, 1) && t.dispatch(i, MAX_CORES - 1), "the last core that does exist");
    for i in [MAX_THREADS, usize::MAX] {
        assert!(!t.dispatch(i, 0) && !t.park(i, 0) && !t.wait(i, 0, 8) && !t.timeout(i) && !t.exit(i, 0), "thread {i}");
    }
}

#[test]
fn a_thread_leaves_only_the_core_it_is_on() {
    let mut t = ThreadTable::new();
    let a = running(&mut t, 1, 0);
    assert!(!t.park(a, 1) && !t.wait(a, 1, 8) && !t.exit(a, 1), "it is on core 0, not core 1");
    assert_eq!(state(&t, a), S::Running(0));
    assert!(t.wait(a, 0, 8));
    assert_eq!(state(&t, a), S::Waiting(8));
    assert!(!t.park(a, 0) && !t.wait(a, 0, 16) && !t.exit(a, 0), "a thread that is not running steps off nothing");
    assert_eq!(state(&t, a), S::Waiting(8));
    assert!(t.timeout(a), "its timeout makes it ready");
    assert_eq!(state(&t, a), S::Ready);
    assert!(!t.timeout(a), "only a waiting thread times out");
}

// ------------------------------------------------------------------ futex --

#[test]
fn a_wake_reaches_only_the_callers_threads_waiting_on_that_address() {
    let mut t = ThreadTable::new();
    let mine = waiting(&mut t, 1, 0, 0x1000);
    let mine_elsewhere = waiting(&mut t, 1, 0, 0x2000);
    // The same number is another address in another task's address space.
    let theirs = waiting(&mut t, 2, 0, 0x1000);
    let mine_running = running(&mut t, 1, 0);

    assert_eq!(t.wake(1, 0x1000, usize::MAX), 1);
    assert_eq!(state(&t, mine), S::Ready);
    assert_eq!(state(&t, mine_elsewhere), S::Waiting(0x2000));
    assert_eq!(state(&t, theirs), S::Waiting(0x1000), "another task's thread is not woken");
    assert_eq!(state(&t, mine_running), S::Running(0));
    assert_eq!(t.wake(1, 0x1000, usize::MAX), 0, "nobody is left there");
    assert_eq!(t.wake(3, 0x1000, usize::MAX), 0, "a task with no threads wakes nobody");
}

#[test]
fn a_wake_wakes_at_most_as_many_as_asked() {
    let mut t = ThreadTable::new();
    let all: Vec<usize> = (0..5).map(|_| waiting(&mut t, 1, 0, 0x1000)).collect();
    let still_waiting = |t: &ThreadTable| all.iter().filter(|&&i| state(t, i) == S::Waiting(0x1000)).count();
    assert_eq!(t.wake(1, 0x1000, 0), 0);
    assert_eq!(still_waiting(&t), 5);
    assert_eq!(t.wake(1, 0x1000, 2), 2);
    assert_eq!(still_waiting(&t), 3);
    assert_eq!(t.wake(1, 0x1000, 10), 3, "fewer than asked: then none is left waiting");
    assert_eq!(still_waiting(&t), 0);
    assert!(all.iter().all(|&i| state(&t, i) == S::Ready));
}

#[test]
fn a_requeue_moves_only_the_callers_waiters_and_at_most_as_many_as_asked() {
    let mut t = ThreadTable::new();
    let mine: Vec<usize> = (0..4).map(|_| waiting(&mut t, 1, 0, 0x1000)).collect();
    let theirs = waiting(&mut t, 2, 0, 0x1000);
    assert_eq!(t.requeue(1, 0x1000, 0x2000, 3), 3);
    assert_eq!(mine.iter().filter(|&&i| state(&t, i) == S::Waiting(0x2000)).count(), 3);
    assert_eq!(mine.iter().filter(|&&i| state(&t, i) == S::Waiting(0x1000)).count(), 1);
    assert_eq!(state(&t, theirs), S::Waiting(0x1000));
    assert_eq!(t.requeue(2, 0x2000, 0x3000, usize::MAX), 0, "another task cannot move them on");
    assert_eq!(t.wake(1, 0x2000, usize::MAX), 3, "and they are woken at their new address");
}

// ------------------------------------------------------------------- kill --

/// A task that is ending must never run again: its memory is about to be
/// wiped and given to its next run.
#[test]
fn a_killed_tasks_threads_are_never_dispatched_again() {
    let mut t = ThreadTable::new();
    let asleep = waiting(&mut t, 1, 0, 0x1000);
    let on_core = running(&mut t, 1, 0);
    let ready = t.spawn_in(1).expect("a free slot");
    let other = running(&mut t, 2, 2);
    assert!(!t.quiet(1));

    t.kill(1);
    assert_eq!((state(&t, ready), state(&t, asleep)), (S::Free, S::Free));
    assert_eq!(state(&t, on_core), S::Dying(0), "the one on a core stays there, marked");
    assert_eq!(state(&t, other), S::Running(2), "another task's thread never noticed");
    assert!(!t.quiet(1), "a thread still on a core: its memory must not be wiped yet");

    // Nothing brings any of them back.
    assert!(!t.park(on_core, 0) && !t.wait(on_core, 0, 8) && !t.timeout(on_core));
    assert_eq!(t.wake(1, 0x1000, usize::MAX), 0);
    for i in [on_core, ready, asleep] {
        assert!(!t.dispatch(i, 1) && !t.dispatch(i, 0), "thread {i}");
    }
    assert!(!t.exit(on_core, 3), "only the core it is on reaps it");
    assert!(t.exit(on_core, 0));
    assert!(t.quiet(1), "now nothing of the task is left anywhere");
    t.kill(1);
    assert!(t.quiet(1) && !t.quiet(2), "killing a task with no threads changes nothing");
}

// ------------------------------------------------------------------ model --

struct Model {
    th: Vec<(u8, S)>,
    tables: Vec<Option<u8>>,
    pins: Vec<Option<usize>>,
}

impl Model {
    fn on(&self, c: usize) -> bool {
        self.th.iter().any(|&(_, s)| s == S::Running(c) || s == S::Dying(c))
    }
}

/// Any mix of calls from any caller, on a few tasks, cores and addresses so
/// that everything collides. After every call the table and the model
/// agree, and the invariants hold: one thread per core, every thread on a
/// core belongs to the task whose page tables that core holds and is on the
/// core its task is pinned to, and no task has two threads on cores.
#[test]
fn the_scheduler_agrees_with_a_plain_model_and_keeps_its_invariants() {
    cases(300, |r: &mut Rng| {
        let mut t = ThreadTable::new();
        let mut m = Model { th: vec![(0, S::Free); MAX_THREADS], tables: vec![None; MAX_CORES], pins: vec![None; PROCS] };
        let owners = [0u8, 1, 2, (PROCS - 1) as u8, PROCS as u8, 255];
        let cores = [0usize, 1, 2, MAX_CORES - 1, MAX_CORES];
        let addrs = [0u64, 0x1000, 0x2000];
        for _ in 0..400 {
            let owner = r.pick(&owners);
            let c = r.pick(&cores);
            let addr = r.pick(&addrs);
            // A thread index that usually names a thread of one of the tasks.
            let i = match r.below(8) {
                0 => r.pick(&[MAX_THREADS, usize::MAX, 0]),
                _ => r.pick(&[0usize, 1, 2, (PROCS - 1)]) * PER_PROC + r.below(4) as usize,
            };
            let th = m.th.get(i).copied();
            let pin_of = |m: &Model, o: u8| m.pins.get(o as usize).copied().flatten();
            match r.below(14) {
                0 | 1 => {
                    let lo = owner as usize * PER_PROC;
                    let want = if (owner as usize) < PROCS { (lo..lo + PER_PROC).find(|&k| m.th[k].1 == S::Free) } else { None };
                    assert_eq!(t.spawn_in(owner), want, "spawn_in({owner})");
                    if let Some(k) = want {
                        m.th[k] = (owner, S::Ready);
                    }
                }
                2 => {
                    let ok = c < MAX_CORES && pin_of(&m, owner) == Some(c) && !m.on(c);
                    assert_eq!(t.install(c, owner), ok, "install({c}, {owner})");
                    if ok {
                        m.tables[c] = Some(owner);
                    }
                }
                3 | 4 => {
                    let ok = c < MAX_CORES
                        && th.is_some_and(|(o, s)| s == S::Ready && m.tables[c] == Some(o) && pin_of(&m, o) == Some(c))
                        && !m.on(c);
                    assert_eq!(t.dispatch(i, c), ok, "dispatch({i}, {c})");
                    if ok {
                        m.th[i].1 = S::Running(c);
                    }
                }
                5 => {
                    let ok = th.is_some_and(|(_, s)| s == S::Running(c));
                    assert_eq!(t.park(i, c), ok, "park({i}, {c})");
                    if ok {
                        m.th[i].1 = S::Ready;
                    }
                }
                6 => {
                    let ok = th.is_some_and(|(_, s)| s == S::Running(c));
                    assert_eq!(t.wait(i, c, addr), ok, "wait({i}, {c})");
                    if ok {
                        m.th[i].1 = S::Waiting(addr);
                    }
                }
                7 => {
                    let ok = th.is_some_and(|(_, s)| matches!(s, S::Waiting(_)));
                    assert_eq!(t.timeout(i), ok, "timeout({i})");
                    if ok {
                        m.th[i].1 = S::Ready;
                    }
                }
                8 => {
                    let ok = th.is_some_and(|(_, s)| s == S::Running(c) || s == S::Dying(c));
                    assert_eq!(t.exit(i, c), ok, "exit({i}, {c})");
                    if ok {
                        m.th[i].1 = S::Free;
                    }
                }
                9 => {
                    let n = r.pick(&[0usize, 1, 2, usize::MAX]);
                    let before: Vec<usize> = (0..MAX_THREADS).filter(|&k| m.th[k] == (owner, S::Waiting(addr))).collect();
                    let woke = t.wake(owner, addr, n);
                    assert_eq!(woke, before.len().min(n), "wake({owner}, {addr:#x}, {n})");
                    // Which of them were woken is the table's choice; that they were waiters is not.
                    let now_ready: Vec<usize> = before.iter().copied().filter(|&k| state(&t, k) == S::Ready).collect();
                    assert_eq!(now_ready.len(), woke);
                    for k in now_ready {
                        m.th[k].1 = S::Ready;
                    }
                }
                10 => {
                    let to = r.pick(&addrs);
                    let n = r.pick(&[0usize, 1, usize::MAX]);
                    let before: Vec<usize> = (0..MAX_THREADS).filter(|&k| m.th[k] == (owner, S::Waiting(addr))).collect();
                    let moved = t.requeue(owner, addr, to, n);
                    if to == addr {
                        assert!(moved <= before.len().min(n));
                    } else {
                        assert_eq!(moved, before.len().min(n), "requeue({owner}, {addr:#x}, {to:#x}, {n})");
                        let now_there: Vec<usize> = before.iter().copied().filter(|&k| state(&t, k) == S::Waiting(to)).collect();
                        assert_eq!(now_there.len(), moved);
                        for k in now_there {
                            m.th[k].1 = S::Waiting(to);
                        }
                    }
                }
                11 | 12 => {
                    let ok = (owner as usize) < PROCS && c < MAX_CORES && !m.th.iter().any(|&(o, s)| o == owner && s != S::Free);
                    assert_eq!(t.pin(owner, c), ok, "pin({owner}, {c})");
                    if ok {
                        m.pins[owner as usize] = Some(c);
                    }
                }
                _ => {
                    t.kill(owner);
                    for e in m.th.iter_mut().filter(|e| e.0 == owner) {
                        e.1 = match e.1 {
                            S::Running(c) | S::Dying(c) => S::Dying(c),
                            _ => S::Free,
                        };
                    }
                }
            }
            // The table is what the model says it is.
            for k in 0..MAX_THREADS {
                assert_eq!(state(&t, k), m.th[k].1, "thread {k}");
                if m.th[k].1 != S::Free {
                    assert_eq!(t.get(k).expect("a slot").owner, m.th[k].0, "owner of thread {k}");
                    assert_eq!(k / PER_PROC, m.th[k].0 as usize, "a thread outside its task's slots");
                }
            }
            for o in owners {
                assert_eq!(t.quiet(o), !m.th.iter().any(|&(w, s)| w == o && s != S::Free), "quiet({o})");
            }
            // The invariants, read from the table alone.
            let mut on_core = vec![0usize; MAX_CORES];
            let mut of_task = vec![0usize; 256];
            for k in 0..MAX_THREADS {
                if let S::Running(c) | S::Dying(c) = state(&t, k) {
                    on_core[c] += 1;
                    let o = t.get(k).expect("a slot").owner;
                    of_task[o as usize] += 1;
                    assert_eq!(t.sp[c], Some(o), "thread {k} is on core {c}, which holds another task's page tables");
                    assert_eq!(t.pinned_to(o), Some(c), "thread {k} is on core {c}, not the core its task is pinned to");
                }
            }
            assert!(on_core.iter().all(|&n| n <= 1), "two threads on one core");
            assert!(of_task.iter().all(|&n| n <= 1), "two threads of one task on cores at once");
            assert_eq!(t.pin, m.pins, "a task's pin changed without pin");
            assert_eq!(t.sp, m.tables, "a core's tables changed without install");
        }
    });
}
