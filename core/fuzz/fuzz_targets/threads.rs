//! The thread table (`threads.rs`) against a plain model, under random
//! sequences of every operation the core makes: spawn, install, dispatch,
//! park, wait, timeout, exit, futex wake and requeue, kill, quiet. The model
//! is the table's own contract written out per thread (the module header);
//! after each step every slot, every core's tables and the record of who is
//! on each core must agree with it, and the invariants must hold: one
//! thread per core, each under its own task's tables. Threads, cores and
//! tasks are drawn from small sets so operations meet, plus values past
//! every limit.
#![no_main]

use core_fuzz::threads::{St, ThreadTable, MAX_CORES, MAX_THREADS, PER_PROC, PROCS};
use core_fuzz::Input;
use libfuzzer_sys::fuzz_target;

#[derive(Clone, Copy, Debug, PartialEq)]
enum M {
    Free,
    Ready,
    Running(usize),
    Waiting(u64),
    Dying(usize),
}

fn of(s: St) -> M {
    match s {
        St::Free => M::Free,
        St::Ready => M::Ready,
        St::Running(c) => M::Running(c),
        St::Waiting(a) => M::Waiting(a),
        St::Dying(c) => M::Dying(c),
    }
}

fn on_core(m: M, c: usize) -> bool {
    matches!(m, M::Running(x) | M::Dying(x) if x == c)
}

struct Model {
    t: Vec<(u8, M)>,
    sp: Vec<Option<u8>>,
}

impl Model {
    fn busy(&self, c: usize) -> bool {
        self.t.iter().any(|&(_, m)| on_core(m, c))
    }
}

/// Tasks: a few, the last one there is, and some that are not.
fn owner(i: &mut Input) -> u8 {
    match i.u8() % 8 {
        0..=4 => i.below(4) as u8,
        5 => PROCS as u8 - 1,
        6 => PROCS as u8 + i.below(2) as u8,
        _ => i.u8(),
    }
}

/// A slot: usually one of a task's first few, sometimes any, or past the end.
fn slot(i: &mut Input) -> usize {
    match i.u8() % 8 {
        0..=4 => i.below(4) * PER_PROC + i.below(3),
        5 => i.below(MAX_THREADS),
        6 => MAX_THREADS + i.below(2),
        _ => usize::MAX - i.below(2),
    }
}

/// A core: one of a few, the last one, or past the end.
fn core(i: &mut Input) -> usize {
    match i.u8() % 8 {
        0..=5 => i.below(4),
        6 => MAX_CORES - 1,
        _ => MAX_CORES + i.below(2),
    }
}

fn addr(i: &mut Input) -> u64 {
    [0x1000, 0x2000, 0x1004, 0][i.below(4)]
}

fuzz_target!(|data: &[u8]| {
    let mut i = Input(data);
    let mut tt = ThreadTable::new();
    let mut m = Model { t: vec![(0, M::Free); MAX_THREADS], sp: vec![None; MAX_CORES] };
    let mut step = 0;
    while !i.done() && step < 300 {
        step += 1;
        match i.u8() % 14 {
            0 | 1 => {
                let o = owner(&mut i);
                let want = if (o as usize) < PROCS {
                    (o as usize * PER_PROC..(o as usize + 1) * PER_PROC).find(|&k| m.t[k].1 == M::Free)
                } else {
                    None
                };
                assert_eq!(tt.spawn_in(o), want, "spawn_in({o})");
                if let Some(k) = want {
                    m.t[k] = (o, M::Ready);
                }
            }
            2 => {
                let (c, o) = (core(&mut i), owner(&mut i));
                let want = c < MAX_CORES && !m.busy(c);
                assert_eq!(tt.install(c, o), want, "install({c}, {o})");
                if want {
                    m.sp[c] = Some(o);
                }
            }
            3 | 4 => {
                let (k, c) = (slot(&mut i), core(&mut i));
                let want = k < MAX_THREADS && c < MAX_CORES && m.t[k].1 == M::Ready && m.sp[c] == Some(m.t[k].0) && !m.busy(c);
                assert_eq!(tt.dispatch(k, c), want, "dispatch({k}, {c})");
                if want {
                    m.t[k].1 = M::Running(c);
                }
            }
            5 | 6 => {
                // park, wait: only the thread running on that core.
                let (k, c) = (slot(&mut i), core(&mut i));
                let wait = i.bool();
                let a = addr(&mut i);
                let want = k < MAX_THREADS && m.t[k].1 == M::Running(c);
                let got = if wait { tt.wait(k, c, a) } else { tt.park(k, c) };
                assert_eq!(got, want, "{}({k}, {c})", if wait { "wait" } else { "park" });
                if want {
                    m.t[k].1 = if wait { M::Waiting(a) } else { M::Ready };
                }
            }
            7 => {
                let k = slot(&mut i);
                let want = k < MAX_THREADS && matches!(m.t[k].1, M::Waiting(_));
                assert_eq!(tt.timeout(k), want, "timeout({k})");
                if want {
                    m.t[k].1 = M::Ready;
                }
            }
            8 => {
                let (k, c) = (slot(&mut i), core(&mut i));
                let want = k < MAX_THREADS && on_core(m.t[k].1, c);
                assert_eq!(tt.exit(k, c), want, "exit({k}, {c})");
                if want {
                    m.t[k].1 = M::Free;
                }
            }
            9 => {
                // FUTEX_WAKE: the first `n` of the task's waiters on `a`, in slot order.
                let (o, a, n) = (owner(&mut i), addr(&mut i), [0, 1, 2, 5, usize::MAX][i.below(5)]);
                let mut woke = 0;
                for t in m.t.iter_mut() {
                    if woke < n && t.0 == o && t.1 == M::Waiting(a) {
                        t.1 = M::Ready;
                        woke += 1;
                    }
                }
                assert_eq!(tt.wake(o, a, n), woke, "wake({o}, {a:#x}, {n})");
            }
            10 => {
                let (o, from, to, n) = (owner(&mut i), addr(&mut i), addr(&mut i), [0, 1, 2, 5, usize::MAX][i.below(5)]);
                let mut moved = 0;
                for t in m.t.iter_mut() {
                    if moved < n && t.0 == o && t.1 == M::Waiting(from) {
                        t.1 = M::Waiting(to);
                        moved += 1;
                    }
                }
                assert_eq!(tt.requeue(o, from, to, n), moved, "requeue({o}, {from:#x}, {to:#x}, {n})");
            }
            11 => {
                let o = owner(&mut i);
                tt.kill(o);
                for t in m.t.iter_mut() {
                    if t.0 == o {
                        t.1 = match t.1 {
                            M::Running(c) | M::Dying(c) => M::Dying(c),
                            _ => M::Free,
                        };
                    }
                }
            }
            12 => {
                // A task's new thread, put on an empty core under its tables,
                // then waiting on a futex: what most of the others need first.
                let (o, a) = (i.below(4) as u8, addr(&mut i));
                let Some(k) = tt.spawn_in(o) else { continue };
                assert_eq!(m.t[k].1, M::Free);
                m.t[k] = (o, M::Ready);
                let Some(c) = (0..4).find(|&c| !m.busy(c)) else { continue };
                assert!(tt.install(c, o));
                m.sp[c] = Some(o);
                assert!(tt.dispatch(k, c), "dispatch({k}, {c}) onto an empty core with its tables");
                m.t[k].1 = M::Running(c);
                if i.bool() {
                    assert!(tt.wait(k, c, a));
                    m.t[k].1 = M::Waiting(a);
                }
            }
            _ => {
                let o = owner(&mut i);
                let want = !m.t.iter().any(|&(w, s)| w == o && s != M::Free);
                assert_eq!(tt.quiet(o), want, "quiet({o})");
                let k = slot(&mut i);
                let got = tt.get(k).map(|t| (t.owner, of(t.st)));
                assert_eq!(got, m.t.get(k).copied(), "get({k})");
            }
        }
        // The whole table agrees with the model.
        for (k, (t, w)) in tt.t.iter().zip(&m.t).enumerate() {
            assert_eq!((t.owner, of(t.st)), *w, "slot {k}");
        }
        assert_eq!(tt.sp, m.sp, "the cores' tables");
        // Who is on each core: exact, one at most, under its own task's tables.
        for c in 0..MAX_CORES {
            let here: Vec<usize> = (0..MAX_THREADS).filter(|&k| on_core(m.t[k].1, c)).collect();
            assert!(here.len() <= 1, "core {c}: threads {here:?}");
            assert_eq!(tt.on[c], here.first().copied(), "on[{c}]");
            if let Some(&k) = here.first() {
                assert_eq!(m.sp[c], Some(m.t[k].0), "core {c} runs task {}'s thread under other tables", m.t[k].0);
            }
        }
    }
});
