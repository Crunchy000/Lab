//! A small executor for a capability task's one thread: tasks (a gateway's
//! one per connection), each an `async` function, woken by what it waits
//! on. A TCP socket wakes its task through smoltcp's wakers; a link (a
//! descriptor in the core) and a timer are waited on with `poll_oneoff`,
//! together with the network descriptor, in the main loop (`wait`, `run`).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use alloc::sync::Arc;
use alloc::task::Wake;
use core::task::{Context, Poll, Waker};

use capabi::{nr, Event, Subscription};

use crate::rt::{now_us, Global};

/// The tasks to poll, each once however often it was woken.
struct Ready {
    queue: Vec<usize>,
    queued: Vec<bool>,
}

static READY: Global<Ready> = Global::new(Ready { queue: Vec::new(), queued: Vec::new() });

/// The task being polled (what a link or timer that is not ready wakes).
static CURRENT: Global<usize> = Global::new(usize::MAX);

/// What the tasks wait for besides their TCP sockets: a link to be
/// readable or writable (descriptor, write, task), and a time (in µs on the
/// monotonic clock), one per task, indexed by task: the earliest it asked
/// for (`u64::MAX`: none). One is enough: a task woken by its timer asks
/// again, as it polls, for each later time it still waits for. A list of
/// every time asked for grew with each request (a fresh deadline each
/// time, kept until it passed) and was searched on every wait.
struct Waits {
    fds: Vec<(u32, bool, usize)>,
    timers: Vec<u64>,
}

static WAITS: Global<Waits> = Global::new(Waits { fds: Vec::new(), timers: Vec::new() });

fn wake_task(i: usize) {
    READY.with(|r| {
        if r.queued.len() <= i {
            r.queued.resize(i + 1, false);
        }
        if !r.queued[i] {
            r.queued[i] = true;
            r.queue.push(i);
        }
    });
}

/// A task's waker: its number. (`Wake`, so no raw waker and no `unsafe`.)
struct TaskWaker(usize);

impl Wake for TaskWaker {
    fn wake(self: Arc<Self>) {
        wake_task(self.0);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        wake_task(self.0);
    }
}

fn current() -> usize {
    CURRENT.with(|c| *c)
}

/// The current task waits for link `fd` to be readable (or writable).
pub fn wait_fd(fd: u32, write: bool) {
    let me = current();
    WAITS.with(|w| {
        if !w.fds.iter().any(|&(f, wr, t)| f == fd && wr == write && t == me) {
            w.fds.push((fd, write, me));
        }
    });
}

/// Link `fd` is closed: nothing waits on it any more.
pub fn forget_fd(fd: u32) {
    WAITS.with(|w| w.fds.retain(|&(f, _, _)| f != fd));
}

/// The current task waits until `at` (µs, monotonic).
pub fn wait_until(at: u64) {
    let me = current();
    if me == usize::MAX {
        return;
    }
    WAITS.with(|w| {
        if w.timers.len() <= me {
            w.timers.resize(me + 1, u64::MAX);
        }
        w.timers[me] = w.timers[me].min(at);
    });
}

/// Ready once the monotonic clock reaches `at`.
pub async fn sleep_until(at: u64) {
    core::future::poll_fn(|_| {
        if now_us() >= at {
            Poll::Ready(())
        } else {
            wait_until(at);
            Poll::Pending
        }
    })
    .await
}

/// `f`, or `None` if the monotonic clock reaches `at` (µs) first.
pub async fn deadline<F: Future>(at: u64, f: F) -> Option<F::Output> {
    let mut f = core::pin::pin!(f);
    core::future::poll_fn(|cx| {
        if let Poll::Ready(v) = f.as_mut().poll(cx) {
            return Poll::Ready(Some(v));
        }
        if now_us() >= at {
            return Poll::Ready(None);
        }
        wait_until(at);
        Poll::Pending
    })
    .await
}

pub struct Exec {
    tasks: Vec<Option<Pin<Box<dyn Future<Output = ()>>>>>,
    /// Each slot's waker, made once.
    wakers: Vec<Waker>,
    free: Vec<usize>,
}

impl Exec {
    pub fn new() -> Exec {
        Exec { tasks: Vec::new(), wakers: Vec::new(), free: Vec::new() }
    }

    pub fn spawn(&mut self, f: impl Future<Output = ()> + 'static) {
        let f: Pin<Box<dyn Future<Output = ()>>> = Box::pin(f);
        let i = match self.free.pop() {
            Some(i) => {
                self.tasks[i] = Some(f);
                i
            }
            None => {
                self.tasks.push(Some(f));
                let i = self.tasks.len() - 1;
                self.wakers.push(Waker::from(Arc::new(TaskWaker(i))));
                i
            }
        };
        wake_task(i);
    }

    /// Poll every task that was woken, until none is. Whether any was.
    pub fn run(&mut self) -> bool {
        let mut any = false;
        loop {
            let next = READY.with(|r| {
                let i = r.queue.pop()?;
                r.queued[i] = false;
                Some(i)
            });
            let Some(i) = next else { return any };
            any = true;
            let Some(Some(f)) = self.tasks.get_mut(i) else { continue };
            let mut cx = Context::from_waker(&self.wakers[i]);
            CURRENT.with(|c| *c = i);
            let done = f.as_mut().poll(&mut cx).is_ready();
            CURRENT.with(|c| *c = usize::MAX);
            if done {
                // Dropped here: its socket and links close (their `Drop`).
                self.tasks[i] = None;
                // Its timer is not the next task's in this slot.
                WAITS.with(|w| {
                    if let Some(d) = w.timers.get_mut(i) {
                        *d = u64::MAX;
                    }
                });
                self.free.push(i);
            }
        }
    }
}

/// The most subscriptions a poll takes (`nr::MAX_POLL`).
const MAX_SUBS: usize = nr::MAX_POLL as usize;

/// Wait until the network descriptor `net` has frames, a link a task waits
/// on is ready, a task's timer is due, or `until` (µs, monotonic: the
/// network stack's own timers), and wake the tasks it was for. Whether
/// frames wait.
pub fn wait(net: u32, until: u64) -> bool {
    let now = now_us();
    let (mut subs, fds, first) = WAITS.with(|w| {
        let first = w.timers.iter().copied().min().unwrap_or(u64::MAX).min(until);
        let mut fds: Vec<(u32, bool)> = Vec::new();
        for &(f, wr, _) in &w.fds {
            if !fds.contains(&(f, wr)) {
                fds.push((f, wr));
            }
        }
        (Vec::with_capacity(fds.len() + 2), fds, first)
    });
    subs.push(Subscription::fd(0, net, false));
    // More links than one poll takes: the rest are tried again soon.
    let room = MAX_SUBS - 2;
    let first = if fds.len() > room { first.min(now + 1000) } else { first };
    for (k, &(f, wr)) in fds.iter().take(room).enumerate() {
        subs.push(Subscription::fd(2 + k as u64, f, wr));
    }
    if first != u64::MAX {
        subs.push(Subscription::clock(1, first.saturating_sub(now).saturating_mul(1000), false));
    }
    let mut out = alloc::vec![Event::default(); subs.len()];
    let n = capabi::poll_oneoff(&subs, &mut out).unwrap_or(0);
    let mut frames = false;
    let mut woke: Vec<(u32, bool)> = Vec::new();
    for e in out.iter().take(n) {
        match e.userdata {
            0 => frames = true,
            1 => {}
            k => {
                if let Some(&fw) = fds.get((k - 2) as usize) {
                    woke.push(fw);
                }
            }
        }
    }
    let now = now_us();
    let mut wake: Vec<usize> = Vec::new();
    WAITS.with(|w| {
        w.fds.retain(|&(f, wr, t)| {
            let hit = woke.contains(&(f, wr));
            if hit {
                wake.push(t);
            }
            !hit
        });
        for (t, d) in w.timers.iter_mut().enumerate() {
            if *d <= now {
                wake.push(t);
                *d = u64::MAX;
            }
        }
    });
    for t in wake {
        wake_task(t);
    }
    frames
}

/// The main loop of a task with its own TCP on network descriptor `net`
/// (`net::Stack::start` first): frames in and out, each connection set up
/// on its port to `accept` (which spawns a task for it, or drops it), the
/// tasks woken run, then a wait for what comes next. Never returns.
pub fn run_net(ex: &mut Exec, net: u32, mut accept: impl FnMut(&mut Exec, crate::net::Tcp)) -> ! {
    let mut take = true;
    loop {
        for h in crate::net::with(|st| st.drive(take)) {
            accept(ex, crate::net::Tcp::new(h));
        }
        // The tasks woken: what they wrote goes out on the next drive.
        if ex.run() {
            take = false;
            continue;
        }
        let until = crate::net::with(|st| st.next_us());
        take = wait(net, until);
        // A timer of the stack's own (a retransmission) runs on the drive.
        take |= until <= now_us();
    }
}
