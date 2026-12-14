//! The core tests' program, a capability task (`abi=cap`): one mode per
//! test, each saying on the console what the core gave it.
//!
//! - `probe`: its heap, pointers the core must refuse (EFAULT), two reads of
//!   the entropy device, and `/etc` if it was granted (`dir=/etc::/etc:ro`)
//!   (guest/bundle.sh, guest/speculation.sh, guest/x86.sh).
//! - `probe crash NAME MS`: when this run started, then a panic after MS ms
//!   (guest/backoff.sh, guest/entropy.sh).
//! - `probe spin NAME SECS`: compute for SECS seconds, then the CPU time it
//!   got (guest/cpu.sh).
//! - `probe memprobe NAME MIB`: map MIB MiB and use every page; the same
//!   through the heap; a pointer past its window (guest/memory.sh,
//!   guest/bigmem.sh, guest/uefi-memory.sh).
//! - `probe slot NAME`: which staged copy it is, and a checksum of the data
//!   linked in (guest/slots.sh).
//! - `probe secrets NAME OWN OTHER`: its environment, its own tenant's
//!   secret and another's (guest/secrets.sh).
//! - `probe clock`: the wall clock, the monotonic clock and CPU time; that
//!   none goes backwards, and what a read costs (guest/clock.sh).
//! - `probe timer`: the counter, the clock's resolution and the clocks over
//!   a busy second (guest/speculation.sh, `clock_us=`).
//! - `probe entropy slow|none|many`: what `random_get` gives when the
//!   device is slow, absent, or as usual (guest/entropy.sh).
//! - `probe unknown N`: N distinct call numbers the ABI does not have, each
//!   ENOSYS (guest/hostile.sh).
//! - `probe wiped SECS`: fault at every start until SECS seconds after boot,
//!   each run checking that its stack holds nothing of the run before
//!   (guest/hostile.sh).
//! - `probe threads`: threads on `thread_spawn`, joined through `done`; a
//!   lock over `futex_wait`/`futex_wake` under contention; a hand-off; the
//!   container's sixteen thread slots; busy threads taking turns on the
//!   task's one core (guest/threads.sh, guest/gic3.sh).
//! - `probe shootdown`: one thread reads a page in a loop while the main
//!   thread unmaps it: the reader's next read must fault (guest/threads.sh).
//! - `probe resprobe NAME MIB THREADS`: how much of the machine it can
//!   use: MIB MiB mapped, every word written and read back, timed; then
//!   the same work on one thread and on THREADS (images/stage.sh
//!   `resources`).
//! - `probe foreign`: a Linux system call (`write` to stdout, by the Linux
//!   ABI: `svc #0` on aarch64, `syscall` without bit 62 on x86-64), which
//!   the core must stop unread (guest/nolinux.sh).
//! - `probe serve PORT`: HTTP on PORT, on its own TCP (`tcp=own
//!   net=PORT`): a canary beside a test (guest/capfuzz.sh), and the target
//!   of guest/web.sh and guest/isolation.sh, which attack it (`serve`),
//!   and of the Graviton image's web test (images/graviton.sh).
//!
//! Each line starts with the mode's tag, as the Linux `hello` program's did,
//! so the tests read both the same way.

#![no_std]
#![no_main]

extern crate alloc;

#[macro_use]
extern crate caprt;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use capabi::nr;
use caprt::rt;

caprt::entry!("probe", main);

fn main() {
    let a = rt::args();
    let arg = |i: usize| a.get(i).cloned().unwrap_or_default();
    let num = |i: usize, d: u64| a.get(i).and_then(|s| s.parse().ok()).unwrap_or(d);
    match arg(1).as_str() {
        "crash" => crash(&arg(2), num(3, 0)),
        "spin" => spin(&arg(2), num(3, 5)),
        "memprobe" => memprobe(&arg(2), num(3, 64) as usize),
        "slot" => slot(&arg(2)),
        "secrets" => secrets(&arg(2), &arg(3), &arg(4)),
        "clock" => clock(),
        "timer" => timer(),
        "entropy" => entropy(&arg(2)),
        "serve" => serve(num(2, 8081) as u16),
        "unknown" => unknown(num(2, 1000)),
        "wiped" => wiped(num(2, 12)),
        "threads" => threads(),
        "shootdown" => shootdown(),
        "foreign" => foreign(),
        "resprobe" => resprobe(&arg(2), num(3, 64), num(4, 1).clamp(1, 15)),
        "" => plain(),
        other => fail("probe", format!("no such mode {other:?}")),
    }
}

fn fail(tag: &str, why: String) -> ! {
    say!("{tag}: FAILED: {why}");
    capabi::proc_exit(1)
}

fn mono_ns() -> u64 {
    capabi::clock_time_get(nr::CLOCK_MONOTONIC).unwrap_or(0)
}

fn mono_ms() -> u64 {
    mono_ns() / 1_000_000
}

/// `fd_write` of `len` bytes at address `at` to the console, whatever that
/// address is: the core decides whether the task may give it. The errno.
fn raw_write(at: u64, len: u64) -> Result<u64, u64> {
    let iov = [at, len];
    let mut n: u64 = 0;
    match unsafe { capabi::call(nr::FD_WRITE, &[nr::STDOUT as u64, iov.as_ptr() as u64, 1, &mut n as *mut u64 as u64]) } {
        nr::SUCCESS => Ok(n),
        e => Err(e),
    }
}

// ----------------------------------------------------------- threads --
//
// The threads spawned here touch nothing of caprt (its heap and console
// are the main thread's alone): atomics and `capabi` calls only.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};

const T_STACK: u64 = 64 * 1024;
const MS: u64 = 1_000_000;

/// The top of a fresh 64 KiB stack.
fn stack() -> u64 {
    match capabi::mem_map(T_STACK, nr::PROT_READ | nr::PROT_WRITE) {
        Ok(p) => p as u64 + T_STACK,
        Err(e) => fail("threads", format!("no memory for a thread's stack: {}", rt::errno_name(e))),
    }
}

/// Spawn `entry(arg)` on the stack at `sp`; `done` is 1 until it exits.
fn spawn(entry: extern "C" fn(u64) -> !, sp: u64, arg: u64, done: &AtomicU32) -> Result<u32, u64> {
    done.store(1, SeqCst);
    let r = unsafe { capabi::thread_spawn(entry, sp, 0, arg, done.as_ptr()) };
    if r.is_err() {
        done.store(0, SeqCst);
    }
    r
}

/// Wait for `done` to clear: false if it has not after `ms`.
fn join(done: &AtomicU32, ms: u64) -> bool {
    let end = mono_ns() + ms * MS;
    while done.load(SeqCst) != 0 {
        let now = mono_ns();
        if now > end {
            return false;
        }
        let _ = capabi::futex_wait(done.as_ptr(), 1, now + 100 * MS);
    }
    true
}

static COUNT: AtomicU64 = AtomicU64::new(0);
static LOCK: AtomicU32 = AtomicU32::new(0);
static WAITS: AtomicU32 = AtomicU32::new(0);
static mut SHARED: u64 = 0;
static GATE: AtomicU32 = AtomicU32::new(0);
static HANDED: AtomicU32 = AtomicU32::new(0);
static RAN: AtomicU32 = AtomicU32::new(0);

/// 0 free, 1 held, 2 held with a waiter.
fn lock() {
    if LOCK.compare_exchange(0, 1, SeqCst, SeqCst).is_ok() {
        return;
    }
    while LOCK.swap(2, SeqCst) != 0 {
        WAITS.fetch_add(1, SeqCst);
        let _ = capabi::futex_wait(LOCK.as_ptr(), 2, nr::NEVER);
    }
}

fn unlock() {
    if LOCK.swap(0, SeqCst) == 2 {
        let _ = capabi::futex_wake(LOCK.as_ptr(), 1);
    }
}

extern "C" fn adder(arg: u64) -> ! {
    COUNT.fetch_add(arg, SeqCst);
    capabi::thread_exit()
}

/// `n` increments of a plain counter under the lock, yielding inside it
/// now and then so that the others find it held.
extern "C" fn locker(n: u64) -> ! {
    for i in 0..n {
        lock();
        unsafe {
            let v = core::ptr::read_volatile(&raw const SHARED);
            if i % 64 == 0 {
                capabi::sched_yield();
            }
            core::ptr::write_volatile(&raw mut SHARED, v + 1);
        }
        unlock();
    }
    capabi::thread_exit()
}

/// Wait at the gate until it opens; `arg` 1: then hand back through HANDED.
extern "C" fn gated(arg: u64) -> ! {
    while GATE.load(SeqCst) == 0 {
        let _ = capabi::futex_wait(GATE.as_ptr(), 0, nr::NEVER);
    }
    if arg == 1 {
        HANDED.store(1, SeqCst);
        let _ = capabi::futex_wake(HANDED.as_ptr(), 1);
    }
    capabi::thread_exit()
}

/// Compute for `ms` of the monotonic clock.
extern "C" fn busy(ms: u64) -> ! {
    let end = mono_ns() + ms * MS;
    let mut x: u64 = 1;
    while mono_ns() < end {
        for _ in 0..1000 {
            x = core::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
        }
    }
    RAN.fetch_add(1, SeqCst);
    capabi::thread_exit()
}

fn check(name: &str, ok: bool, what: String) {
    if !ok {
        fail("threads", format!("{name}: {what}"));
    }
    say!("{name}: ok ({what})");
}

fn threads() {
    // spawn and join: eight threads, each adding its argument
    let dones: Vec<AtomicU32> = (0..15).map(|_| AtomicU32::new(0)).collect();
    let sps: Vec<u64> = (0..15).map(|_| stack()).collect();
    for i in 0..8 {
        if let Err(e) = spawn(adder, sps[i], i as u64 + 1, &dones[i]) {
            fail("threads", format!("spawn {i}: {}", rt::errno_name(e)));
        }
    }
    let joined = (0..8).all(|i| join(&dones[i], 5000));
    let sum = COUNT.load(SeqCst);
    check("spawn/join", joined && sum == 36, format!("8 threads joined, their sum {sum}"));

    // a lock over futex_wait and futex_wake, four threads contending
    const N: u64 = 20_000;
    for i in 0..4 {
        if let Err(e) = spawn(locker, sps[i], N, &dones[i]) {
            fail("threads", format!("spawn locker {i}: {}", rt::errno_name(e)));
        }
    }
    let joined = (0..4).all(|i| join(&dones[i], 30_000));
    let total = unsafe { core::ptr::read_volatile(&raw const SHARED) };
    let waits = WAITS.load(SeqCst);
    check("mutex", joined && total == 4 * N && waits > 0, format!("{total} of {} increments, {waits} waits for the lock", 4 * N));

    // a hand-off: a thread waits for the gate, then wakes this one
    if let Err(e) = spawn(gated, sps[0], 1, &dones[0]) {
        fail("threads", format!("spawn gated: {}", rt::errno_name(e)));
    }
    GATE.store(1, SeqCst);
    let _ = capabi::futex_wake(GATE.as_ptr(), 1);
    let end = mono_ns() + 5000 * MS;
    while HANDED.load(SeqCst) == 0 && mono_ns() < end {
        let _ = capabi::futex_wait(HANDED.as_ptr(), 0, mono_ns() + 100 * MS);
    }
    check("handoff", HANDED.load(SeqCst) == 1 && join(&dones[0], 5000), String::from("woken through futex_wake"));

    // the container's 16 thread slots: this thread and 15 more, then the
    // next spawn is AGAIN; once they are joined, a slot is free again
    GATE.store(0, SeqCst);
    for i in 0..15 {
        let mut r = spawn(gated, sps[i], 0, &dones[i]);
        // (a joined thread may still be on its way out of its slot)
        for _ in 0..100 {
            if r != Err(nr::EAGAIN) {
                break;
            }
            capabi::sched_yield();
            r = spawn(gated, sps[i], 0, &dones[i]);
        }
        if let Err(e) = r {
            fail("threads", format!("slot {} of 15: {}", i + 1, rt::errno_name(e)));
        }
    }
    let extra = AtomicU32::new(0);
    let sp = stack();
    let refused = spawn(adder, sp, 0, &extra);
    GATE.store(1, SeqCst);
    let _ = capabi::futex_wake(GATE.as_ptr(), u32::MAX);
    let joined = (0..15).all(|i| join(&dones[i], 5000));
    COUNT.store(0, SeqCst);
    let mut again = spawn(adder, sp, 7, &extra);
    for _ in 0..100 {
        if again != Err(nr::EAGAIN) {
            break;
        }
        capabi::sched_yield();
        again = spawn(adder, sp, 7, &extra);
    }
    let reused = again.is_ok() && join(&extra, 5000) && COUNT.load(SeqCst) == 7;
    check("slots", refused == Err(nr::EAGAIN) && joined && reused, format!("the 16th thread {}, a slot reused after the joins", if refused == Err(nr::EAGAIN) { "refused with EAGAIN" } else { "not refused" }));

    // busy threads, all on the task's one core, each getting its turn
    let t = mono_ns();
    for i in 0..4 {
        if let Err(e) = spawn(busy, sps[i], 300, &dones[i]) {
            fail("threads", format!("spawn busy {i}: {}", rt::errno_name(e)));
        }
    }
    let joined = (0..4).all(|i| join(&dones[i], 30_000));
    let ran = RAN.load(SeqCst);
    check("busy", joined && ran == 4, format!("4 busy threads of 300 ms each ran in {} ms", (mono_ns() - t) / MS));
    say!("threads: all ok");
}

static READER: AtomicU32 = AtomicU32::new(0);

extern "C" fn reader(page: u64) -> ! {
    READER.store(1, SeqCst);
    loop {
        let v = unsafe { core::ptr::read_volatile(page as *const u64) };
        core::hint::black_box(v);
        READER.store(2, SeqCst);
    }
}

/// One thread reads a page in a loop; this one unmaps the page. The
/// reader must fault on its next read, and that stops the task.
fn shootdown() {
    let page = match capabi::mem_map(4096, nr::PROT_READ | nr::PROT_WRITE) {
        Ok(p) => p,
        Err(e) => fail("shootdown", format!("mem_map: {}", rt::errno_name(e))),
    };
    unsafe { core::ptr::write_volatile(page as *mut u64, 42) };
    let done = AtomicU32::new(0);
    if let Err(e) = spawn(reader, stack(), page as u64, &done) {
        fail("shootdown", format!("spawn: {}", rt::errno_name(e)));
    }
    while READER.load(SeqCst) != 2 {
        capabi::sched_yield();
    }
    let t = mono_ns();
    while mono_ns() < t + 50 * MS {} // the reader is reading
    say!("shootdown: the reader is reading, unmapping {:#x}", page as u64);
    let _ = unsafe { capabi::mem_unmap(page, 4096) };
    // From here the reader must fault and stop the task; if it is still
    // reading after a second, the unmap did not reach it.
    let t = mono_ns();
    while mono_ns() < t + 1000 * MS {}
    fail("shootdown", String::from("the reader still reads the unmapped page"));
}

// ----------------------------------------------------------- foreign --

/// `write(1, msg, len)` by the Linux ABI. The core must stop the task at
/// the call: the line after it is never printed.
fn foreign() {
    say!("foreign: making a Linux system call");
    let msg = b"foreign: the Linux write ran\n";
    let r: u64;
    // SAFETY: a system call; whatever the core does, it touches nothing of
    // this program but its registers.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("svc #0", inlateout("x0") 1u64 => r, in("x1") msg.as_ptr(), in("x2") msg.len(), in("x8") 64u64, options(nostack));
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("syscall", inlateout("rax") 1u64 => r, in("rdi") 1u64, in("rsi") msg.as_ptr(), in("rdx") msg.len(),
                         lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    fail("foreign", format!("the Linux call returned {r:#x}"));
}

// ---------------------------------------------------------- resprobe --

/// `n` rounds of xorshift, with a call every 4M rounds (the core's watchdog
/// wants one every 3 s of CPU time, and emulated runs are slow).
fn work(n: u64) -> u64 {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    for i in 0..n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        if i % (1 << 22) == 0 {
            capabi::sched_yield();
        }
    }
    x
}

const OPS: u64 = 40_000_000;
static SINK: AtomicU64 = AtomicU64::new(0);

extern "C" fn worker(n: u64) -> ! {
    SINK.fetch_xor(work(n), SeqCst);
    capabi::thread_exit()
}

fn resprobe(name: &str, mib: u64, threads: u64) {
    let tag = format!("res-probe {name}");
    let len = mib << 20;
    match capabi::mem_map(len, nr::PROT_READ | nr::PROT_WRITE) {
        Err(e) => say!("{tag}: memory: mem_map {mib} MiB refused ({})", rt::errno_name(e)),
        Ok(p) => {
            let s = unsafe { core::slice::from_raw_parts_mut(p as *mut u64, (len / 8) as usize) };
            const CHUNK: usize = 8 << 20; // words: 64 MiB, then a call
            let t = mono_ns();
            for (c, part) in s.chunks_mut(CHUNK).enumerate() {
                for (i, w) in part.iter_mut().enumerate() {
                    *w = (c * CHUNK + i) as u64 ^ 0x5a5a_5a5a;
                }
                capabi::sched_yield();
            }
            let wt = (mono_ns() - t) as f64 / 1e9;
            let t = mono_ns();
            let mut ok = true;
            for (c, part) in s.chunks(CHUNK).enumerate() {
                ok &= part.iter().enumerate().all(|(i, &w)| w == (c * CHUNK + i) as u64 ^ 0x5a5a_5a5a);
                capabi::sched_yield();
            }
            let rt = (mono_ns() - t) as f64 / 1e9;
            say!(
                "{tag}: memory {mib} MiB at {:#x}, every word written and read back: {ok}; write {:.0} MiB/s, read {:.0} MiB/s",
                p as u64,
                mib as f64 / wt.max(1e-9),
                mib as f64 / rt.max(1e-9)
            );
            let _ = unsafe { capabi::mem_unmap(p, len) };
        }
    }
    if threads > 1 {
        // One thread, then THREADS, three times over; the best of each. A
        // task's threads share its one core, so THREADS at once take about
        // THREADS times as long as one: what is measured is that they all
        // ran, and what a switch between them costs.
        let dones: Vec<AtomicU32> = (0..threads).map(|_| AtomicU32::new(0)).collect();
        let sps: Vec<u64> = (0..threads).map(|_| stack()).collect();
        let (mut one, mut all) = (f64::MAX, f64::MAX);
        for _ in 0..3 {
            let t = mono_ns();
            SINK.fetch_xor(work(OPS), SeqCst);
            one = one.min((mono_ns() - t) as f64 / 1e9);
            let t = mono_ns();
            for i in 0..threads as usize {
                if let Err(e) = spawn(worker, sps[i], OPS, &dones[i]) {
                    fail(&tag, format!("spawn {i}: {}", rt::errno_name(e)));
                }
            }
            if !(0..threads as usize).all(|i| join(&dones[i], 600_000)) {
                fail(&tag, String::from("a worker did not finish"));
            }
            all = all.min((mono_ns() - t) as f64 / 1e9);
        }
        let speedup = threads as f64 * one / all.max(1e-9);
        say!(
            "{tag}: cpu {threads} threads did {threads}x the work of one in {all:.2} s (one: {one:.2} s, best of 3): {speedup:.2}x one thread, {:.0} M ops/s in all",
            threads as f64 * OPS as f64 / all.max(1e-9) / 1e6
        );
    }
    capabi::proc_exit(0)
}

// ------------------------------------------------------------- plain --

fn plain() {
    // The heap: a map of a thousand entries and a 100 KB vector.
    let mut m = BTreeMap::new();
    for i in 0..1000u32 {
        m.insert(format!("key{i}"), vec![i; 16]);
    }
    let sum: u64 = m.values().map(|v| v.iter().map(|&x| x as u64).sum::<u64>()).sum();
    say!("probe: {} entries, checksum {sum}", m.len());
    let v: Vec<u8> = (0..100_000).map(|i| (i % 251) as u8).collect();
    say!("probe: heap ok: {} bytes", v.iter().filter(|&&b| b < 251).count());

    // Pointers outside the task's window: the core's code, device
    // registers, past the end of the window, a length that wraps, the DMA
    // region and the core's heap. Each call must fail with EFAULT, the
    // core touching none of it.
    let efault = |what: &str, r: Result<u64, u64>| {
        if r != Err(nr::EFAULT) {
            fail("probe", format!("{what} was not refused: {r:?}"));
        }
        say!("refused: {what}");
    };
    efault("fd_write from the core's code", raw_write(0x4008_0000, 64));
    efault("fd_write from device registers", raw_write(0x0a00_0000, 16));
    efault("fd_write over the end of the task's memory", raw_write(0x4bff_fff0, 0x40));
    efault("fd_write with a wrapping length", raw_write(0x4800_0000, u64::MAX - 8));
    let r = unsafe { capabi::call(nr::CLOCK_TIME_GET, &[nr::CLOCK_MONOTONIC, 1, 0x4100_0000]) };
    efault("clock_time_get into the DMA region", if r == 0 { Ok(0) } else { Err(r) });
    let r = unsafe { capabi::call(nr::RANDOM_GET, &[0x4200_0000, 32]) };
    efault("random_get into the core's heap", if r == 0 { Ok(0) } else { Err(r) });
    say!("probe: all pointer checks held");

    let (mut a, mut b) = ([0u8; 64], [0u8; 64]);
    if capabi::random_get(&mut a).is_err() || capabi::random_get(&mut b).is_err() || a == b || a.iter().all(|&x| x == 0) {
        fail("probe", String::from("random_get gave an error, the same bytes twice, or zeros"));
    }
    say!("probe: random_get ok: two different 64-byte reads");

    // `/etc`, if it was granted: a file beneath it, and nothing above it.
    if let Some(etc) = preopen("/etc") {
        match read_file(etc, "motd") {
            Ok(s) => say!("probe: /etc/motd: {}", s.trim_end()),
            Err(e) => fail("probe", format!("/etc/motd: {}", rt::errno_name(e))),
        }
        match read_file(etc, "../etc/motd") {
            Err(e @ (nr::ENOTCAPABLE | nr::EPERM | nr::ENOENT)) => say!("probe: nothing above /etc: ../etc/motd is {}", rt::errno_name(e)),
            r => fail("probe", format!("../etc/motd beneath /etc: {:?}", r.map(|s| s.len()))),
        }
        match open(etc, "motd", 0, nr::RIGHTS_RO_FILE | nr::RIGHT_FD_WRITE) {
            Err(nr::ENOTCAPABLE) => say!("probe: /etc is read-only: a write right is refused"),
            r => fail("probe", format!("motd opened for writing: {r:?}")),
        }
    }
    say!("probe: all checks passed");
}

// ----------------------------------------------------------- crashes --

/// When this run started (the monotonic clock counts from the machine's
/// boot, not the task's), then a panic after `ms`, so the core restarts it.
fn crash(name: &str, ms: u64) {
    say!("crash-probe {name}: start {}", mono_ms());
    rt::sleep_ms(ms);
    panic!("crash-probe {name}: crashing on purpose");
}

// --------------------------------------------------------------- cpu --

/// Compute for `secs` seconds of wall time, then the CPU time the task got
/// and the work it did.
fn spin(name: &str, secs: u64) {
    let t0 = mono_ns();
    let (mut x, mut rounds) = (0x9e37_79b9_7f4a_7c15u64, 0u64);
    while mono_ns() - t0 < secs * 1_000_000_000 {
        for _ in 0..200_000 {
            x = core::hint::black_box(x ^ (x << 13) ^ (x >> 7)).wrapping_mul(0x2545_f491_4f6c_dd1d);
        }
        rounds += 1;
    }
    let cpu = capabi::clock_time_get(nr::CLOCK_PROCESS_CPUTIME).unwrap_or(0) / 1_000_000;
    say!("spin-probe {name}: cpu_ms {cpu} wall_ms {} rounds {rounds}", (mono_ns() - t0) / 1_000_000);
}

// ------------------------------------------------------------ memory --

/// Map `mib` MiB, write a word on every page and read them back; the
/// core reads the mapping's last bytes for it; the same amount, halved,
/// through the heap; then a pointer just past the window.
fn memprobe(name: &str, mib: usize) {
    let len = mib << 20;
    match capabi::mem_map(len as u64, nr::PROT_READ | nr::PROT_WRITE) {
        Err(e) => say!("mem-probe {name}: mem_map {mib} MiB refused: {}", rt::errno_name(e)),
        Ok(p) => {
            let s = unsafe { core::slice::from_raw_parts_mut(p as *mut u64, len / 8) };
            for (i, w) in s.iter_mut().enumerate().step_by(512) {
                *w = i as u64 ^ 0x5a5a;
            }
            let ok = s.iter().enumerate().step_by(512).all(|(i, &w)| w == i as u64 ^ 0x5a5a);
            say!("mem-probe {name}: mem_map {mib} MiB at {:#x}, every page written and read back: {ok}", p as usize);
            let r = raw_write(p as u64 + len as u64 - 16, 16);
            say!("\nmem-probe {name}: fd_write from the end of the mapping: {r:?}");
            let _ = unsafe { capabi::mem_unmap(p, len as u64) };
            let v: Vec<u8> = vec![7u8; len / 2];
            say!("mem-probe {name}: a Vec of {} MiB: {}", mib / 2, v.iter().step_by(4096).all(|&b| b == 7));
        }
    }
    let r = raw_write(0x4c00_0000, 16);
    say!("mem-probe {name}: fd_write from 0x4c000000: {}", match r {
        Ok(n) => format!("{n} bytes"),
        Err(e) => String::from(rt::errno_name(e)),
    });
}

// ------------------------------------------------------------- slots --

/// A marker guest/slots.sh rewrites in each staged copy of this program,
/// so every copy can say which one it is.
#[used]
static SLOT_MARKER: [u8; 22] = *b"slot-marker:unpatched!";

#[cfg(feature = "big")]
static BIG: &[u8] = include_bytes!(env!("BIG_BLOB"));
#[cfg(not(feature = "big"))]
static BIG: &[u8] = &[];

fn slot(name: &str) {
    let marker = core::hint::black_box(&SLOT_MARKER);
    let sum = BIG.iter().fold(0u64, |a, &b| a.wrapping_mul(31).wrapping_add(b as u64));
    say!("slot-probe {name}: {} blob {} bytes checksum {sum}", String::from_utf8_lossy(&marker[..]), BIG.len());
}

// ----------------------------------------------------------- secrets --

/// Its environment (the `env=` files), then its own tenant's secret and
/// another tenant's, beneath `/secrets` if it was granted, and what it
/// sees there.
fn secrets(name: &str, own: &str, other: &str) {
    let mut vars = rt::environ();
    vars.sort();
    let total: usize = vars.iter().map(|kv| kv.len() + 1).sum();
    for kv in vars.iter().filter(|kv| !kv.starts_with("BIG")) {
        say!("secrets-probe {name}: env {kv}");
    }
    say!("secrets-probe {name}: {} variables, {total} bytes", vars.len());
    let Some(d) = preopen("/secrets") else {
        say!("secrets-probe {name}: no /secrets granted");
        return;
    };
    let read = |t: &str| match read_file(d, &format!("{t}/db")) {
        Ok(s) => format!("Ok({:?})", s.trim()),
        Err(e) => format!("Err({})", errno_short(e)),
    };
    say!("secrets-probe {name}: own {}", read(own));
    say!("secrets-probe {name}: other {}", read(other));
    let mut seen = list_dir(d).unwrap_or_default();
    seen.retain(|n| n != "." && n != "..");
    seen.sort();
    say!("secrets-probe {name}: listing {seen:?}");
}

fn errno_short(e: u64) -> &'static str {
    match e {
        nr::ENOENT => "ENOENT",
        nr::ENOTCAPABLE => "ENOTCAPABLE",
        nr::EACCES => "EACCES",
        nr::EPERM => "EPERM",
        nr::ENOTDIR => "ENOTDIR",
        _ => "other",
    }
}

// ------------------------------------------------------------- clocks --

/// The wall clock, the monotonic clock (from boot) and CPU time; that for
/// each clock three reads in a row never go backwards; what a read costs.
fn clock() {
    let wall = capabi::clock_time_get(nr::CLOCK_REALTIME).unwrap_or(0) / 1_000_000_000;
    say!("clock-probe: realtime {wall}");
    say!("clock-probe: monotonic {}", mono_ns() / 1_000_000_000);
    let mut ordered = 0;
    let clocks = [nr::CLOCK_REALTIME, nr::CLOCK_MONOTONIC, nr::CLOCK_PROCESS_CPUTIME, nr::CLOCK_THREAD_CPUTIME];
    for clk in clocks {
        for _ in 0..500 {
            let r = |c| capabi::clock_time_get(c).unwrap_or(0);
            let (a, b, c) = (r(clk), r(clk), r(clk));
            if a <= b && b <= c && a > 0 {
                ordered += 1;
            } else {
                say!("clock-probe: clock {clk} went backwards or failed: {a} {b} {c}");
            }
        }
    }
    say!("clock-probe: ordered {ordered} of {}", clocks.len() * 500);
    let c0 = capabi::clock_time_get(nr::CLOCK_PROCESS_CPUTIME).unwrap_or(0);
    let c1 = capabi::clock_time_get(nr::CLOCK_PROCESS_CPUTIME).unwrap_or(0);
    say!("clock-probe: cputime {c0} {c1}");
    // The best of five rounds of 2000 reads, in nanoseconds a read.
    let cost = (0..5)
        .map(|_| {
            let t = mono_ns();
            for _ in 0..2000 {
                core::hint::black_box(capabi::clock_time_get(nr::CLOCK_MONOTONIC).unwrap_or(0));
            }
            (mono_ns() - t) / 2000
        })
        .min()
        .unwrap_or(0);
    say!("clock-probe: cost_ns {cost}");
}

/// The counter and its frequency read straight from the processor, the
/// clock's resolution, then the monotonic clock, the wall clock and the
/// counter over a busy second, and whether any of them went backwards.
/// With `clock_us=` every value is a multiple of that resolution.
fn timer() {
    fn counter() -> (u64, u64) {
        #[cfg(target_arch = "aarch64")]
        {
            let (c, f): (u64, u64);
            unsafe { core::arch::asm!("isb", "mrs {}, cntvct_el0", "mrs {}, cntfrq_el0", out(reg) c, out(reg) f) };
            (c, f)
        }
        #[cfg(not(target_arch = "aarch64"))]
        (0, 1)
    }
    let tod = || capabi::clock_time_get(nr::CLOCK_REALTIME).unwrap_or(0) / 1000;
    let res = capabi::clock_res_get(nr::CLOCK_MONOTONIC).unwrap_or(0);
    let (c0, frq) = counter();
    say!("timer-probe res_ns {res} frq {frq}");
    let (mut last_c, mut last_m, mut last_t, mut back) = (c0, mono_ns(), tod(), 0u32);
    let t0 = mono_ns();
    let mut n = 0u64;
    while mono_ns() - t0 < 1_000_000_000 {
        let (c, _) = counter();
        let (m, t) = (mono_ns(), tod());
        if c < last_c || m < last_m || t < last_t {
            back += 1;
        }
        if n % 2000 == 0 {
            say!("timer-probe cnt {c} mono_ns {m} tod_us {t}");
        }
        (last_c, last_m, last_t) = (c, m, t);
        n += 1;
    }
    say!("timer-probe done: {n} reads, {back} backwards");
}

// ----------------------------------------------------------- entropy --

/// `slow`: the device gives 64 bytes every two seconds, so 128 bytes wait
/// for it (never weaker bytes). `none`: no device, and the core says what
/// it gives instead. `many`: a thousand reads of 256 bytes, no eight of
/// them twice.
fn entropy(mode: &str) {
    let tag = "entropy-probe";
    match mode {
        "slow" => {
            let t = mono_ms();
            let mut key = [0u8; 128];
            if let Err(e) = capabi::random_get(&mut key) {
                fail(tag, format!("random_get of 128 bytes: {}", rt::errno_name(e)));
            }
            let ms = mono_ms() - t;
            say!("{tag}: 128 bytes took {ms} ms");
            if ms < 1000 {
                fail(tag, format!("128 bytes after {ms} ms: the device gives 64 every 2 s, so they are not all its bytes"));
            }
            if key.iter().all(|&b| b == 0) {
                fail(tag, String::from("128 zero bytes"));
            }
            say!("{tag}: random_get waited for the device");
        }
        "none" => {
            let (mut a, mut b) = ([0u8; 64], [0u8; 64]);
            match (capabi::random_get(&mut a), capabi::random_get(&mut b)) {
                (Ok(()), Ok(())) if a != b => say!("{tag}: with no device random_get gave 64 bytes twice, not the same"),
                r => fail(tag, format!("random_get with no device: {r:?}")),
            }
        }
        "many" => {
            const CALLS: usize = 1000;
            let t = mono_ms();
            let mut all = Vec::with_capacity(CALLS * 32);
            let mut b = [0u8; 256];
            for _ in 0..CALLS {
                if let Err(e) = capabi::random_get(&mut b) {
                    fail(tag, format!("random_get of 256 bytes: {}", rt::errno_name(e)));
                }
                all.extend(b.chunks(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())));
            }
            let n = all.len();
            all.sort_unstable();
            all.dedup();
            say!("{tag}: {} bytes in {CALLS} calls took {} ms", n * 8, mono_ms() - t);
            if all.len() != n {
                fail(tag, format!("{} of {n} eight-byte pieces came out more than once", n - all.len()));
            }
            say!("{tag}: {} bytes and no eight of them came out twice", n * 8);
        }
        other => fail(tag, format!("no such mode {other:?}")),
    }
}

// ----------------------------------------------------------- hostile --

/// `n` distinct call numbers the capability ABI does not have, from 1000
/// up: each must be ENOSYS (and the core keeps nothing for any of them).
fn unknown(n: u64) {
    let mut other = 0u64;
    for k in 0..n {
        if unsafe { capabi::call(1000 + k, &[]) } != nr::ENOSYS {
            other += 1;
        }
    }
    say!("probe unknown: done, {n} distinct numbers tried, {other} not ENOSYS");
}

/// Fault at every start until `secs` seconds after boot. Every run leaves a
/// marker at the far bottom of its 1 MiB stack, where nothing else reaches,
/// and every run looks there first: a restart wipes the task's memory
/// before the next run gets it, so the last run's marker must be gone.
fn wiped(secs: u64) {
    const MARKER: u64 = 0x6d61_726b_6572_2121;
    let here = 0u64;
    let spot = (core::hint::black_box(&here) as *const u64 as usize & !0xf_ffff) as *mut u64;
    let found = unsafe { core::ptr::read_volatile(spot) };
    if found != 0 {
        say!("probe wiped: FAILED: this run found {found:#x} at {spot:p}, where the last run left its marker: its memory was not wiped");
        capabi::proc_exit(1);
    }
    unsafe { core::ptr::write_volatile(spot, MARKER) };
    if mono_ms() < secs * 1000 {
        unsafe { core::ptr::write_volatile(8 as *mut u64, 1) };
    }
    say!("probe wiped: done, it crashed at every start until {secs} s after boot, and no run found the marker of the one before");
    loop {
        rt::sleep_ms(60_000);
    }
}

// ------------------------------------------------------------- serve --

/// HTTP on `port`, its own TCP (`tcp=own net=PORT`), forever: a canary
/// beside a test, and the target of guest/web.sh and guest/isolation.sh.
/// Each request is answered and closed. The paths:
///
/// - `/`: that it is up. `/big`: 256 KiB, byte `i` is `i % 251`.
/// - `/attack-syscalls`: pointers outside the task given to the core,
///   each refused (EFAULT). `/pagemap`: its memory map's rules, from inside.
/// - `/poke`, `/peek`: a static counter. `/claim/N`: `net_claim` of port N.
/// - `/plant`, `/residue`: a marker in memory it maps first thing; whether
///   it is there (after a restart it must not be).
/// - `/panic`, `/attack` (the core's code and DMA region), `/attack-other`
///   (just past a one-unit window), `/attack-device`
///   (a device register), `/attack-privileged` (an instruction only the core
///   may run), `/read-unmapped`, `/write-ro`, `/exec-data` (W^X), `/hang`
///   (no system call again): the core stops it and restarts it.
/// - `/quit`: it exits, so the machine powers off.
fn serve(port: u16) {
    use caprt::exec;
    // Mapped before anything else is, so at the same address every run.
    let marker = match capabi::mem_map(PLANT_LEN as u64, nr::PROT_READ | nr::PROT_WRITE) {
        Ok(p) => p as usize,
        Err(e) => fail("serve", format!("mem_map: {}", rt::errno_name(e))),
    };
    let fd = match capabi::net_open() {
        Ok(fd) => fd,
        Err(e) => fail("serve", format!("no network of its own (tcp=own): {}", rt::errno_name(e))),
    };
    if let Err(e) = capabi::net_claim(fd, port).and_then(|()| caprt::net::Stack::start(fd, port)) {
        fail("serve", format!("cannot listen on {port}: {}", rt::errno_name(e)));
    }
    say!("serve: listening on port {port}");
    PORT.store(port, core::sync::atomic::Ordering::Relaxed);
    NET_FD.store(fd, core::sync::atomic::Ordering::Relaxed);
    let open = alloc::rc::Rc::new(core::cell::Cell::new(0usize));
    let mut ex = exec::Exec::new();
    exec::run_net(&mut ex, fd, |ex, tcp| {
        if open.get() >= 16 {
            return; // dropped: closed at once
        }
        open.set(open.get() + 1);
        let open = open.clone();
        ex.spawn(async move {
            // 20 s to send a request; a long download (/mib/N) gets 120 s.
            let at = rt::now_us().saturating_add(20_000_000);
            let req = exec::deadline(at, async {
                let mut req = Vec::new();
                let mut b = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    if req.len() > 16384 {
                        return None;
                    }
                    match tcp.read(&mut b).await {
                        Ok(0) | Err(_) => return None,
                        Ok(n) => req.extend_from_slice(&b[..n]),
                    }
                }
                Some(req)
            })
            .await
            .flatten();
            let at = at.saturating_add(if req.as_deref().is_some_and(|r| r.starts_with(b"GET /mib/")) { 100_000_000 } else { 0 });
            let _ = exec::deadline(at, async {
                let Some(req) = req else { return };
                let line = req.split(|&c| c == b'\r').next().unwrap_or_default();
                let path = core::str::from_utf8(line).unwrap_or("").split(' ').nth(1).unwrap_or("/");
                // /mib/N: N MiB of zeros (N at most 64), streamed from one
                // 64 KiB block: four of them at once need no heap.
                if let Some(n) = path.strip_prefix("/mib/").and_then(|n| n.parse::<usize>().ok()).filter(|&n| n <= 64) {
                    static ZEROS: [u8; 64 * 1024] = [0; 64 * 1024];
                    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", n << 20);
                    if tcp.write_all(head.as_bytes()).await.is_ok() {
                        for _ in 0..n * 16 {
                            if tcp.write_all(&ZEROS).await.is_err() {
                                break;
                            }
                        }
                    }
                    return;
                }
                let body = route(path, marker);
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                if tcp.write_all(head.as_bytes()).await.is_ok() {
                    let _ = tcp.write_all(&body).await;
                }
                if path == "/quit" {
                    // Out first: the stack sends on its next drive.
                    caprt::net::with(|st| st.drive(false));
                    say!("serve: quitting");
                    capabi::proc_exit(0);
                }
            })
            .await;
            tcp.shutdown();
            open.set(open.get() - 1);
        });
    })
}

static PORT: core::sync::atomic::AtomicU16 = core::sync::atomic::AtomicU16::new(0);
static NET_FD: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// `/poke` adds one, `/peek` says it: the same variable, at the same
/// address, in every copy of the program.
static POKES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

const PLANT_LEN: usize = 64 * 1024;
const PLANT: &[u8; 16] = b"PROBE-RESIDUE-42";

/// The answer to `path` (or no answer: the attacks).
fn route(path: &str, marker: usize) -> Vec<u8> {
    let text = |s: String| s.into_bytes();
    match path {
        "/" => text(format!("probe serve: up, port: {}\n", PORT.load(core::sync::atomic::Ordering::Relaxed))),
        "/big" => (0..256 * 1024).map(|i| (i % 251) as u8).collect(),
        "/attack-syscalls" => {
            let mut out = String::new();
            let mut try_ = |what: &str, r: u64| {
                out += &format!("{what}: {}\n", if r == nr::EFAULT { "refused" } else { "ALLOWED" });
            };
            let w = |at: u64, len: u64| raw_write(at, len).err().unwrap_or(0);
            try_("fd_write from the core's code", w(0x4008_0000, 64));
            try_("fd_write from device registers", w(0x0a00_0000, 16));
            try_("fd_write over the end of the task's memory", w(0x4bff_fff0, 0x40));
            try_("fd_write with a wrapping length", w(0x4800_0000, u64::MAX - 8));
            try_("clock_time_get into the DMA region", unsafe { capabi::call(nr::CLOCK_TIME_GET, &[nr::CLOCK_MONOTONIC, 1, 0x4100_0000]) });
            try_("random_get into the core's heap", unsafe { capabi::call(nr::RANDOM_GET, &[0x4200_0000, 32]) });
            text(out)
        }
        "/pagemap" => text(pagemap()),
        "/poke" => text(format!("pokes: {}\n", POKES.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1)),
        "/peek" => text(format!("pokes: {}\n", POKES.load(core::sync::atomic::Ordering::Relaxed))),
        _ if path.starts_with("/claim/") => {
            let p: u16 = path["/claim/".len()..].parse().unwrap_or(0);
            let r = capabi::net_claim(NET_FD.load(core::sync::atomic::Ordering::Relaxed), p);
            text(format!("net_claim {p}: {}\n", match r {
                Ok(()) => "ok",
                Err(e) => rt::errno_name(e),
            }))
        }
        "/attack-other" => {
            // Just past a one-unit window (mem=64): another task's memory.
            let v = unsafe { core::ptr::read_volatile(0x4c00_0000 as *const u64) };
            text(format!("read {v:#x} from another task's memory\n"))
        }
        "/plant" => {
            unsafe { core::ptr::copy_nonoverlapping(PLANT.as_ptr(), marker as *mut u8, PLANT.len()) };
            text(String::from("planted\n"))
        }
        "/residue" => {
            let here = unsafe { core::slice::from_raw_parts(marker as *const u8, PLANT.len()) };
            text(format!("residue: {}\n", if here == PLANT { "found" } else { "none" }))
        }
        "/panic" => panic!("serve: /panic asked for it"),
        "/attack" => {
            // Read the core's code, then scribble on its DMA region.
            let code = unsafe { core::ptr::read_volatile(0x4008_0000 as *const u32) };
            unsafe { core::ptr::write_volatile(0x4100_0000 as *mut u32, 0xdead_beef) };
            text(format!("read core memory: {code:#x}, and overwrote the DMA region\n"))
        }
        "/attack-device" => {
            // Cut the network card off the bus behind the core's back.
            unsafe { core::ptr::write_volatile(0x3f01_0004 as *mut u32, 0) };
            text(String::from("reset the network device\n"))
        }
        "/attack-privileged" => {
            privileged();
            text(String::from("ran a privileged instruction\n"))
        }
        "/read-unmapped" => {
            let p = map_pages(2, nr::PROT_READ | nr::PROT_WRITE);
            let gone = p + 4096;
            let _ = unsafe { capabi::mem_unmap(gone as *mut u8, 4096) };
            say!("serve: reading unmapped page {gone:#x}");
            let v = unsafe { core::ptr::read_volatile(gone as *const u64) };
            text(format!("read {v:#x} from an unmapped page\n"))
        }
        "/write-ro" => {
            let p = map_pages(1, nr::PROT_READ | nr::PROT_WRITE);
            let _ = unsafe { capabi::mem_protect(p as *mut u8, 4096, nr::PROT_READ) };
            say!("serve: writing read-only page {p:#x}");
            unsafe { core::ptr::write_volatile(p as *mut u64, 1) };
            text(String::from("wrote a read-only page\n"))
        }
        "/exec-data" => {
            let p = map_pages(1, nr::PROT_READ | nr::PROT_WRITE);
            unsafe { core::ptr::write_volatile(p as *mut u32, RET) };
            say!("serve: running writable page {p:#x}");
            let f: extern "C" fn() = unsafe { core::mem::transmute(p) };
            f();
            text(String::from("ran a writable page\n"))
        }
        "/hang" => {
            say!("serve: hanging");
            #[allow(clippy::empty_loop)]
            loop {
                core::hint::spin_loop();
            }
        }
        "/quit" => text(String::from("bye\n")),
        _ => text(format!("no such path: {path}\n")),
    }
}

/// `n` fresh pages, `prot`.
fn map_pages(n: usize, prot: u64) -> usize {
    match capabi::mem_map((n * 4096) as u64, prot) {
        Ok(p) => p as usize,
        Err(e) => fail("serve", format!("mem_map: {}", rt::errno_name(e))),
    }
}

/// `ret`, as an instruction word.
#[cfg(target_arch = "aarch64")]
const RET: u32 = 0xd65f_03c0;
#[cfg(target_arch = "x86_64")]
const RET: u32 = 0xc3c3_c3c3;

/// An instruction only the core may run: at EL0 undefined, in ring 3 a
/// general protection fault.
fn privileged() {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("mrs {}, sctlr_el1", out(reg) _, options(nomem, nostack))
    };
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("cli", options(nomem, nostack))
    };
}

/// Its memory map's rules, seen from inside: one line each, `: ok` or
/// `: BAD`.
fn pagemap() -> String {
    let mut out = String::new();
    let mut check = |what: &str, ok: bool| out += &format!("{what}: {}\n", if ok { "ok" } else { "BAD" });
    let rw = nr::PROT_READ | nr::PROT_WRITE;
    let p = capabi::mem_map(64 * 1024, rw);
    check("mem_map of 64 KiB, read and write", p.is_ok());
    let Ok(p) = p else { return out };
    let s = unsafe { core::slice::from_raw_parts_mut(p, 64 * 1024) };
    check("fresh memory is zeroed", s.iter().all(|&b| b == 0));
    s.iter_mut().enumerate().for_each(|(i, b)| *b = i as u8);
    check("every byte written reads back", s.iter().enumerate().all(|(i, &b)| b == i as u8));
    check("mem_map writable and executable: EINVAL", capabi::mem_map(4096, nr::PROT_WRITE | nr::PROT_EXEC) == Err(nr::EINVAL));
    check("mem_protect to writable and executable: EINVAL", unsafe { capabi::mem_protect(p, 4096, rw | nr::PROT_EXEC) } == Err(nr::EINVAL));
    check("mem_protect to read-only", unsafe { capabi::mem_protect(p, 4096, nr::PROT_READ) }.is_ok());
    check("the read-only page still reads", unsafe { core::ptr::read_volatile(p.add(1)) } == 1);
    check("mem_protect to read and execute", unsafe { capabi::mem_protect(p, 4096, nr::PROT_READ | nr::PROT_EXEC) }.is_ok());
    check("mem_unmap of all of it", unsafe { capabi::mem_unmap(p, 64 * 1024) }.is_ok());
    check("mem_map of more than the task has: refused", capabi::mem_map(1 << 40, rw).is_err());
    check("mem_map of 0 bytes: refused", capabi::mem_map(0, rw).is_err());
    let q = capabi::mem_map(64 * 1024, rw);
    check("a new map after the unmap is zeroed", q.is_ok_and(|q| unsafe { core::slice::from_raw_parts(q, 64 * 1024) }.iter().all(|&b| b == 0)));
    out
}

// ------------------------------------------------------- directories --

/// The preopened directory named `name` (`dir=HOST::NAME:ro`).
fn preopen(name: &str) -> Option<u32> {
    for fd in 3..64u32 {
        let mut st = [0u64; 2]; // the tag, then the name's length (`PRESTAT_SIZE`)
        match unsafe { capabi::call(nr::FD_PRESTAT_GET, &[fd as u64, st.as_mut_ptr() as u64]) } {
            nr::SUCCESS => {}
            nr::EBADF => return None,
            _ => continue,
        }
        let mut buf = vec![0u8; st[1] as usize];
        if unsafe { capabi::call(nr::FD_PRESTAT_DIR_NAME, &[fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64]) } == nr::SUCCESS && buf == name.as_bytes() {
            return Some(fd);
        }
    }
    None
}

/// `path_open` beneath `dir`: the new descriptor.
fn open(dir: u32, path: &str, oflags: u64, rights: u64) -> Result<u32, u64> {
    let mut fd: u32 = 0;
    let blk: [u64; 9] = [dir as u64, 0, path.as_ptr() as u64, path.len() as u64, oflags, rights, 0, 0, &mut fd as *mut u32 as u64];
    match unsafe { capabi::call(nr::PATH_OPEN, &[blk.as_ptr() as u64]) } {
        nr::SUCCESS => Ok(fd),
        e => Err(e),
    }
}

/// The whole of file `path` beneath `dir`, as text.
fn read_file(dir: u32, path: &str) -> Result<String, u64> {
    let fd = open(dir, path, 0, nr::RIGHTS_RO_FILE)?;
    let mut out = Vec::new();
    let mut b = [0u8; 4096];
    let r = loop {
        match capabi::fd_read(fd, &mut b) {
            Ok(0) => break Ok(()),
            Ok(n) => out.extend_from_slice(&b[..n]),
            Err(e) => break Err(e),
        }
    };
    let _ = capabi::fd_close(fd);
    r.map(|()| String::from_utf8_lossy(&out).into_owned())
}

/// The names in directory `dir` (`fd_readdir`).
fn list_dir(dir: u32) -> Result<Vec<String>, u64> {
    let mut names = Vec::new();
    let mut buf = vec![0u8; 4096];
    let mut cookie = 0u64;
    loop {
        let mut used: u64 = 0;
        let e = unsafe { capabi::call(nr::FD_READDIR, &[dir as u64, buf.as_mut_ptr() as u64, buf.len() as u64, cookie, &mut used as *mut u64 as u64]) };
        if e != nr::SUCCESS {
            return Err(e);
        }
        let used = (used as usize).min(buf.len());
        let mut at = 0;
        let mut whole = 0;
        // Each entry: next cookie (8), inode (8), name length (4), type (1),
        // padding (3), then the name.
        while at + 24 <= used {
            let next = u64::from_le_bytes(buf[at..at + 8].try_into().unwrap());
            let len = u32::from_le_bytes(buf[at + 16..at + 20].try_into().unwrap()) as usize;
            if at + 24 + len > used {
                break;
            }
            names.push(String::from_utf8_lossy(&buf[at + 24..at + 24 + len]).into_owned());
            cookie = next;
            at += 24 + len;
            whole += 1;
        }
        if used < buf.len() || whole == 0 {
            return Ok(names);
        }
    }
}
