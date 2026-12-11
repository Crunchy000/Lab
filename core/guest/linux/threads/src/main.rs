//! Threads under the isolation core: plain `std` threads (musl's
//! pthread_create, so clone, futex and exit). The core pins a process to one
//! core, so they take turns there; `cores:` reports where they ran.
//! Each check prints `<name>: ok`; the last line is `threads: all ok`.
//!
//! With the argument `shootdown` it instead checks that unmapping a page is
//! seen at once by another thread of the same process reading it: that
//! thread's next read of the page must fault.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// The numbers of the system calls made here by hand (not through std).
#[cfg(target_arch = "aarch64")]
mod nr {
    pub const GETCPU: u64 = 168;
    pub const GETTID: u64 = 178;
    pub const MMAP: u64 = 222;
    pub const MUNMAP: u64 = 215;
}
#[cfg(target_arch = "x86_64")]
mod nr {
    pub const GETCPU: u64 = 309;
    pub const GETTID: u64 = 186;
    pub const MMAP: u64 = 9;
    pub const MUNMAP: u64 = 11;
}

/// A system call: its number and six arguments; what it returns.
unsafe fn sc(n: u64, a: [u64; 6]) -> u64 {
    let r: u64;
    #[cfg(target_arch = "aarch64")]
    std::arch::asm!("svc #0", inlateout("x0") a[0] => r, in("x1") a[1], in("x2") a[2], in("x3") a[3],
                    in("x4") a[4], in("x5") a[5], in("x8") n, options(nostack));
    #[cfg(target_arch = "x86_64")]
    std::arch::asm!("syscall", inlateout("rax") n => r, in("rdi") a[0], in("rsi") a[1], in("rdx") a[2], in("r10") a[3],
                    in("r8") a[4], in("r9") a[5], lateout("rcx") _, lateout("r11") _, options(nostack));
    r
}

/// getcpu(2): which core this thread is running on.
fn cpu() -> u32 {
    let mut c: u32 = u32::MAX;
    unsafe { sc(nr::GETCPU, [&mut c as *mut u32 as u64, 0, 0, 0, 0, 0]) };
    c
}

fn gettid() -> u64 {
    unsafe { sc(nr::GETTID, [0; 6]) }
}

fn check(name: &str, ok: bool, detail: String) {
    if ok {
        println!("{name}: ok ({detail})");
    } else {
        println!("{name}: FAIL ({detail})");
        std::process::exit(1);
    }
}

fn spin(ms: u64) -> u64 {
    let end = Instant::now() + Duration::from_millis(ms);
    let mut x = 0u64;
    while Instant::now() < end {
        for _ in 0..1000 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        }
    }
    x
}

fn work(n: u64) -> u64 {
    let mut x = 1u64;
    for i in 0..n {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(i);
    }
    x
}

fn main() {
    if std::env::args().any(|a| a == "shootdown") {
        shootdown();
    }
    let n = 8;

    // spawn and join; distinct thread ids
    // (all alive at once: a finished thread's id may be reused, as on Linux)
    let bar = Arc::new(Barrier::new(n as usize));
    let hs: Vec<_> = (0..n).map(|i| { let bar = bar.clone(); thread::spawn(move || { bar.wait(); (i * 2, gettid()) }) }).collect();
    let rs: Vec<(u64, u64)> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    let sum: u64 = rs.iter().map(|r| r.0).sum();
    let mut tids: Vec<u64> = rs.iter().map(|r| r.1).collect();
    tids.push(gettid());
    tids.sort();
    tids.dedup();
    check("spawn/join", sum == (0..n).map(|i| i * 2).sum::<u64>() && tids.len() == n as usize + 1,
          format!("{n} threads, {} distinct tids", tids.len()));

    // atomics
    let a = Arc::new(AtomicU64::new(0));
    let hs: Vec<_> = (0..n).map(|_| { let a = a.clone(); thread::spawn(move || for _ in 0..200_000 { a.fetch_add(1, Ordering::Relaxed); }) }).collect();
    hs.into_iter().for_each(|h| h.join().unwrap());
    check("atomics", a.load(Ordering::SeqCst) == n * 200_000, format!("{}", a.load(Ordering::SeqCst)));

    // a contended mutex (futex wait and wake)
    let t = Instant::now();
    let m = Arc::new(Mutex::new(0u64));
    let per = std::env::args().find_map(|a| a.strip_prefix("mutex=").and_then(|v| v.parse().ok())).unwrap_or(20_000u64);
    let hs: Vec<_> = (0..n).map(|_| { let m = m.clone(); thread::spawn(move || for _ in 0..per { *m.lock().unwrap() += 1; }) }).collect();
    hs.into_iter().for_each(|h| h.join().unwrap());
    let total = *m.lock().unwrap();
    check("mutex", total == n * per, format!("{total} in {:?}", t.elapsed()));

    // condvar ping-pong
    let pair = Arc::new((Mutex::new(0u64), Condvar::new()));
    let p2 = pair.clone();
    let rounds = 2000;
    let h = thread::spawn(move || {
        let (l, cv) = &*p2;
        let mut g = l.lock().unwrap();
        while *g < rounds {
            if *g % 2 == 1 { *g += 1; cv.notify_one(); }
            g = cv.wait(g).unwrap();
        }
    });
    {
        let (l, cv) = &*pair;
        let mut g = l.lock().unwrap();
        while *g < rounds {
            if *g % 2 == 0 { *g += 1; cv.notify_one(); }
            if *g >= rounds { break; }
            g = cv.wait(g).unwrap();
        }
        cv.notify_all();
    }
    h.join().unwrap();
    let done = *pair.0.lock().unwrap();
    check("condvar", done >= rounds, format!("{rounds} hand-offs"));

    // barrier
    let b = Arc::new(Barrier::new(n as usize));
    let c = Arc::new(AtomicU64::new(0));
    let hs: Vec<_> = (0..n).map(|_| { let (b, c) = (b.clone(), c.clone()); thread::spawn(move || for r in 0..100u64 {
        c.fetch_add(1, Ordering::SeqCst);
        b.wait();
        assert!(c.load(Ordering::SeqCst) >= (r + 1) * n);
        b.wait();
    }) }).collect();
    hs.into_iter().for_each(|h| h.join().unwrap());
    check("barrier", c.load(Ordering::SeqCst) == 100 * n, format!("100 rounds of {n}"));

    // sleep, and a wait that times out
    let t = Instant::now();
    thread::sleep(Duration::from_millis(30));
    let slept = t.elapsed();
    let (l, cv) = (Mutex::new(()), Condvar::new());
    let t = Instant::now();
    let (_g, r) = cv.wait_timeout(l.lock().unwrap(), Duration::from_millis(30)).unwrap();
    let waited = t.elapsed();
    check("sleep", slept >= Duration::from_millis(30) && slept < Duration::from_millis(500), format!("{slept:?}"));
    check("timeout", r.timed_out() && waited >= Duration::from_millis(30) && waited < Duration::from_millis(500), format!("{waited:?}"));

    // which cores: busy threads, each noting where it ran
    let seen = Arc::new(Mutex::new(Vec::new()));
    let hs: Vec<_> = (0..n).map(|_| { let s = seen.clone(); thread::spawn(move || {
        let end = Instant::now() + Duration::from_millis(300);
        while Instant::now() < end {
            spin(5);
            let c = cpu();
            let mut s = s.lock().unwrap();
            if !s.contains(&c) { s.push(c); }
        }
    }) }).collect();
    hs.into_iter().for_each(|h| h.join().unwrap());
    let mut cores = seen.lock().unwrap().clone();
    cores.sort();
    println!("cores: {} {:?}", cores.len(), cores);

    // the same work on one thread, then split over four
    let w = 40_000_000;
    let t = Instant::now();
    std::hint::black_box(work(w));
    let one = t.elapsed();
    let t = Instant::now();
    let hs: Vec<_> = (0..4).map(|_| thread::spawn(move || std::hint::black_box(work(w / 4)))).collect();
    hs.into_iter().for_each(|h| { h.join().unwrap(); });
    let four = t.elapsed();
    println!("speedup: 1 thread {one:?}, 4 threads {four:?} ({:.2}x)", one.as_secs_f64() / four.as_secs_f64());

    // a container's thread slots are its own: 16 per container, so with this
    // thread and 15 more, the next spawn fails (and nobody else's are taken);
    // small stacks, so it is the slots that run out, not memory
    let b = Arc::new(Barrier::new(16));
    // (a joined thread may still be on its way out of its slot: retry)
    let spawn = |f: Box<dyn FnOnce() + Send>| -> thread::JoinHandle<()> {
        let mut f = Some(f);
        for _ in 0..1000 {
            let g = f.take().unwrap();
            let cell = Arc::new(Mutex::new(Some(g)));
            let c2 = cell.clone();
            match thread::Builder::new().stack_size(64 * 1024).spawn(move || (c2.lock().unwrap().take().unwrap())()) {
                Ok(h) => return h,
                Err(_) => {
                    f = cell.lock().unwrap().take();
                    thread::sleep(Duration::from_millis(1));
                }
            }
        }
        panic!("no thread slot came free");
    };
    let hs: Vec<_> = (0..15).map(|_| { let b = b.clone(); spawn(Box::new(move || { b.wait(); b.wait(); })) }).collect();
    b.wait(); // all 15 are alive now
    let extra = thread::Builder::new().stack_size(64 * 1024).spawn(|| ());
    let refused = extra.is_err();
    b.wait();
    hs.into_iter().for_each(|h| h.join().unwrap());
    let r = Arc::new(AtomicU64::new(0));
    let r2 = r.clone();
    spawn(Box::new(move || r2.store(7, Ordering::SeqCst))).join().unwrap();
    let again = r.load(Ordering::SeqCst);
    check("slots", refused && again == 7, String::from("16th thread refused, slots reused after join"));

    println!("threads: all ok");
}

/// One thread reads a page in a loop; this thread unmaps the page. The
/// reader must fault on its next read.
fn shootdown() -> ! {
    let page = unsafe {
        let p = libc_mmap(4096);
        std::ptr::write_volatile(p, 42u64);
        p as usize
    };
    let started = Arc::new(AtomicBool::new(false));
    let s = started.clone();
    let reader_core = Arc::new(AtomicU64::new(u64::MAX));
    let rc = reader_core.clone();
    thread::spawn(move || {
        rc.store(cpu() as u64, Ordering::SeqCst);
        s.store(true, Ordering::SeqCst);
        loop {
            let v = unsafe { std::ptr::read_volatile(page as *const u64) };
            std::hint::black_box(v);
        }
    });
    while !started.load(Ordering::SeqCst) {
        std::hint::spin_loop();
    }
    spin(50); // the reader is reading
    println!("shootdown: reader on core {}, unmapping {page:#x} from core {}", reader_core.load(Ordering::SeqCst), cpu());
    unsafe { libc_munmap(page as *mut u64, 4096) };
    // From here the reader must fault and take the process down; if it is
    // still reading after a second, the unmap did not reach its core.
    spin(1000);
    println!("shootdown: FAIL: the reader still reads the unmapped page");
    std::process::exit(1)
}

unsafe fn libc_mmap(len: u64) -> *mut u64 {
    sc(nr::MMAP, [0, len, 3, 0x22, u64::MAX, 0]) as *mut u64
}

unsafe fn libc_munmap(p: *mut u64, len: u64) {
    sc(nr::MUNMAP, [p as u64, len, 0, 0, 0, 0]);
}
