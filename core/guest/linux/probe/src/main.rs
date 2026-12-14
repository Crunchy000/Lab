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
//! - `probe serve PORT`: answer every HTTP request on PORT with 200, on its
//!   own TCP (`tcp=own net=PORT`), forever: a canary beside a test
//!   (guest/capfuzz.sh).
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

// ------------------------------------------------------------- serve --

/// Answer each HTTP request on `port` with 200 and close, forever.
fn serve(port: u16) {
    use caprt::exec;
    let fd = match capabi::net_open() {
        Ok(fd) => fd,
        Err(e) => fail("serve", format!("no network of its own (tcp=own): {}", rt::errno_name(e))),
    };
    if let Err(e) = capabi::net_claim(fd, port).and_then(|()| caprt::net::Stack::start(fd, port)) {
        fail("serve", format!("cannot listen on {port}: {}", rt::errno_name(e)));
    }
    say!("serve: listening on port {port}");
    let open = alloc::rc::Rc::new(core::cell::Cell::new(0usize));
    let mut ex = exec::Exec::new();
    exec::run_net(&mut ex, fd, |ex, tcp| {
        if open.get() >= 16 {
            return; // dropped: closed at once
        }
        open.set(open.get() + 1);
        let open = open.clone();
        ex.spawn(async move {
            let at = rt::now_us().saturating_add(10_000_000);
            let _ = exec::deadline(at, async {
                let mut req = Vec::new();
                let mut b = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") && req.len() < 16384 {
                    match tcp.read(&mut b).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&b[..n]),
                    }
                }
                let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n").await;
            })
            .await;
            tcp.shutdown();
            open.set(open.get() - 1);
        });
    })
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
