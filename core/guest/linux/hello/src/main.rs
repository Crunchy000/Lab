//! A plain Rust std program, built for aarch64-unknown-linux-musl, run at EL0
//! by the verified isolation core through its Linux-style syscall layer.
use apptcp as _;
use std::collections::HashMap;
use std::time::Instant;

/// `crash NAME MS`: say when this run started (CLOCK_MONOTONIC, which
/// counts from the machine's boot, not the process's), run for MS
/// milliseconds, then panic, so the core restarts it.
fn crash_probe() -> ! {
    let a: Vec<String> = std::env::args().collect();
    let name = a.get(2).cloned().unwrap_or_default();
    let ms: u64 = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    println!("crash-probe {name}: start {}", ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000);
    std::thread::sleep(std::time::Duration::from_millis(ms));
    panic!("crash-probe {name}: crashing on purpose");
}

/// Wall-clock time: CLOCK_REALTIME (through `SystemTime`), gettimeofday
/// and CLOCK_MONOTONIC, which must still count from boot. Then the vDSO:
/// where the core put it, that for every clock it answers a read through
/// libc (which uses it), a read by the system call and another through libc
/// never go backwards, that the CPU-time clocks (the system call behind it)
/// still count, and what a read costs each way.
fn clock_probe() -> ! {
    let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let mut tv = libc::timeval { tv_sec: 0, tv_usec: 0 };
    let r = unsafe { libc::syscall(libc::SYS_gettimeofday, &mut tv as *mut libc::timeval, 0usize) };
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    println!("clock-probe: realtime {wall}");
    println!("clock-probe: gettimeofday {r} {}", tv.tv_sec);
    println!("clock-probe: monotonic {}", ts.tv_sec);
    println!("clock-probe: vdso {:#x}", unsafe { libc::getauxval(libc::AT_SYSINFO_EHDR) });
    let read = |clk: libc::clockid_t, by_syscall: bool| -> u128 {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        let r = if by_syscall {
            unsafe { libc::syscall(libc::SYS_clock_gettime, clk as libc::c_long, &mut ts as *mut libc::timespec) as i32 }
        } else {
            unsafe { libc::clock_gettime(clk, &mut ts) }
        };
        assert_eq!(r, 0, "clock {clk}");
        ts.tv_sec as u128 * 1_000_000_000 + ts.tv_nsec as u128
    };
    let mut ordered = 0;
    for clk in [0, 1, 4, 5, 6, 7] {
        for _ in 0..500 {
            let (a, b, c) = (read(clk, false), read(clk, true), read(clk, false));
            if a <= b && b <= c {
                ordered += 1;
            } else {
                println!("clock-probe: clock {clk} went backwards: {a} {b} {c}");
            }
        }
    }
    println!("clock-probe: ordered {ordered} of 3000");
    let cpu = read(libc::CLOCK_PROCESS_CPUTIME_ID, false);
    println!("clock-probe: cputime {cpu} {}", read(libc::CLOCK_PROCESS_CPUTIME_ID, true));
    // The best of five rounds of 2000 reads each way, in nanoseconds a read.
    let cost = |by_syscall: bool| -> u128 {
        (0..5)
            .map(|_| {
                let t = Instant::now();
                for _ in 0..2000 {
                    std::hint::black_box(read(libc::CLOCK_MONOTONIC, by_syscall));
                }
                t.elapsed().as_nanos() / 2000
            })
            .min()
            .unwrap_or(0)
    };
    println!("clock-probe: cost_ns {} {}", cost(false), cost(true));
    std::process::exit(0)
}

/// `spin NAME SECS`: compute for SECS seconds of wall time, then say how
/// much CPU time the process got (CLOCK_PROCESS_CPUTIME_ID) and how much
/// work it did.
fn spin_probe() -> ! {
    let a: Vec<String> = std::env::args().collect();
    let name = a.get(2).cloned().unwrap_or_default();
    let secs: u64 = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(5);
    let t0 = Instant::now();
    let (mut x, mut rounds) = (0x9e37_79b9_7f4a_7c15u64, 0u64);
    while t0.elapsed().as_secs() < secs {
        for _ in 0..200_000 {
            x = std::hint::black_box(x ^ (x << 13) ^ (x >> 7)).wrapping_mul(0x2545_f491_4f6c_dd1d);
        }
        rounds += 1;
    }
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    let cpu = ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000;
    println!("spin-probe {name}: cpu_ms {cpu} wall_ms {} rounds {rounds}", t0.elapsed().as_millis());
    std::process::exit(0)
}

/// `timer`: what the clocks say (`guest/speculation.sh`): the counter and its
/// frequency read straight from the processor, `clock_getres`, then
/// CLOCK_MONOTONIC (through the vDSO), gettimeofday and the counter again
/// over a busy second, as `timer-probe` lines, then whether any of them
/// went backwards. With `clock_us=` on its command line every value is a
/// multiple of that resolution.
fn timer_probe() -> ! {
    fn counter() -> (u64, u64) {
        #[cfg(target_arch = "aarch64")]
        {
            let (c, f): (u64, u64);
            unsafe { std::arch::asm!("isb", "mrs {}, cntvct_el0", "mrs {}, cntfrq_el0", out(reg) c, out(reg) f) };
            (c, f)
        }
        #[cfg(not(target_arch = "aarch64"))]
        (0, 1)
    }
    let mono = || {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
    };
    let tod = || {
        let mut tv = libc::timeval { tv_sec: 0, tv_usec: 0 };
        unsafe { libc::gettimeofday(&mut tv, std::ptr::null_mut()) };
        tv.tv_sec as u64 * 1_000_000 + tv.tv_usec as u64
    };
    let mut res = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_getres(libc::CLOCK_MONOTONIC, &mut res) };
    let (c0, frq) = counter();
    println!("timer-probe res_ns {} frq {frq}", res.tv_sec as u64 * 1_000_000_000 + res.tv_nsec as u64);
    let (mut last_c, mut last_m, mut last_t, mut back) = (c0, mono(), tod(), 0u32);
    let t0 = Instant::now();
    let mut n = 0u64;
    while t0.elapsed().as_millis() < 1000 {
        let (c, _) = counter();
        let (m, t) = (mono(), tod());
        if c < last_c || m < last_m || t < last_t {
            back += 1;
        }
        if n % 2000 == 0 {
            println!("timer-probe cnt {c} mono_ns {m} tod_us {t}");
        }
        (last_c, last_m, last_t) = (c, m, t);
        n += 1;
    }
    println!("timer-probe done: {n} reads, {back} backwards");
    std::process::exit(0)
}

/// A marker `guest/slots.sh` rewrites in each staged copy of this program,
/// so every copy can say which one it is.
#[used]
static SLOT_MARKER: [u8; 22] = *b"slot-marker:unpatched!";

#[cfg(feature = "big")]
static BIG: &[u8] = include_bytes!(env!("BIG_BLOB"));
#[cfg(not(feature = "big"))]
static BIG: &[u8] = &[];

/// `slot NAME`: which staged copy this is, and a checksum of the data
/// linked in (the `big` feature), read from start to end.
fn slot_probe() -> ! {
    let name = std::env::args().nth(2).unwrap_or_default();
    let marker = std::hint::black_box(&SLOT_MARKER);
    let sum = BIG.iter().fold(0u64, |a, &b| a.wrapping_mul(31).wrapping_add(b as u64));
    println!("slot-probe {name}: {} blob {} bytes checksum {sum}", String::from_utf8_lossy(&marker[..]), BIG.len());
    std::process::exit(0)
}

/// `scratch NAME MIB [REGION_HEX]`: fill the overlay with 16 MiB files up
/// to MIB (or until it is full), read every byte back, delete them, and
/// write again. With REGION_HEX (the address of the process's own scratch
/// region), also scribble over the region's first MiB and carry on.
fn scratch_probe() -> ! {
    use std::io::{Read, Write};
    let a: Vec<String> = std::env::args().collect();
    let name = a.get(2).cloned().unwrap_or_default();
    let want: usize = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(16);
    let region = a.get(4).and_then(|s| usize::from_str_radix(s.trim_start_matches("0x"), 16).ok());
    const FILE: usize = 16 << 20;
    const CHUNK: usize = 1 << 20;
    let fill = |f: usize, c: usize, buf: &mut [u8]| {
        let mut x = (f as u64) << 32 | c as u64 | 1;
        for b in buf.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
    };
    let _ = std::fs::create_dir_all("/tmp");
    let mut buf = vec![0u8; CHUNK];
    let (mut wrote, mut files, mut full) = (0usize, 0usize, None);
    'fill: while wrote < want << 20 {
        let mut f = match std::fs::File::create(format!("/tmp/s{files}")) {
            Ok(f) => f,
            Err(e) => {
                full = Some(e.to_string());
                break;
            }
        };
        files += 1;
        for c in 0..FILE / CHUNK {
            if wrote >= want << 20 {
                break;
            }
            fill(files - 1, c, &mut buf);
            if let Err(e) = f.write_all(&buf) {
                full = Some(format!("{:?}", e.raw_os_error()));
                break 'fill;
            }
            wrote += CHUNK;
        }
    }
    println!("scratch-probe {name}: wrote {} MiB in {files} files; stopped by {full:?}", wrote >> 20);
    let (mut read, mut bad) = (0usize, 0usize);
    let mut got = vec![0u8; CHUNK];
    for i in 0..files {
        let Ok(mut f) = std::fs::File::open(format!("/tmp/s{i}")) else { continue };
        let mut c = 0;
        while f.read_exact(&mut got).is_ok() {
            fill(i, c, &mut buf);
            bad += (got != buf) as usize;
            read += CHUNK;
            c += 1;
        }
    }
    println!("scratch-probe {name}: read back {} MiB, {bad} bad chunks", read >> 20);
    // The mmap area is the window less the scratch region: how much is left?
    let mut left = 0usize;
    let mut held = Vec::new();
    loop {
        let p = unsafe { libc::mmap(std::ptr::null_mut(), 16 << 20, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0) };
        if p == libc::MAP_FAILED {
            break;
        }
        held.push(p);
        left += 16;
    }
    for p in held {
        unsafe { libc::munmap(p, 16 << 20) };
    }
    println!("scratch-probe {name}: mmap gave {left} MiB");
    if let Some(at) = region {
        // Its own memory: the core must not care what is in it.
        unsafe { std::ptr::write_bytes(at as *mut u8, 0xa5, 1 << 20) };
        let n = std::fs::read("/tmp/s0").map(|v| v.len()).unwrap_or(0);
        println!("scratch-probe {name}: scribbled over 1 MiB of the region; /tmp/s0 still reads {} MiB", n >> 20);
    }
    for i in 0..files {
        let _ = std::fs::remove_file(format!("/tmp/s{i}"));
    }
    // Growing a file with zeros must not cost a step per byte: the core
    // does it under its one lock.
    if let Ok(f) = std::fs::File::create("/tmp/sparse") {
        let t = Instant::now();
        let big = (want as u64).min(96) << 20;
        let ok = (0..200).all(|_| f.set_len(big).is_ok() && f.set_len(0).is_ok());
        println!("scratch-probe {name}: grew a file to {} MiB and back 200 times: {ok}, in {} ms", big >> 20, t.elapsed().as_millis());
        drop(f);
        let _ = std::fs::remove_file("/tmp/sparse");
    }
    fill(99, 0, &mut buf);
    let again = (0..8).all(|_| std::fs::OpenOptions::new().create(true).append(true).open("/tmp/again").and_then(|mut f| f.write_all(&buf)).is_ok());
    let ok = std::fs::read("/tmp/again").map(|v| v.len() == 8 << 20 && v[..CHUNK] == buf[..]).unwrap_or(false);
    println!("scratch-probe {name}: after deleting everything, wrote 8 MiB again: {again}, read back: {ok}");
    let _ = std::fs::remove_file("/tmp/again");
    println!("scratch-probe {name}: odd offsets: {:?}", odd_offsets());
    std::process::exit(0)
}

/// Reads, writes and truncates at odd offsets and lengths (inside a 4 KiB
/// block, across several, over holes and past the end), each checked
/// against a plain copy of what the file must hold. The core copies file
/// bytes a block at a time: this is where an off-by-one would show.
fn odd_offsets() -> std::io::Result<String> {
    use std::os::unix::fs::FileExt;
    const SIZE: usize = 256 << 10;
    let f = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).open("/tmp/odd")?;
    let mut model: Vec<u8> = Vec::new();
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let (mut steps, mut bad) = (0usize, 0usize);
    for _ in 0..3000 {
        let off = (next() % SIZE as u64) as usize;
        let len = (1 + (next() % 20_000) as usize).min(SIZE - off);
        match next() % 8 {
            0 => {
                // Shorter, or longer with a hole at the end.
                let n = (next() % SIZE as u64) as usize;
                f.set_len(n as u64)?;
                model.resize(n, 0);
            }
            1..=4 => {
                // Now and then zeros, which leave a hole a hole.
                let zeros = next() % 8 == 0;
                let data: Vec<u8> = (0..len).map(|_| if zeros { 0 } else { next() as u8 }).collect();
                f.write_all_at(&data, off as u64)?;
                if model.len() < off + len {
                    model.resize(off + len, 0);
                }
                model[off..off + len].copy_from_slice(&data);
            }
            _ => {
                let mut got = vec![0xeeu8; len];
                let mut n = 0;
                while n < len {
                    match f.read_at(&mut got[n..], (off + n) as u64)? {
                        0 => break,
                        k => n += k,
                    }
                }
                let want = model.get(off..).map_or(&[][..], |m| &m[..m.len().min(len)]);
                bad += (got[..n] != *want) as usize;
            }
        }
        steps += 1;
    }
    bad += (std::fs::read("/tmp/odd")? != model) as usize;
    drop(f);
    std::fs::remove_file("/tmp/odd")?;
    Ok(format!("{steps} reads, writes and truncates, {bad} differences"))
}

/// `entropy slow|none|many` (guest/entropy.sh): what `getrandom` gives when
/// the entropy device hands out a little at a time, when the machine has
/// none, and when it is as fast as usual.
fn entropy_probe() -> ! {
    use std::sync::atomic::{AtomicU64, Ordering};
    const GRND_NONBLOCK: libc::c_uint = 1;
    const GRND_INSECURE: libc::c_uint = 4;
    fn get(buf: &mut [u8], flags: libc::c_uint) -> Result<usize, i32> {
        let r = unsafe { libc::getrandom(buf.as_mut_ptr() as *mut _, buf.len(), flags) };
        if r < 0 {
            Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
        } else {
            Ok(r as usize)
        }
    }
    fn fail(why: String) -> ! {
        println!("entropy-probe: FAILED: {why}");
        std::process::exit(1)
    }
    match std::env::args().nth(2).as_deref() {
        // The device gives 64 bytes every two seconds (max-bytes=, period=).
        Some("slow") => {
            // Take what it has given so far, without waiting.
            let mut small = [0u8; 16];
            let mut real = 0usize;
            for call in 0.. {
                match get(&mut small, GRND_NONBLOCK) {
                    Ok(n) => real += n,
                    Err(libc::EAGAIN) => break,
                    Err(e) => fail(format!("getrandom(GRND_NONBLOCK): errno {e}")),
                }
                if call == 200 {
                    fail(format!("getrandom(GRND_NONBLOCK) gave {real} bytes at once and never EAGAIN: the device cannot have given that many"));
                }
            }
            println!("entropy-probe: getrandom(GRND_NONBLOCK) is EAGAIN once the device has no more to give ({real} bytes first)");
            // A caller that says any bytes will do is not kept waiting.
            let t = Instant::now();
            let mut any = [0u8; 32];
            match get(&mut any, GRND_INSECURE) {
                Ok(32) if t.elapsed().as_millis() < 1000 => println!("entropy-probe: getrandom(GRND_INSECURE) gave 32 bytes at once"),
                r => fail(format!("getrandom(GRND_INSECURE): {r:?} after {} ms", t.elapsed().as_millis())),
            }
            // A plain call waits for the device, and only this thread waits.
            static TICKS: AtomicU64 = AtomicU64::new(0);
            std::thread::spawn(|| loop {
                std::thread::sleep(std::time::Duration::from_millis(10));
                TICKS.fetch_add(1, Ordering::Relaxed);
            });
            let t = Instant::now();
            let mut key = [0u8; 128];
            match get(&mut key, 0) {
                Ok(128) => {}
                r => fail(format!("getrandom of 128 bytes: {r:?}")),
            }
            let (ms, ticks) = (t.elapsed().as_millis(), TICKS.load(Ordering::Relaxed));
            println!("entropy-probe: 128 bytes took {ms} ms; another thread ran {ticks} times meanwhile");
            if ms < 1000 {
                fail(format!("128 bytes after {ms} ms: the device gives 64 every 2 s, so they are not all its bytes"));
            }
            if ticks < 20 {
                fail(format!("another thread ran only {ticks} times in {ms} ms: the wait held the core"));
            }
            if key.iter().all(|&b| b == 0) {
                fail(String::from("128 zero bytes"));
            }
            println!("entropy-probe: a plain getrandom waited for the device, and only its own thread waited");
        }
        // No entropy device: the seeded generator, and the core says so.
        Some("none") => {
            let (mut a, mut b) = ([0u8; 64], [0u8; 64]);
            match (get(&mut a, 0), get(&mut b, 0)) {
                (Ok(64), Ok(64)) if a != b => println!("entropy-probe: with no device getrandom gave 64 bytes twice, not the same"),
                r => fail(format!("getrandom with no device: {r:?}")),
            }
        }
        // An ordinary device: many calls from two threads at once. No eight
        // bytes may come out twice (each byte is given to one caller).
        Some("many") => {
            const CALLS: usize = 500;
            let t = Instant::now();
            let work = || {
                let mut out = Vec::with_capacity(CALLS * 32);
                let mut b = [0u8; 256];
                for _ in 0..CALLS {
                    match get(&mut b, 0) {
                        Ok(256) => out.extend(b.chunks(8).map(|c| u64::from_le_bytes(c.try_into().unwrap()))),
                        r => fail(format!("getrandom of 256 bytes: {r:?}")),
                    }
                }
                out
            };
            let other = std::thread::spawn(work);
            let mut all = work();
            all.extend(other.join().unwrap());
            let n = all.len();
            all.sort_unstable();
            all.dedup();
            println!("entropy-probe: {} bytes in {} calls took {} ms", n * 8, 2 * CALLS, t.elapsed().as_millis());
            if all.len() != n {
                fail(format!("{} of {n} eight-byte pieces came out more than once", n - all.len()));
            }
            println!("entropy-probe: two threads took {} bytes at once and no eight of them came out twice", n * 8);
        }
        other => fail(format!("no such mode {other:?}")),
    }
    std::process::exit(0)
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("fill") {
        fill();
    }
    if std::env::args().nth(1).as_deref() == Some("entropy") {
        entropy_probe();
    }
    if std::env::args().nth(1).as_deref() == Some("tenant") {
        tenant_probe();
    }
    if std::env::args().nth(1).as_deref() == Some("secrets") {
        secrets_probe();
    }
    if std::env::args().nth(1).as_deref() == Some("memprobe") {
        mem_probe();
    }
    if std::env::args().nth(1).as_deref() == Some("resprobe") {
        res_probe();
    }
    if std::env::args().nth(1).as_deref() == Some("crash") {
        crash_probe();
    }
    if std::env::args().nth(1).as_deref() == Some("clock") {
        clock_probe();
    }
    if std::env::args().nth(1).as_deref() == Some("scratch") {
        scratch_probe();
    }
    if std::env::args().nth(1).as_deref() == Some("slot") {
        slot_probe();
    }
    if std::env::args().nth(1).as_deref() == Some("timer") {
        timer_probe();
    }
    if std::env::args().nth(1).as_deref() == Some("spin") {
        spin_probe();
    }
    if std::env::args().nth(1).as_deref() == Some("persist") {
        persist();
    }
    if std::env::args().nth(1).as_deref() == Some("region") {
        region();
    }
    if std::env::args().nth(1).as_deref() == Some("volbench") {
        volbench();
    }
    if std::env::args().nth(1).as_deref() == Some("disk") {
        disk();
    }
    let t0 = Instant::now();
    let mut m = HashMap::new();
    for i in 0..1000u32 {
        m.insert(format!("key{i}"), vec![i; 16]);
    }
    let sum: u64 = m.values().map(|v| v.iter().map(|&x| x as u64).sum::<u64>()).sum();
    println!("hello from std: {} entries, checksum {sum}", m.len());
    let v: Vec<u8> = (0..100_000).map(|i| (i % 251) as u8).collect();
    println!("heap ok: {} bytes, elapsed {:?}", v.len(), t0.elapsed() > std::time::Duration::ZERO);
    // Linux-ABI pointer checks: each of these asks the core to touch memory
    // outside the app region (core code, the DMA buffers, device registers,
    // and a range that wraps), and must fail with EFAULT, not succeed.
    let efault = |what: &str, r: isize| {
        let e = std::io::Error::last_os_error().raw_os_error();
        assert!(r == -1 && e == Some(libc::EFAULT), "{what} was not refused: {r}, errno {e:?}");
        println!("refused: {what}");
    };
    unsafe {
        efault("write(1) from the core's code", libc::write(1, 0x4008_0000 as *const _, 64));
        efault("write(1) from device registers", libc::write(1, 0x0a00_0000 as *const _, 16));
        efault("write(1) over the end of app memory", libc::write(1, 0x4bff_fff0 as *const _, 0x40));
        efault("write(1) with a wrapping length", libc::write(1, 0x4800_0000 as *const _, usize::MAX - 8));
        // The system call itself: through libc the vDSO answers, and its
        // store into memory the process does not have faults at EL0, as on
        // Linux.
        efault("clock_gettime into the DMA region", libc::syscall(libc::SYS_clock_gettime, libc::CLOCK_MONOTONIC as libc::c_long, 0x4100_0000usize) as isize);
        efault("getrandom into the core's heap", libc::getrandom(0x4200_0000 as *mut _, 32, 0));
    }
    println!("all pointer checks held");
    let (mut a, mut b) = ([0u8; 64], [0u8; 64]);
    unsafe {
        assert_eq!(libc::getrandom(a.as_mut_ptr() as *mut _, 64, 0), 64);
        assert_eq!(libc::getrandom(b.as_mut_ptr() as *mut _, 64, 0), 64);
    }
    assert!(a != b && a.iter().any(|&x| x != 0), "getrandom gave the same or empty bytes");
    println!("getrandom ok: two different 64-byte reads");

    // The container's filesystem: a read-only base image plus an ephemeral
    // overlay, reached through ordinary std::fs.
    use std::fs;
    use std::io::{Read, Seek, SeekFrom, Write};
    assert_eq!(fs::read_to_string("/etc/motd").unwrap(), "container base image v1\n");
    assert_eq!(fs::read_to_string("/../../etc/./motd").unwrap(), "container base image v1\n", "paths cannot climb above the root");
    fs::create_dir("/tmp").unwrap();
    fs::write("/tmp/a.txt", b"hello overlay").unwrap();
    assert_eq!(fs::read("/tmp/a.txt").unwrap(), b"hello overlay");
    // writing a base file copies it up; the base image is never changed
    let mut f = fs::OpenOptions::new().read(true).write(true).open("/etc/motd").unwrap();
    f.seek(SeekFrom::Start(0)).unwrap();
    f.write_all(b"CHANGED").unwrap();
    f.seek(SeekFrom::Start(0)).unwrap();
    let mut s = String::new();
    f.read_to_string(&mut s).unwrap();
    assert!(s.starts_with("CHANGEDer base image"), "{s}");
    let mut names: Vec<String> = fs::read_dir("/").unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    assert_eq!(names, ["etc", "tmp"], "{names:?}");
    assert_eq!(fs::metadata("/tmp/a.txt").unwrap().len(), 13);
    // deleting a base file hides it (a whiteout); the base itself stays
    fs::remove_file("/etc/motd").unwrap();
    assert!(fs::read("/etc/motd").is_err());
    fs::remove_file("/tmp/a.txt").unwrap();
    assert!(fs::read("/tmp/a.txt").is_err());
    // limits: a file over the per-file cap, and a flood of files, are refused
    // The per-file cap is 8 MiB for a disk in the heap (src/files.rs
    // `SMALL_FILE`). Probe it at the boundary with a length and a one-byte
    // write, so the test spends none of the container's heap share on file
    // contents.
    {
        use std::os::unix::fs::FileExt;
        const MAX_FILE: u64 = 8 << 20;
        let f = fs::File::create("/tmp/big").unwrap();
        assert!(f.set_len(MAX_FILE + 1).is_err(), "a file longer than 8 MiB accepted (set_len)");
        assert!(f.write_at(b"x", MAX_FILE).is_err(), "a file longer than 8 MiB accepted (write past the cap)");
        f.set_len(MAX_FILE).unwrap();
        assert_eq!(f.metadata().unwrap().len(), MAX_FILE);
        drop(f);
        fs::remove_file("/tmp/big").unwrap();
    }
    let mut refused = 0;
    // 128 files and directories at most (src/files.rs `MAX_ENTRIES`)
    for i in 0..200 {
        if fs::write(format!("/tmp/f{i}"), b"x").is_err() {
            refused += 1;
        }
    }
    assert!(refused > 0, "no limit on the number of files");
    println!("filesystem ok: base image, overlay, copy-up, whiteout, limits ({refused} creates refused)");

    // The core's heap is shared by every container, so nothing one app does
    // may use it up. One write of 8 MiB is cut short (the core copies at most
    // 64 KiB per call), and growing, shrinking and deleting a 4 MiB file over
    // and over must not leak: before the fix, each round left about 8 MiB of
    // the core's 64 MiB heap behind and the machine stopped within 8 rounds.
    for i in 0..200 {
        let _ = fs::remove_file(format!("/tmp/f{i}"));
    }
    let huge = vec![7u8; 8 << 20];
    let fd = fs::File::create("/tmp/huge").unwrap();
    let n = unsafe { libc::write(std::os::fd::AsRawFd::as_raw_fd(&fd), huge.as_ptr() as *const _, huge.len()) };
    assert!(n > 0 && (n as usize) <= 64 << 10, "one write moved {n} bytes");
    drop(fd);
    fs::remove_file("/tmp/huge").unwrap();
    let four = vec![3u8; 4 << 20];
    for round in 0..24 {
        fs::write("/tmp/churn", &four).unwrap_or_else(|e| panic!("round {round}: {e}"));
        let f = fs::OpenOptions::new().write(true).open("/tmp/churn").unwrap();
        f.set_len(0).unwrap();
        f.set_len(3 << 20).unwrap();
        drop(f);
        fs::remove_file("/tmp/churn").unwrap();
    }
    println!("core heap ok: a write of 8 MiB moved {n} bytes; 24 rounds of a 4 MiB file grown, shrunk and deleted");
    std::process::exit(0)
}

/// `hello fill`: write files until the filesystem refuses, then delete them
/// and start over, forever. Under a small `heap=` share the core runs out of
/// this container's share long before the 16 MiB overlay limit (guest/heap.sh).
fn fill() -> ! {
    let chunk = vec![0x5au8; 256 << 10];
    println!("fill: writing files until something gives");
    loop {
        let mut n = 0;
        while std::fs::write(format!("/f{n}"), &chunk).is_ok() {
            n += 1;
        }
        println!("fill: {n} files of 256 KiB, then refused");
        for i in 0..n {
            let _ = std::fs::remove_file(format!("/f{i}"));
        }
    }
}

/// `hello tenant NAME PORT,PORT,...`: take UDP sockets, TCP listeners on the
/// given ports and 64 KiB files until each is refused, report how many it
/// got, then hold them (guest/tenants.sh checks the totals per tenant).
/// `hello memprobe NAME MIB`: map MIB MiB of anonymous memory, write every
/// page and read it back; then the same through the Rust allocator; then ask
/// the core to read from just past the end of a one-unit window. Exit.
fn mem_probe() -> ! {
    let a: Vec<String> = std::env::args().collect();
    let (name, mib): (&str, usize) = (&a[2], a[3].parse().unwrap());
    let len = mib << 20;
    let p = unsafe { libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0) };
    if p == libc::MAP_FAILED {
        println!("mem-probe {name}: mmap {mib} MiB refused (errno {:?})", std::io::Error::last_os_error().raw_os_error());
    } else {
        let s = unsafe { std::slice::from_raw_parts_mut(p as *mut u64, len / 8) };
        for (i, w) in s.iter_mut().enumerate().step_by(512) {
            *w = i as u64 ^ 0x5a5a;
        }
        let ok = s.iter().enumerate().step_by(512).all(|(i, &w)| w == i as u64 ^ 0x5a5a);
        println!("mem-probe {name}: mmap {mib} MiB at {:#x}, every page written and read back: {ok}", p as usize);
        // The core reads the app's buffer for it: so it must be able to
        // reach the units past the first, through this process's tables.
        let end = unsafe { (p as *const u8).add(len - 16) };
        let r = unsafe { libc::write(1, end as *const _, 16) };
        println!("\nmem-probe {name}: write from the end of the mapping: {r}");
        unsafe { libc::munmap(p, len) };
        let v: Vec<u8> = vec![7u8; len / 2];
        println!("mem-probe {name}: a Vec of {} MiB: {}", mib / 2, v.iter().step_by(4096).all(|&b| b == 7));
    }
    let r = unsafe { libc::write(1, 0x4c00_0000 as *const _, 16) };
    println!("mem-probe {name}: write from 0x4c000000: {r} errno {:?}", std::io::Error::last_os_error().raw_os_error());
    std::process::exit(0)
}

/// `hello resprobe NAME MIB [THREADS]`: how much of the machine this
/// process can use, and how fast. Memory: map MIB MiB, write every word
/// and read it back, timed. The disk, if the process has a volume
/// (`/data`): write 1 MiB, fsync, read it back, timed. Then, with THREADS
/// over 1, the CPU: the same work on one thread, then on THREADS at once
/// (the speed-up says how many cores ran them). Exit.
fn res_probe() -> ! {
    let a: Vec<String> = std::env::args().collect();
    let name = a.get(2).cloned().unwrap_or_default();
    let mib: usize = a.get(3).and_then(|m| m.parse().ok()).unwrap_or(64);
    let threads: usize = a.get(4).and_then(|t| t.parse().ok()).unwrap_or(1).clamp(1, 16);
    // A system call every so often: the core's watchdog wants one every
    // 3 s of CPU time, and emulated (TCG) runs are slow.
    fn work(n: u64) -> u64 {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for i in 0..n {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            if i % (1 << 22) == 0 {
                unsafe { libc::sched_yield() };
            }
        }
        x
    }
    let len = mib << 20;
    let p = unsafe { libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0) };
    if p == libc::MAP_FAILED {
        println!("res-probe {name}: memory: mmap {mib} MiB refused (errno {:?})", std::io::Error::last_os_error().raw_os_error());
    } else {
        let s = unsafe { std::slice::from_raw_parts_mut(p as *mut u64, len / 8) };
        const CHUNK: usize = 8 << 20; // words: 64 MiB, then a system call
        let t = Instant::now();
        for (c, part) in s.chunks_mut(CHUNK).enumerate() {
            for (i, w) in part.iter_mut().enumerate() {
                *w = (c * CHUNK + i) as u64 ^ 0x5a5a_5a5a;
            }
            unsafe { libc::sched_yield() };
        }
        let wt = t.elapsed().as_secs_f64();
        let t = Instant::now();
        let mut ok = true;
        for (c, part) in s.chunks(CHUNK).enumerate() {
            ok &= part.iter().enumerate().all(|(i, &w)| w == (c * CHUNK + i) as u64 ^ 0x5a5a_5a5a);
            unsafe { libc::sched_yield() };
        }
        let rt = t.elapsed().as_secs_f64();
        println!(
            "res-probe {name}: memory {mib} MiB at {:#x}, every word written and read back: {ok}; write {:.0} MiB/s, read {:.0} MiB/s",
            p as usize,
            mib as f64 / wt.max(1e-9),
            mib as f64 / rt.max(1e-9)
        );
        unsafe { libc::munmap(p, len) };
    }
    if std::path::Path::new("/data").is_dir() {
        use std::io::{Read, Write};
        // 1 MiB: the file is held in the process's share of the core's heap
        // until it is saved, and seven processes share it here.
        let blob: Vec<u8> = (0..1usize << 20).map(|i| (i * 7 + i / 4096) as u8).collect();
        let t = Instant::now();
        let w = std::fs::File::create("/data/res-probe").and_then(|mut f| {
            f.write_all(&blob)?;
            f.sync_all()
        });
        let wt = t.elapsed().as_secs_f64();
        let t = Instant::now();
        let mut back = Vec::new();
        let r = std::fs::File::open("/data/res-probe").and_then(|mut f| f.read_to_end(&mut back));
        let rt = t.elapsed().as_secs_f64();
        match (w, r) {
            (Ok(()), Ok(_)) => println!(
                "res-probe {name}: disk 1 MiB written and synced to the volume in {wt:.3} s ({:.1} MiB/s), read back {} in {rt:.3} s",
                1.0 / wt.max(1e-9),
                if back == blob { "intact" } else { "WRONG" }
            ),
            (w, r) => println!("res-probe {name}: disk: write {w:?}, read {r:?}"),
        }
    } else {
        println!("res-probe {name}: disk: no volume (/data)");
    }
    const OPS: u64 = 40_000_000;
    if threads > 1 {
        // One thread, then THREADS, three times over; the best of each. The
        // other processes of the test are busy at first (memory), so this
        // comes last, and the best rounds are the quietest.
        let (mut one, mut all) = (f64::MAX, f64::MAX);
        for _ in 0..3 {
            let t = Instant::now();
            std::hint::black_box(work(OPS));
            one = one.min(t.elapsed().as_secs_f64());
            let t = Instant::now();
            let hs: Vec<_> = (0..threads).map(|_| std::thread::spawn(|| std::hint::black_box(work(OPS)))).collect();
            for h in hs {
                let _ = h.join();
            }
            all = all.min(t.elapsed().as_secs_f64());
        }
        let speedup = threads as f64 * one / all.max(1e-9);
        let busy = if speedup > threads as f64 * 1.15 { " (more than one per thread: the machine was busy when one thread ran)" } else { "" };
        println!("res-probe {name}: cpu {threads} threads did {threads}x the work of one in {all:.2} s (one: {one:.2} s, best of 3): {speedup:.2}x one thread{busy}, {:.0} M ops/s in all", threads as f64 * OPS as f64 / all.max(1e-9) / 1e6);
    }
    std::process::exit(0)
}

/// `hello secrets NAME T OTHER`: print the environment it was given, read
/// its own tenant's secret and try another tenant's, then exit.
fn secrets_probe() -> ! {
    let a: Vec<String> = std::env::args().collect();
    let (name, own, other) = (&a[2], &a[3], &a[4]);
    let mut vars: Vec<(String, String)> = std::env::vars().collect();
    vars.sort();
    let total: usize = vars.iter().map(|(k, v)| k.len() + v.len() + 1).sum();
    for (k, v) in vars.iter().filter(|(k, _)| !k.starts_with("BIG")) {
        println!("secrets-probe {name}: env {k}={v}");
    }
    println!("secrets-probe {name}: {} variables, {total} bytes", vars.len());
    let read = |p: &str| std::fs::read_to_string(p).map(|s| s.trim().to_string()).map_err(|e| e.raw_os_error().unwrap_or(0));
    println!("secrets-probe {name}: own {:?}", read(&format!("/secrets/{own}/db")));
    println!("secrets-probe {name}: other {:?}", read(&format!("/secrets/{other}/db")));
    let mut seen: Vec<String> = std::fs::read_dir("/secrets").map(|d| d.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
    seen.sort();
    println!("secrets-probe {name}: listing {seen:?}");
    std::process::exit(0)
}

fn tenant_probe() -> ! {
    let args: Vec<String> = std::env::args().collect();
    let name = args.get(2).cloned().unwrap_or_default();
    let ports: Vec<u16> = args.get(3).map_or(Vec::new(), |l| l.split(',').filter_map(|p| p.parse().ok()).collect());
    let mut udp = Vec::new();
    while let Ok(s) = std::net::UdpSocket::bind("0.0.0.0:0") {
        udp.push(s);
        if udp.len() >= 64 {
            break;
        }
    }
    let mut tcp = Vec::new();
    for p in ports {
        match std::net::TcpListener::bind(("0.0.0.0", p)) {
            Ok(l) => tcp.push(l),
            Err(_) => break,
        }
    }
    let chunk = vec![0x5au8; 64 << 10];
    let mut files = 0;
    while files < 1024 && std::fs::write(format!("/t{files}"), &chunk).is_ok() {
        files += 1;
    }
    println!("tenant-probe {name}: udp={} listeners={} disk={} KiB", udp.len(), tcp.len(), files * 64);
    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}

/// `hello persist`: a counter in `/data`, the process's persistent volume
/// (guest/persist.sh). Each start reads it, writes the next value to a
/// temporary file, renames it over the counter and fsyncs. A file written
/// without fsync must not survive a crash. On the first value of a boot it
/// crashes on purpose (the core restarts it), on the second it exits.
fn persist() -> ! {
    use std::io::Write;
    let n: u64 = std::fs::read_to_string("/data/count").ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    let unsynced = std::fs::metadata("/data/unsynced").is_ok();
    let dir = std::fs::read_to_string("/data/d/f").unwrap_or_default();
    println!("persist: count={n} unsynced={unsynced} dir={dir:?}");
    std::fs::create_dir_all("/data/d").unwrap();
    std::fs::write("/data/d/f", b"kept").unwrap();
    // Too big for the 64 KiB volume: the write fits in memory, the sync does not.
    std::fs::write("/data/big", vec![1u8; 100 << 10]).unwrap();
    let f = std::fs::File::open("/data/big").unwrap();
    let e = f.sync_all().err().and_then(|e| e.raw_os_error());
    println!("persist: sync with 100 KiB in a 64 KiB volume: errno {e:?}");
    drop(f);
    std::fs::remove_file("/data/big").unwrap();
    let mut t = std::fs::File::create("/data/count.tmp").unwrap();
    write!(t, "{}", n + 1).unwrap();
    drop(t);
    std::fs::rename("/data/count.tmp", "/data/count").unwrap();
    std::fs::File::open("/data/count").unwrap().sync_all().unwrap();
    println!("persist: saved count={}", n + 1);
    std::fs::write("/data/unsynced", b"lost on a crash").unwrap();
    if std::env::args().nth(2).as_deref() == Some("crash") && !std::path::Path::new("/tmp/again").exists() && n % 2 == 0 {
        panic!("persist: crash on purpose after saving {}", n + 1);
    }
    std::process::exit(0)
}

/// The byte at `i` of run `run`'s pattern.
fn pat(run: u64, i: u64) -> u8 {
    (i.wrapping_mul(2654435761).wrapping_add(run.wrapping_mul(97)) >> 7) as u8
}

/// `region [crash]`: the raw disk region, `/dev/region` (`region=8`, 8 MiB).
/// Each run checks what the run before wrote (its number is in the first
/// block), then writes its own pattern at unaligned and large offsets,
/// checks the edges of the region, syncs, and times sequential and
/// random writes against the disk.
fn region() -> ! {
    use std::os::unix::fs::FileExt;
    fn fail(why: String) -> ! {
        println!("region: FAILED: {why}");
        std::process::exit(1)
    }
    let f = std::fs::OpenOptions::new().read(true).write(true).open("/dev/region").unwrap_or_else(|e| fail(format!("open: {e}")));
    let size = f.metadata().unwrap().len();
    // Where each run's pattern goes: across block edges, and a large run.
    let spans: [(u64, u64); 3] = [(3 * 4096 + 100, 10_000), (1 << 20, 3 << 20), (5 * 4096 - 7, 7)];
    let mut sb = [0u8; 16];
    f.read_exact_at(&mut sb, 0).unwrap_or_else(|e| fail(format!("read the first block: {e}")));
    let prev = if &sb[..8] == b"REGION01" { u64::from_le_bytes(sb[8..16].try_into().unwrap()) } else { 0 };
    if prev > 0 {
        for &(off, len) in &spans {
            let mut b = vec![0u8; len as usize];
            f.read_exact_at(&mut b, off).unwrap_or_else(|e| fail(format!("read {len} at {off}: {e}")));
            if let Some(i) = (0..len).find(|&i| b[i as usize] != pat(prev, off + i)) {
                fail(format!("run {prev}'s byte at {} came back wrong", off + i));
            }
        }
        // The bytes around the unaligned span were kept (read-modify-write).
        let mut b = [0u8; 100];
        f.read_exact_at(&mut b, 3 * 4096).unwrap();
        if b.iter().any(|&x| x != 0xa5) {
            fail(format!("the 100 bytes before an unaligned write were not kept: {:02x?}", &b[..8]));
        }
    }
    println!("region: size={size} previous run={prev}");
    let run = prev + 1;
    for &(off, len) in &spans {
        let b: Vec<u8> = (0..len).map(|i| pat(run, off + i)).collect();
        f.write_all_at(&b, off).unwrap_or_else(|e| fail(format!("write {len} at {off}: {e}")));
    }
    // The edges: a write that passes the end is cut short, one at the end is
    // refused, and a read there finds nothing.
    let n = f.write_at(&[0xa5; 100], size - 10).unwrap_or_else(|e| fail(format!("write over the end: {e}")));
    let at_end = f.write_at(&[1], size).err().and_then(|e| e.raw_os_error());
    let mut b = [0u8; 10];
    let r = f.read_at(&mut b, size).unwrap();
    println!("region: past the end: write {n} of 100, write at the end errno {at_end:?}, read {r}");
    f.sync_all().unwrap_or_else(|e| fail(format!("fsync: {e}")));
    let mut sb = *b"REGION01\0\0\0\0\0\0\0\0";
    sb[8..].copy_from_slice(&run.to_le_bytes());
    f.write_all_at(&sb, 0).unwrap();
    f.sync_all().unwrap();
    println!("region: saved run {run}");
    if std::env::args().nth(2).as_deref() == Some("crash") && run == 1 {
        panic!("region: crash on purpose after run {run}");
    }
    if std::env::args().nth(2).as_deref() == Some("bench") {
        region_bench(&f, size);
    }
    std::process::exit(0)
}

fn region_bench(f: &std::fs::File, size: u64) {
    use std::os::unix::fs::FileExt;
    let t = Instant::now();
    // Sequential: 4 MiB from 4 MiB on, in 1 MiB writes, then one sync.
    let buf = vec![0x5au8; 1 << 20];
    for i in 0..4u64 {
        f.write_all_at(&buf, (4 << 20) + i * (1 << 20)).unwrap();
    }
    f.sync_all().unwrap();
    let w = t.elapsed();
    let t = Instant::now();
    let mut rb = vec![0u8; 1 << 20];
    for i in 0..4u64 {
        f.read_exact_at(&mut rb, (4 << 20) + i * (1 << 20)).unwrap();
    }
    let r = t.elapsed();
    // 4 KiB writes at scattered blocks, each made stable (fdatasync), for 2 s.
    let blocks = (size / 4096).max(1);
    let b4 = [0x33u8; 4096];
    let t = Instant::now();
    let mut n = 0u64;
    while t.elapsed().as_millis() < 2000 {
        let blk = (n.wrapping_mul(2654435761) >> 3) % blocks;
        f.write_all_at(&b4, blk * 4096).unwrap();
        f.sync_data().unwrap();
        n += 1;
    }
    let s = t.elapsed().as_secs_f64();
    println!(
        "region-bench: sequential write+sync {:.1} MiB/s, sequential read {:.1} MiB/s, 4 KiB write+fdatasync {:.0}/s",
        4.0 / w.as_secs_f64(),
        4.0 / r.as_secs_f64(),
        n as f64 / s
    );
}

/// `disk`: the raw region (`region=` at least 16 MiB) across boots of one
/// machine, as on an AWS instance stopped and started with its data volume
/// (images/graviton.sh disk, lab-aws boot-native). Each run checks the
/// 2 MiB pattern the run before left at 1 MiB, and its number in the first
/// block; writes its own, syncs, then its number, syncs; and then times the
/// disk in the region from 8 MiB on, which the pattern never uses. A blank
/// disk is run 0.
fn disk() -> ! {
    use std::os::unix::fs::FileExt;
    fn fail(why: String) -> ! {
        println!("disk: FAILED: {why}");
        std::process::exit(1)
    }
    let f = std::fs::OpenOptions::new().read(true).write(true).open("/dev/region").unwrap_or_else(|e| fail(format!("open: {e}")));
    let size = f.metadata().unwrap().len();
    if size < 16 << 20 {
        fail(format!("the region is {size} bytes, not 16 MiB or more"));
    }
    let (off, len) = (1u64 << 20, 2u64 << 20);
    let mut sb = [0u8; 16];
    f.read_exact_at(&mut sb, 0).unwrap_or_else(|e| fail(format!("read the first block: {e}")));
    let prev = if &sb[..8] == b"LABDISK1" { u64::from_le_bytes(sb[8..16].try_into().unwrap()) } else { 0 };
    if prev > 0 {
        let mut b = vec![0u8; len as usize];
        f.read_exact_at(&mut b, off).unwrap_or_else(|e| fail(format!("read the pattern: {e}")));
        if let Some(i) = (0..len).find(|&i| b[i as usize] != pat(prev, off + i)) {
            fail(format!("run {prev}'s byte at {} came back wrong", off + i));
        }
    }
    let run = prev + 1;
    let b: Vec<u8> = (0..len).map(|i| pat(run, off + i)).collect();
    f.write_all_at(&b, off).unwrap_or_else(|e| fail(format!("write the pattern: {e}")));
    f.sync_all().unwrap_or_else(|e| fail(format!("fsync: {e}")));
    let mut sb = *b"LABDISK1\0\0\0\0\0\0\0\0";
    sb[8..].copy_from_slice(&run.to_le_bytes());
    f.write_all_at(&sb, 0).unwrap_or_else(|e| fail(format!("write the first block: {e}")));
    f.sync_all().unwrap_or_else(|e| fail(format!("fsync: {e}")));
    if prev > 0 {
        println!("disk: run {prev}'s 2 MiB came back whole; saved run {run} (region {} MiB)", size >> 20);
    } else {
        println!("disk: a blank region; saved run {run} (region {} MiB)", size >> 20);
    }
    // Timings, from 8 MiB on: 4 MiB in 1 MiB writes and one sync, read
    // back; then 4 KiB writes at scattered blocks, each made stable, for 2 s.
    let base = 8u64 << 20;
    let t = Instant::now();
    let buf = vec![0x5au8; 1 << 20];
    for i in 0..4u64 {
        f.write_all_at(&buf, base + i * (1 << 20)).unwrap();
    }
    f.sync_all().unwrap();
    let w = t.elapsed();
    let t = Instant::now();
    let mut rb = vec![0u8; 1 << 20];
    for i in 0..4u64 {
        f.read_exact_at(&mut rb, base + i * (1 << 20)).unwrap();
    }
    let r = t.elapsed();
    let blocks = ((size - base) / 4096).max(1);
    let b4 = [0x33u8; 4096];
    let t = Instant::now();
    let mut n = 0u64;
    let mut worst = std::time::Duration::ZERO;
    while t.elapsed().as_millis() < 2000 {
        let blk = (n.wrapping_mul(2654435761) >> 3) % blocks;
        let one = Instant::now();
        f.write_all_at(&b4, base + blk * 4096).unwrap();
        f.sync_data().unwrap();
        worst = worst.max(one.elapsed());
        n += 1;
    }
    let s = t.elapsed().as_secs_f64();
    println!(
        "disk-bench: sequential write+sync {:.1} MiB/s, sequential read {:.1} MiB/s, 4 KiB write+fdatasync {:.0}/s (slowest {:.2} ms)",
        4.0 / w.as_secs_f64(),
        4.0 / r.as_secs_f64(),
        n as f64 / s,
        worst.as_secs_f64() * 1000.0
    );
    std::process::exit(0)
}

/// `volbench`: what the `/data` volume costs per sync, for comparison: a
/// 4 KiB append and an fsync, for 2 s, beside 256 KiB of other files.
fn volbench() -> ! {
    use std::io::Write;
    std::fs::write("/data/other", vec![7u8; 256 << 10]).unwrap();
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open("/data/log").unwrap();
    let b4 = [0x33u8; 4096];
    let t = Instant::now();
    let mut n = 0u64;
    while t.elapsed().as_millis() < 2000 {
        f.write_all(&b4).unwrap();
        f.sync_data().unwrap();
        n += 1;
        if n % 16 == 0 {
            // keep /data from growing past the volume
            f.set_len(0).unwrap();
        }
    }
    println!("volbench: /data 4 KiB append+fsync {:.0}/s", n as f64 / t.elapsed().as_secs_f64());
    std::process::exit(0)
}
