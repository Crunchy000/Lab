//! A container that tries to stop the whole machine, one way per mode.
//!
//! Each mode is a way one container could once take every other container
//! down with it: a call that made the core ask its heap for more, in one
//! step, than the caller's share and its reserve segment hold (found in the
//! proof review, December 2026). `guest/hostile.sh` runs each next to a web
//! server that must keep answering.
use std::io::Write;

fn arg(n: usize) -> Option<String> {
    std::env::args().nth(n)
}

fn num(n: usize, default: u64) -> u64 {
    arg(n).and_then(|s| s.parse().ok()).unwrap_or(default)
}

/// Write files of 1 MiB under `dir`, 64 KiB a call (the most the core
/// takes in one write), `limit` bytes in all or until the core refuses (the
/// overlay's cap: three quarters of this container's share of the core's
/// heap unless `disk=` says otherwise). How many bytes went in.
fn fill(dir: &str, limit: Option<u64>) -> u64 {
    let chunk = vec![0x5au8; 64 << 10];
    let mut total = 0u64;
    'files: for f in 0..120 {
        let Ok(mut file) = std::fs::File::create(format!("{dir}/fill{f}")) else { break };
        for _ in 0..16 {
            if limit.is_some_and(|l| total >= l) {
                break 'files;
            }
            match file.write(&chunk) {
                Ok(n) if n > 0 => total += n as u64,
                _ => break 'files,
            }
        }
    }
    total
}

/// `unknown N`: N distinct system call numbers the core does not know.
fn unknown() -> ! {
    let count = num(2, 200_000);
    for i in 0..count {
        unsafe { libc::syscall(100_000 + i as libc::c_long) };
    }
    println!("hostile unknown: done, {count} distinct numbers tried");
    idle()
}

/// `fsync [BYTES]`: say what /data held at the start, write files there
/// (BYTES, or until the core refuses), then ask for it to be saved to the
/// volume. (Any fsync saves /data, so a file elsewhere will do if /data is
/// not there.)
fn fsync() -> ! {
    let held = std::fs::metadata("/data/fill0").map(|m| m.len()).ok();
    println!("hostile fsync: /data/fill0 held {held:?} at the start");
    let all: u64 = (0..120).map_while(|f| std::fs::metadata(format!("/data/fill{f}")).ok()).map(|m| m.len()).sum();
    println!("hostile fsync: /data held {all} bytes at the start");
    let total = fill("/data", arg(2).and_then(|s| s.parse().ok()));
    println!("hostile fsync: /data holds {total} bytes; syncing");
    let r = std::fs::File::open("/data/fill0").or_else(|_| std::fs::File::create("/probe")).and_then(|f| f.sync_all());
    println!("hostile fsync: done, errno {:?}", r.err().and_then(|e| e.raw_os_error()).unwrap_or(0));
    idle()
}

/// `load TARGET LEN`: use up most of this container's share of the core's
/// heap with files, then pass LOAD a program of LEN bytes for TARGET.
fn load() -> ! {
    const SYS_LOAD: libc::c_long = 0x1200;
    let target = num(2, 1) as usize;
    let len = num(3, 3 << 20) as usize;
    let total = fill("", None);
    println!("hostile load: its files hold {total} bytes; calling LOAD with {len} bytes");
    let image = vec![0u8; len];
    let r = unsafe { libc::syscall(SYS_LOAD, target, image.as_ptr() as usize, len) };
    let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    println!("hostile load: done, LOAD returned {r}, errno {e}");
    idle()
}

/// `protect ADDR`: this process has a scratch region (`scratch=`) that
/// starts at ADDR (hex): the core keeps its files' bytes there, in the
/// process's own memory. Take the first page away from itself, then write a
/// file, which makes the core touch that page.
fn protect() -> ! {
    let addr = arg(2).and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()).unwrap_or(0);
    let r = unsafe { libc::mprotect(addr as *mut libc::c_void, 4096, libc::PROT_NONE) };
    let e = if r == 0 { 0 } else { std::io::Error::last_os_error().raw_os_error().unwrap_or(0) };
    println!("hostile protect: mprotect({addr:#x}, 4096, PROT_NONE) returned {r}, errno {e}");
    let total = fill("", Some(1 << 20));
    println!("hostile protect: done, wrote {total} bytes of files afterwards");
    idle()
}

/// `sparse MIB FILES`: grow a file to MIB MiB of zeros and cut it back to
/// nothing, FILES files over. The bytes are holes and take no memory, but
/// the core keeps a table of each file's pieces.
fn sparse() -> ! {
    let (mib, files) = (num(2, 255), num(3, 12));
    let mut errs = 0;
    for f in 0..files {
        let Ok(file) = std::fs::File::create(format!("/sparse{f}")) else {
            errs += 1;
            continue;
        };
        if file.set_len(mib << 20).is_err() || file.set_len(0).is_err() {
            errs += 1;
        }
    }
    println!("hostile sparse: done, {files} files grown to {mib} MiB and cut back, {errs} errors");
    idle()
}

/// `crash SECS`: fault at once, at every start until the machine has been up
/// SECS seconds; then say so and stay alive. With `backoff=off` on its command
/// line every fault is a restart at once: the core wipes this container's
/// memory and loads it again, on whichever core it was running on.
///
/// Every run leaves a marker at the far bottom of its 1 MiB stack, where
/// nothing else reaches, and every run looks there first: memory is wiped
/// before a run gets it, so the last run's marker must be gone.
fn crash() -> ! {
    const MARKER: u64 = 0x6d61_726b_6572_2121;
    let secs = num(2, 5);
    let spot = (&secs as *const u64 as usize & !0xf_ffff) as *mut u64;
    let found = unsafe { std::ptr::read_volatile(spot) };
    if found != 0 {
        println!("hostile crash: FAIL: this run found {found:#x} at {spot:p}, where the last run left its marker: its memory was not wiped");
        idle()
    }
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if (ts.tv_sec as u64) < secs {
        unsafe { std::ptr::write_volatile(spot, MARKER) };
        if unsafe { std::ptr::read_volatile(spot) } != MARKER {
            println!("hostile crash: FAIL: the marker did not stay at {spot:p}");
            idle()
        }
        // A sleep first, so that whichever core is free takes this thread up
        // again: the crashes are spread over the cores. Then a write to an
        // address no container has: the core ends this run there.
        std::thread::sleep(std::time::Duration::from_millis(1));
        unsafe { std::ptr::write_volatile(8 as *mut u8, 0) };
    }
    println!("hostile crash: done, it crashed at every start until {secs} s after boot, and no run found the marker of the one before");
    idle()
}

/// Stay alive, quietly (a control task's target, or after a mode is done).
fn idle() -> ! {
    loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

fn main() {
    match arg(1).as_deref() {
        Some("unknown") => unknown(),
        Some("fsync") => fsync(),
        Some("load") => load(),
        Some("protect") => protect(),
        Some("sparse") => sparse(),
        Some("crash") => crash(),
        Some("idle") => idle(),
        other => {
            println!("hostile: no such mode {other:?}");
            std::process::exit(2)
        }
    }
}
