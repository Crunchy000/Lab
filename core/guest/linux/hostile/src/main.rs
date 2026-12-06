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
        Some("idle") => idle(),
        other => {
            println!("hostile: no such mode {other:?}");
            std::process::exit(2)
        }
    }
}
