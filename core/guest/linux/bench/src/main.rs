//! Micro-benchmarks for comparing the isolation core with Linux (a plain
//! process and a Docker container) on the same binary: syscall cost, file
//! I/O, page faults, threads, a futex handoff and CPU work. Nothing here
//! knows where it runs. Each result is one line, `result <name> <value> <unit>`,
//! and the last line is `bench: done`.
//!
//! Arguments: `threads=N` also runs the CPU work on N threads at once (the
//! core needs `cores=N` on the command line to give it N cores).

use std::hint::black_box;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

fn result(name: &str, v: f64, unit: &str) {
    println!("result {name} {v:.3} {unit}");
}

/// Best of `reps` timings of `f`, in seconds: the least disturbed run.
fn best<F: FnMut()>(reps: usize, mut f: F) -> f64 {
    (0..reps)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed().as_secs_f64()
        })
        .fold(f64::INFINITY, f64::min)
}

/// A fixed integer workload: no memory traffic, no syscalls.
fn cpu_work(iters: u64) -> u64 {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut acc = 0u64;
    for i in 0..iters {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        acc = acc.wrapping_add(x.rotate_left((i & 63) as u32));
    }
    acc
}

fn main() {
    let threads: usize = std::env::args()
        .find_map(|a| a.strip_prefix("threads=").and_then(|v| v.parse().ok()))
        .unwrap_or(0);

    // CPU: the control. Both sides run the same instructions on the same
    // emulated CPU, so this should match; if it does not, the clock does not.
    const CPU_ITERS: u64 = 20_000_000;
    let t = best(3, || {
        black_box(cpu_work(black_box(CPU_ITERS)));
    });
    result("cpu_single", CPU_ITERS as f64 / t / 1e6, "Miter/s");

    // A trivial syscall (getpid: no vDSO shortcut on either side; musl does not cache it).
    const N: usize = 20_000;
    let t = best(5, || {
        for _ in 0..N {
            black_box(unsafe { libc::syscall(libc::SYS_getpid) });
        }
    });
    result("syscall_getpid", t / N as f64 * 1e9, "ns");

    // clock_gettime as the app sees it (Linux answers in the vDSO, without a syscall).
    let t = best(5, || {
        for _ in 0..N {
            black_box(Instant::now());
        }
    });
    result("clock_gettime", t / N as f64 * 1e9, "ns");

    // Files, in the container's own writable filesystem.
    let dir = "/scratch";
    let _ = std::fs::create_dir(dir);
    let path = format!("{dir}/big");
    const CHUNK: usize = 4096;
    const FILE: usize = 4 << 20;
    let buf = vec![0x5au8; CHUNK];
    let t = best(3, || {
        let mut f = std::fs::File::create(&path).unwrap();
        for _ in 0..FILE / CHUNK {
            f.write_all(&buf).unwrap();
        }
    });
    result("file_write_4k", FILE as f64 / t / 1e6, "MB/s");
    let mut rbuf = vec![0u8; CHUNK];
    let t = best(3, || {
        let mut f = std::fs::File::open(&path).unwrap();
        while f.read(&mut rbuf).unwrap() > 0 {}
    });
    result("file_read_4k", FILE as f64 / t / 1e6, "MB/s");
    let mut f = std::fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
    const SEEKS: usize = 2000;
    let t = best(3, || {
        let mut x = 12345u64;
        for _ in 0..SEEKS {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            f.seek(SeekFrom::Start((x >> 33) % (FILE as u64 - 512))).unwrap();
            f.read_exact(&mut rbuf[..512]).unwrap();
        }
    });
    result("file_random_read_512", t / SEEKS as f64 * 1e6, "us");
    drop(f);
    std::fs::remove_file(&path).unwrap();
    const SMALL: usize = 200;
    let t = best(3, || {
        for i in 0..SMALL {
            let p = format!("{dir}/s{i}");
            std::fs::write(&p, &buf[..1024]).unwrap();
            std::fs::remove_file(&p).unwrap();
        }
    });
    result("file_create_write_unlink", t / SMALL as f64 * 1e6, "us");
    let t = best(3, || {
        for _ in 0..SMALL {
            black_box(std::fs::File::open("/etc/hosts").unwrap());
        }
    });
    result("file_open_close", t / SMALL as f64 * 1e6, "us");

    // Memory: map 1 MiB, touch every page, unmap.
    const MAP: usize = 1 << 20;
    const ROUNDS: usize = 20;
    let t = best(3, || {
        for _ in 0..ROUNDS {
            unsafe {
                let p = libc::mmap(std::ptr::null_mut(), MAP, libc::PROT_READ | libc::PROT_WRITE,
                                   libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0) as *mut u8;
                assert!(p as isize != -1);
                for o in (0..MAP).step_by(4096) {
                    p.add(o).write_volatile(1);
                }
                libc::munmap(p as *mut libc::c_void, MAP);
            }
        }
    });
    result("mmap_touch_page", t / (ROUNDS * MAP / 4096) as f64 * 1e9, "ns");

    // Threads: spawn and join.
    const SPAWNS: usize = 100;
    let t = best(3, || {
        for _ in 0..SPAWNS {
            std::thread::spawn(|| black_box(1)).join().unwrap();
        }
    });
    result("thread_spawn_join", t / SPAWNS as f64 * 1e6, "us");

    // Futex handoff: two threads pass a token back and forth (Mutex + Condvar).
    const ROUNDTRIPS: usize = 2000;
    let pair = Arc::new((Mutex::new(0usize), Condvar::new()));
    let p2 = pair.clone();
    let other = std::thread::spawn(move || {
        let (m, c) = &*p2;
        let mut g = m.lock().unwrap();
        loop {
            while *g % 2 == 0 {
                g = c.wait(g).unwrap();
            }
            if *g >= 2 * ROUNDTRIPS + 1 {
                return;
            }
            *g += 1;
            c.notify_one();
        }
    });
    let t = {
        let (m, c) = &*pair;
        let t0 = Instant::now();
        let mut g = m.lock().unwrap();
        for _ in 0..ROUNDTRIPS {
            *g += 1;
            c.notify_one();
            while *g % 2 == 1 {
                g = c.wait(g).unwrap();
            }
        }
        *g = 2 * ROUNDTRIPS + 1;
        c.notify_one();
        drop(g);
        t0.elapsed().as_secs_f64()
    };
    other.join().unwrap();
    result("futex_roundtrip", t / ROUNDTRIPS as f64 * 1e6, "us");

    // The same CPU work on N threads at once: wall time against one thread.
    if threads > 1 {
        let one = best(2, || {
            black_box(cpu_work(black_box(CPU_ITERS / 2)));
        });
        let t = best(2, || {
            let hs: Vec<_> = (0..threads)
                .map(|_| std::thread::spawn(|| black_box(cpu_work(black_box(CPU_ITERS / 2)))))
                .collect();
            hs.into_iter().for_each(|h| {
                h.join().unwrap();
            });
        });
        result(&format!("cpu_parallel_speedup_{threads}"), threads as f64 * one / t, "x");
    }
    println!("bench: done");
}
