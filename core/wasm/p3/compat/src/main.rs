//! compat MODE [ARGS]: one WASI feature per mode, for test/compat.mjs.
use std::io::{Read, Write};
use std::time::{Duration, Instant};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        // A clock wait: std's sleep is poll_oneoff (0.1) or a monotonic-clock
        // pollable blocked on (0.2).
        Some("sleep") => {
            let ms: u64 = a.get(2).and_then(|x| x.parse().ok()).unwrap_or(100);
            let t = Instant::now();
            std::thread::sleep(Duration::from_millis(ms));
            println!("slept {} ms", t.elapsed().as_millis());
        }
        Some("stdin") => {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s).unwrap();
            print!("{}", s.to_uppercase());
        }
        Some("env") => {
            for (k, v) in std::env::vars() {
                println!("{k}={v}");
            }
            println!("cwd={}", std::env::current_dir().map(|p| p.display().to_string()).unwrap_or_default());
        }
        Some("random") => {
            let mut b = [0u8; 16];
            std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).ok();
            let h = std::collections::hash_map::RandomState::new();
            use std::hash::BuildHasher;
            println!("{:x}", h.hash_one(1u8));
        }
        Some("tree") => {
            std::fs::create_dir_all("t/a/b").unwrap();
            std::fs::write("t/a/b/f.txt", b"deep").unwrap();
            let mut f = std::fs::OpenOptions::new().append(true).open("t/a/b/f.txt").unwrap();
            f.write_all(b" file").unwrap();
            let md = std::fs::metadata("t/a/b/f.txt").unwrap();
            println!("{} {} {}", std::fs::read_to_string("t/a/b/f.txt").unwrap(), md.len(), md.is_file());
            let mut names: Vec<_> = std::fs::read_dir("t/a").unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
            names.sort();
            println!("{}", names.join(","));
            std::fs::remove_file("t/a/b/f.txt").unwrap();
            std::fs::remove_dir("t/a/b").unwrap();
            println!("{}", std::fs::read_dir("t/a").unwrap().count());
            println!("{}", std::fs::metadata("nope").map(|_| "found".into()).unwrap_or_else(|e| format!("{:?}", e.kind())));
        }
        Some("exit") => std::process::exit(a.get(2).and_then(|x| x.parse().ok()).unwrap_or(3)),
        Some("big") => {
            let n: usize = a.get(2).and_then(|x| x.parse().ok()).unwrap_or(1 << 20);
            std::fs::write("big.bin", vec![7u8; n]).map(|_| println!("wrote {n}")).unwrap_or_else(|e| println!("error {:?}", e.kind()));
        }
        Some("spin") => loop {
            std::hint::black_box(0);
        },
        _ => {
            eprintln!("usage: compat sleep|stdin|env|random|tree|exit|big|spin");
            std::process::exit(2);
        }
    }
}
