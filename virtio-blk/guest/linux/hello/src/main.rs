//! A plain Rust std program, built for aarch64-unknown-linux-musl, run at EL0
//! by the verified isolation core through its Linux-style syscall layer.
use std::collections::HashMap;
use std::time::Instant;

fn main() {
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
        efault("clock_gettime into the DMA region", libc::clock_gettime(libc::CLOCK_MONOTONIC, 0x4100_0000 as *mut _) as isize);
        efault("getrandom into the core's heap", libc::getrandom(0x4200_0000 as *mut _, 32, 0));
    }
    println!("all pointer checks held");
    std::process::exit(0)
}
