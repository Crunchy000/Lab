//! Unverified test harness: throughput comparison and an independent
//! reference check of the verified pipeline's answer. Nothing here is trusted
//! by the proofs; it only exercises and measures the verified code.

use crate::spsc::channel;
use std::time::Instant;

fn reference_hist(lanes: u64, n: u64) -> [u64; 9] {
    let mut h = [0u64; 9];
    for v in 0..lanes * n {
        h[(v as u8).count_ones() as usize] += 1;
    }
    h
}

/// Recompute the answer with `u8::count_ones` and compare with the verified run.
pub fn check_against_reference(lanes: u64, n: u64, verified_total: &[u64]) {
    let lanes = lanes.clamp(1, 64);
    let n = n.min(1_000_000_000);
    let want = reference_hist(lanes, n);
    assert_eq!(verified_total, &want[..], "verified pipeline disagrees with reference");
    // The verified run printed its histogram; re-run one lane-sized verified
    // channel here to cross-check the FIFO stream bit-for-bit.
    let (mut tx, mut rx) = channel::<u64>(1024, 64);
    let m = n.min(2_000_000);
    let t = std::thread::spawn(move || {
        for i in 0..m {
            tx.push(i);
        }
        tx.flush();
    });
    for i in 0..m {
        let v = rx.pop();
        assert_eq!(v, i, "FIFO order violated");
    }
    t.join().unwrap();
    println!("reference histogram (u8::count_ones) matches: {:?}", want);
    println!("cross-check: {} items received in order", m);
}

/// Throughput of the verified ring vs std's bounded channel.
pub fn compare(n: u64, cap: usize, batch: usize) {
    let n = n.min(1_000_000_000);
    let cap = cap.clamp(2, 1 << 20);
    let batch = batch.max(1);

    let (mut tx, mut rx) = channel::<u64>(cap, batch);
    let t0 = Instant::now();
    let p = std::thread::spawn(move || {
        for i in 0..n {
            tx.push(i);
        }
        tx.flush();
    });
    let mut s = 0u64;
    for _ in 0..n {
        s = s.wrapping_add(rx.pop());
    }
    p.join().unwrap();
    let ours = t0.elapsed();

    let (stx, srx) = std::sync::mpsc::sync_channel::<u64>(cap);
    let t0 = Instant::now();
    let p = std::thread::spawn(move || {
        for i in 0..n {
            stx.send(i).unwrap();
        }
    });
    let mut s2 = 0u64;
    for _ in 0..n {
        s2 = s2.wrapping_add(srx.recv().unwrap());
    }
    p.join().unwrap();
    let theirs = t0.elapsed();
    assert_eq!(s, s2);

    let rate = |d: std::time::Duration| n as f64 / d.as_secs_f64() / 1e6;
    println!(
        "bench {} items, cap {}, batch {}: verified SPSC {:.1} M/s, std::sync::mpsc::sync_channel {:.1} M/s",
        n,
        cap,
        batch,
        rate(ours),
        rate(theirs)
    );
}

// ---------------------------------------------------------------------------
// Uneven workload: fixed partitions vs the verified dynamic work queue.

fn env_u64(name: &str, d: u64) -> u64 {
    std::env::var(name).ok().and_then(|s| s.parse().ok()).unwrap_or(d)
}

/// Skewed inputs: the first 1/8 of the items are ~65x more expensive
/// (4000 xorshift rounds vs 60), like one huge function in a compile or a few
/// long sequences in an ML batch. The low 12 bits of an input are its cost.
fn skewed_inputs(n: u64) -> Vec<u64> {
    (0..n)
        .map(|i| {
            let rounds = if i < n / 8 { 4000 } else { 60 };
            ((i + 1) << 12) | rounds
        })
        .collect()
}

/// Independent (unverified) reimplementation used only to cross-check.
fn reference_work(x: u64) -> u64 {
    let mut a = x;
    for _ in 0..(x % 4096) {
        a ^= a << 13;
        a ^= a >> 7;
        a ^= a << 17;
    }
    a
}

pub fn balance_demo() {
    let cores = std::thread::available_parallelism().map(|p| p.get() as u64).unwrap_or(4);
    let workers = env_u64("WORKERS", cores).clamp(1, 1024);
    let n = env_u64("POOL_ITEMS", 400_000);
    let chunk = env_u64("CHUNK", 16).max(1);
    let inputs = skewed_inputs(n);

    let t0 = Instant::now();
    let want: Vec<u64> = inputs.iter().map(|&x| reference_work(x)).collect();
    let seq = t0.elapsed();

    let fixed_chunk = (n + workers - 1) / workers; // one contiguous block per worker
    let t0 = Instant::now();
    let fixed = crate::workq::run_pool(inputs.clone(), workers, fixed_chunk.max(1)).expect("worker failed");
    let t_fixed = t0.elapsed();

    let t0 = Instant::now();
    let dynamic = crate::workq::run_pool(inputs, workers, chunk).expect("worker failed");
    let t_dyn = t0.elapsed();

    assert_eq!(fixed, want, "fixed partition result differs from reference");
    assert_eq!(dynamic, want, "dynamic result differs from reference");
    let ms = |d: std::time::Duration| d.as_secs_f64() * 1e3;
    println!(
        "uneven workload: {} items (1/8 are 65x heavier), {} workers on {} cores",
        n, workers, cores
    );
    println!("  sequential reference          {:8.1} ms", ms(seq));
    println!(
        "  fixed partitions (verified)   {:8.1} ms  ({:.2}x vs sequential)",
        ms(t_fixed),
        ms(seq) / ms(t_fixed)
    );
    println!(
        "  dynamic chunks={:<4} (verified) {:8.1} ms  ({:.2}x vs sequential, {:.2}x vs fixed)",
        chunk,
        ms(t_dyn),
        ms(seq) / ms(t_dyn),
        ms(t_fixed) / ms(t_dyn)
    );
    println!("  both results match the reference bit-for-bit");
}
