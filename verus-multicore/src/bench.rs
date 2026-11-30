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
