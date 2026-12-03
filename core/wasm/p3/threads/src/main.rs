//! Cooperative threads on the core: `threads` runs four threads that share
//! a mutex, yield, sleep different times and report over a channel, then
//! joins them. `threads limit` spawns parked threads until the host refuses.
//! `threads spin` loops forever without calling the host.
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::Duration;

fn main() {
    if std::env::args().nth(1).as_deref() == Some("spin") {
        // A loop that never calls the host: only killing the worker stops it.
        let mut x = 0u64;
        loop {
            x = std::hint::black_box(x.wrapping_add(1));
        }
    }
    if std::env::args().nth(1).as_deref() == Some("limit") {
        let most = std::env::args().nth(2).and_then(|n| n.parse().ok()).unwrap_or(1000);
        return limit(most);
    }
    let total = Arc::new(Mutex::new(0u64));
    let (tx, rx) = mpsc::channel();
    let mut hs = Vec::new();
    for id in 0..4u64 {
        let (total, tx) = (total.clone(), tx.clone());
        hs.push(std::thread::spawn(move || {
            for i in 0..1000u64 {
                *total.lock().unwrap() += i;
                if i % 250 == 0 {
                    std::thread::yield_now();
                }
            }
            std::thread::sleep(Duration::from_millis(10 * (4 - id)));
            tx.send(id).unwrap();
            id * 10
        }));
    }
    drop(tx);
    let order: Vec<u64> = rx.iter().collect();
    let rets: Vec<u64> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    println!("total {} order {:?} returns {:?}", *total.lock().unwrap(), order, rets);
}

/// Spawn threads that all wait on one condition variable until the host says
/// no (or `most` are running); then release and join them. Small stacks, so
/// the host's thread cap is hit before the memory budget.
fn limit(most: usize) {
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let mut hs = Vec::new();
    loop {
        let g = gate.clone();
        match std::thread::Builder::new().stack_size(64 << 10).spawn(move || {
            let (m, cv) = &*g;
            let mut open = m.lock().unwrap();
            while !*open {
                open = cv.wait(open).unwrap();
            }
        }) {
            Ok(h) => hs.push(h),
            Err(e) => {
                println!("spawned {} threads, then: {}", hs.len(), e.kind());
                break;
            }
        }
        if hs.len() >= most {
            println!("spawned {most} threads");
            break;
        }
    }
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    let n = hs.len();
    for h in hs {
        h.join().unwrap();
    }
    println!("joined {n}");
}
