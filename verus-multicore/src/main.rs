//! Verified multicore pipeline.
//!
//! For each lane `k` (one per pair of cores):
//!
//! ```text
//!   source thread ──SPSC ring──▶ worker thread ──▶ per-core histogram
//!                                     │
//!                                     └── reads the shared read-only PopTable
//! ```
//!
//! * The SPSC ring is lock-free and proven to deliver exactly the sent sequence.
//! * The histogram is *dedicated* per-core memory: owned by the worker thread,
//!   updated with plain (non-atomic) stores, never shared.
//! * The PopTable is *read-only shared* memory used by every worker concurrently.
//!
//! After joining, Verus proves each lane's histogram equals the specification
//! `count(inputs(base, n), c)` for every bucket `c`.

#![cfg_attr(verus_keep_ghost, verifier::exec_allows_no_decreases_clause)]
#![allow(unused_imports)]

use std::sync::Arc;
use vstd::prelude::*;
use vstd::thread::{spawn, JoinHandle};

pub mod bench;
pub mod ro_table;
pub mod spsc;
pub mod workq;

use ro_table::{popcount, PopTable};
use spsc::{channel, fifo_lemma, Consumer, Producer};

verus! {

pub const BUCKETS: usize = 9;  // popcount of a byte is 0..=8

/// Input stream of lane starting at `base`.
pub open spec fn inputs(base: nat, n: nat) -> Seq<u64> {
    Seq::new(n, |j: int| (base + j) as u64)
}

pub open spec fn bucket_of(v: u64) -> nat {
    popcount((v % 256) as nat)
}

/// How many items of `s` land in bucket `c`.
pub open spec fn count(s: Seq<u64>, c: nat) -> nat
    decreases s.len(),
{
    if s.len() == 0 {
        0
    } else {
        count(s.drop_last(), c) + if bucket_of(s.last()) == c { 1nat } else { 0nat }
    }
}

pub proof fn lemma_count_le(s: Seq<u64>, c: nat)
    ensures
        count(s, c) <= s.len(),
    decreases s.len(),
{
    if s.len() > 0 {
        lemma_count_le(s.drop_last(), c);
    }
}

pub open spec fn hist_ok(h: Seq<u64>, s: Seq<u64>) -> bool {
    &&& h.len() == BUCKETS
    &&& forall|c: int| 0 <= c < BUCKETS ==> #[trigger] h[c] as nat == count(s, c as nat)
}

/// Stage 1: push `base, base+1, ..., base+n-1` into the ring.
fn source(tx_in: Producer<u64>, base: u64, n: u64) -> (r: Producer<u64>)
    requires
        tx_in.wf(),
        tx_in.sent() == Seq::<u64>::empty(),
        base + n <= u64::MAX,
    ensures
        r.wf(),
        r.id() == tx_in.id(),
        r.sent() == inputs(base as nat, n as nat),
{
    let mut tx = tx_in;
    let mut i: u64 = 0;
    while i < n
        invariant
            tx.wf(),
            tx.id() == tx_in.id(),
            i <= n,
            base + n <= u64::MAX,
            tx.sent() =~= inputs(base as nat, i as nat),
        decreases n - i,
    {
        tx.push(base + i);
        i = i + 1;
        assert(tx.sent() =~= inputs(base as nat, i as nat));
    }
    // Publish the final partial batch.
    tx.flush();
    tx
}

/// Stage 2: pop `n` items, classify each through the shared table, and count
/// them in this core's private histogram.
fn worker(rx_in: Consumer<u64>, table: &PopTable, n: u64) -> (r: (Consumer<u64>, Vec<u64>))
    requires
        rx_in.wf(),
        rx_in.recv() == Seq::<u64>::empty(),
        table.wf(),
    ensures
        r.0.wf(),
        r.0.id() == rx_in.id(),
        r.0.recv().len() == n,
        hist_ok(r.1@, r.0.recv()),
{
    let mut rx = rx_in;
    // Dedicated per-core memory: allocated and owned by this thread only.
    let mut hist: Vec<u64> = Vec::with_capacity(BUCKETS);
    while hist.len() < BUCKETS
        invariant
            hist@.len() <= BUCKETS,
            forall|c: int| 0 <= c < hist@.len() ==> hist@[c] == 0,
        decreases BUCKETS - hist.len(),
    {
        hist.push(0);
    }
    assert(hist_ok(hist@, rx.recv()));
    let mut i: u64 = 0;
    while i < n
        invariant
            rx.wf(),
            rx.id() == rx_in.id(),
            i <= n,
            rx.recv().len() == i,
            table.wf(),
            hist_ok(hist@, rx.recv()),
            forall|c: int| 0 <= c < BUCKETS ==> #[trigger] hist@[c] <= i,
        decreases n - i,
    {
        let ghost before = rx.recv();
        let v = rx.pop();
        let b = table.get((v % 256) as u8);
        let slot = b as usize;
        let cur = hist[slot];
        hist.set(slot, cur + 1);
        i = i + 1;
        proof {
            let after = rx.recv();
            assert(after.drop_last() =~= before);
            assert(after.last() == v);
            assert forall|c: int| 0 <= c < BUCKETS implies #[trigger] hist@[c] as nat == count(after, c as nat) by {
                assert(count(after, c as nat) == count(before, c as nat)
                    + if bucket_of(v) == c as nat { 1nat } else { 0nat });
            }
        }
    }
    (rx, hist)
}

/// One lane: spawns its source thread, runs the worker on this thread, joins,
/// and proves the result against the spec.
fn lane(table: Arc<PopTable>, base: u64, n: u64, cap: usize, batch: usize) -> (r: Option<Vec<u64>>)
    requires
        table.wf(),
        base + n <= u64::MAX,
        cap > 1,
        batch >= 1,
    ensures
        r matches Some(h) ==> hist_ok(h@, inputs(base as nat, n as nat)),
{
    let (tx, rx) = channel::<u64>(cap, batch);
    let ghost qid = tx.id();
    let src: JoinHandle<Producer<u64>> = spawn(
        move || -> (p: Producer<u64>)
            requires
                tx.wf(),
                tx.sent() == Seq::<u64>::empty(),
                tx.id() == qid,
                base + n <= u64::MAX,
            ensures
                p.wf(),
                p.id() == qid,
                p.sent() == inputs(base as nat, n as nat),
        { source(tx, base, n) },
    );
    let (rx, hist) = worker(rx, &*table, n);
    let tx = match src.join() {
        Ok(p) => p,
        Err(_) => return None,
    };
    // Both ends are back on one thread: apply the FIFO theorem.
    fifo_lemma(&tx, &rx);
    proof {
        assert(rx.recv().len() == tx.sent().len());
        assert(rx.recv() =~= tx.sent());
    }
    Some(hist)
}

pub struct Config {
    pub lanes: u64,
    pub items: u64,
    pub cap: usize,
    pub batch: usize,
}

fn run(cfg: &Config) -> (r: (Vec<u64>, bool)) {
    let lanes = if cfg.lanes == 0 { 1 } else if cfg.lanes > 64 { 64 } else { cfg.lanes };
    let n = if cfg.items > 1_000_000_000 { 1_000_000_000 } else { cfg.items };
    let cap = if cfg.cap < 2 { 2 } else if cfg.cap > 1_048_576 { 1_048_576 } else { cfg.cap };
    let batch = if cfg.batch < 1 { 1 } else { cfg.batch };
    let table = Arc::new(PopTable::new());

    let t0 = now_ns();
    let mut handles: Vec<JoinHandle<Option<Vec<u64>>>> = Vec::new();
    let mut k: u64 = 0;
    while k < lanes
        invariant
            lanes <= 64,
            n <= 1_000_000_000,
            cap > 1,
            batch >= 1,
            table.wf(),
            k <= lanes,
            handles@.len() == k,
            forall|j: int, r: Option<Vec<u64>>| 0 <= j < k ==>
                (#[trigger] handles@[j].predicate(r)) ==>
                    (r matches Some(h) ==> hist_ok(h@, inputs((j * n) as nat, n as nat))),
        decreases lanes - k,
    {
        let t = table.clone();
        proof {
            assert(k * n <= 64 * 1_000_000_000) by (nonlinear_arith)
                requires k <= 64, n <= 1_000_000_000;
        }
        let base = k * n;
        let h = spawn(
            move || -> (r: Option<Vec<u64>>)
                requires
                    t.wf(),
                    base + n <= u64::MAX,
                    cap > 1,
                    batch >= 1,
                ensures
                    r matches Some(h) ==> hist_ok(h@, inputs(base as nat, n as nat)),
            { lane(t, base, n, cap, batch) },
        );
        handles.push(h);
        k = k + 1;
    }

    // Reduce the per-core histograms (each proven correct) into a total.
    let mut total: Vec<u64> = Vec::new();
    while total.len() < BUCKETS
        invariant
            total@.len() <= BUCKETS,
            forall|c: int| 0 <= c < total@.len() ==> total@[c] == 0,
        decreases BUCKETS - total.len(),
    {
        total.push(0);
    }
    let mut all_ok = true;
    let mut done: u64 = 0;
    while handles.len() > 0
        invariant
            total@.len() == BUCKETS,
            done <= 64,
            done + handles@.len() <= 64,
            n <= 1_000_000_000,
            forall|c: int| 0 <= c < BUCKETS ==> #[trigger] total@[c] <= done * 1_000_000_000,
            forall|j: int, r: Option<Vec<u64>>| 0 <= j < handles@.len() ==>
                (#[trigger] handles@[j].predicate(r)) ==>
                    (r matches Some(h) ==> hist_ok(h@, inputs((j * n) as nat, n as nat))),
        decreases handles.len(),
    {
        let ghost j = handles@.len() - 1;
        let h = handles.pop().unwrap();
        match h.join() {
            Ok(Some(hist)) => {
                proof {
                    assert(hist_ok(hist@, inputs((j * n) as nat, n as nat)));
                    assert forall|d: int| 0 <= d < BUCKETS implies #[trigger] hist@[d] <= n by {
                        lemma_count_le(inputs((j * n) as nat, n as nat), d as nat);
                    }
                }
                // hist_ok lets us bound every bucket by n (no overflow below).
                let mut c: usize = 0;
                while c < BUCKETS
                    invariant
                        total@.len() == BUCKETS,
                        hist@.len() == BUCKETS,
                        c <= BUCKETS,
                        done < 64,
                        n <= 1_000_000_000,
                        forall|d: int| 0 <= d < BUCKETS ==> #[trigger] hist@[d] <= n,
                        forall|d: int| 0 <= d < c ==> #[trigger] total@[d] <= (done + 1) * 1_000_000_000,
                        forall|d: int| c <= d < BUCKETS ==> #[trigger] total@[d] <= done * 1_000_000_000,
                    decreases BUCKETS - c,
                {
                    let v = total[c] + hist[c];
                    total.set(c, v);
                    c = c + 1;
                }
            }
            _ => {
                all_ok = false;
            }
        }
        done = done + 1;
    }
    let t1 = now_ns();
    let dt = if t1 >= t0 { t1 - t0 } else { 0 };
    report(lanes, n, cap, batch, &total, dt);
    (total, all_ok)
}

// ---- Small trusted shims for I/O (no effect on the verified state) ----

#[verifier::external_body]
fn now_ns() -> (r: u64) {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64
}

#[verifier::external_body]
fn report(lanes: u64, n: u64, cap: usize, batch: usize, total: &Vec<u64>, ns: u64) {
    let items = lanes * n;
    println!(
        "verified pipeline: {} lanes x {} items (ring {} slots, batch {}) on {} cores",
        lanes,
        n,
        cap,
        batch,
        std::thread::available_parallelism().map(|p| p.get()).unwrap_or(1)
    );
    println!("popcount histogram of low bytes: {:?}", total);
    println!(
        "{:.1} ms, {:.1} M items/s through verified SPSC rings",
        ns as f64 / 1e6,
        items as f64 / (ns as f64 / 1e3)
    );
}

#[verifier::external_body]
fn config_from_args() -> Config {
    let a: Vec<String> = std::env::args().collect();
    let get = |i: usize, d: u64| a.get(i).and_then(|s| s.parse().ok()).unwrap_or(d);
    Config {
        lanes: get(1, 2),
        items: get(2, 10_000_000),
        cap: get(3, 1024) as usize,
        batch: get(4, 64) as usize,
    }
}

#[verifier::external_body]
fn exit_with(ok: bool) {
    if !ok {
        eprintln!("a lane thread failed");
        std::process::exit(1);
    }
}

#[verifier::external_body]
fn run_checks(cfg: &Config, total: &Vec<u64>) {
    bench::check_against_reference(cfg.lanes, cfg.items, total);
    bench::compare(cfg.items, cfg.cap, cfg.batch);
    bench::balance_demo();
}

fn main() {
    let cfg = config_from_args();
    let (total, ok) = run(&cfg);
    exit_with(ok);
    run_checks(&cfg, &total);
}

} // verus!
