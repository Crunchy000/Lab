# verus-multicore

Formally verified, lock-free, multicore Rust using [Verus](https://github.com/verus-lang/verus).

The demo runs a pipeline on every core. Each core either produces data or
consumes it, and the cores talk only through verified lock-free SPSC rings:

```
 core 0: source ──SPSC ring──▶ core 1: worker ─▶ private histogram ┐
 core 2: source ──SPSC ring──▶ core 3: worker ─▶ private histogram ┼─▶ total
                                        ▲                          ┘
                 read-only shared table ┘ (used by all workers, no sync)
```

There are three kinds of memory, and the proofs cover each one:

| Memory | How it is shared | What is proven |
|---|---|---|
| **SPSC ring** (`src/spsc.rs`) | Lock-free: two `AtomicU64`s plus a slot array, with no locks or CAS | No data races. No slot is read before it is written or reused while unread. **FIFO**: what the consumer receives is always a prefix of what the producer sent, so nothing is lost, duplicated or reordered. |
| **Dedicated per-core memory** (`worker`'s `hist`) | Owned by one thread and updated with plain stores | `hist[c]` equals the number of received items in bucket `c` |
| **Read-only shared memory** (`src/ro_table.rs`) | `Arc<PopTable>` read by every core at the same time | `t[i] == popcount(i)` for all 256 entries. The proof is done once at construction and holds on every core, because shared references cannot write. |

After the threads are joined, `lane()` puts the two ends of each ring back
together, applies the FIFO theorem (`fifo_lemma`), and concludes:

```rust
ensures r matches Some(h) ==> hist_ok(h@, inputs(base, n))
// for every bucket c, h[c] == count(inputs(base, n), c)
```

That is an end-to-end functional spec for a concurrent program. It is checked
statically by Z3, and the ghost state costs nothing at runtime.

## Uneven workloads: verified dynamic load balancing (`src/workq.rs`)

Fixed lanes are a poor fit for uneven work, such as one huge function in a
compile or a few long sequences in an ML batch: the core that gets the heavy
items finishes last while the rest sit idle. `workq` solves this with a
**chunked work queue**.

* One shared `AtomicU64` called `next` holds the index of the next unclaimed item.
* A worker claims `[next, next + chunk)` with a compare-and-swap, so whichever
  core is free takes the next chunk.
* Each result slot is a `PCell<u64>`. Its ghost permission lives in the `WorkQ`
  state machine.
* A successful claim hands the worker exactly the permissions for its chunk.
  The worker can hand a slot back only once it holds the right answer.

`run_pool` is proven to return one result per input, with
`out[i] == work_spec(inputs[i])` for every `i`. In other words, **every item
is processed exactly once, by exactly one core, correctly**:

* Two workers can never own the same slot (the `disjoint` invariant).
* A worker cannot drop or abandon an item.
* `finish` only succeeds once every worker is back, idle, and `next == n`.

Benchmark (`bench::balance_demo`): 400k items where the first eighth cost about
65x more than the rest, run on 4 workers on a 4-vCPU VM.

| Scheduler | Time | Speed-up |
|---|---|---|
| Sequential reference (unverified) | 671 ms | 1.0x |
| Fixed partitions (the same verified queue, one block per worker) | 630 ms | 1.06x |
| **Dynamic, chunk 16 (verified)** | **160 ms** | **4.2x** (3.9x over fixed) |

Both verified results match an independent reimplementation exactly.

**Work stealing (Chase-Lev) is not done yet.** In a Chase-Lev deque each
worker pushes and pops at one end of its own deque, and idle workers steal
from the other end with a CAS. It wins when tasks spawn more tasks, as in
Rayon-style recursive splitting. It is much harder to prove:

* the owner's pop and a thief's steal race for the last element
* the array has to grow, which needs safe reclamation of the old buffer
* the fast versions depend on carefully placed weak-memory fences, which Verus
  does not model

A SeqCst, fixed-capacity version is plausible in Verus with the same
techniques used here, but it is a much larger proof. For flat, independent
work items, such as compiling units or processing a batch, the chunked queue
already gets near-linear speed-up.

## How the ring is verified

The ring is a VerusSync `tokenized_state_machine`. It grew out of the Verus
FIFO tutorial and adds a functional spec, cached indices and batching.

* Each slot is a `PCell<T>`. A `PCell` has no runtime flag, so reading or
  writing a slot needs a ghost `PointsTo` permission, and that permission
  exists exactly once.
* Going around the ring from `head`, every slot belongs to exactly one region,
  and each region has exactly one owner:
  `head → consumed, not yet released → rhead → full → tail → written, not yet published → wtail → free`.
* The producer writes slots at its private `wtail` and makes a whole batch
  visible with one store to `tail`. The consumer reads at its private `rhead`
  and hands a batch back with one store to `head`.
* Each side caches the other side's index. It only re-reads the shared atomic
  when its cached view says the ring is full or empty. The invariant
  `cached_views` proves a stale cache is always conservative.
* Ghost sequences `sent`, `pending` and `recv`, together with the `fifo`
  invariant, give the functional spec.

### Why batching matters

vstd's atomics are all `SeqCst`. On x86 a `SeqCst` store is a locked `xchg`,
which is very slow when another core is reading that cache line. An unverified
copy of the same ring measured 12 M items/s with SeqCst and 300 M items/s with
Release/Acquire. Batching keeps SeqCst, which is the memory model Verus
reasons about, and performs one atomic store per batch:

| Configuration (4 vCPU cloud VM, 10–20M u64s) | Throughput |
|---|---|
| Verified SPSC, batch 1 (one SeqCst store per item) | ~10 M/s |
| `std::sync::mpsc::sync_channel` (cap 1024) | ~40–50 M/s |
| **Verified SPSC, batch 64** | **~135–240 M/s** |
| **Full verified pipeline, 2 lanes / 4 cores, batch 64** | **~290–390 M items/s** |

These numbers are noisy because they come from a shared VM, so measure on
your own hardware with `./verify.sh`.

## Proofs have teeth: mutation check

`tests/mutants.py` injects 13 real bugs, one at a time, and requires Verus to
reject each one with a verification error. Among them:

* the producer skips the full check
* the consumer skips the empty check
* publish drops the pending batch
* the exec code ignores a full ring
* the producer writes the wrong slot
* the consumer releases slots it has not read
* the shared table has a wrong entry
* the worker miscounts
* a queue worker abandons a claimed chunk
* the queue finishes before all items are handed out
* a queue worker computes the wrong item, writes outside its chunk, or drops
  the last item

All 13 are rejected. This shows the proofs are not vacuous.

## Run it

```bash
./verify.sh --verify               # proofs only (~3 s)
./verify.sh                        # verify, build with -O3, run on all cores
LANES=2 ITEMS=20000000 BATCH=64 ./verify.sh
python3 tests/mutants.py "$(tools/get-verus.sh)"
```

`tools/get-verus.sh` downloads the pinned weekly Verus release (`0.2026.11.29.f823b28`,
which bundles Z3) and its Rust toolchain (1.100.0). CI runs all three steps:
`.github/workflows/verus-multicore.yml`.

## What is trusted, and what is not proven

**Trusted computing base:** Verus, Z3, vstd (its `PCell` and atomics use
`unsafe` internally, which is the standard Verus TCB), rustc, and the OS
thread scheduler. In this crate:

* there is no `unsafe`
* the only `external_body` items are `cpu_relax` (a `pause` hint) and the I/O
  shims in `main.rs` (clock, args, printing, exit)
* `src/bench.rs` is unverified and is only used to measure and cross-check

**Not proven:**

* **Liveness.** Freedom from deadlock and starvation is not proven. Verus
  proves safety and functional correctness only. The code is designed so that
  a blocked side always publishes or releases its batch before spinning, and
  `source` calls `flush()` at the end. Without that, a final partial batch
  could stay invisible.
* **Weak memory.** The proofs assume vstd's `SeqCst` atomics. Moving to
  Release/Acquire would be faster still, but Verus would no longer check it.
* **Platform.** `workq` fixes `usize` to 64 bits with `global size_of usize == 8`.
* **Core pinning.** Threads are not pinned to cores. "Per-core" means
  per-thread, and the OS places threads on cores. Pinning (and the bare-metal
  version below) is the next step.

## Next step: bare-metal SMP

The safe Rust unikernel in this repo (`pi-boot/`, PR #1) runs on one core. The
same `spsc` and `ro_table` modules are `no_std`-friendly apart from `Vec`/`Arc`
allocation. The plan is to:

1. bring up the secondary cores on QEMU `virt`/`raspi3b`
2. give each core a statically allocated private region
3. connect the cores with these verified rings
