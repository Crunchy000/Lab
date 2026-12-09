## What this is

A web-workload benchmark of the isolation core (`core/`) running as a QEMU + KVM guest on a Raspberry Pi 5 (8 GB, 16K-page kernel). It ran twice: once on `origin/main` as it was (`results/before/`), and once after fixing the bottlenecks that run found (this file, `raw.json`). Every number is the median of 3 runs of 15 s each (wrk, after 3 s of warm-up) unless it says otherwise. Networking is a tap device with vhost-net. QEMU's vCPU threads are pinned to their own host cores, and everything else (other QEMU threads, vhost, wrk, the UDP client) is on the remaining cores (see *Pinning*).

## Headline

| one guest core, tap + vhost | before | after |
|---|---:|---:|
| one web service, 1 connection | 10.6k req/s | **19.3k req/s** |
| one web service, 16 connections | 24.8k req/s, p99 0.67 ms | **64.8k req/s, p99 0.26 ms** |
| one web service, 64 connections | 21.3k req/s, p99 1.8 s | **74.1k req/s, p99 0.9 ms** |
| one web service, 256 connections | 12.4k req/s, p99 2.9 s, 46 errors | **66.5k req/s, p99 36 ms, 0 errors** |
| new connection per request (16 at once) | 7.6k req/s | **17.8k req/s** |
| one request at a time, new connection each, p50 | 0.23 ms | **0.125 ms** |
| 8 web tasks, each with its own netd | 13.3k req/s | **57.8k req/s** |
| 15 web tasks, one netd | 7.9k req/s, p99 3.7 s, 36 errors | **50.9k req/s, p99 6.4 ms, 0 errors** |
| lambda request with 30 ms between requests, p50 | ≈9.3 ms (measured by hand) | **0.20 ms** |
| lambda, back-to-back requests, p50 | 9.9 ms | 9.9 ms (unchanged: see below) |
| boot to first HTTP 200 | 0.16 s | 0.17 s |

Before, the box served about the same with 1, 2, 3 or 4 guest cores. After, one core does 3× what it did, and a second core adds a little (8 web tasks, own netd: 73k on 2 cores against 58k on 1). Throughput is still mostly bound by one core: see *What still limits it*.

## The bottlenecks and the fixes

1. **Dropped transmit frames, each costing a 1-second retransmission** (`core/guest/phy.rs`). The virtio-net driver had 32 transmit buffers for a 64-entry queue, and `send_frame` dropped the frame at once when none was free. Under load (16+ connections) a burst of ACKs and responses ran it dry, and netd's TCP (smoltcp, minimum RTO 1 s) then waited a full second to resend. That was the 1.8–2.9 s p99 at 64 and 256 connections, the wrk errors, and the dips in throughput. Fix: one buffer per queue entry (64), and when all are in flight, reclaim completed ones for up to 2 ms before giving up (counted in a new `tx_dropped` statistic). New unit test: `a_burst_longer_than_the_buffers_waits_for_them_instead_of_dropping`.
2. **Every system call scanned every TCP socket twice** (`core/guest/netstack.rs`, `sock.rs`). `NetStack::poll` runs on every syscall entry and looked at every socket slot up to the high-water mark, to collect queued commands and to drop finished graceful closes. Each listener keeps up to 128 sockets waiting, so with a few listeners that is hundreds of slots per call, on every call. Fix: the stack keeps a list of the sockets handed out for changing since the last poll (`touched`) and a list of the ones closing gracefully (`closing`), and `poll` looks only at those. Read-only lookups in `sock.rs` (accept scans, `getsockname`, `getsockopt`, connect state, epoll readiness) now use a new `tcp_ref` that doesn't list the socket.
3. **netd scanned every socket every round** (`core/guest/linux/netd/src/main.rs`). Most sockets are listeners' waiting sockets that are still listening, as already reported. It now skips those before doing any work on them.
4. **A lambda's 64 MiB wipe stopped the whole machine for 9 ms** (`core/guest/core.rs`). Each lambda request ends with its process restarting, and the restart wiped all 32 chunks (2 MiB each) of its region in one go, under the big kernel lock. That is the 9–10 ms of every lambda request, and while it ran no other container could make a call or move a packet. Fix: the restart wipes one chunk at a time (`claim_step`). Cores with nothing else to run do the wiping (`idle` → `wipe_some`, oldest restart first), and the scheduler does it between threads only once a wipe has waited 20 ms (`WIPE_LATE_US`). A process still starts only when it holds every chunk, so it never sees memory left unwiped. Each step opens only the pages for the chunk it wipes (opening the whole window cost 2 ms per unit).
5. **A wake-up lost in the lambda path** (`core.rs`, `chores`). Looking for a lambda's connection polls the network. A frame taken there now counts as progress, so threads parked waiting on it are woken rather than left to their timers.

What the lambda fix does and doesn't do: a request that arrives while no wipe is pending now takes 0.2 ms (the wipe happens in the idle time after it). Requests arriving back to back still each wait for a full 64 MiB wipe, about 9.9 ms, so a pool does about 100 req/s whatever its size. The wipe itself is the cost. The real fix is to wipe only the chunks a run actually wrote. That needs a change to the verified `ChunkTable` (track dirty chunks), and I didn't make it.

## What still limits it

- **One big kernel lock.** Every system call runs under one spinlock (`BKL`). Work that is mostly calls into the core (networking) doesn't scale with cores. With 2 cores both vCPUs sit at 100% and the box does about what one core does. Gains from a second core come only where the work is outside the core (web tasks with their own netd).
  Putting netd on a core of its own (`core=1`) is still slower than keeping it with its web task: 59k against 68k at 16 connections on 2 cores, and 46k against 74k at 64. Both vCPUs are busy, but one is mostly spinning on the lock. With one netd shared by many tasks, 2+ cores also make it unfair: per-task req/s spreads from 1.6k to 26k with 4 tasks on 2 cores, and the slowest tasks see a 10 ms p50, one scheduler tick. On 1 core the spread is under 1%.
- **Lambda pools under back-to-back load.** On 1 core, pools of 8 and 15 now answer most sequential requests in 2.4 ms, because the wipes of earlier copies run while a fresh copy serves. Every few requests, though, one waits behind several wipes (p99 36–76 ms). The concurrent rate stays at about 100 req/s at every pool size and core count, the wipe rate of one core under the lock.
- **Per-process heap share.** The core heap is split evenly between process slots (16 slots: about 1.9 MiB each). A web task with `conns=400` (128 waiting sockets × 32 KiB per listener) doesn't fit, so multi-task runs use `conns=48`. Raising `MAX_PROCS` would make each share smaller, so it wouldn't help.
- **64 MiB wipe per lambda request** (above).
- **GIC trapping.** With 16K host pages KVM can't map the GICv2 CPU interface into the guest, so every interrupt acknowledge traps ("GICV region size/alignment is unsafe, using trapping" in dmesg). A 4K-page kernel would avoid it, but that means changing `/boot`, which was out of bounds.
- **No loopback inside the guest.** The core's network stack always sends frames to the NIC and the gateway. Containers can't talk to each other over TCP inside the guest without going out to the host, and outbound connections need an `out=` allow-list.
- **Client cores.** With 3 guest cores only one host core is left for wrk, vhost and QEMU's other threads, so the 3-core figures are client-bound (UDP 84k against 180k). With 4 guest cores every host core is shared between vCPUs and the clients. Many-task runs suffer most there (15 tasks, one netd: 19.5k req/s, p99 3.9 s, 4 errors, though that is still up from 3.4k, p99 3.0 s, 9 errors). The host can preempt a vCPU that holds the kernel lock while the others spin on it, and a frame or segment dropped under that pressure still costs netd's 1 s retransmission. Use 1 or 2 guest cores on a Pi 5.
- **Restart after `/panic`.** The median is 0.21 s, but 2 of 5 runs took 1.7–2.1 s, before and after. That matches a lost first SYN being retried by the host's TCP (1 s), and I didn't chase it.

## Tests run on the changed core

- `core/guest/kvm/run-tests.sh` (the default list, 21 entries including `QEMU_SMP=4` threads, hostile, web, containers): all passed under KVM.
- Extra: `pool.sh`, `lambda.sh`, `conns.sh`, `burst.sh`, `tenants.sh`, `QEMU_SMP=4 pool.sh`, `uring.sh`: all passed. `edge.sh` couldn't run (needs Go, not installed on the Pi).
- `core/unit`: `cargo test`, 462 passed, 0 failed, 1 ignored.
- Not run here: Verus verification and `tools/panic_audit.py` (capstone isn't installed on the Pi). The changes avoid new panic sites (saturating arithmetic, no `swap_remove`, no indexing), but CI should confirm.

## Not done

- **Linux/Docker comparison**: `linuxvm/build.sh` needs Docker on the host, and Docker isn't installed. I didn't install it.
- **Host-side profiling with `perf` and `tcpdump`**: installing them was refused by the session's permission policy. Profiling used QMP register sampling (`prof.py`) and client-side timing (`diag.py`) instead.
