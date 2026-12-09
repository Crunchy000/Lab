# The core under KVM on a Raspberry Pi 5: web workload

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

## Before and after the fixes

Before: `ccdde1c` (origin/main). After: this branch. Same Pi, same driver, same settings; medians as below.

| guest cores → | 1 | 2 | 3 | 4 (shared) |
|---|---:|---:|---:|---:|
| HTTP c1 req/s | 10,610 → **19,277** | 11,356 → **18,871** | 10,100 → **15,438** | 11,431 → **17,138** |
| HTTP c16 req/s | 24,757 → **64,792** | 24,994 → **67,610** | 23,497 → **59,100** | 24,451 → **64,076** |
| HTTP c16 p99 ms | 0.67 → **0.26** | 0.83 → **0.32** | 0.81 → **0.33** | 0.70 → **0.28** |
| HTTP c64 req/s | 21,282 → **74,068** | 21,312 → **73,755** | 20,415 → **68,821** | 21,017 → **69,820** |
| HTTP c64 p99 ms | 1,771.1 → **0.9** | 2,441.1 → **1.2** | 1,915.6 → **1.2** | 1,003.6 → **1.0** |
| HTTP c256 req/s | 12,425 → **66,465** | 12,517 → **66,110** | 12,169 → **63,486** | 11,558 → **62,981** |
| HTTP c256 p99 ms | 2,908.3 → **36.3** | 2,666.8 → **37.3** | 2,774.9 → **38.0** | 2,943.9 → **38.9** |
| HTTP c256 errors | 46 → **0** | 15 → **0** | 30 → **0** | 40 → **0** |
| new conn per request, c16 req/s | 7,567 → **17,800** | 7,695 → **17,583** | 7,108 → **14,657** | 7,515 → **16,779** |
| lambda, pool of 1, sequential p50 ms | 9.86 → **9.90** | 9.87 → **9.85** | 9.86 → **9.84** | 9.91 → **9.90** |
| lambda, pool of 1, 30 ms gaps p50 ms | – → **0.20** | – → **0.22** | – → **0.21** | – → **0.19** |
| lambda, pool of 15, req/s | 100 → **101** | 99 → **101** | 99 → **100** | 97 → **99** |
| 8 tasks, own netd: total req/s | 13,254 → **57,834** | 13,648 → **72,965** | 13,344 → **76,568** | 10,359 → **41,867** |
| 8 tasks, own netd: worst p99 ms | 10.0 → **2.4** | 16.9 → **2.7** | 892.1 → **2.7** | 2,927.7 → **990.5** |
| 15 tasks, one netd: total req/s | 7,861 → **50,909** | 4,627 → **39,980** | 3,660 → **25,796** | 3,362 → **19,471** |
| 15 tasks, one netd: worst p99 ms | 3,733.5 → **6.4** | 2,825.2 → **42.1** | 2,909.4 → **1,698.8** | 3,028.5 → **3,864.4** |
| UDP 16 in flight, dgram/s | 180,343 → **181,775** | 183,896 → **179,911** | 83,152 → **84,213** | 185,436 → **183,326** |
| boot to first 200, s | 0.157 → **0.163** | 0.165 → **0.164** | 0.179 → **0.162** | 0.173 → **0.169** |
| most req/s, any many-task setup | 49,105 → **74,599** | 48,303 → **86,298** | 41,058 → **78,636** | 48,146 → **78,359** |

## Host

|  |  |
|---|---:|
| model | Raspberry Pi 5 Model B Rev 1.0 |
| ram_mib | 8061 |
| os | Debian GNU/Linux 13 (trixie) |
| kernel | `6.18.65+rpt-rpi-2712` |
| page_size | 16384 |
| cpus | 4 |
| cpu_max_mhz | 2400 |
| governor | performance |
| qemu | QEMU emulator version 10.0.13 (Debian 1:10.0.13+ds-0+deb13u1) |
| kvm | crw-rw----+ 1 root kvm 10, 232 Dec  9 00:45 /dev/kvm |
| vhost_net | crw-rw---- 1 root kvm 10, 238 Dec  8 22:59 /dev/vhost-net |
| wrk | wrk debian/4.1.0-4+b1 [epoll] Copyright (C) 2012 Will Glozer |
| commit | `ccdde1c` |
| date | 2026-12-09 00:47 GMT |
| reps | 3 |
| secs | 15 |
| net | tap |

```
[    0.242054] kvm [1]: IPA Size Limit: 40 bits
[    0.242067] kvm [1]: GICV region size/alignment is unsafe, using trapping (reduced performance)
[    0.242096] kvm [1]: vgic interrupt IRQ9
[    0.242111] kvm [1]: VHE mode initialized successfully
```

## Pinning

Each vCPU thread is pinned to its own physical core before the guest starts (QEMU is started with `-S`; the thread ids come from QMP `query-cpus-fast`). QEMU's other threads (main loop, RCU, I/O workers, the `vhost-<pid>` worker) and every load generator (wrk, the UDP client) are pinned to the remaining cores (`hk`). With 4 guest cores there is no spare core: the vCPUs are still pinned one per core, and everything else floats over all four.

| guest cores | vCPU i on host core | QEMU I/O + vhost + clients on |
|---|---:|---:|
| 1 | 3 | 0, 1, 2 |
| 2 | 3, 2 | 0, 1 |
| 3 | 3, 2, 1 | 0 |
| 4 (shared) | 0, 1, 2, 3 | 0, 1, 2, 3 (shared with the vCPUs) |

Example, 1 guest core, the QEMU threads and their affinity during the HTTP run: `qemu-system-aar[28380]` → [0, 1, 2], `qemu-system-aar[28381]` → [0, 1, 2], `qemu-system-aar[28383]` → [0, 1, 2], `qemu-system-aar[28384]` → [3], `vhost-28380[28382]` → [0, 1, 2]

## Summary by guest cores

| guest cores | boot to first 200 (s) | HTTP c1 req/s | c16 | c64 | c256 | new conn per req, c16 | most req/s, many tasks | UDP 16 in flight (dgram/s) | UDP 1 in flight p50 (ms) | lambda p50 (ms) | idle host CPU (%) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0.163 | 19,277 | 64,792 | 74,068 | 66,465 | 17,800 | 74,599 (webs2) | 181,775 | 0.025 | 9.90 | 0.0 |
| 2 | 0.164 | 18,871 | 67,610 | 73,755 | 66,110 | 17,583 | 86,298 (webs2) | 179,911 | 0.027 | 9.85 | 0.1 |
| 3 | 0.162 | 15,438 | 59,100 | 68,821 | 63,486 | 14,657 | 78,636 (webs4) | 84,213 | 0.035 | 9.84 | 0.0 |
| 4 (shared) | 0.169 | 17,138 | 64,076 | 69,820 | 62,981 | 16,779 | 78,359 (webs2) | 183,326 | 0.026 | 9.90 | 0.0 |

## One web service

`linux/web` (tokio + hyper, current-thread) with `conns=400` and its own netd. wrk keep-alive `GET /`, threads = min(connections, client cores). Median of the runs; latencies are wrk's (from the client cores), p99.9 from wrk's histogram. vCPU % is each vCPU thread's host CPU time over the run (100 = that core never idles); wrk % is wrk's own CPU (100 = one core).

**1 guest core(s)**

| load | req/s | p50 ms | p99 ms | p99.9 ms | errors | vCPU % | QEMU other % | wrk % | req/s of each run |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 conn | 19,277 | 0.051 | 0.058 | 0.08 | 0 | 100 | 15 | 15 | 19,235 / 19,280 / 19,277 |
| 16 conns | 64,792 | 0.227 | 0.256 | 0.33 | 0 | 100 | 22 | 36 | 64,261 / 64,792 / 64,914 |
| 64 conns | 74,068 | 0.833 | 0.882 | 1.13 | 0 | 100 | 22 | 33 | 74,068 / 72,809 / 74,114 |
| 256 conns | 66,465 | 3.661 | 36.347 | 47.52 | 0 | 100 | 24 | 37 | 66,465 / 64,851 / 66,709 |
| 16 conns, new connection per request | 17,800 | 0.686 | 0.802 | 1.04 | 0 | 100 | 26 | 36 | 17,800 / 17,766 / 17,910 |

**2 guest core(s)**

| load | req/s | p50 ms | p99 ms | p99.9 ms | errors | vCPU % | QEMU other % | wrk % | req/s of each run |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 conn | 18,871 | 0.052 | 0.059 | 0.08 | 0 | 100 / 0 | 14 | 15 | 18,899 / 18,850 / 18,871 |
| 16 conns | 67,610 | 0.232 | 0.318 | 0.34 | 0 | 100 / 0 | 24 | 30 | 67,610 / 67,406 / 67,677 |
| 64 conns | 73,755 | 0.833 | 1.194 | 1.25 | 0 | 100 / 0 | 23 | 31 | 74,609 / 73,360 / 73,755 |
| 256 conns | 66,110 | 3.674 | 37.268 | 48.32 | 0 | 100 / 0 | 23 | 33 | 66,289 / 64,439 / 66,110 |
| 16 conns, new connection per request | 17,583 | 0.764 | 0.894 | 1.12 | 0 | 100 / 0 | 26 | 32 | 17,583 / 17,563 / 17,612 |

**3 guest core(s)**

| load | req/s | p50 ms | p99 ms | p99.9 ms | errors | vCPU % | QEMU other % | wrk % | req/s of each run |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 conn | 15,438 | 0.063 | 0.071 | 0.09 | 0 | 100 / 0 / 0 | 22 | 18 | 14,905 / 15,438 / 15,441 |
| 16 conns | 59,100 | 0.230 | 0.326 | 0.35 | 0 | 100 / 0 / 0 | 26 | 27 | 58,571 / 59,100 / 60,960 |
| 64 conns | 68,821 | 1.029 | 1.225 | 1.28 | 0 | 100 / 0 / 0 | 20 | 27 | 69,323 / 68,450 / 68,821 |
| 256 conns | 63,486 | 4.187 | 38.031 | 49.26 | 0 | 100 / 0 / 0 | 22 | 28 | 64,455 / 61,871 / 63,486 |
| 16 conns, new connection per request | 14,657 | 0.740 | 0.908 | 1.03 | 0 | 100 / 0 / 0 | 19 | 26 | 14,675 / 14,657 / 14,588 |

**4 (shared) guest core(s)**

| load | req/s | p50 ms | p99 ms | p99.9 ms | errors | vCPU % | QEMU other % | wrk % | req/s of each run |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 conn | 17,138 | 0.057 | 0.066 | 0.09 | 0 | 100 / 0 / 0 / 0 | 13 | 13 | 17,138 / 17,137 / 17,187 |
| 16 conns | 64,076 | 0.244 | 0.275 | 0.35 | 0 | 100 / 0 / 0 / 0 | 22 | 35 | 64,076 / 63,948 / 64,175 |
| 64 conns | 69,820 | 0.900 | 1.014 | 1.21 | 0 | 100 / 0 / 0 / 0 | 20 | 33 | 70,613 / 69,586 / 69,820 |
| 256 conns | 62,981 | 3.882 | 38.917 | 51.40 | 0 | 100 / 0 / 0 / 0 | 24 | 38 | 64,050 / 62,030 / 62,981 |
| 16 conns, new connection per request | 16,779 | 0.773 | 0.890 | 1.13 | 0 | 100 / 0 / 0 / 0 | 24 | 36 | 16,793 / 16,770 / 16,779 |

## Spin-up

Boot: from starting QEMU (exec of `vm.sh`) to the first HTTP 200, less the pause while the vCPUs were pinned. N web tasks each with its own netd (`webs`, `conns=48`). Polled every 2 ms per port with 50 ms connect timeouts.

| guest cores | 1 task: first 200 (s) | all | 4 tasks: first | all | 8 tasks: first | all | `/panic` to serving again (s), median | each of 5 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0.165 | 0.165 | 0.340 | 0.375 | 0.574 | 0.594 | 0.208 | 0.21, 0.21, 0.21, 1.67, 2.06 |
| 2 | 0.165 | 0.165 | 0.354 | 0.385 | 0.581 | 0.600 | 0.209 | 0.21, 0.21, 0.21, 1.68, 2.05 |
| 3 | 0.165 | 0.165 | 0.350 | 0.384 | 0.584 | 0.606 | 0.208 | 0.21, 0.21, 0.21, 1.68, 2.01 |
| 4 (shared) | 0.179 | 0.179 | 0.374 | 0.375 | 0.591 | 0.604 | 0.208 | 0.21, 0.21, 0.21, 1.67, 2.06 |

### Lambda tasks: per-request spin-up

A lambda pool (`vm.sh core lambda`, as `guest/pool.sh`: one staged image, `image=0`, one netd for all copies): every connection gets a freshly loaded copy, wiped after it. Sequential: 300 requests one after another, each on a new connection, timed by the client from connect to the server's close. The same client against the long-running web service gives the baseline; the difference is the per-request cost of starting a task. Concurrent: wrk with `Connection: close` at concurrency = pool size.

| guest cores | server | back-to-back p50 ms | p99 ms | req/s | 30 ms gaps p50 ms | p99 ms | concurrent req/s | p50 ms | p99 ms | errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | web (long-running) | 0.13 | 0.24 | 7,653 |  |  |  |  |  |  |
|  | lambda, pool of 1 | 9.90 | 11.89 | 101 | 0.20 | 0.33 | 101 | 9.8 | 10.2 | 0 |
|  | lambda, pool of 4 | 9.11 | 27.25 | 102 | 0.20 | 2.97 | 101 | 23.9 | 60.4 | 0 |
|  | lambda, pool of 8 | 2.36 | 35.92 | 102 | 0.21 | 2.71 | 100 | 66.8 | 81.3 | 0 |
|  | lambda, pool of 15 | 2.38 | 75.75 | 103 | 0.23 | 47.78 | 101 | 127.4 | 148.3 | 0 |
| 2 | web (long-running) | 0.13 | 0.41 | 7,191 |  |  |  |  |  |  |
|  | lambda, pool of 1 | 9.85 | 10.26 | 101 | 0.22 | 1.64 | 101 | 9.8 | 10.1 | 0 |
|  | lambda, pool of 4 | 9.91 | 10.32 | 101 | 0.21 | 0.38 | 101 | 29.7 | 59.2 | 0 |
|  | lambda, pool of 8 | 9.98 | 13.33 | 100 | 0.24 | 0.31 | 101 | 63.2 | 108.8 | 0 |
|  | lambda, pool of 15 | 10.02 | 15.39 | 100 | 0.26 | 0.33 | 101 | 65.2 | 133.7 | 0 |
| 3 | web (long-running) | 0.14 | 0.23 | 7,149 |  |  |  |  |  |  |
|  | lambda, pool of 1 | 9.84 | 10.27 | 102 | 0.21 | 0.32 | 102 | 0.1 | 9.9 | 0 |
|  | lambda, pool of 4 | 9.89 | 10.20 | 101 | 0.23 | 0.32 | 101 | 29.6 | 49.6 | 0 |
|  | lambda, pool of 8 | 9.92 | 10.37 | 101 | 0.25 | 0.31 | 101 | 59.3 | 108.8 | 0 |
|  | lambda, pool of 15 | 10.00 | 10.40 | 100 | 0.26 | 0.36 | 100 | 63.4 | 121.3 | 0 |
| 4 (shared) | web (long-running) | 0.14 | 0.20 | 6,988 |  |  |  |  |  |  |
|  | lambda, pool of 1 | 9.90 | 10.65 | 101 | 0.19 | 0.30 | 100 | 9.8 | 10.4 | 0 |
|  | lambda, pool of 4 | 9.94 | 10.67 | 101 | 0.21 | 0.38 | 100 | 30.3 | 69.5 | 0 |
|  | lambda, pool of 8 | 10.01 | 13.03 | 100 | 0.25 | 0.37 | 99 | 60.3 | 121.3 | 0 |
|  | lambda, pool of 15 | 10.04 | 12.20 | 100 | 0.26 | 0.39 | 99 | 60.9 | 121.3 | 0 |

## Capacity: many web tasks at once

M web tasks, each on its own port, `conns=48`. `webs`: each with its own netd (2 processes per task, so 8 tasks fill the 16 process slots). `webshared`: one netd for all (M + 1 processes). VM RAM = 128 + 64 × processes MiB. One wrk per port at 16 connections, 1 thread each, all wrks on the client cores at once. Aggregate req/s, the worst task's p99, and the spread of per-task req/s.

**1 guest core(s)**

| tasks | total req/s | worst p50 ms | worst p99 ms | errors | per-task req/s | vCPU % | wrk % |
|---|---:|---:|---:|---:|---:|---:|---:|
| webs1 | 71,255 | 0.21 | 0.23 | 0 | 71,255–71,255 | 100 | 30 |
| webs2 | 74,599 | 0.42 | 0.64 | 0 | 37,244–37,355 | 100 | 32 |
| webs4 | 68,586 | 0.99 | 1.37 | 0 | 15,726–17,909 | 100 | 34 |
| webs8 | 57,834 | 2.20 | 2.44 | 0 | 7,207–7,265 | 100 | 34 |
| webshared1 | 71,671 | 0.21 | 0.23 | 0 | 71,671–71,671 | 100 | 30 |
| webshared4 | 70,128 | 0.89 | 1.01 | 0 | 17,525–17,538 | 100 | 37 |
| webshared8 | 60,773 | 2.07 | 2.38 | 0 | 7,591–7,602 | 100 | 38 |
| webshared15 | 50,909 | 4.70 | 6.41 | 0 | 3,391–3,405 | 100 | 38 |

**2 guest core(s)**

| tasks | total req/s | worst p50 ms | worst p99 ms | errors | per-task req/s | vCPU % | wrk % |
|---|---:|---:|---:|---:|---:|---:|---:|
| webs1 | 68,926 | 0.22 | 0.24 | 0 | 68,926–68,926 | 100 / 0 | 29 |
| webs2 | 86,298 | 0.35 | 0.49 | 0 | 42,799–43,499 | 100 / 100 | 42 |
| webs4 | 83,623 | 0.74 | 1.26 | 0 | 20,221–21,417 | 100 / 100 | 45 |
| webs8 | 72,965 | 1.86 | 2.71 | 0 | 8,686–9,480 | 100 / 100 | 44 |
| webshared1 | 68,953 | 0.22 | 0.24 | 0 | 68,953–68,953 | 100 / 0 | 29 |
| webshared4 | 54,752 | 9.98 | 10.72 | 0 | 1,636–25,824 | 100 / 100 | 31 |
| webshared8 | 50,968 | 9.97 | 52.73 | 0 | 1,593–11,160 | 100 / 100 | 36 |
| webshared15 | 39,980 | 10.11 | 42.07 | 0 | 1,535–4,016 | 100 / 100 | 34 |

**3 guest core(s)**

| tasks | total req/s | worst p50 ms | worst p99 ms | errors | per-task req/s | vCPU % | wrk % |
|---|---:|---:|---:|---:|---:|---:|---:|
| webs1 | 55,673 | 0.27 | 0.32 | 0 | 55,673–55,673 | 100 / 0 / 0 | 26 |
| webs2 | 72,232 | 0.44 | 0.67 | 0 | 35,608–36,624 | 100 / 100 / 0 | 36 |
| webs4 | 78,636 | 1.12 | 1.78 | 0 | 13,725–25,517 | 100 / 100 / 100 | 41 |
| webs8 | 76,568 | 1.85 | 2.71 | 0 | 8,414–12,972 | 100 / 100 / 100 | 45 |
| webshared1 | 58,826 | 0.27 | 0.32 | 0 | 58,826–58,826 | 100 / 0 / 0 | 27 |
| webshared4 | 44,508 | 2.40 | 10.67 | 0 | 3,867–18,696 | 100 / 100 / 100 | 24 |
| webshared8 | 29,563 | 9.96 | 13.02 | 0 | 1,591–4,975 | 100 / 100 / 100 | 20 |
| webshared15 | 25,796 | 19.09 | 1,698.85 | 0 | 743–2,353 | 99 / 99 / 98 | 27 |

**4 (shared) guest core(s)**

| tasks | total req/s | worst p50 ms | worst p99 ms | errors | per-task req/s | vCPU % | wrk % |
|---|---:|---:|---:|---:|---:|---:|---:|
| webs1 | 66,684 | 0.23 | 0.25 | 0 | 66,684–66,684 | 100 / 0 / 0 / 0 | 28 |
| webs2 | 78,359 | 0.38 | 0.61 | 0 | 39,034–39,325 | 100 / 100 / 0 / 0 | 39 |
| webs4 | 51,775 | 1.25 | 2.92 | 0 | 11,928–13,458 | 90 / 87 / 72 / 87 | 34 |
| webs8 | 41,867 | 2.65 | 990.50 | 0 | 3,914–6,157 | 85 / 92 / 69 / 90 | 36 |
| webshared1 | 68,873 | 0.22 | 0.24 | 0 | 68,873–68,873 | 100 / 0 / 0 / 0 | 29 |
| webshared4 | 33,961 | 9.82 | 10.95 | 0 | 1,859–10,833 | 97 / 90 / 89 / 84 | 22 |
| webshared8 | 20,927 | 10.13 | 41.64 | 0 | 1,567–2,997 | 99 / 94 / 91 / 85 | 18 |
| webshared15 | 19,471 | 25.37 | 3,864.40 | 4 | 253–1,973 | 96 / 92 / 90 / 85 | 24 |

## Idle host CPU

The web service booted and serving nothing, measured over 10 s, 5 s after the first response: host CPU time of each vCPU thread and of QEMU's other threads (100 = one host core).

| guest cores | each vCPU % | QEMU other % | QEMU total % |
|---|---:|---:|---:|
| 1 | 0.0 | 0.0 | 0.0 |
| 2 | 0.1 / 0.0 | 0.0 | 0.1 |
| 3 | 0.0 / 0.0 / 0.0 | 0.0 | 0.0 |
| 4 (shared) | 0.0 / 0.0 / 0.0 / 0.0 | 0.0 | 0.0 |

## UDP echo

`linux/udp` (std UDP echo; UDP goes through the core's own verified UDP path, no netd). 64-byte datagrams, round trip per datagram, the client of `../run.py` pinned to the client cores.

| guest cores | 1 in flight: dgram/s | p50 ms | p99 ms | 16 in flight: dgram/s | p50 ms | p99 ms | lost |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1 | 38,132 | 0.025 | 0.028 | 181,775 | 0.087 | 0.092 | 0 |
| 2 | 36,187 | 0.027 | 0.030 | 179,911 | 0.088 | 0.094 | 0 |
| 3 | 27,259 | 0.035 | 0.039 | 84,213 | 0.185 | 0.263 | 0 |
| 4 (shared) | 37,831 | 0.026 | 0.028 | 183,326 | 0.087 | 0.092 | 0 |

## netd on a core of its own

The one web service again, with its netd started with `core=1` (so the web task and its TCP server run on different guest cores), against the same run with both on one core (above). wrk keep-alive.

| guest cores | connections | same core req/s | own core req/s | same core p99 ms | own core p99 ms | own core: vCPU % |
|---|---:|---:|---:|---:|---:|---:|
| 2 | 1 | 18,871 | 15,160 | 0.059 | 0.073 | 100 / 100 |
| 2 | 16 | 67,610 | 59,316 | 0.318 | 0.369 | 100 / 100 |
| 2 | 64 | 73,755 | 46,501 | 1.194 | 1.731 | 100 / 100 |
| 3 | 1 | 15,438 | 13,419 | 0.071 | 0.079 | 100 / 100 / 0 |
| 3 | 16 | 59,100 | 55,705 | 0.326 | 0.371 | 100 / 100 / 0 |
| 3 | 64 | 68,821 | 45,846 | 1.225 | 1.714 | 100 / 100 / 0 |
| 4 (shared) | 1 | 17,138 | 15,311 | 0.066 | 0.078 | 100 / 100 / 0 / 0 |
| 4 (shared) | 16 | 64,076 | 58,099 | 0.275 | 0.388 | 100 / 100 / 0 / 0 |
| 4 (shared) | 64 | 69,820 | 45,103 | 1.014 | 1.837 | 100 / 100 / 0 / 0 |

## What user-mode NAT (slirp) costs

The same one-web-service run on QEMU's `-netdev user` with a host port forward (as `../run.py` does), against the tap + vhost-net runs above.

**1 guest core(s)**

| load | tap req/s | slirp req/s | tap p99 ms | slirp p99 ms | slirp: QEMU other threads % |
|---|---:|---:|---:|---:|---:|
| 1 conn | 19,277 | 12,335 | 0.058 | 0.091 | 68 |
| 16 conns | 64,792 | 37,745 | 0.256 | 0.459 | 57 |
| 64 conns | 74,068 | 43,415 | 0.882 | 333.995 | 56 |
| 256 conns | 66,465 | 43,267 | 36.347 | 1.621 | 56 |
| new conn per request, c16 | 17,800 | 7,584 | 0.802 | 349.995 | 70 |
| sequential new connections, p50 ms | 0.125 | 0.231 |  |  |  |

## Temperature and throttling

50 readings (`vcgencmd measure_temp`, `get_throttled`) before and after every section. Hottest: 61.5'C (after udp smp1). `get_throttled` values seen: 0x0.

| time | at | temp | throttled |
|---|---:|---:|---:|
| 00:47:52 | before spinup smp1 | 53.2'C | 0x0 |
| 00:47:56 | after spinup smp1 | 54.9'C | 0x0 |
| 00:47:56 | before http smp1 | 54.9'C | 0x0 |
| 00:52:10 | after http smp1 | 52.1'C | 0x0 |
| 00:52:10 | before lambda smp1 | 52.7'C | 0x0 |
| 00:55:58 | after lambda smp1 | 57.6'C | 0x0 |
| 00:55:58 | before capacity smp1 | 58.2'C | 0x0 |
| 01:02:44 | after capacity smp1 | 57.6'C | 0x0 |
| 01:02:44 | before udp smp1 | 58.7'C | 0x0 |
| 01:04:19 | after udp smp1 | 61.5'C | 0x0 |
| 01:04:19 | before split smp1 | 60.9'C | 0x0 |
| 01:04:19 | after split smp1 | 60.4'C | 0x0 |
| 01:04:19 | before spinup smp2 | 60.9'C | 0x0 |
| 01:04:23 | after spinup smp2 | 58.2'C | 0x0 |
| 01:04:23 | before http smp2 | 59.3'C | 0x0 |
| 01:08:37 | after http smp2 | 53.8'C | 0x0 |
| 01:08:37 | before lambda smp2 | 53.8'C | 0x0 |
| 01:12:25 | after lambda smp2 | 58.7'C | 0x0 |
| 01:12:25 | before capacity smp2 | 56.5'C | 0x0 |
| 01:19:10 | after capacity smp2 | 58.2'C | 0x0 |
| 01:19:10 | before udp smp2 | 57.6'C | 0x0 |
| 01:20:46 | after udp smp2 | 59.8'C | 0x0 |
| 01:20:46 | before split smp2 | 60.4'C | 0x0 |
| 01:23:07 | after split smp2 | 57.6'C | 0x0 |
| 01:23:07 | before spinup smp3 | 56.5'C | 0x0 |
| 01:23:11 | after spinup smp3 | 54.9'C | 0x0 |
| 01:23:11 | before http smp3 | 54.9'C | 0x0 |
| 01:27:24 | after http smp3 | 54.9'C | 0x0 |
| 01:27:24 | before lambda smp3 | 53.8'C | 0x0 |
| 01:31:11 | after lambda smp3 | 58.2'C | 0x0 |
| 01:31:11 | before capacity smp3 | 57.1'C | 0x0 |
| 01:37:57 | after capacity smp3 | 57.6'C | 0x0 |
| 01:37:57 | before udp smp3 | 59.3'C | 0x0 |
| 01:39:31 | after udp smp3 | 56.5'C | 0x0 |
| 01:39:31 | before split smp3 | 56.5'C | 0x0 |
| 01:41:52 | after split smp3 | 57.1'C | 0x0 |
| 01:41:52 | before spinup smp4 | 56.5'C | 0x0 |
| 01:41:56 | after spinup smp4 | 53.8'C | 0x0 |
| 01:41:56 | before http smp4 | 54.9'C | 0x0 |
| 01:46:10 | after http smp4 | 52.7'C | 0x0 |
| 01:46:10 | before lambda smp4 | 53.8'C | 0x0 |
| 01:49:57 | after lambda smp4 | 58.7'C | 0x0 |
| 01:49:57 | before capacity smp4 | 59.3'C | 0x0 |
| 01:56:44 | after capacity smp4 | 60.4'C | 0x0 |
| 01:56:44 | before udp smp4 | 59.3'C | 0x0 |
| 01:58:19 | after udp smp4 | 59.8'C | 0x0 |
| 01:58:19 | before split smp4 | 59.8'C | 0x0 |
| 02:00:40 | after split smp4 | 56.0'C | 0x0 |
| 02:00:40 | before slirp | 56.0'C | 0x0 |
| 02:04:58 | after slirp | 51.6'C | 0x0 |

