# Benchmark: the core against Linux + Docker

The same apps, run three ways on the same emulated machine:

| Target | Guest | The app runs as |
|---|---|---|
| **Core** | the verified isolation core (this repo) | a container at EL0. The web app runs its own TCP (smoltcp linked in, `tcp=own`) |
| **Linux + Docker** | Alpine 3.20, Linux 6.6 (`linux-virt`), Docker from Alpine's packages | a Docker container: default bridge network, port published with `-p`, `--restart always` |
| **Linux process** | the same Linux VM | a plain process with no container. This separates Docker's cost from Linux's |

The apps are the static aarch64 musl binaries the core's tests already use:
`linux/web` (tokio + hyper), `linux/udp` (std UDP echo), and a new
`linux/bench` (micro-benchmarks). All three targets run **the same bytes**:
the Docker images are `FROM scratch` plus that binary, built by
`linuxvm/build.sh`.

## Results, in short

Measured on 2026-12-02 on a 4-CPU Intel Xeon host **with no KVM**, so every
guest instruction is emulated by QEMU's TCG. Figures are on 1 core unless
stated. "Better" is from the core's point of view against Docker.

| | Core | Linux + Docker | Linux process |
|---|---:|---:|---:|
| HTTP, 1 connection (req/s) | **1,304** | 672 | 1,263 |
| HTTP, 16 connections (req/s) | **4,029** | 939 | 1,894 |
| HTTP, 16 connections, p99 (ms) | **12.6** | 76.1 | 208 |
| UDP echo, 16 in flight (datagrams/s) | **8,160** | 1,774 | 4,000 |
| UDP echo, 1 in flight, p50 round trip (ms) | 0.79 | 0.74 | **0.34** |
| QEMU start to first HTTP response (s) | **1.15** | 25.3 | 3.26 |
| App crash to serving again (s) | **1.50** | 7.47 | n/a |
| Guest RAM in use while serving (MiB) | **8.2** | 274 | 52 |
| getpid syscall (µs) | 3.48 | **2.12** | 2.16 |
| clock_gettime (µs) | 3.75 | **0.15** | 0.15 |
| Host CPU while idle, 1 core | 99% | 26% | **13%** |
| HTTP, 16 connections on 4 cores (req/s) | 1,075 | 1,388 | **2,431** |
| CPU work on 4 threads, 4 cores (speedup) | 1.97x | 2.63x | 2.61x |

Full tables, including file I/O, page faults, threads, futexes and memory
detail: [results/results.md](results/results.md). Raw numbers:
[results/raw.json](results/raw.json).

What this says, under emulation:

* **On one core, the core beats Docker on every network figure**: 2x the HTTP
  rate on one connection, 4x at 16 connections, 4.6x the UDP rate, and much
  tighter tails. Docker costs about half of Linux's network rate on its own:
  the bridge, veth and NAT path (Docker against the plain Linux process).
  Against the plain Linux process, the core ties on one HTTP connection and is
  about 2x faster at 16 connections.
* **Starting and restarting** is where the gap is largest. The core serves
  1.2 s after QEMU starts. Linux needs 1.9 s to reach init, dockerd is ready at
  19 s and `docker run` takes another 6 s. After a crash, the core restarts
  the container in 1.5 s and Docker in 7.5 s.
* **Memory**: the core uses 8 MiB of guest RAM, the apps' images included.
  Linux + Docker uses 74 MiB by Linux's own count. The Docker daemons' RSS
  adds up to 134 MiB, counting shared pages once per process. Counting non-zero pages,
  Docker uses 274 MiB. Both need a 256 MiB VM. The core's 256 MiB is set by its
  fixed physical layout (64 MiB per process slot), not by what it uses.
* **The core loses** on:
  * **Idle cost.** It burns a whole host CPU while serving nothing; Linux
    idles. Cores in the core nap for at most 500 µs at a time, and something
    polls. We did not profile what. Some of the core's latency advantage
    probably comes from never really sleeping.
  * **Syscalls.** `getpid` is 1.6x slower than Linux's. `clock_gettime` is a
    real syscall on the core and a vDSO read on Linux, so it is about 25x
    slower. tokio reads the clock often, so a vDSO-style clock page is the
    obvious fix.
  * **Scaling.** With more cores, the core's single-server HTTP rate *falls*
    (3,673, then 2,848, then 1,075 req/s on 1, 2 and 4 cores). Linux's rises
    (1,602, then 1,830, then 2,431). CPU work on N threads speeds up 0.9x on 2
    cores and 2.0x on 4, against Linux's 1.6x and 2.6x. On 2 cores, the app's
    threads all get one core. This host has only 4 CPUs, which the
    load generator also uses, so 4 vCPUs oversubscribe it for every target.
    That hurts most a guest whose idle cores keep running (see idle cost).
* **File I/O is not a like-for-like comparison.** The core's filesystem is an
  in-memory overlay (4 MiB per file, 8 MiB total, gone on restart). Linux
  writes to the page cache over ext4, and Docker goes through overlay2 on top
  of that. The core is 3.6x faster on sequential writes and 35x faster on
  create, write and unlink than Docker's overlay2. Linux is faster on reads.

## Setup and fairness

* **Same machine.** `vm.sh` gives every target the same QEMU command line:
  `-M virt,highmem-ecam=off -accel tcg -cpu cortex-a57 -m 512M -smp N`, virtio-pci, virtio-rng,
  and one virtio-net device on QEMU user-mode networking with the same host
  port forwards. Linux also gets a virtio-blk disk for its root filesystem
  (booted `-snapshot`, so every run starts from the same disk). The core keeps
  its filesystem in memory.
* **Same binaries.** These are the static aarch64 musl builds from
  `guest/linux/*`. The web server is current-thread tokio, as written, on all
  three targets.
* **Same clients.** The clients all run on the host: `wrk` for HTTP
  (keep-alive, `GET /`, 2 threads), and a small Python echo client for UDP
  (64-byte datagrams, 1 or 16 in flight, round trip per datagram). Each load
  figure is the median of 3 runs of 10 s, after a warm-up. Each micro figure is
  the median of 3 boots, and within a boot the best of 3 to 5 repetitions.
* **Memory** is counted the same way for every guest. All of guest RAM is
  dumped through the QEMU monitor (`pmemsave`), and the non-zero 4 KiB pages
  are counted. Linux does not clear pages it frees, so its figure is an upper
  bound. That is why Linux's own `MemTotal - MemAvailable` is reported too. The
  QEMU process's RSS is not used: under TCG it is mostly translated code.
* **Control.** `cpu_single` is a pure integer loop with no syscalls or memory
  traffic. It came out at 372, 343 and 372 M iterations/s, so the targets got
  the same emulated CPU. Single runs varied by up to about ±20% (shared host),
  so treat differences smaller than that as noise.

## Caveats

* **No KVM.** Every number is from TCG emulation of an aarch64 CPU on x86-64.
  TCG makes some operations relatively expensive: exceptions, TLB
  maintenance, interrupts and timers. Linux's kernel paths use more of these
  than the core's do, so **the ratios here may not hold on hardware.** On an
  arm64 host with KVM, run `QEMU_ACCEL=kvm QEMU_CPU=host ./run.py`. That has not
  been tried yet.
* **The network path is QEMU's user-mode NAT (slirp).** It is the same for
  every target, but it adds its own latency, and at high rates it can be the
  bottleneck.
* **The load generator shares the host's 4 CPUs** with QEMU. The 2-core and
  4-core runs are the most affected.
* **Linux does much more.** It ships a full kernel, and Docker brings image
  management, cgroups, iptables and logging. The core is a small kernel with a
  Linux-compatible syscall subset. The comparison is "the same app, served",
  not feature for feature.
* The core's HTTP runs saw a few failed requests at 16 connections (0 to 57
  per 10 s run, at around 35,000 requests per run). Linux saw none. They are
  counted in `results.md` and were not investigated.

## Running it

```
apt-get install qemu-system-arm wrk cpio e2fsprogs   # and Docker, Rust (see guest/)
(cd ../guest && cargo build --release --features isolation)
for a in web udp bench; do (cd ../guest/linux/$a && cargo build --release); done
linuxvm/build.sh          # the Linux VM: Alpine aarch64 packages (signatures checked), disk with images loaded
./run.py                  # everything, about 1.5 hours without KVM; or: ./run.py http udp
```

`run.py` writes `results/raw.json`, and `report.py` turns it into
`results/results.md`. `REPS`, `SECS`, `TARGETS` and `QEMU_MEM` adjust a run.
Behind a TLS-intercepting proxy, set `BENCH_CA` for `build.sh`.
`linuxvm/out/packages.txt` lists the exact Alpine package versions.

| File | Role |
|---|---|
| `vm.sh` | Boots one target with the shared QEMU machine |
| `run.py` | Drives the benchmarks and collects results |
| `report.py` | Writes the tables |
| `linuxvm/build.sh` | Builds the Linux kernel, initramfs and disk, and the Docker images of the apps |
| `linuxvm/bench-init` | PID 1 of the Linux VM: network, dockerd, `docker run` or a plain process, memory reports |
| `../guest/linux/bench` | The micro-benchmark program |
