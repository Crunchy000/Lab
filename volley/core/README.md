# volley on the isolation core

    core/build.sh     static aarch64 musl volley for the core -> core/out/volley
    core/check.sh     under QEMU (TCG): N parts on N cores load a host server (CI)
    core/bench.py     on a Raspberry Pi 5 under KVM: the core against Linux

The build is pure Rust (`--no-default-features --features core`): HTTP/1.1
(volley's client or hyper's) and h2c, no TLS, HTTP/3 or scripts. It links
apptcp, so a process the core starts with `tcp=own` runs its own TCP; on
Linux the same binary's socket calls go to the kernel. It is non-PIE at
0x4800_0000 like every `core/guest/linux` program, about 2 MB.

The core has no fork, so `volley run --part I/N` runs one worker in the
process, with its share of the connections and rate, and prints its result
as one `volley-part` line (one write, so parts on other cores never split
it). `volley merge` reads the console log and prints the usual report. The
core powers off when the last part exits.

## The Pi benchmark (`bench.py`)

    ../../core/bench/kvm/host.sh up    # tap-bench, governor performance, fuzzing paused
    ./bench.py                         # builds, then runs about 10 minutes
    ../../core/bench/kvm/host.sh down

| | where | how |
|---|---|---|
| server | host, cpus 0,1 | `volley serve` (this static binary), 0.0.0.0:8090 |
| core volley | KVM guest, G vCPUs on host cpus 3 (and 2) | G processes, part i on core i, own TCP, to 10.0.2.2:8090 over tap-bench with vhost-net; QEMU's other threads on a spare core, else with the server |
| linux volley | host, cpus 3 (and 2) | the same static binary, G workers pinned |
| linux volley (glibc) | same | volley built for the host |
| linux wrk | same | `wrk -t G` under taskset |
| linux k6 | same | GOMAXPROCS=G under taskset (if k6 is installed) |

G is 1 and 2 (`GENS`). 64 connections, 15 s runs, 3 repetitions
interleaved, the median reported (`CONNS`, `SECS`, `REPS`). volley runs 3 s
unrecorded first (`WARM`) so the core's boot and ARP are not in the
numbers. `busy` is the generator's CPU time over wall time: well under G
means the server, not the generator, set the pace. `ONLY=regex` picks
cases. Results go to `results/` (`raw.json`, `results.md`; `OUT`).
