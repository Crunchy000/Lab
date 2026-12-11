# KVM web benchmark (Raspberry Pi 5)

Benchmarks the core as a QEMU + KVM guest: spin-up, one web service under wrk, lambda pools, many web tasks, UDP echo, idle CPU, slirp against tap. Every app runs its own TCP (`tcp=own`). Results: `results/results.md` (with `findings.md` on top). `kvm.py` also writes `results/raw.json`, and the run before the fixes went to `results/before/`; those raw dumps and guest logs (about 1 MB) are not committed and stay on the Pi.

    ./host.sh up      # tap-bench (10.0.2.2/24), governor performance, pause fuzz-campaign (needs sudo)
    OUT=$PWD/results ./kvm.py host spinup http lambda capacity udp split slirp > results/run.log
    BEFORE=$PWD/results/before OUT=$PWD/results ./report.py
    ./host.sh down    # undo all of it

Settings (environment): `CORES` (default `1 2 3 4`), `REPS` (3), `SECS` (15), `WARM` (3), `NET` (`tap` or `slirp`), `MULTI_CONNS` (48). Needs `wrk` on the host. `diag.py` times the phases of one request. `prof.py` samples guest PCs over QMP (`SMP=2 ./prof.py webs 2 48 16`).

The guest is started by `../vm.sh` (with `NETDEV`, `QMP`, `APPMEM`, `YIELD_US`, `QEMU_ARGS` and the `lambda` app). vCPU threads are pinned with `sched_setaffinity` while QEMU waits under `-S`, and everything else goes on the other host cores.


## Reading the lambda numbers: the load generator's ports

The lambda runs open a new connection for every request (`Connection: close`) from one host to one address, 10.0.2.15:8090. With a pool of 1 the guest closes first, so the host keeps no TIME_WAIT sockets and the runs are steady (about 9k req/s on any number of cores). With a pool of 4 or more, wrk often closes first. Its host then holds a TIME_WAIT socket per request, about half the ephemeral range (about 14k of 28k ports) is gone within 4 s, and every `connect()` searches the rest: 540 us a call, 80% of wrk's time, wrk at 150 to 190% CPU and the guest cores asleep about 90% of each window. That is why concurrent lambda throughput on 2 and 4 cores falls to a quarter after the first run and varies between VMs, with no errors; it is the host, not the guest (nap counters in `lockstats` show the guest's wake-ups arriving by SGI as they should). `WIDE_PORTS=1 ./host.sh up` (tcp_tw_reuse=1, ports 1024 to 65535, restored by `down`) makes `connect()` 16 us and the pool runs 1.5 to 3 times faster, but only delays the problem. Compare lambda pools of 4 or more only within one run's first 10 s, or with keep-alive, and drop the "median of 3" for them. Three cores also needs wrk off the host core that QEMU's I/O threads use (kvm.py's layout puts everything else on one host core): with wrk alone on a host core a pool of 1 on 3 cores runs a steady 8.9k req/s.
