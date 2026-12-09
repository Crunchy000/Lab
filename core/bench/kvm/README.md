# KVM web benchmark (Raspberry Pi 5)

Benchmarks the core as a QEMU + KVM guest: spin-up, one web service under wrk, lambda pools, many web tasks, UDP echo, idle CPU, netd on its own core, slirp against tap. Results: `results/results.md` (with `findings.md` on top). `kvm.py` also writes `results/raw.json`, and the run before the fixes went to `results/before/`; those raw dumps and guest logs (about 1 MB) are not committed and stay on the Pi.

    ./host.sh up      # tap-bench (10.0.2.2/24), governor performance, pause fuzz-campaign (needs sudo)
    OUT=$PWD/results ./kvm.py host spinup http lambda capacity udp split slirp > results/run.log
    BEFORE=$PWD/results/before OUT=$PWD/results ./report.py
    ./host.sh down    # undo all of it

Settings (environment): `CORES` (default `1 2 3 4`), `REPS` (3), `SECS` (15), `WARM` (3), `NET` (`tap` or `slirp`), `MULTI_CONNS` (48). Needs `wrk` on the host. `diag.py` times the phases of one request. `prof.py` samples guest PCs over QMP (`SMP=2 ./prof.py webs 2 48 16`).

The guest is started by `../vm.sh` (now with `NETDEV`, `QMP`, `CONNS`, `QEMU_ARGS`, `NETD_CORE` and the `webs`, `webshared` and `lambda` apps). vCPU threads are pinned with `sched_setaffinity` while QEMU waits under `-S`, and everything else goes on the other host cores.
