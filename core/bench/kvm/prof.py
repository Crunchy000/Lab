#!/usr/bin/env python3
"""A sampling profile of the guest under load, with no guest support: the
QEMU monitor's `info registers` (through QMP) gives each vCPU's PC and
exception level; PCs are looked up in the core's and the apps' symbol
tables. EL1 is the core; EL0 is the app (web, running its own TCP).

    ./prof.py APP N APPMEM WRKCONNS [seconds]     e.g. ./prof.py web 8 64 16

APP `lambda` profiles a lambda pool of N copies on port 8090 under wrk with
Connection: close. Each vCPU's share of samples per level is printed too.
"""
import bisect, collections, os, re, subprocess, sys, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kvm  # noqa: E402

G = kvm.GUEST
BINS = {"core": f"{G}/target/aarch64-unknown-none/release/core",
        "web": f"{G}/linux/web/target/aarch64-unknown-linux-musl/release/web",
        "lambda": f"{G}/linux/lambda/target/aarch64-unknown-linux-musl/release/lambda"}


def symtab(path):
    out = subprocess.run(["nm", "-C", "--defined-only", "-n", path], capture_output=True, text=True).stdout
    addrs, names = [], []
    for line in out.splitlines():
        p = line.split(" ", 2)
        if len(p) == 3 and p[1] in "tTwW":
            addrs.append(int(p[0], 16))
            names.append(p[2])
    return addrs, names


def lookup(tab, pc):
    addrs, names = tab
    i = bisect.bisect_right(addrs, pc) - 1
    if i < 0 or pc - addrs[i] > 0x10000:
        return None
    return re.sub(r"::h[0-9a-f]{16}$", "", names[i])


def main():
    app, n, appmem, wc = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
    secs = int(sys.argv[5]) if len(sys.argv) > 5 else 10
    smp = int(os.environ.get("SMP", "1"))
    tabs = {k: symtab(v) for k, v in BINS.items() if os.path.exists(v)}
    pool = app == "lambda"
    ports = [8090] if pool else [8080 + i for i in range(n)]
    with kvm.VM(app, smp, n=n, tcp=ports, appmem=appmem, tag=f"prof-{app}{n}") as vm:
        got = kvm.wait_up(vm, [vm.addr("tcp", p) for p in ports], 60, path="/up" if pool else "/")
        assert len(got) == len(ports), got
        time.sleep(1)
        res = {}
        t = threading.Thread(target=lambda: res.update(kvm.wrk(vm, ports, wc, secs + 2, close=pool, threads=1 if n > 1 else None)))
        t.start()
        time.sleep(1)
        el = collections.Counter()
        hits = collections.Counter()
        per_cpu = collections.defaultdict(collections.Counter)
        end = time.monotonic() + secs
        samples = 0
        while time.monotonic() < end:
            out = vm.qmp.cmd("human-monitor-command", **{"command-line": "info registers -a"})
            for ci, cpu in enumerate(out.split("CPU#")[1:] if "CPU#" in out else [out]):
                m = re.search(r"PC=([0-9a-f]+)", cpu)
                s = re.search(r"PSTATE=[0-9a-f]+ \S+ (EL\d)", cpu)
                if not m:
                    continue
                pc, lvl = int(m.group(1), 16), (s.group(1) if s else "?")
                samples += 1
                el[lvl] += 1
                if lvl == "EL1":
                    name = lookup(tabs["core"], pc) or hex(pc)
                    hits[("core", name)] += 1
                    per_cpu[ci]["idle" if re.search(r"nap|wfi|sleep|idle", name) else "EL1"] += 1
                else:
                    hits[("EL0", f"{app}:{lookup(tabs[app], pc) if app in tabs else hex(pc)}")] += 1
                    per_cpu[ci]["EL0"] += 1
            time.sleep(0.001)
        t.join()
    print(f"{app} x{n} mem={appmem} wrk c{wc}: {res.get('rps', 0):.0f} req/s, p99 {res.get('p99_ms')} ms; {samples} samples: {dict(el)}")
    for ci in sorted(per_cpu):
        tot = sum(per_cpu[ci].values()) or 1
        print(f"cpu{ci}: " + ", ".join(f"{k} {v / tot * 100:.0f}%" for k, v in per_cpu[ci].most_common()))
    for (where, name), c in hits.most_common(40):
        print(f"{c / samples * 100:5.1f}%  {where:5} {name}")


if __name__ == "__main__":
    main()
