#!/usr/bin/env python3
"""volley on the isolation core against volley, wrk and k6 on Linux, on one
Raspberry Pi 5 (4 cores). README.md next to this file.

One server on the host, `volley serve` pinned to SERVER_CPUS (default 0,1),
listening on 0.0.0.0:PORT. Then, for each generator size G in GENS (default
1 2), on the top G cores (3, then 3 and 2: the cores kvm.py gives vCPUs):

  core         the core as a KVM guest with G vCPUs (../../core/bench/kvm:
               vCPUs pinned, the rest of QEMU on the cores left), running
               volley as G processes, part i on core i, each with its own
               TCP, to 10.0.2.2:PORT over tap-bench (vhost-net)
  linux volley the same static binary on the host, G workers pinned
  linux glibc  volley built for the host (glibc), G workers pinned
  linux wrk    wrk -t G, under taskset
  linux k6     k6 with GOMAXPROCS=G, under taskset (skipped if not installed)

Every case runs REPS times (default 3), interleaved, SECS each (default 15),
CONNS connections (default 64), and the median goes in the table. volley
runs WARM seconds (default 3) unrecorded first, so the core's boot and ARP
are not counted. "busy" is the generator's CPU time over the wall time: the
cores it kept busy. A case with busy well under G was held back by the
server, not by the generator.

    ../../core/bench/kvm/host.sh up     # tap-bench, governor, fuzzing paused
    ./bench.py                          # builds what it needs, then runs
    ../../core/bench/kvm/host.sh down

Results: $OUT (default results/) gets raw.json and results.md.
"""
import json, os, re, resource, shutil, statistics, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
VOLLEY_DIR = os.path.dirname(HERE)
LAB = os.path.dirname(VOLLEY_DIR)
KVM_DIR = os.path.join(LAB, "core", "bench", "kvm")
OUT = os.path.abspath(os.environ.get("OUT", os.path.join(HERE, "results")))
os.makedirs(OUT, exist_ok=True)
# kvm.py writes its own scratch files under $OUT: keep them in a subdirectory.
os.environ["OUT"] = os.path.join(OUT, "kvm")
sys.path.insert(0, KVM_DIR)
import kvm  # noqa: E402  (VM: boots ../vm.sh core volley, pins the vCPUs over QMP)

SECS = int(os.environ.get("SECS", "15"))
WARM = int(os.environ.get("WARM", "3"))
REPS = int(os.environ.get("REPS", "3"))
CONNS = int(os.environ.get("CONNS", "64"))
GENS = [int(g) for g in os.environ.get("GENS", "1 2").split()]
SERVER_CPUS = [int(c) for c in os.environ.get("SERVER_CPUS", "0,1").split(",")]
PORT = int(os.environ.get("PORT", "8090"))
ONLY = os.environ.get("ONLY", "")
NCPU = os.cpu_count()
STATIC = os.path.join(HERE, "out", "volley")
# The host's volley for serve, merge and the "linux volley" case: the core's
# own static binary (it runs on aarch64 Linux too), unless HOST_VOLLEY names
# another (to try this script on a machine that is not arm64).
HOST = os.environ.get("HOST_VOLLEY", STATIC)
GLIBC = os.path.join(VOLLEY_DIR, "target", "host", "release", "volley")
WRK = shutil.which(os.environ.get("WRK", "wrk"))
K6 = shutil.which(os.environ.get("K6", "k6"))
K6_SCRIPT = os.path.join(VOLLEY_DIR, "bench", "k6_hello.js")
LOCAL = f"http://127.0.0.1:{PORT}/"
FROM_GUEST = f"http://10.0.2.2:{PORT}/"

raw = {"settings": dict(secs=SECS, warm=WARM, reps=REPS, conns=CONNS, gens=GENS, server_cpus=SERVER_CPUS, port=PORT,
                        host=os.uname().nodename, kernel=os.uname().release, ncpu=NCPU), "runs": []}


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def save():
    json.dump(raw, open(os.path.join(OUT, "raw.json"), "w"), indent=1)


def sh(cmd, **kw):
    return subprocess.run(cmd, check=True, **kw)


# ------------------------------------------------------------------ build --

def build():
    # To fix: volley ran on the core as a Linux program, and the core has no
    # Linux layer any more (core/ROADMAP.md).
    sys.exit("bench.py: to fix: the core has no Linux layer (core/ROADMAP.md)")
    log("build: volley for the core (static aarch64 musl), the core, volley for the host (glibc)")
    sh([os.path.join(HERE, "build.sh")])
    sh(["cargo", "build", "--release", "-q", "--features", "isolation,linux"], cwd=os.path.join(LAB, "core", "guest"))
    try:
        sh(["cargo", "build", "--release", "-q", "--no-default-features", "--target-dir", "target/host"], cwd=VOLLEY_DIR)
    except subprocess.CalledProcessError:
        log("build: no host (glibc) build of volley; that case is skipped")


# ---------------------------------------------------------------- clients --

def gen_cpus(g):
    """The top g cores, as kvm.layout gives the vCPUs."""
    return [NCPU - 1 - i for i in range(g)]


def children_cpu():
    r = resource.getrusage(resource.RUSAGE_CHILDREN)
    return r.ru_utime + r.ru_stime


def timed(cmd, env=None):
    """Run cmd; its output, wall seconds and CPU seconds (with its children)."""
    c0, t0 = children_cpu(), time.monotonic()
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=SECS + WARM + 120)
    wall, cpu = time.monotonic() - t0, children_cpu() - c0
    if p.returncode != 0:
        raise RuntimeError(f"{cmd[0]} exited {p.returncode}: {p.stderr.strip()[-400:]}")
    return p.stdout, wall, cpu


def volley_result(path):
    r = json.load(open(path))
    lat = r["latency"] or {}
    return dict(rps=r["rps"], requests=r["requests"], failures=r["failures"], errors=r["errors"],
                p50_ms=lat.get("p50_us", 0) / 1000, p99_ms=lat.get("p99_us", 0) / 1000)


def linux_volley(binary, g):
    out = tempfile.mktemp(suffix=".json")
    _, wall, cpu = timed([binary, "run", LOCAL, "-c", str(CONNS), "-d", f"{SECS}s", "--warmup", f"{WARM}s",
                          "--cpus", ",".join(map(str, gen_cpus(g))), "--json", out])
    r = volley_result(out)
    os.remove(out)
    return dict(r, busy=cpu / wall)


def linux_wrk(g):
    o, wall, cpu = timed(["taskset", "-c", ",".join(map(str, gen_cpus(g))), WRK, f"-t{g}", f"-c{CONNS}",
                          f"-d{SECS}s", "--latency", LOCAL])
    unit = {"us": 0.001, "ms": 1, "s": 1000}
    q = {k: float(v) * unit[u] for k, v, u in re.findall(r"^\s+(50|99)%\s+([\d.]+)(us|ms|s)", o, re.M)}
    errs = re.search(r"Socket errors: (.*)", o)
    n = int(re.search(r"(\d+) requests in", o).group(1))
    non2xx = re.search(r"Non-2xx or 3xx responses: (\d+)", o)
    return dict(rps=float(re.search(r"Requests/sec:\s+([\d.]+)", o).group(1)), requests=n,
                failures=int(non2xx.group(1)) if non2xx else 0, errors=errs.group(1) if errs else {},
                p50_ms=q.get("50", 0), p99_ms=q.get("99", 0), busy=cpu / wall)


def linux_k6(g):
    out = tempfile.mktemp(suffix=".json")
    env = dict(os.environ, GOMAXPROCS=str(g), BASE=LOCAL.rstrip("/"), DURATION=f"{SECS}s")
    _, wall, cpu = timed(["taskset", "-c", ",".join(map(str, gen_cpus(g))), K6, "run", "-q", "--vus", str(CONNS),
                          "--duration", f"{SECS}s", "--summary-trend-stats", "avg,med,p(99),max",
                          "--summary-export", out, K6_SCRIPT], env=env)
    m = json.load(open(out))["metrics"]
    os.remove(out)
    d = m["http_req_duration"]
    return dict(rps=m["http_reqs"]["rate"], requests=m["http_reqs"]["count"],
                failures=int(m.get("http_req_failed", {}).get("passes", 0)), errors={},
                p50_ms=d["med"], p99_ms=d["p(99)"], busy=cpu / wall)


def core_volley(g, rep):
    """The core under KVM, g vCPUs, g volley parts. The machine powers off
    when the last part has printed its result."""
    os.environ["VOLLEY_OUT"] = f"10.0.2.2:{PORT}"
    os.environ["VOLLEY_ARGS"] = f"{FROM_GUEST} -c {CONNS} -d {SECS}s --warmup {WARM}s --timeout 5s"
    vm = kvm.VM("volley", g, n=g, tag=f"volley-g{g}-r{rep}")
    t0 = time.monotonic()
    # QEMU's other threads (main loop, vhost-net) on a core neither the
    # vCPUs nor the server use, if there is one; else with the server.
    spare = sorted(set(range(NCPU)) - set(SERVER_CPUS) - set(vm.lay["vcpu"]))
    vm.lay["hk"] = spare or SERVER_CPUS
    cpu0 = {t: vcpu_secs(t, vm.pid) for t in vm.vcpu_tids}
    while vm.p.poll() is None:
        if time.monotonic() - t0 > SECS + WARM + 90:
            vm.close()
            raise RuntimeError("the core did not power off: " + vm.serial_text()[-1500:])
        if time.monotonic() - t0 < 3:
            vm.pin_others()  # vhost-net's thread starts late
        for t in vm.vcpu_tids:
            vcpu_secs(t, vm.pid)
        time.sleep(0.2)
    wall = time.monotonic() - t0
    cpu = sum(vcpu_secs(t, vm.pid) - cpu0[t] for t in vm.vcpu_tids)
    vm.close()
    text = vm.serial_text()
    out = tempfile.mktemp(suffix=".json")
    p = subprocess.run([HOST, "merge", "--json", out], input=text, capture_output=True, text=True)
    if p.returncode != 0 or not os.path.exists(out):
        raise RuntimeError("volley merge: " + p.stderr.strip() + "\n" + "\n".join(
            l for l in text.splitlines() if "volley-part" not in l)[-1500:])
    r = volley_result(out)
    os.remove(out)
    # Busy over the whole boot-to-power-off: about WARM + SECS of it is the run.
    return dict(r, busy=cpu / wall, wall_s=wall)


_ticks = {}


def vcpu_secs(tid, pid):
    """A vCPU thread's CPU seconds. Once QEMU has exited the thread is gone:
    the last reading, taken at most 0.2 s before, stands."""
    path = f"/proc/{pid}/task/{tid}/stat"
    try:
        f = open(path).read().rsplit(")", 1)[1].split()
        _ticks[tid] = (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")
    except (OSError, IndexError):
        pass
    return _ticks.get(tid, 0.0)


# ------------------------------------------------------------------- runs --

def cases(g):
    c = [("core volley", lambda r: core_volley(g, r)), ("linux volley", lambda r: linux_volley(HOST, g))]
    if os.path.exists(GLIBC):
        c.append(("linux volley (glibc)", lambda r: linux_volley(GLIBC, g)))
    if WRK:
        c.append(("linux wrk", lambda r: linux_wrk(g)))
    if K6:
        c.append(("linux k6", lambda r: linux_k6(g)))
    return [x for x in c if not ONLY or re.search(ONLY, x[0])]


def serve():
    cpus = ",".join(map(str, SERVER_CPUS))
    p = subprocess.Popen([HOST, "serve", "--bind", "0.0.0.0", "-p", str(PORT), "--cpus", cpus],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            if kvm.get_once(("127.0.0.1", PORT), close=False)[0] == 200:
                return p
        except Exception:
            pass
        time.sleep(0.1)
    p.kill()
    raise SystemExit(f"volley serve did not come up on port {PORT}")


def main():
    if "--no-build" not in sys.argv:
        build()
    if kvm.NET == "tap" and not os.path.exists("/sys/class/net/tap-bench"):
        raise SystemExit("no tap-bench: run ../../core/bench/kvm/host.sh up first")
    if not WRK:
        log("wrk not found: skipped")
    if not K6:
        log("k6 not found: skipped (go install go.k6.io/k6@latest, or a release from github.com/grafana/k6)")
    server = serve()
    raw["thermal"] = [dict(kvm.thermal(), at="start")]
    log(f"server: volley serve on cpus {SERVER_CPUS}, port {PORT}; {SECS}s runs, {WARM}s warm-up (volley), {CONNS} connections, {REPS} reps")
    try:
        for g in GENS:
            cs = cases(g)
            for rep in range(REPS):
                for name, fn in cs:
                    try:
                        r = fn(rep)
                        log(f"G={g} rep {rep + 1}/{REPS} {name:22} {r['rps']:>10.0f} req/s  p50 {r['p50_ms']:.2f} ms  "
                            f"p99 {r['p99_ms']:.2f} ms  busy {r['busy']:.2f}  failures {r['failures']}")
                    except Exception as e:
                        r = dict(error=str(e))
                        log(f"G={g} rep {rep + 1}/{REPS} {name}: FAILED {e}")
                    raw["runs"].append(dict(r, gen=g, case=name, rep=rep))
                    save()
            raw["thermal"].append(dict(kvm.thermal(), at=f"after G={g}"))
    finally:
        server.terminate()
        server.wait()
    save()
    report()


def report():
    raw_ = json.load(open(os.path.join(OUT, "raw.json")))
    s = raw_["settings"]
    lines = [f"# volley on the core vs Linux, {s['host']} ({time.strftime('%Y-%m-%d')})", "",
             f"Server: `volley serve` on host cpus {s['server_cpus']}. Generators on the top G cores. "
             f"{s['conns']} connections, {s['secs']} s runs (volley: after {s['warm']} s unrecorded), "
             f"median of {s['reps']}. busy: generator CPU time over wall time.", ""]
    for g in s["gens"]:
        lines += [f"## G = {g} generator core{'s' if g > 1 else ''}", "",
                  "| case | req/s | vs linux volley | p50 ms | p99 ms | busy | failures |", "|---|---:|---:|---:|---:|---:|---:|"]
        by = {}
        for r in raw_["runs"]:
            if r["gen"] == g and "rps" in r:
                by.setdefault(r["case"], []).append(r)
        base = statistics.median(x["rps"] for x in by["linux volley"]) if "linux volley" in by else None
        for case, rs in by.items():
            med = statistics.median(x["rps"] for x in rs)
            mid = sorted(rs, key=lambda x: x["rps"])[len(rs) // 2]
            rel = f"{med / base:.2f}x" if base else ""
            lines.append(f"| {case} | {med:,.0f} | {rel} | {mid['p50_ms']:.2f} | {mid['p99_ms']:.2f} | "
                         f"{statistics.median(x['busy'] for x in rs):.2f} | {sum(x['failures'] for x in rs)} |")
        bad = [r for r in raw_["runs"] if r["gen"] == g and "error" in r]
        for r in bad:
            lines.append(f"\n{r['case']} rep {r['rep'] + 1} failed: {r['error'][:300]}")
        lines.append("")
    lines += ["Thermal: " + ", ".join(f"{t['at']} {t['temp']} (throttled {t['throttled']})" for t in raw_.get("thermal", [])), ""]
    open(os.path.join(OUT, "results.md"), "w").write("\n".join(lines))
    print("\n".join(lines))


if __name__ == "__main__":
    if sys.argv[1:2] == ["report"]:
        report()
    else:
        main()
