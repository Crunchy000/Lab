#!/usr/bin/env python3
"""Web-workload benchmark of the isolation core under QEMU + KVM on a
Raspberry Pi 5 (README.md next to this file).

Every VM is booted by ../vm.sh through ../../guest/kvm/qemu (-cpu host,
-accel kvm, GICv2, no semihosting), paused (-S) until its vCPU threads are
pinned, then continued. The network is a tap with vhost-net (host.sh up);
NET=slirp uses QEMU's user-mode NAT instead, as ../run.py does.

    ./host.sh up && ./kvm.py && ./host.sh down
    CORES="1 3" REPS=3 SECS=15 ./kvm.py http capacity
    ./kvm.py report

Sections: host spinup http lambda capacity udp slirp own report (own: tcp=own against netd).
Results go to results/raw.json (merged), report() writes results/results.md.
"""
import json, os, re, socket, statistics, struct, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
BENCH = os.path.dirname(HERE)
GUEST = os.path.join(BENCH, "..", "guest")
OUT = os.environ.get("OUT", os.path.join(HERE, "results"))
CORES = [int(c) for c in os.environ.get("CORES", "1 2 3 4").split()]
REPS = int(os.environ.get("REPS", "3"))
SECS = int(os.environ.get("SECS", "15"))
WARM = int(os.environ.get("WARM", "3"))
NET = os.environ.get("NET", "tap")
GUEST_IP = "10.0.2.15"
TAP = "tap,id=n0,ifname=tap-bench,script=no,downscript=no,vhost=on"
NCPU = os.cpu_count()
# conns= for the multi-task runs. The core splits its heap evenly between the
# processes, and each connection (and each of a listener's conns/2 waiting
# sockets) holds 2 x 16 KiB of buffers from its process's share. With 16
# processes the share is about 1.9 MiB, so conns=400 (4 MiB of listener
# buffers) leaves a server unable to accept anything; 48 fits.
MULTI_CONNS = int(os.environ.get("MULTI_CONNS", "48"))
os.makedirs(OUT, exist_ok=True)
raw_path = os.path.join(OUT, "raw.json")
raw = json.load(open(raw_path)) if os.path.exists(raw_path) else {}
LUA = os.path.join(OUT, ".wrk-report.lua")
open(LUA, "w").write(r'''
done = function(s, lat, req)
  local e = s.errors
  io.write(string.format('WRKJSON {"requests":%d,"duration_us":%d,"connect":%d,"read":%d,"write":%d,"status":%d,"timeout":%d,"p50":%d,"p90":%d,"p99":%d,"p999":%d,"max":%d,"mean":%f}\n',
    s.requests, s.duration, e.connect, e.read, e.write, e.status, e.timeout,
    lat:percentile(50), lat:percentile(90), lat:percentile(99), lat:percentile(99.9), lat.max, lat.mean))
end
''')


def save():
    json.dump(raw, open(raw_path, "w"), indent=1, sort_keys=True)


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def put(path, value):
    """raw[a][b][c] = value for path 'a/b/c', saved at once."""
    d = raw
    keys = path.split("/")
    for k in keys[:-1]:
        d = d.setdefault(k, {})
    d[keys[-1]] = value
    save()


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout.strip()


def thermal():
    t = sh("vcgencmd measure_temp").replace("temp=", "")
    th = sh("vcgencmd get_throttled").replace("throttled=", "")
    return {"time": time.strftime("%H:%M:%S"), "temp": t, "throttled": th}


def temps(label):
    raw.setdefault("thermal", []).append(dict(thermal(), at=label))
    save()


# ------------------------------------------------------------ pinning --

def layout(smp):
    """vCPU i -> its own physical core; QEMU's other threads (main loop, I/O,
    vhost) and the load generator on the rest. 4 guest cores: no spare core,
    so everything but the vCPUs floats over all four (shared)."""
    if smp < NCPU:
        vcpu = [NCPU - 1 - i for i in range(smp)]
        hk = sorted(set(range(NCPU)) - set(vcpu))
        return {"vcpu": vcpu, "hk": hk, "shared": False}
    return {"vcpu": list(range(smp)), "hk": list(range(NCPU)), "shared": True}


class QMP:
    def __init__(self, path, deadline=10):
        end = time.monotonic() + deadline
        while True:
            try:
                self.s = socket.socket(socket.AF_UNIX)
                self.s.connect(path)
                break
            except OSError:
                if time.monotonic() > end:
                    raise
                time.sleep(0.002)
        self.f = self.s.makefile("rwb")
        json.loads(self.f.readline())  # greeting
        self.cmd("qmp_capabilities")

    def cmd(self, name, **args):
        self.f.write(json.dumps({"execute": name, **({"arguments": args} if args else {})}).encode() + b"\n")
        self.f.flush()
        while True:
            line = self.f.readline()
            if not line:
                return None
            r = json.loads(line)
            if "return" in r or "error" in r:
                return r.get("return", r.get("error"))


def procs_of(app, n):
    return {"web": 2 * n, "webs": 2 * n, "webshared": n + 1, "lambda": n + 1, "udp": n, "webown": n}[app]


class VM:
    def __init__(self, app, smp, n=1, conns=400, net=None, tcp=(), udp=(), tag=None, netd_core=None):
        self.net = net or NET
        self.app, self.smp, self.n = app, smp, n
        self.lay = layout(smp)
        self.mem = 128 + 64 * max(2, procs_of(app, n))  # guest/pool.sh's formula
        tag = tag or f"{app}{n}-smp{smp}-{self.net}"
        self.serial = os.path.join(OUT, f"serial-{tag}.log")
        self.qmp_path = os.path.join(os.environ.get("XDG_RUNTIME_DIR", "/tmp"), f"lab-bench-qmp-{tag}")
        for p in (self.serial, self.qmp_path):
            if os.path.exists(p):
                os.remove(p)
        self.addrs = {}
        env = dict(os.environ, QEMU_AARCH64=os.path.join(GUEST, "kvm", "qemu"), QEMU_SMP=str(smp),
                   QEMU_MEM=f"{self.mem}M", N=str(n), SERIAL=self.serial, QMP=self.qmp_path, QEMU_ARGS="-S")
        if conns:
            env["CONNS"] = str(conns)
        if netd_core is not None:
            env["NETD_CORE"] = str(netd_core)
        if self.net == "tap":
            env["NETDEV"] = TAP
            for proto, ports in (("tcp", tcp), ("udp", udp)):
                for g in ports:
                    self.addrs[(proto, g)] = (GUEST_IP, g)
        else:
            fwd = []
            for proto, ports in (("tcp", tcp), ("udp", udp)):
                for g in ports:
                    s = socket.socket()
                    s.bind(("127.0.0.1", 0))
                    h = s.getsockname()[1]
                    s.close()
                    self.addrs[(proto, g)] = ("127.0.0.1", h)
                    fwd.append(f"{proto}:127.0.0.1:{h}-:{g}")
            env["FWD"] = ",".join(fwd)
        self.t_exec = time.monotonic()
        self.p = subprocess.Popen([os.path.join(BENCH, "vm.sh"), "core", app], env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.qmp = QMP(self.qmp_path)
        self.t_qmp = time.monotonic()
        cpus = self.qmp.cmd("query-cpus-fast")
        self.vcpu_tids = [c["thread-id"] for c in sorted(cpus, key=lambda c: c["cpu-index"])]
        self.pid = self._qemu_pid()
        for i, tid in enumerate(self.vcpu_tids):
            os.sched_setaffinity(tid, {self.lay["vcpu"][i]})
        self.pin_others()
        self.t_cont = time.monotonic()
        self.qmp.cmd("cont")

    def _qemu_pid(self):
        # vm.sh -> kvm/qemu (bash) -> qemu-system-aarch64: the process whose threads include the vCPUs.
        tid = self.vcpu_tids[0]
        for line in open(f"/proc/{tid}/status"):
            if line.startswith("Tgid:"):
                return int(line.split()[1])

    def threads(self):
        out = {}
        for t in os.listdir(f"/proc/{self.pid}/task"):
            try:
                out[int(t)] = open(f"/proc/{self.pid}/task/{t}/comm").read().strip()
            except OSError:
                pass
        return out

    def pin_others(self):
        """QEMU's other threads (main loop, RCU, I/O workers, vhost-<pid>) to the
        housekeeping cores. Again before each measurement: vhost starts late."""
        for tid in self.threads():
            if tid not in self.vcpu_tids:
                try:
                    os.sched_setaffinity(tid, set(self.lay["hk"]))
                except OSError:
                    pass

    def thread_layout(self):
        th = self.threads()
        return {f"{th.get(t, '?')}[{t}]": sorted(os.sched_getaffinity(t)) for t in th}

    def boot_s(self, t_first):
        """QEMU exec to t_first, less the pause while we pinned the vCPUs."""
        return (self.t_qmp - self.t_exec) + (t_first - self.t_cont)

    def addr(self, proto, g):
        return self.addrs[(proto, g)]

    def serial_text(self):
        try:
            return open(self.serial, "rb").read().decode("utf-8", "replace")
        except FileNotFoundError:
            return ""

    def alive(self):
        return self.p.poll() is None

    def close(self):
        try:
            self.qmp.cmd("quit")
        except Exception:
            pass
        try:
            self.p.wait(15)
        except subprocess.TimeoutExpired:
            subprocess.run(["kill", str(self.pid)])
            self.p.wait(10)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


# ------------------------------------------------------------- clients --

def get_once(addr, path="/", timeout=1.0, close=True):
    """One HTTP/1.1 request on a new connection; (status, seconds) or (None, s)."""
    t0 = time.perf_counter()
    try:
        s = socket.create_connection(addr, timeout=timeout)
    except OSError:
        return None, time.perf_counter() - t0
    try:
        s.settimeout(timeout)
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: b\r\n{'Connection: close' if close else ''}\r\n\r\n".encode())
        buf = b""
        while True:
            c = s.recv(65536)
            if not c:
                break
            buf += c
            if not close and b"\r\n\r\n" in buf:
                break
        dt = time.perf_counter() - t0
        m = re.match(rb"HTTP/1\.[01] (\d+)", buf)
        return (int(m.group(1)) if m else None), dt
    except OSError:
        return None, time.perf_counter() - t0
    finally:
        s.close()


def wait_up(vm, addrs, deadline=60, path="/"):
    """Poll each address (a thread each) until it answers 200; monotonic time of each."""
    got = {}

    def poll(a):
        end = time.monotonic() + deadline
        while time.monotonic() < end and vm.alive():
            st, _ = get_once(a, path, timeout=0.05)
            if st == 200:
                got[a] = time.monotonic()
                return
            time.sleep(0.002)

    ts = [threading.Thread(target=poll, args=(a,)) for a in addrs]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return got


def proc_cpu_ticks(path):
    f = open(path).read().rsplit(")", 1)[1].split()
    return int(f[11]) + int(f[12])


def host_cpu():
    """Per physical core: (busy, total) jiffies."""
    out = {}
    for line in open("/proc/stat"):
        m = re.match(r"cpu(\d+) (.*)", line)
        if m:
            v = list(map(int, m.group(2).split()))
            idle = v[3] + v[4]
            out[int(m.group(1))] = (sum(v[:8]) - idle, sum(v[:8]))
    return out


class Usage:
    """CPU use over an interval: each vCPU thread, QEMU's other threads, each host core."""

    def __init__(self, vm):
        self.vm = vm
        self.t0 = time.monotonic()
        self.th0 = self._threads()
        self.h0 = host_cpu()

    def _threads(self):
        out = {}
        for t in self.vm.threads():
            try:
                out[t] = proc_cpu_ticks(f"/proc/{self.vm.pid}/task/{t}/stat")
            except (OSError, IndexError):
                pass
        return out

    def done(self):
        dt = time.monotonic() - self.t0
        hz = os.sysconf("SC_CLK_TCK")
        th1, h1 = self._threads(), host_cpu()
        pct = lambda t: (th1.get(t, 0) - self.th0.get(t, th1.get(t, 0))) / hz / dt * 100
        vcpu = [round(pct(t), 1) for t in self.vm.vcpu_tids]
        other = round(sum(pct(t) for t in th1 if t not in self.vm.vcpu_tids), 1)
        cores = {c: round((h1[c][0] - self.h0[c][0]) / max(1, h1[c][1] - self.h0[c][1]) * 100, 1) for c in h1}
        return {"vcpu_pct": vcpu, "qemu_other_pct": other, "host_core_busy_pct": cores}


def wrk(vm, ports, conns, secs=SECS, close=False, threads=None):
    """One wrk per port at once (pinned to the housekeeping cores)."""
    vm.pin_others()
    hk = vm.lay["hk"]
    t = threads or max(1, min(conns, len(hk)))
    procs = []
    for g in ports:
        h, p = vm.addr("tcp", g)
        cmd = ["taskset", "-c", ",".join(map(str, hk)), "wrk", f"-t{t}", f"-c{conns}", f"-d{secs}s",
               "-s", LUA, "--timeout", "5s"]
        if close:
            cmd += ["-H", "Connection: close"]
        procs.append(subprocess.Popen(cmd + [f"http://{h}:{p}/"], stdout=subprocess.PIPE, text=True))
    use = Usage(vm)
    res = []
    wrk_cpu = 0.0
    for pr in procs:
        out = pr.stdout.read()
        _, _, ru = os.wait4(pr.pid, 0)
        pr.returncode = 0
        wrk_cpu += (ru.ru_utime + ru.ru_stime) / secs * 100
        m = re.search(r"WRKJSON (\{.*\})", out)
        if not m:
            raise RuntimeError(f"wrk failed: {out[-500:]}")
        res.append(json.loads(m.group(1)))
    u = use.done()
    per = [r["requests"] / (r["duration_us"] / 1e6) for r in res]
    errs = [r["connect"] + r["read"] + r["write"] + r["status"] + r["timeout"] for r in res]
    return dict(
        rps=sum(per), per_task_rps=[round(x) for x in per],
        p50_ms=max(r["p50"] for r in res) / 1e3, p99_ms=max(r["p99"] for r in res) / 1e3,
        p999_ms=max(r["p999"] for r in res) / 1e3, max_ms=max(r["max"] for r in res) / 1e3,
        errors=sum(errs), requests=sum(r["requests"] for r in res),
        error_detail={k: sum(r[k] for r in res) for k in ("connect", "read", "write", "status", "timeout")},
        wrk_threads=t, wrk_cpu_pct=round(wrk_cpu, 1), **u)


def median_of(runs):
    """Medians of the scalar figures; the lists and CPU detail from the median-rate run."""
    key = "rps" if "rps" in runs[0] else "pps"
    mid = sorted(runs, key=lambda r: r[key])[len(runs) // 2]
    out = dict(mid)
    for k, v in runs[0].items():
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            out[k] = statistics.median(r[k] for r in runs)
    out["reps"] = len(runs)
    out["rate_all"] = [round(r[key]) for r in runs]
    return out


def sequential(addr, n=300, path="/", gap=0.0):
    """n requests one after another, each on a new connection (Connection: close),
    with `gap` seconds of think time between them."""
    lat, bad = [], 0
    for i in range(n):
        if gap:
            time.sleep(gap)
        st, dt = get_once(addr, f"{path}?{i}" if path != "/" else path, timeout=5)
        if st == 200:
            lat.append(dt * 1000)
        else:
            bad += 1
    lat.sort()
    q = lambda f: lat[min(len(lat) - 1, int(f * len(lat)))]
    return {"n": n, "ok": len(lat), "failed": bad, "p50_ms": q(0.5), "p90_ms": q(0.9), "p99_ms": q(0.99),
            "mean_ms": statistics.mean(lat), "max_ms": lat[-1], "rate_per_s": len(lat) / (sum(lat) / 1000)}


def with_hk(vm, cmd):
    return ["taskset", "-c", ",".join(map(str, vm.lay["hk"]))] + cmd


# ------------------------------------------------------------ sections --

def host():
    fw = lambda c: sh(c)
    raw["host"] = {
        "model": open("/proc/device-tree/model").read().strip("\0 \n"),
        "ram_mib": int(re.search(r"MemTotal:\s+(\d+)", open("/proc/meminfo").read()).group(1)) // 1024,
        "kernel": os.uname().release, "page_size": os.sysconf("SC_PAGE_SIZE"), "cpus": NCPU,
        "cpu_max_mhz": int(fw("cat /sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq")) // 1000,
        "governor": fw("cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
        "qemu": fw("qemu-system-aarch64 --version | head -1"),
        "kvm": fw("ls -l /dev/kvm"), "vhost_net": fw("ls -l /dev/vhost-net"),
        "dmesg_kvm": fw("sudo dmesg | grep -iE 'kvm|vgic' | grep -v 'nv:'").splitlines(),
        "wrk": fw("wrk -v 2>&1 | head -1"), "os": fw(". /etc/os-release; echo $PRETTY_NAME"),
        "commit": fw(f"git -C {BENCH} rev-parse --short HEAD"), "date": time.strftime("%Y-%m-%d %H:%M %Z"),
        "reps": REPS, "secs": SECS, "net": NET,
        "layouts": {str(n): layout(n) for n in (1, 2, 3, 4)},
    }
    save()


def spinup(smp):
    """QEMU exec to first 200 (1, 4, 8 web tasks, each with its own netd), and
    to all of them answering."""
    res = {}
    for n in (1, 4, 8):
        firsts, alls = [], []
        for _ in range(REPS):
          try:
            ports = [8080 + i for i in range(n)]
            with VM("webs", smp, n=n, tcp=ports, conns=MULTI_CONNS) as vm:
                got = wait_up(vm, [vm.addr("tcp", p) for p in ports])
                if len(got) != n:
                    raise RuntimeError(f"spinup: {len(got)} of {n} answered\n{vm.serial_text()[-1500:]}")
                firsts.append(vm.boot_s(min(got.values())))
                alls.append(vm.boot_s(max(got.values())))
          except Exception as e:
            res.setdefault("errors", []).append(f"tasks{n}: {str(e)[:1500]}")
        if not firsts:
            continue
        res[f"tasks{n}"] = {"conns": MULTI_CONNS, "first_200_s": statistics.median(firsts), "all_200_s": statistics.median(alls),
                            "first_all": firsts, "all_all": alls}
        log("spinup", smp, n, res[f"tasks{n}"])
    put(f"spinup/{smp}", res)


def http(smp, net=None, tag="http"):
    """One web service (conns=400, its own netd): boot, idle CPU, wrk keep-alive at
    1/16/64/256 connections, a new connection per request, sequential requests,
    restart after a crash."""
    res = {}
    with VM("web", smp, n=1, tcp=[8080], net=net) as vm:
        a = vm.addr("tcp", 8080)
        got = wait_up(vm, [a])
        if not got:
            raise RuntimeError("web never answered\n" + vm.serial_text()[-1500:])
        res["boot_to_first_200_s"] = vm.boot_s(got[a])
        time.sleep(5)
        vm.pin_others()
        u = Usage(vm)
        time.sleep(10)
        res["idle"] = u.done()
        res["layout"] = {"vcpu_cores": vm.lay["vcpu"], "hk_cores": vm.lay["hk"], "shared": vm.lay["shared"],
                         "threads": vm.thread_layout()}
        wrk(vm, [8080], 16, WARM)
        for c in (1, 16, 64, 256):
            res[f"c{c}"] = median_of([wrk(vm, [8080], c) for _ in range(REPS)])
            log(tag, smp, f"c{c}", round(res[f"c{c}"]["rps"]), res[f"c{c}"]["p99_ms"], res[f"c{c}"]["errors"])
        res["close_c16"] = median_of([wrk(vm, [8080], 16, close=True) for _ in range(REPS)])
        log(tag, smp, "close", round(res["close_c16"]["rps"]))
        res["sequential_close"] = sequential(a)
        log(tag, smp, "sequential", res["sequential_close"])
        rs = []
        for _ in range(5):
            t0 = time.monotonic()
            get_once(a, "/panic", timeout=2)
            up = wait_up(vm, [a], 30)
            if a in up:
                rs.append(up[a] - t0)
            time.sleep(1)
        res["restart_after_panic_s"] = {"median": statistics.median(rs) if rs else None, "all": rs}
        log(tag, smp, "restart", res["restart_after_panic_s"])
    put(f"{tag}/{smp}", res)


def lambda_(smp):
    """Lambda pools of 1, 4, 8, 15 copies (one staged image, one netd):
    sequential Connection: close requests, then wrk at concurrency = pool size."""
    res = {}
    for pool in (1, 4, 8, 15):
        r = {}
        with VM("lambda", smp, n=pool, tcp=[8090], conns=None) as vm:
            a = vm.addr("tcp", 8090)
            got = wait_up(vm, [a], path="/up")
            if not got:
                raise RuntimeError("lambda never answered\n" + vm.serial_text()[-1500:])
            r["boot_to_first_200_s"] = vm.boot_s(got[a])
            time.sleep(2)
            r["sequential_close"] = sequential(a, 300, "/s")
            r["sequential_think30ms"] = sequential(a, 100, "/s", gap=0.03)
            wrk(vm, [8090], pool, WARM, close=True)
            r["concurrent"] = median_of([wrk(vm, [8090], pool, close=True) for _ in range(REPS)])
            fresh = [l for l in vm.serial_text().splitlines() if "FAIL" in l or "panicked" in l]
            r["failures_in_log"] = fresh[:5]
        res[f"pool{pool}"] = r
        log("lambda", smp, pool, r["sequential_close"]["p50_ms"], r["sequential_close"]["p99_ms"],
            "think", r["sequential_think30ms"]["p50_ms"],
            round(r["concurrent"]["rps"]), r["concurrent"]["errors"])
    put(f"lambda/{smp}", res)


def capacity(smp):
    """M web tasks at once: each with its own netd (M = 1, 2, 4, 8) and sharing one
    netd (M = 1, 4, 8, 15). One wrk per task's port, 16 connections, 1 thread each."""
    res = {}
    for app, ms in (("webs", (1, 2, 4, 8)), ("webshared", (1, 4, 8, 15))):
        for m in ms:
            ports = [8080 + i for i in range(m)]
            try:
                with VM(app, smp, n=m, tcp=ports, conns=MULTI_CONNS) as vm:
                    got = wait_up(vm, [vm.addr("tcp", p) for p in ports], 90)
                    if len(got) != m:
                        raise RuntimeError(f"{len(got)} of {m} answered\n" + vm.serial_text()[-1500:])
                    time.sleep(2)
                    wrk(vm, ports, 16, WARM, threads=1)
                    r = median_of([wrk(vm, ports, 16, threads=1) for _ in range(REPS)])
                    r["mem_mib"] = vm.mem
            except Exception as e:
                r = {"error": str(e)[:2000]}
            res[f"{app}{m}"] = r
            log("capacity", smp, app, m, round(r.get("rps", 0)), r.get("p99_ms"), r.get("errors"), r.get("error", "")[:200])
    put(f"capacity/{smp}", res)


def own(smp):
    """TCP inside the app (tcp=own, no netd) against each server with its own
    netd: N = smp web servers, one per core, one wrk per port, 16
    connections each; then 64 connections on one server."""
    res = {}
    for app in ("webs", "webown"):
        for m, conns in ((smp, 16), (1, 64)):
            ports = [8080 + i for i in range(m)]
            key = f"{app}{m}-c{conns}"
            try:
                with VM(app, smp, n=m, tcp=ports, conns=MULTI_CONNS, tag=f"own-{key}-smp{smp}") as vm:
                    got = wait_up(vm, [vm.addr("tcp", p) for p in ports], 90)
                    if len(got) != m:
                        raise RuntimeError(f"{len(got)} of {m} answered\n" + vm.serial_text()[-1500:])
                    time.sleep(2)
                    wrk(vm, ports, conns, WARM, threads=1)
                    r = median_of([wrk(vm, ports, conns, threads=1) for _ in range(REPS)])
            except Exception as e:
                r = {"error": str(e)[:2000]}
            res[key] = r
            log("own", smp, key, round(r.get("rps", 0)), r.get("p50_ms"), r.get("p99_ms"), r.get("errors"), r.get("error", "")[:200])
    put(f"own/{smp}", res)


UDP_CLIENT = r"""
import socket, struct, sys, time
host, port, window, secs = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect((host, port)); s.settimeout(0.5)
pad = b"x" * 48
def send(seq): s.send(struct.pack("!Qd", seq, time.perf_counter()) + pad)
seq = 0
for _ in range(window): send(seq); seq += 1
rtt, lost = [], 0
end = time.perf_counter() + secs
while time.perf_counter() < end:
    try:
        d = s.recv(2048)
        rtt.append(time.perf_counter() - struct.unpack("!Qd", d[:16])[1])
    except socket.timeout:
        lost += window
        for _ in range(window): send(seq); seq += 1
        continue
    send(seq); seq += 1
rtt.sort()
q = lambda f: rtt[min(len(rtt) - 1, int(f * len(rtt)))] * 1000
print(len(rtt) / secs, q(0.5), q(0.99), lost)
"""


def udp(smp):
    """UDP echo (linux/udp, the core's own UDP path, no netd): 1 and 16 datagrams in flight."""
    res = {}
    with VM("udp", smp, udp=[9000], conns=None) as vm:
        h, p = vm.addr("udp", 9000)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.2)
        end = time.monotonic() + 60
        while True:
            try:
                s.sendto(b"ping", (h, p))
                if s.recv(64) == b"ping":
                    break
            except OSError:
                pass
            if time.monotonic() > end:
                raise RuntimeError("udp never answered\n" + vm.serial_text()[-1500:])
        time.sleep(2)
        vm.pin_others()
        for w in (1, 16):
            runs = []
            for _ in range(REPS):
                use = Usage(vm)
                o = subprocess.run(with_hk(vm, [sys.executable, "-c", UDP_CLIENT, h, str(p), str(w), str(SECS)]),
                                   capture_output=True, text=True).stdout.split()
                runs.append(dict(pps=float(o[0]), p50_ms=float(o[1]), p99_ms=float(o[2]), lost=int(o[3]), **use.done()))
            res[f"w{w}"] = median_of(runs)
            log("udp", smp, w, res[f"w{w}"]["pps"], res[f"w{w}"]["p50_ms"])
    put(f"udp/{smp}", res)


def split(smp):
    """One web service with its netd on another core (`core=1`), not on its
    server's: can a TCP server and its app pipeline over two cores?"""
    if smp < 2:
        return
    res = {}
    with VM("web", smp, n=1, tcp=[8080], netd_core=1, tag=f"split-smp{smp}") as vm:
        a = vm.addr("tcp", 8080)
        if not wait_up(vm, [a]):
            raise RuntimeError("web never answered\n" + vm.serial_text()[-1500:])
        time.sleep(2)
        wrk(vm, [8080], 16, WARM)
        for c in (1, 16, 64):
            res[f"c{c}"] = median_of([wrk(vm, [8080], c) for _ in range(REPS)])
            log("split", smp, f"c{c}", round(res[f"c{c}"]["rps"]), res[f"c{c}"]["p99_ms"], res[f"c{c}"]["vcpu_pct"])
    put(f"split/{smp}", res)


def slirp():
    """The main HTTP configuration on QEMU's user-mode NAT, to show what it costs."""
    for smp in CORES[:1] if 1 not in CORES else [1]:
        http(smp, net="slirp", tag="http_slirp")


def run_matrix(sections):
    per_core = {"spinup": spinup, "http": http, "lambda": lambda_, "capacity": capacity, "udp": udp, "split": split, "own": own}
    for smp in CORES:
        for s in sections:
            if s in per_core:
                temps(f"before {s} smp{smp}")
                try:
                    per_core[s](smp)
                except Exception as e:
                    log("FAILED", s, smp, e)
                    put(f"failures/{s}-{smp}", str(e)[:3000])
                temps(f"after {s} smp{smp}")


if __name__ == "__main__":
    args = sys.argv[1:] or ["host", "spinup", "http", "lambda", "capacity", "udp", "slirp", "report"]
    if "host" in args:
        host()
    run_matrix([a for a in args if a in ("spinup", "http", "lambda", "capacity", "udp", "split", "own")])
    if "slirp" in args:
        temps("before slirp")
        try:
            slirp()
        except Exception as e:
            log("FAILED slirp", e)
            put("failures/slirp", str(e)[:3000])
        temps("after slirp")
    if "report" in args:
        subprocess.run([sys.executable, os.path.join(HERE, "report.py")])
