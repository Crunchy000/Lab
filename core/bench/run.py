#!/usr/bin/env python3
"""Benchmark the isolation core against Linux + Docker on the same QEMU machine.

Three targets, one QEMU command line (vm.sh): `core` (the verified core, the
app as its container), `docker` (Alpine Linux 6.6, the app in a Docker
container behind `-p`), `process` (the same Linux VM, the app as a plain
process: Linux without Docker). The apps are the same static aarch64 binaries
on all three. Results go to results/raw.json; report.py turns them into tables.

    ./run.py                 everything (about 30 minutes without KVM)
    ./run.py micro http      only some sections
    REPS=5 SECS=10 ./run.py  repetitions and seconds per load run
"""
import json, os, re, socket, statistics, subprocess, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "results")
TARGETS = os.environ.get("TARGETS", "core docker process").split()
REPS = int(os.environ.get("REPS", "3"))
SECS = int(os.environ.get("SECS", "10"))
MEM = os.environ.get("QEMU_MEM", "512M")
os.makedirs(OUT, exist_ok=True)
raw_path = os.path.join(OUT, "raw.json")
raw = json.load(open(raw_path)) if os.path.exists(raw_path) else {}


def save():
    json.dump(raw, open(raw_path, "w"), indent=1, sort_keys=True)


def log(*a):
    print(*a, flush=True)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class VM:
    """One booted VM, with host port forwards to guest ports."""

    def __init__(self, target, app, smp=1, n=1, mem=MEM, args="", tcp=(), udp=()):
        self.ports = {}
        fwd = []
        for proto, gports in (("tcp", tcp), ("udp", udp)):
            for g in gports:
                h = free_port()
                self.ports[(proto, g)] = h
                fwd.append(f"{proto}:127.0.0.1:{h}-:{g}")
        self.serial = os.path.join(OUT, f"serial-{target}-{app}.log")
        if os.path.exists(self.serial):
            os.remove(self.serial)  # never read the last run's output
        self.mon = os.path.join(OUT, f".mon-{target}-{app}")
        self.mem_mib = int(mem.rstrip("M"))
        env = dict(os.environ, MONITOR=self.mon, QEMU_SMP=str(smp), QEMU_MEM=mem, N=str(n), FWD=",".join(fwd),
                   SERIAL=self.serial, BENCH_ARGS=args)
        self.t0 = time.monotonic()
        self.p = subprocess.Popen([os.path.join(HERE, "vm.sh"), target, app], env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def qemu_pid(self):
        for _ in range(50):
            r = subprocess.run(["pgrep", "-P", str(self.p.pid), "-f", "qemu-system"], capture_output=True, text=True)
            if r.stdout.strip():
                return int(r.stdout.split()[0])
            time.sleep(0.1)
        return None

    def rss_kib(self):
        pid = self.qemu_pid()
        for line in open(f"/proc/{pid}/status"):
            if line.startswith("VmRSS:"):
                return int(line.split()[1])

    def touched_kib(self):
        """Guest RAM in use, measured the same way for every guest: dump all of
        guest RAM through the QEMU monitor and count the 4 KiB pages that are not
        all zero (QEMU hands the guest zeroed RAM; staged images count)."""
        dump = self.mon + ".ram"
        s = socket.socket(socket.AF_UNIX)
        s.connect(self.mon)
        s.recv(4096)  # banner
        # Quoted: unquoted, the monitor reads "SIZE /path" as a division.
        s.sendall(f'pmemsave 0x40000000 {self.mem_mib << 20:#x} "{dump}"\n'.encode())
        end = time.monotonic() + 60
        size = self.mem_mib << 20
        while time.monotonic() < end and not (os.path.exists(dump) and os.path.getsize(dump) == size):
            time.sleep(0.2)
        time.sleep(0.5)
        s.close()
        zero, n = bytes(4096), 0
        with open(dump, "rb") as f:
            while True:
                b = f.read(1 << 22)
                if not b:
                    break
                n += sum(1 for o in range(0, len(b), 4096) if b[o:o + 4096] != zero)
        os.remove(dump)
        return n * 4

    def serial_text(self):
        try:
            return open(self.serial, "rb").read().decode("utf-8", "replace")
        except FileNotFoundError:
            return ""

    def close(self):
        pid = self.qemu_pid()
        if pid:
            subprocess.run(["kill", str(pid)])
        try:
            self.p.wait(10)
        except subprocess.TimeoutExpired:
            self.p.kill()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def http_ok(port, path="/", timeout=2):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=timeout) as r:
            return r.status == 200
    except Exception:
        return False


def wait_http(port, deadline=240, vm=None):
    end = time.monotonic() + deadline
    while time.monotonic() < end and not (vm and vm.p.poll() is not None):
        if http_ok(port, timeout=1):
            return True
        time.sleep(0.05)
    return False


def wrk(ports, conns, secs=SECS):
    """wrk against each port at once (one wrk per port); req/s summed, latency of the first."""
    procs = [subprocess.Popen(["wrk", f"-t{min(conns, 2)}", f"-c{conns}", f"-d{secs}s", "--latency",
                               f"http://127.0.0.1:{p}/"], stdout=subprocess.PIPE, text=True) for p in ports]
    outs = [p.communicate()[0] for p in procs]
    rps = sum(float(re.search(r"Requests/sec:\s+([\d.]+)", o).group(1)) for o in outs)
    unit = {"us": 1e-3, "ms": 1.0, "s": 1e3}

    def pct(o, q):
        m = re.search(rf"^\s+{q}%\s+([\d.]+)(us|ms|s)", o, re.M)
        return float(m.group(1)) * unit[m.group(2)]

    errs = sum(int(m.group(1)) for o in outs for m in [re.search(r"Non-2xx or 3xx responses: (\d+)", o)] if m)
    errs += sum(sum(map(int, m.groups())) for o in outs
                for m in [re.search(r"Socket errors: connect (\d+), read (\d+), write (\d+), timeout (\d+)", o)] if m)
    return {"rps": rps, "p50_ms": pct(outs[0], 50), "p99_ms": pct(outs[0], 99), "errors": errs}


def median_runs(runs):
    return {k: statistics.median(r[k] for r in runs) for k in runs[0]}


# --------------------------------------------------------------- sections --

def micro():
    """The micro-benchmark program, REPS boots per target, median of each result."""
    for t in TARGETS:
        vals = {}
        for i in range(REPS):
            with VM(t, "bench", mem=MEM) as vm:
                end = time.monotonic() + 300
                while "bench: done" not in vm.serial_text() and time.monotonic() < end:
                    time.sleep(0.2)
                for m in re.finditer(r"^result (\S+) ([\d.]+) (\S+)", vm.serial_text(), re.M):
                    vals.setdefault(m.group(1), []).append(float(m.group(2)))
        raw.setdefault("micro", {})[t] = {k: statistics.median(v) for k, v in vals.items()}
        log("micro", t, raw["micro"][t])
        save()


def http():
    """Boot to first response, request throughput and latency, restart after a crash, memory."""
    for t in TARGETS:
        with VM(t, "web", tcp=[8080]) as vm:
            port = vm.ports[("tcp", 8080)]
            assert wait_http(port), f"{t}: web never answered"
            boot = time.monotonic() - vm.t0
            time.sleep(3)
            wrk([port], 4, 3)  # warm up
            res = {"boot_to_first_response_s": boot}
            for c in (1, 16):
                r = median_runs([wrk([port], c) for _ in range(REPS)])
                res.update({f"c{c}_{k}": v for k, v in r.items()})
            time.sleep(4)
            res["qemu_rss_kib"] = vm.rss_kib()
            res["guest_touched_kib"] = vm.touched_kib()
            mems = re.findall(r"bench: mem \S+ used (\d+)(?: containers (\d+))? daemons-rss (\d+)", vm.serial_text())
            if mems:
                used, cont, daemons = mems[-1]
                res["guest_used_kib"] = int(used)
                res["daemons_rss_kib"] = int(daemons)
                if cont:
                    res["container_cgroup_kib"] = int(cont)
            for k, pat in (("dockerd_ready_s", r"bench: dockerd-ready ([\d.]+)"),
                           ("guest_init_s", r"bench: init ([\d.]+)")):
                m = re.search(pat, vm.serial_text())
                if m:
                    res[k] = float(m.group(1))
            m = re.search(r"bench: container-started ([\d.]+) run-called ([\d.]+)", vm.serial_text())
            if m:
                res["docker_run_s"] = float(m.group(1)) - float(m.group(2))
            # Crash and restart: the app panics on /panic; time until it answers again.
            if t != "process":
                rs = []
                for _ in range(REPS):
                    t0 = time.monotonic()
                    http_ok(port, "/panic", timeout=3)
                    assert wait_http(port, 60), f"{t}: no restart after /panic"
                    rs.append(time.monotonic() - t0)
                    time.sleep(2)
                res["restart_after_crash_s"] = statistics.median(rs)
        raw.setdefault("http", {})[t] = res
        log("http", t, res)
        save()


UDP_CLIENT = r"""
import socket, struct, sys, time
port, window, secs = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect(("127.0.0.1", port)); s.settimeout(0.5)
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


def udp_run(port, window, secs=SECS):
    out = subprocess.run([sys.executable, "-c", UDP_CLIENT, str(port), str(window), str(secs)],
                         capture_output=True, text=True).stdout.split()
    return {"pps": float(out[0]), "p50_ms": float(out[1]), "p99_ms": float(out[2]), "lost": int(out[3])}


def udp():
    """UDP echo: one datagram in flight (round-trip latency) and 16 in flight (rate)."""
    for t in TARGETS:
        with VM(t, "udp", udp=[9000]) as vm:
            port = vm.ports[("udp", 9000)]
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0.5)
            end = time.monotonic() + 240
            while True:
                try:
                    s.sendto(b"ping", ("127.0.0.1", port))
                    if s.recv(64) == b"ping":
                        break
                except OSError:
                    pass
                assert time.monotonic() < end, f"{t}: udp echo never answered"
            time.sleep(2)
            res = {}
            for w in (1, 16):
                r = median_runs([udp_run(port, w) for _ in range(REPS)])
                res.update({f"w{w}_{k}": v for k, v in r.items()})
        raw.setdefault("udp", {})[t] = res
        log("udp", t, res)
        save()


def cpu_speedup(t, smp):
    """The same CPU work on `smp` threads against one thread: median of REPS boots."""
    args = f"threads={smp}" + (f" cores={smp}" if t == "core" else "")
    vals = []
    for _ in range(REPS):
        with VM(t, "bench", smp=smp, args=args) as vm:
            end = time.monotonic() + 300
            while "bench: done" not in vm.serial_text() and time.monotonic() < end:
                time.sleep(0.2)
            m = re.search(r"result cpu_parallel_speedup_\d+ ([\d.]+)", vm.serial_text())
            if m:
                vals.append(float(m.group(1)))
    return statistics.median(vals) if vals else None


def speedup():
    """Only the CPU speedup part of `scaling`."""
    for t in TARGETS:
        for smp in (2, 4):
            v = cpu_speedup(t, smp)
            raw.setdefault("scaling", {}).setdefault(t, {}).setdefault(str(smp), {})["cpu_speedup"] = v
            log("speedup", t, smp, v)
            save()


def scaling():
    """1, 2 and 4 cores: HTTP with one and two server instances, and CPU work on N threads."""
    for t in TARGETS:
        for smp in (1, 2, 4):
            res = {}
            for n in (1, 2):
                with VM(t, "web", smp=smp, n=n, tcp=[8080 + i for i in range(n)]) as vm:
                    ports = [vm.ports[("tcp", 8080 + i)] for i in range(n)]
                    assert all(wait_http(p) for p in ports), f"{t}: web never answered at smp {smp}"
                    time.sleep(3)
                    wrk(ports, 4, 3)
                    r = median_runs([wrk(ports, 16) for _ in range(REPS)])
                    res.update({f"n{n}_{k}": v for k, v in r.items()})
            if smp > 1:
                res["cpu_speedup"] = cpu_speedup(t, smp)
            raw.setdefault("scaling", {}).setdefault(t, {})[str(smp)] = res
            log("scaling", t, smp, res)
            save()


def memory():
    """Smallest VM memory that boots the web app and answers a request."""
    sizes = [64, 96, 128, 192, 256, 384, 512]
    for t in TARGETS:
        smallest = None
        for mb in sizes:
            with VM(t, "web", mem=f"{mb}M", tcp=[8080]) as vm:
                ok = wait_http(vm.ports[("tcp", 8080)], 90, vm)
            log("memory", t, mb, ok)
            if ok:
                smallest = mb
                break
        raw.setdefault("min_mem_mib", {})[t] = smallest
        save()


def idle():
    """Host CPU the VM burns while serving nothing, on 1 and 4 cores."""
    for t in TARGETS:
        for smp in (1, 4):
            with VM(t, "web", smp=smp, tcp=[8080]) as vm:
                assert wait_http(vm.ports[("tcp", 8080)]), f"{t}: web never answered"
                time.sleep(5)
                pid = vm.qemu_pid()
                cpu = lambda: sum(map(int, open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[11:13]))
                a, t0 = cpu(), time.monotonic()
                time.sleep(10)
                pct = (cpu() - a) / os.sysconf("SC_CLK_TCK") / (time.monotonic() - t0) * 100
            raw.setdefault("idle_host_cpu_pct", {}).setdefault(t, {})[str(smp)] = pct
            log("idle", t, smp, pct)
            save()


def sizes():
    """What has to be shipped to boot each target."""
    g = os.path.join(HERE, "..", "guest")
    core = os.path.getsize(os.path.join(g, "target/aarch64-unknown-none/release/core"))
    netd = os.path.getsize(os.path.join(g, "linux/netd/target/aarch64-unknown-linux-musl/release/netd"))
    web = os.path.getsize(os.path.join(g, "linux/web/target/aarch64-unknown-linux-musl/release/web"))
    lo = os.path.join(HERE, "linuxvm/out")
    du = lambda p: int(subprocess.run(["du", "-sk", p], capture_output=True, text=True).stdout.split()[0]) * 1024
    # Used space on the Linux root filesystem.
    used = subprocess.run(["debugfs", "-R", "stats", os.path.join(lo, "disk.img")], capture_output=True, text=True).stdout
    bc = int(re.search(r"Block count:\s+(\d+)", used).group(1))
    fb = int(re.search(r"Free blocks:\s+(\d+)", used).group(1))
    bs = int(re.search(r"Block size:\s+(\d+)", used).group(1))
    raw["sizes"] = {"core_kernel": core, "netd": netd, "web": web,
                    "linux_kernel": du(os.path.join(lo, "Image")), "linux_initramfs": du(os.path.join(lo, "initramfs.cpio.gz")),
                    "linux_rootfs_used": (bc - fb) * bs}
    save()


def host():
    cpu = re.search(r"model name\s+: (.*)", open("/proc/cpuinfo").read())
    q = subprocess.run(["qemu-system-aarch64", "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    raw["host"] = {"cpu": cpu.group(1) if cpu else "?", "cpus": os.cpu_count(), "kvm": os.path.exists("/dev/kvm"),
                   "qemu": q, "kernel": os.uname().release,
                   "wrk": subprocess.run(["wrk", "-v"], capture_output=True, text=True).stdout.splitlines()[0],
                   "date": time.strftime("%Y-%m-%d"), "reps": REPS, "secs": SECS, "mem": MEM}
    save()


if __name__ == "__main__":
    sections = sys.argv[1:] or ["host", "sizes", "micro", "http", "udp", "memory", "idle", "scaling"]
    for s in sections:
        log(f"== {s}")
        globals()[s]()
    subprocess.run([sys.executable, os.path.join(HERE, "report.py")])
