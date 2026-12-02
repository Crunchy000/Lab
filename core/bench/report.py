#!/usr/bin/env python3
"""Turn results/raw.json into results/results.md (tables only; the written
summary lives in README.md)."""
import json, os

HERE = os.path.dirname(os.path.abspath(__file__))
raw = json.load(open(os.path.join(HERE, "results", "raw.json")))
T = ["core", "docker", "process"]
NAMES = {"core": "Core (container)", "docker": "Linux + Docker", "process": "Linux process"}
out = []


def fmt(v, d=None):
    if v is None:
        return "n/a"
    if d is None:
        d = 0 if abs(v) >= 100 else 1 if abs(v) >= 10 else 2
    return f"{v:,.{d}f}"


def ratio(c, d, higher_better):
    if c is None or d is None or c == 0 or d == 0:
        return "n/a"
    r = c / d if higher_better else d / c
    return f"{r:.2f}x"


def table(title, rows, note=None):
    """rows: (label, unit, higher_better, {target: value})"""
    out.append(f"### {title}\n")
    if note:
        out.append(note + "\n")
    out.append("| | " + " | ".join(NAMES[t] for t in T) + " | Core vs Docker |")
    out.append("|---|" + "---:|" * (len(T) + 1))
    for label, unit, hb, vals in rows:
        cells = [fmt(vals.get(t)) for t in T]
        better = "higher" if hb else "lower"
        out.append(f"| {label} ({unit}, {better} is better) | " + " | ".join(cells) +
                   f" | {ratio(vals.get('core'), vals.get('docker'), hb) if hb is not None else ''} |")
    out.append("")


h = raw.get("host", {})
out.append("## Results\n")
out.append(f"Host: {h.get('cpu')} ({h.get('cpus')} CPUs), KVM: {'yes' if h.get('kvm') else 'no (TCG emulation)'}, "
           f"{h.get('qemu')}, host kernel {h.get('kernel')}, {h.get('wrk')}. Run {h.get('date')}; "
           f"each load figure is the median of {h.get('reps')} runs of {h.get('secs')} s; VM memory {h.get('mem')} "
           "and 1 core unless stated. \"Core vs Docker\" is how many times better the core is (above 1: core better).\n")

if "http" in raw:
    g = lambda k: {t: raw["http"].get(t, {}).get(k) for t in T}
    table("HTTP (tokio + hyper, `GET /`, keep-alive, wrk)", [
        ("1 connection: requests/s", "req/s", True, g("c1_rps")),
        ("1 connection: p50 latency", "ms", False, g("c1_p50_ms")),
        ("1 connection: p99 latency", "ms", False, g("c1_p99_ms")),
        ("16 connections: requests/s", "req/s", True, g("c16_rps")),
        ("16 connections: p50 latency", "ms", False, g("c16_p50_ms")),
        ("16 connections: p99 latency", "ms", False, g("c16_p99_ms")),
        ("16 connections: failed requests", "count", False, g("c16_errors")),
    ])
if "udp" in raw:
    g = lambda k: {t: raw["udp"].get(t, {}).get(k) for t in T}
    table("UDP echo (64-byte datagrams)", [
        ("1 in flight: datagrams/s", "pps", True, g("w1_pps")),
        ("1 in flight: p50 round trip", "ms", False, g("w1_p50_ms")),
        ("1 in flight: p99 round trip", "ms", False, g("w1_p99_ms")),
        ("16 in flight: datagrams/s", "pps", True, g("w16_pps")),
        ("16 in flight: p99 round trip", "ms", False, g("w16_p99_ms")),
    ])
if "micro" in raw:
    g = lambda k: {t: raw["micro"].get(t, {}).get(k) for t in T}
    table("Micro-benchmarks (one static binary, `guest/linux/bench`)", [
        ("CPU work, control: should match", "M iter/s", True, g("cpu_single")),
        ("getpid syscall", "ns", False, g("syscall_getpid")),
        ("clock_gettime (Linux: vDSO, no syscall)", "ns", False, g("clock_gettime")),
        ("Sequential write, 4 KiB writes, 4 MiB file", "MB/s", True, g("file_write_4k")),
        ("Sequential read, 4 KiB reads", "MB/s", True, g("file_read_4k")),
        ("Random 512-byte read (seek + read)", "us", False, g("file_random_read_512")),
        ("Create, write 1 KiB, close, unlink", "us", False, g("file_create_write_unlink")),
        ("open + close", "us", False, g("file_open_close")),
        ("mmap, first touch, munmap, per page", "ns", False, g("mmap_touch_page")),
        ("Thread spawn + join", "us", False, g("thread_spawn_join")),
        ("Futex handoff round trip (Mutex + Condvar)", "us", False, g("futex_roundtrip")),
    ], "Files are in each container's own writable filesystem: the core's in-memory overlay; "
       "Docker's overlay2 on ext4 on virtio-blk (page cache, no fsync); the Linux process writes to ext4 directly.")
if "http" in raw:
    g = lambda k: {t: raw["http"].get(t, {}).get(k) for t in T}
    kib = lambda d: {t: (v / 1024 if v is not None else None) for t, v in d.items()}
    table("Start and restart", [
        ("QEMU start to first HTTP response", "s", False, g("boot_to_first_response_s")),
        ("App crash (`/panic`) to next response", "s", False, g("restart_after_crash_s")),
    ], "Docker restarts the container by `--restart always`; the core restarts the container itself. "
       "A plain Linux process has no restarter (n/a).")
    d = raw["http"].get("docker", {})
    if d:
        out.append(f"Linux + Docker start, from the guest's clock: kernel to init {fmt(d.get('guest_init_s'))} s, "
                   f"dockerd ready at {fmt(d.get('dockerd_ready_s'))} s, `docker run -d` took {fmt(d.get('docker_run_s'))} s.\n")
    mm = raw.get("min_mem_mib", {})
    table("Memory", [
        ("Guest RAM in use (non-zero pages), serving", "MiB", False, kib(g("guest_touched_kib"))),
        ("Linux's own count (MemTotal - MemAvailable)", "MiB", False, kib(g("guest_used_kib"))),
        ("Docker daemons (dockerd, containerd, shim) RSS", "MiB", False, kib(g("daemons_rss_kib"))),
        ("Container cgroup memory", "MiB", False, kib(g("container_cgroup_kib"))),
        ("Smallest VM RAM that boots and serves", "MiB", False, {t: mm.get(t) for t in T}),
    ], "Non-zero pages are counted the same way for every guest (dump guest RAM through the QEMU monitor); "
       "they include staged images and the page cache, and for Linux also freed pages that were not cleared, "
       "so they are an upper bound. The QEMU process's RSS is not used: under TCG it is dominated by the "
       "translated-code cache.")
if "idle_host_cpu_pct" in raw:
    ic = raw["idle_host_cpu_pct"]
    table("Idle cost", [
        ("Host CPU while idle, 1 core", "% of a host CPU", False, {t: ic.get(t, {}).get("1") for t in T}),
        ("Host CPU while idle, 4 cores", "% of a host CPU", False, {t: ic.get(t, {}).get("4") for t in T}),
    ], "The VM's QEMU process, booted and serving nothing, measured over 10 s.")
if "sizes" in raw:
    s = raw["sizes"]
    mb = lambda b: f"{b / 1e6:.1f} MB"
    out.append("### What boots\n")
    out.append(f"- Core: kernel {mb(s['core_kernel'])}, plus the app ({mb(s['web'])}) and its netd ({mb(s['netd'])}).")
    out.append(f"- Linux + Docker: kernel {mb(s['linux_kernel'])}, initramfs {mb(s['linux_initramfs'])}, "
               f"root filesystem {mb(s['linux_rootfs_used'])} used (Alpine 3.20, Docker, containerd, runc, kernel modules), "
               f"plus the same app as a {mb(s['web'])} image.\n")
if "scaling" in raw:
    out.append("### Scaling on 1, 2 and 4 cores\n")
    out.append("HTTP at 16 connections per server instance. One instance: one tokio server (current-thread "
               "runtime, as written). Two instances: two servers on two ports, each with 16 connections, "
               "requests/s summed (on the core each has its own netd). CPU: the same work on N threads, "
               "speedup over one thread.\n")
    out.append("| Cores | " + " | ".join(f"{NAMES[t]}: 1 server" for t in T) + " | " +
               " | ".join(f"{NAMES[t]}: 2 servers" for t in T) + " | " +
               " | ".join(f"{NAMES[t]}: CPU speedup" for t in T) + " |")
    out.append("|---|" + "---:|" * (3 * len(T)))
    for smp in ("1", "2", "4"):
        sc = lambda t: raw["scaling"].get(t, {}).get(smp, {})
        cells = [fmt(sc(t).get("n1_rps")) for t in T] + [fmt(sc(t).get("n2_rps")) for t in T] + \
                [(fmt(sc(t).get("cpu_speedup"), 2) + "x") if sc(t).get("cpu_speedup") else "1x" for t in T]
        out.append(f"| {smp} | " + " | ".join(cells) + " |")
    out.append("")
    out.append("p99 latency (ms), 1 server, 16 connections:\n")
    out.append("| Cores | " + " | ".join(NAMES[t] for t in T) + " |")
    out.append("|---|" + "---:|" * len(T))
    for smp in ("1", "2", "4"):
        out.append(f"| {smp} | " + " | ".join(fmt(raw["scaling"].get(t, {}).get(smp, {}).get("n1_p99_ms")) for t in T) + " |")
    out.append("")

open(os.path.join(HERE, "results", "results.md"), "w").write("\n".join(out) + "\n")
print("\n".join(out))
