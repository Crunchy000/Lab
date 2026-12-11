#!/usr/bin/env python3
"""The lab's node agent: one per test node (an EC2 instance, or a network
namespace in the local rehearsal). The driver (driver/lab.py) asks it, over
HTTP on the node's private address, to start and signal the lab's services
(sqlrep, objstore, the demo app, a core VM), to cut the node off from its
peers and heal it, and to run a measurement (iperf3, fio, the core bundle).
Python 3 standard library only; runs as root (iptables, tc, raw devices).

  labnode.py agent --listen IP:PORT --token-file FILE [--home DIR]
  labnode.py cut PEER_IP... | heal     (the same, by hand, on the node)

Every request carries `X-Lab-Token`. The agent's port and SSH stay open
through a cut: a cut drops only traffic between this node and the peers
named, so the driver (on the client instance) still reaches the node, as an
application server beside it would.

API (JSON in and out):
  GET  /ping                      {"ok", "host", "arch", "kvm", "time"}
  GET  /svc                       every service: running, pid, exit status
  POST /svc/start {name, argv, env?, cwd?}   start (detached, logs in HOME/logs/NAME.log)
  POST /svc/signal {name, sig}    KILL, TERM, STOP, CONT
  POST /svc/wait {name, timeout}  until it has exited
  GET  /log?name=N&tail=BYTES     the end of a service's log
  POST /run {argv, timeout, env?, cwd?}      run to the end: rc, out, err
  POST /net/cut {peers: [ip...]}  drop everything to and from those addresses
  POST /net/heal                  undo cuts and delays
  POST /net/delay {peers, ms, jitter_ms?, loss_pct?}   tc netem towards peers
  POST /wipe {paths: [...]}       remove files, or zero the first 64 MiB of a block device
  POST /file {path, b64, mode?}   write a file (certificates, configs)
  GET  /file?path=P               read one, base64
"""
import base64, hmac, http.server, json, os, platform, signal, socket, subprocess, sys, threading, time
from urllib.parse import urlparse, parse_qs

CHAIN = "LAB-CUT"
SIGS = {"KILL": signal.SIGKILL, "TERM": signal.SIGTERM, "STOP": signal.SIGSTOP, "CONT": signal.SIGCONT, "INT": signal.SIGINT}


class Services:
    def __init__(self, home):
        self.home = home
        os.makedirs(f"{home}/logs", exist_ok=True)
        self.procs = {}
        self.lock = threading.Lock()

    def start(self, name, argv, env=None, cwd=None):
        with self.lock:
            p = self.procs.get(name)
            if p and p.poll() is None:
                raise ValueError(f"{name} is already running (pid {p.pid})")
            log = open(f"{self.home}/logs/{name}.log", "ab")
            log.write(f"\n=== {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} start {' '.join(argv)}\n".encode())
            log.flush()
            e = dict(os.environ)
            e.update(env or {})
            self.procs[name] = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=e, cwd=cwd,
                                                start_new_session=True)
            return {"pid": self.procs[name].pid}

    def signal(self, name, sig):
        with self.lock:
            p = self.procs.get(name)
            if not p or p.poll() is not None:
                return {"running": False}
            # The whole group: a service may be a wrapper (QEMU under a script).
            try:
                os.killpg(p.pid, SIGS[sig])
            except ProcessLookupError:
                pass
            if sig == "KILL":
                p.wait()
            return {"running": p.poll() is None}

    def wait(self, name, timeout):
        p = self.procs.get(name)
        if not p:
            return {"running": False, "rc": None}
        try:
            p.wait(timeout)
        except subprocess.TimeoutExpired:
            pass
        return {"running": p.poll() is None, "rc": p.poll()}

    def list(self):
        return {n: {"pid": p.pid, "running": p.poll() is None, "rc": p.poll()} for n, p in self.procs.items()}

    def log(self, name, tail):
        try:
            with open(f"{self.home}/logs/{name}.log", "rb") as f:
                f.seek(0, 2)
                f.seek(max(0, f.tell() - tail))
                return f.read().decode(errors="replace")
        except FileNotFoundError:
            return ""


def sh(*argv, check=True):
    r = subprocess.run(argv, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(argv)}: {r.stderr.strip()}")
    return r


def cut(peers):
    # A chain of our own, jumped to first from INPUT and OUTPUT. DROP, not
    # REJECT: a cut cable or a dead AZ link says nothing back.
    if sh("iptables", "-n", "-L", CHAIN, check=False).returncode != 0:
        sh("iptables", "-N", CHAIN)
    for hook in ("INPUT", "OUTPUT"):
        if sh("iptables", "-C", hook, "-j", CHAIN, check=False).returncode != 0:
            sh("iptables", "-I", hook, "1", "-j", CHAIN)
    for p in peers:
        sh("iptables", "-A", CHAIN, "-s", p, "-j", "DROP")
        sh("iptables", "-A", CHAIN, "-d", p, "-j", "DROP")
    return {"cut": peers}


def iface_for(ip):
    out = sh("ip", "-o", "route", "get", ip).stdout.split()
    return out[out.index("dev") + 1]


def heal():
    sh("iptables", "-F", CHAIN, check=False)
    for line in sh("ip", "-o", "link", "show", check=False).stdout.splitlines():
        dev = line.split(":")[1].strip().split("@")[0]
        sh("tc", "qdisc", "del", "dev", dev, "root", check=False)
    return {"healed": True}


def delay(peers, ms, jitter=0, loss=0.0):
    # netem on a prio band, with a filter per peer: only traffic to the
    # peers named is delayed.
    devs = {}
    for p in peers:
        devs.setdefault(iface_for(p), []).append(p)
    how = "to the peers only"
    net = ["netem", "delay", f"{ms}ms"] + ([f"{jitter}ms"] if jitter else []) + (["loss", f"{loss}%"] if loss else [])
    for dev, ips in devs.items():
        sh("tc", "qdisc", "del", "dev", dev, "root", check=False)
        if sh("tc", "qdisc", "add", "dev", dev, "root", "handle", "1:", "prio", "bands", "4", check=False).returncode != 0:
            # No prio qdisc in this kernel: delay everything the device sends.
            sh("tc", "qdisc", "add", "dev", dev, "root", "handle", "1:", *net)
            how = f"everything {dev} sends (no prio qdisc here)"
            continue
        sh("tc", "qdisc", "add", "dev", dev, "parent", "1:4", "handle", "40:", *net)
        for ip in ips:
            sh("tc", "filter", "add", "dev", dev, "parent", "1:0", "protocol", "ip", "prio", "1", "u32", "match", "ip", "dst", f"{ip}/32", "flowid", "1:4")
    return {"delayed": peers, "ms": ms, "how": how}


def wipe(paths):
    done = []
    for p in paths:
        if os.path.exists(p) and os.path.isdir(p):
            sh("rm", "-rf", p)
        elif p.startswith("/dev/"):
            # A raw region: zeroed whole, so nothing of an earlier run (an
            # extent, a WAL frame) can be read back as part of a new log.
            if sh("blkdiscard", "-z", p, check=False).returncode != 0:
                sh("dd", "if=/dev/zero", f"of={p}", "bs=4M", "oflag=direct", "status=none", check=False)
        elif os.path.exists(p):
            os.remove(p)
        done.append(p)
    return {"wiped": done}


def info():
    mem = 0
    with open("/proc/meminfo") as f:
        for line in f:
            if line.startswith("MemTotal:"):
                mem = int(line.split()[1]) * 1024
    return {"ok": True, "host": socket.gethostname(), "arch": platform.machine(), "kvm": os.access("/dev/kvm", os.R_OK | os.W_OK),
            "cpus": os.cpu_count(), "mem": mem, "time": time.time()}


def make_handler(svcs, token):
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def reply(self, code, obj):
            b = (json.dumps(obj) + "\n").encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or b"{}")

        def authed(self):
            if hmac.compare_digest(self.headers.get("X-Lab-Token", ""), token):
                return True
            self.reply(403, {"error": "bad token"})
            return False

        def do_GET(self):
            if not self.authed():
                return
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            try:
                if u.path == "/ping":
                    return self.reply(200, info())
                if u.path == "/svc":
                    return self.reply(200, svcs.list())
                if u.path == "/file":
                    with open(q["path"], "rb") as f:
                        return self.reply(200, {"b64": base64.b64encode(f.read()).decode()})
                if u.path == "/log":
                    return self.reply(200, {"log": svcs.log(q["name"], int(q.get("tail", 20000)))})
                self.reply(404, {"error": "no such path"})
            except Exception as e:  # noqa: BLE001
                self.reply(500, {"error": repr(e)})

        def do_POST(self):
            if not self.authed():
                return
            try:
                b = self.body()
                p = urlparse(self.path).path
                if p == "/svc/start":
                    return self.reply(200, svcs.start(b["name"], b["argv"], b.get("env"), b.get("cwd")))
                if p == "/svc/signal":
                    return self.reply(200, svcs.signal(b["name"], b.get("sig", "KILL")))
                if p == "/svc/wait":
                    return self.reply(200, svcs.wait(b["name"], b.get("timeout", 30)))
                if p == "/run":
                    e = dict(os.environ)
                    e.update(b.get("env") or {})
                    try:
                        r = subprocess.run(b["argv"], capture_output=True, text=True, timeout=b.get("timeout", 600), env=e, cwd=b.get("cwd"))
                        return self.reply(200, {"rc": r.returncode, "out": r.stdout[-200000:], "err": r.stderr[-50000:]})
                    except subprocess.TimeoutExpired as t:
                        return self.reply(200, {"rc": 124, "out": (t.stdout or b"")[-200000:].decode(errors="replace") if isinstance(t.stdout, bytes) else (t.stdout or ""),
                                                "err": "timed out"})
                if p == "/net/cut":
                    return self.reply(200, cut(b["peers"]))
                if p == "/net/heal":
                    return self.reply(200, heal())
                if p == "/net/delay":
                    return self.reply(200, delay(b["peers"], b["ms"], b.get("jitter_ms", 0), b.get("loss_pct", 0)))
                if p == "/file":
                    os.makedirs(os.path.dirname(b["path"]) or ".", exist_ok=True)
                    with open(b["path"], "wb") as f:
                        f.write(base64.b64decode(b["b64"]))
                    os.chmod(b["path"], int(b.get("mode", "644"), 8))
                    return self.reply(200, {"wrote": b["path"]})
                if p == "/wipe":
                    return self.reply(200, wipe(b["paths"]))
                self.reply(404, {"error": "no such path"})
            except Exception as e:  # noqa: BLE001
                self.reply(500, {"error": repr(e)})

    return H


def main():
    a = sys.argv[1:]
    if a[:1] == ["cut"]:
        print(json.dumps(cut(a[1:])))
        return
    if a[:1] == ["heal"]:
        print(json.dumps(heal()))
        return
    if a[:1] != ["agent"]:
        print(__doc__)
        sys.exit(2)
    opts = dict(zip(a[1::2], a[2::2]))
    host, port = opts["--listen"].rsplit(":", 1)
    token = open(opts["--token-file"]).read().strip()
    home = opts.get("--home", "/var/lib/lab")
    svcs = Services(home)

    def stop(*_):
        for n in list(svcs.procs):
            svcs.signal(n, "KILL")
        heal()
        sys.exit(0)

    signal.signal(signal.SIGTERM, stop)
    srv = http.server.ThreadingHTTPServer((host, int(port)), make_handler(svcs, token))
    srv.daemon_threads = True
    print(f"labnode: listening on {host}:{port}, home {home}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
