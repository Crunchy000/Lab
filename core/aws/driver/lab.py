#!/usr/bin/env python3
"""The lab's test driver: staged tests for each layer, then whole-cluster
scenarios with failures, against three nodes that each run the lab's node
agent (node/labnode.py). The same driver runs against three EC2 instances in
three zones (aws/lab-aws, from the client instance) and against three
network namespaces on one Linux machine (local/rehearse.sh), which is how
it is tested before any AWS account exists.

  lab.py CLUSTER.json list
  lab.py CLUSTER.json stage NAME...        boot net disk objstore sqlite sqlite-grpc app
  lab.py CLUSTER.json scenario NAME...     see SCENARIOS, or `all`
  lab.py CLUSTER.json all                  every stage, then every scenario

Each check prints `ok    ...`, `FAIL  ...`, `GAP   ...` (a known gap, named
in README.md, that should start passing once it is closed) or `skip  ...`.
Measurements print as `note  ...`. Everything also goes to
RESULTS/results.jsonl, one JSON object per line, and a summary at the end.
The exit status is 0 when nothing failed (a GAP is not a failure).

CLUSTER.json (aws/lab-aws writes it; local/rehearse.sh writes one too):
  {"name", "token", "agent_port", "nodes": [{"id", "ip", "az", "arch", "type"}],
   "bin": {"sqlrep", "objstore"}, "app": PATH, "data": "DIR with {id}",
   "raw": {"objstore": DEV, "sqlrep": DEV} or null, "fio": PATH or DEV,
   "bundle": {"x86_64": DIR, "aarch64": DIR}, "s3test": PATH (on this machine),
   "ports": {"http", "rep", "s3", "cport", "app"}, "lease_ms", "hb_ms"}
"""
import concurrent.futures, http.client, json, os, random, sys, threading, time, traceback

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "node"))
import labapp  # noqa: E402  (its S3 signer: the driver needs no boto3 for its own calls)

S3KEY, S3SECRET, CLUSTER_SECRET = "objkey", "objsecret0123456789", "lab-cluster-secret"


class Fail(Exception):
    pass


class Out:
    def __init__(self, results):
        os.makedirs(results, exist_ok=True)
        self.f = open(os.path.join(results, "results.jsonl"), "a")
        self.counts = {"ok": 0, "FAIL": 0, "GAP": 0, "skip": 0, "note": 0}
        self.where = ""
        self.lines = []

    def emit(self, kind, msg, **data):
        self.counts[kind] += 1
        line = f"{kind:<5} {self.where}: {msg}" if self.where else f"{kind:<5} {msg}"
        print(line, flush=True)
        self.lines.append(line)
        self.f.write(json.dumps(dict(kind=kind, where=self.where, msg=msg, time=time.time(), **data)) + "\n")
        self.f.flush()


OUT = None


def ok(msg, **d):
    OUT.emit("ok", msg, **d)


def note(msg, **d):
    OUT.emit("note", msg, **d)


def gap(msg, **d):
    OUT.emit("GAP", msg, **d)


def skip(msg, **d):
    OUT.emit("skip", msg, **d)


def check(cond, msg, **d):
    if not cond:
        raise Fail(msg)


def wait(what, cond, timeout=30, every=0.1):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        try:
            if cond():
                return
        except (OSError, http.client.HTTPException, ValueError, KeyError) as e:
            last = e
        time.sleep(every)
    raise Fail(f"timed out after {timeout} s waiting for {what}" + (f" (last error {last!r})" if last else ""))


def hreq(host, port, method, path, body=b"", headers=None, timeout=20):
    c = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        c.request(method, path, body=body, headers=headers or {})
        r = c.getresponse()
        return r.status, r.read(), {k.lower(): v for k, v in r.getheaders()}
    finally:
        c.close()


def pct(xs, p):
    if not xs:
        return float("nan")
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(p / 100 * len(xs)))]


# --------------------------------------------------------------- cluster --

class Cluster:
    def __init__(self, cfg):
        self.cfg = cfg
        self.nodes = cfg["nodes"]
        self.n = len(self.nodes)
        self.p = dict(http=8080, rep=7000, s3=9000, cport=9100, app=8081, **cfg.get("ports", {}))
        self.lease = cfg.get("lease_ms", 1000)
        self.hb = cfg.get("hb_ms", 100)
        self.primary = 0          # the sqlrep primary, as far as the driver knows
        self.transport = "tcp"
        self.removed = set()      # removed on sqlrep and objstore, by the driver

    # The agent on node i.
    def agent(self, i, method, path, obj=None, timeout=60):
        body = json.dumps(obj).encode() if obj is not None else b""
        st, b, _ = hreq(self.nodes[i]["ip"], self.cfg.get("agent_port", 7999), method, path, body,
                        {"X-Lab-Token": self.cfg["token"], "Content-Type": "application/json"}, timeout=timeout)
        d = json.loads(b or b"{}")
        if st != 200:
            raise Fail(f"node {i} agent {path}: {st} {d}")
        return d

    def run(self, i, argv, timeout=600, env=None):
        return self.agent(i, "POST", "/run", {"argv": argv, "timeout": timeout, "env": env}, timeout=timeout + 30)

    def ip(self, i):
        return self.nodes[i]["ip"]

    def data(self, i):
        return self.cfg["data"].format(id=i)

    def log(self, i, name, tail=3000):
        try:
            return self.agent(i, "GET", f"/log?name={name}&tail={tail}")["log"]
        except Exception as e:  # noqa: BLE001
            return f"(no log: {e!r})"

    def signal(self, i, name, sig):
        return self.agent(i, "POST", "/svc/signal", {"name": name, "sig": sig})

    def stop_all(self):
        for i in range(self.n):
            for name in ("app", "sqlrep", "objstore", "iperf3"):
                try:
                    self.signal(i, name, "CONT")
                    self.signal(i, name, "KILL")
                except Exception:  # noqa: BLE001
                    pass
            try:
                self.agent(i, "POST", "/net/heal")
            except Exception:  # noqa: BLE001
                pass

    def wipe(self, i):
        raw = self.cfg.get("raw") or {}
        paths = [self.data(i)] + [v.format(id=i) for v in raw.values()]
        self.agent(i, "POST", "/wipe", {"paths": paths}, timeout=300)
        self.run(i, ["mkdir", "-p", self.data(i)])

    def fresh(self):
        """Every service stopped, every link healed, every disk wiped."""
        self.stop_all()
        with concurrent.futures.ThreadPoolExecutor(self.n) as ex:
            list(ex.map(self.wipe, range(self.n)))
        self.primary = 0
        self.removed = set()

    # --- objstore
    def obj_store_path(self, i):
        raw = self.cfg.get("raw") or {}
        return raw["objstore"].format(id=i) if raw.get("objstore") else f"{self.data(i)}/objstore.region"

    def start_objstore(self, i):
        path = self.obj_store_path(i)
        size = []
        if not path.startswith("/dev/"):
            size = [f"size={1 << 30}"]
        peers = ",".join(f"{self.ip(j)}:{self.p['cport']}" for j in range(self.n) if j != i)
        argv = [self.cfg["bin"]["objstore"], f"file={path}", *size, "extent=16", f"port={self.p['s3']}", f"cport={self.p['cport']}",
                f"key={S3KEY}", f"secret={S3SECRET}", f"node={i}", f"peers={peers}", f"cluster={CLUSTER_SECRET}", "writeall", f"lease={self.lease}"]
        self.agent(i, "POST", "/svc/start", {"name": "objstore", "argv": argv})
        wait(f"objstore on node {i} to answer", lambda: self.obj_stats(i) is not None, 60)

    def obj_admin(self, i, what, timeout=30):
        st, b, _ = hreq(self.ip(i), self.p["s3"], "POST", f"/_objstore/{what}", headers={"x-objstore-secret": S3SECRET}, timeout=timeout)
        return st, b.decode(errors="replace")

    def obj_stats(self, i):
        try:
            st, b, _ = hreq(self.ip(i), self.p["s3"], "GET", "/_objstore/stats", headers={"x-objstore-secret": S3SECRET}, timeout=3)
            return json.loads(b) if st == 200 else None
        except (OSError, http.client.HTTPException, ValueError):
            return None

    def obj_set(self, i):
        s = self.obj_stats(i)
        return {n: m["state"] for m in (s["writeall"].get("set") or []) if (n := self.member(m["node"])) is not None} if s else {}

    def member(self, name):
        """A set member's node number: objstore names a peer it has heard from
        by its id, and one it has not by its address (ADDR:PORT); None if it
        is neither."""
        try:
            return int(name)
        except (TypeError, ValueError):
            pass
        host = str(name).rsplit(":", 1)[0]
        for j in range(self.n):
            if host in (self.ip(j), self.nodes[j].get("node_ip")):
                return j
        return None

    def obj_lease(self, i):
        s = self.obj_stats(i)
        return bool(s and s["writeall"]["lease"])

    # --- sqlrep
    def sql_region(self, i):
        raw = self.cfg.get("raw") or {}
        return raw["sqlrep"].format(id=i) if raw.get("sqlrep") else f"{self.data(i)}/sqlrep.region"

    def start_sqlrep(self, i, primary=None, extra=()):
        primary = self.primary if primary is None else primary
        region = self.sql_region(i)
        if not region.startswith("/dev/"):
            self.run(i, ["sh", "-c", f"[ -e {region} ] || truncate -s 256M {region}"])
        # peer=ID@HOST:REP/HTTP: the peer's HTTP port too, where a replica forwards the writes it is sent.
        peers = [f"peer={j}@{self.ip(j)}:{self.p['rep']}/{self.p['http']}" for j in range(self.n) if j != i]
        tls = []
        if self.transport == "grpc":
            tls = ["transport=grpc", f"tls={self.data(i)}/tls"]
        argv = [self.cfg["bin"]["sqlrep"], f"id={i}", f"primary={primary}", f"dir={self.data(i)}/sqlrep", f"region={region}",
                f"rep={self.p['rep']}", f"http={self.p['http']}", f"hb={self.hb}", "v", "writeall", f"lease={self.lease}", *tls, *peers, *extra]
        self.run(i, ["mkdir", "-p", f"{self.data(i)}/sqlrep"])
        self.agent(i, "POST", "/svc/start", {"name": "sqlrep", "argv": argv})
        wait(f"sqlrep on node {i} to answer", lambda: self.sql_status(i) is not None, 60)

    def sql(self, i, method, path, body=b"", timeout=20):
        return hreq(self.ip(i), self.p["http"], method, path, body, timeout=timeout)

    def sql_status(self, i):
        try:
            st, b, _ = self.sql(i, "GET", "/status", timeout=3)
            return json.loads(b) if st == 200 else None
        except (OSError, http.client.HTTPException, ValueError):
            return None

    def sql_ready(self):
        """The primary takes writes: every node of its set connected."""
        st, b, _ = self.sql(self.primary, "POST", "/exec", b"CREATE TABLE IF NOT EXISTS ready(x)")
        return st == 200

    def dbhashes(self, nodes):
        out = {}
        for i in nodes:
            st, b, _ = self.sql(i, "GET", "/dbhash", timeout=30)
            out[i] = b.decode().strip()
        return out

    def same_db(self, nodes, timeout=60):
        def level():
            sts = [self.sql_status(i) for i in nodes]
            return all(sts) and len({(s["lsn"], s["chain"]) for s in sts}) == 1
        wait(f"sqlrep on nodes {nodes} to reach one position", level, timeout, 0.2)
        h = self.dbhashes(nodes)
        check(len(set(h.values())) == 1, f"databases differ page for page: {h}")
        return h[nodes[0]]

    def make_certs(self):
        """gRPC: every node's certificate, made on node 0, given to all."""
        tmp = f"{self.data(0)}/certs"
        r = self.run(0, [self.cfg["bin"]["sqlrep"], "certs", f"dir={tmp}", "ids=" + ",".join(str(i) for i in range(self.n))])
        check(r["rc"] == 0, f"sqlrep certs: {r['err']}")
        files = {}
        for i in range(self.n):
            for ext in ("cert", "key"):
                files[f"{i}.{ext}"] = self.agent(0, "GET", f"/file?path={tmp}/{i}.{ext}")["b64"]
        for i in range(self.n):
            for name, b in files.items():
                if name.endswith(".key") and not name.startswith(f"{i}."):
                    continue  # a node holds every certificate and its own key only
                self.agent(i, "POST", "/file", {"path": f"{self.data(i)}/tls/{name}", "b64": b, "mode": "600"})

    # --- the app
    def start_app(self, i):
        nodes = ",".join(f"{j}@{self.ip(j)}:{self.p['http']}" for j in range(self.n))
        argv = ["python3", self.cfg["app"], f"port={self.p['app']}", f"id={i}", f"sqlrep=http://127.0.0.1:{self.p['http']}",
                f"s3=http://127.0.0.1:{self.p['s3']}", f"nodes={nodes}", f"key={S3KEY}", f"secret={S3SECRET}"]
        self.agent(i, "POST", "/svc/start", {"name": "app", "argv": argv})
        wait(f"app on node {i}", lambda: hreq(self.ip(i), self.p["app"], "GET", "/stats", timeout=3)[0] == 200, 30)

    def app(self, i, method, path, timeout=30):
        st, b, _ = hreq(self.ip(i), self.p["app"], method, path, timeout=timeout)
        try:
            return st, json.loads(b)
        except ValueError:
            return st, {"raw": b.decode(errors="replace")}

    # --- the whole stack
    def start_storage(self, apps=True):
        for i in range(self.n):
            self.start_objstore(i)
        wait("every objstore node's lease", lambda: all(self.obj_lease(i) for i in range(self.n)), 60)
        for i in range(self.n):
            self.start_sqlrep(i, 0)
        wait("the sqlrep primary to reach every replica", self.sql_ready, 60, 0.3)
        if apps:
            self.s3_put(0, "orders", None)
            st, b, _ = self.sql(self.primary, "POST", "/exec",
                                b"CREATE TABLE IF NOT EXISTS orders(id TEXT PRIMARY KEY, sha TEXT, size INT, node INT, at INT DEFAULT (unixepoch('subsec')*1000))")
            check(st == 200, f"create table: {st} {b!r}")
            for i in range(self.n):
                self.start_app(i)

    def s3_put(self, i, bucket, key, body=b""):
        st, b, _ = labapp.s3("PUT", key, body, base=f"http://{self.ip(i)}:{self.p['s3']}", bucket=bucket, key_id=S3KEY, secret=S3SECRET)
        check(st == 200, f"PUT /{bucket}/{key or ''} on node {i}: {st} {b[:200]!r}")

    def s3_get(self, i, bucket, key):
        st, b, _ = labapp.s3("GET", key, base=f"http://{self.ip(i)}:{self.p['s3']}", bucket=bucket, key_id=S3KEY, secret=S3SECRET)
        return st, b

    def promote(self, i):
        st, b, _ = self.sql(i, "POST", "/promote")
        return st, b.decode(errors="replace")

    def remove(self, gone, via_sql=None, via_obj=None):
        """A person's removal of node `gone`, on sqlrep's primary and on objstore."""
        via_sql = self.primary if via_sql is None else via_sql
        st, b, _ = self.sql(via_sql, "POST", f"/remove?node={gone}")
        check(st == 200, f"sqlrep remove {gone} on node {via_sql}: {st} {b!r}")
        if via_obj is None:
            via_obj = next(j for j in range(self.n) if j != gone and j not in self.removed)
        st, said = self.obj_admin(via_obj, f"remove?node={gone}")
        check(st == 200, f"objstore remove {gone} on node {via_obj}: {st} {said!r}")
        self.removed.add(gone)

    def kill_node(self, i, sig="KILL"):
        """The node's services die at once (a crashed machine whose disk survives)."""
        for name in ("app", "sqlrep", "objstore"):
            self.signal(i, name, sig)

    def start_node(self, i, primary=None):
        self.start_objstore(i)
        self.start_sqlrep(i, primary)
        self.start_app(i)

    def cut(self, i):
        self.agent(i, "POST", "/net/cut", {"peers": [self.ip(j) for j in range(self.n) if j != i]})

    def heal(self, i):
        self.agent(i, "POST", "/net/heal")


class NativeCluster(Cluster):
    """The same cluster with every node the core itself on its own instance
    (images/node-stage.sh: objstore and sqlrep start when it boots, each
    taking its id from its address). There is no agent: the node's
    instance is its hands, through ec2ctl.py on the machine lab-aws runs
    on (reached at cfg["native"]["ctl"]). A kill is a power cut (an
    instance stopped at once, its data volume kept), a start boots it
    again, a wipe is a new instance with an empty volume, and a cut is a
    network ACL on its subnet. The order apps run here, on the client, one
    per node, each using its node's sqlrep and objstore."""

    native = True

    def __init__(self, cfg):
        super().__init__(cfg)
        self.ctl_url = cfg["native"]["ctl"]
        self.apps = {}
        self.boot_s = cfg["native"].get("boot_timeout", 240)
        self.powered = set()   # nodes whose instance this run has running (as far as the driver knows)

    def ctl(self, method, path, timeout=900):
        u = self.ctl_url.split("//", 1)[1]
        host, port = u.split(":")
        st, b, _ = hreq(host, int(port), method, path, timeout=timeout)
        d = json.loads(b or b"{}")
        if st != 200:
            raise Fail(f"ec2ctl {path}: {d.get('error', st)}")
        return d

    def agent(self, i, method, path, obj=None, timeout=60):
        raise Fail(f"node {i} is native: no agent ({path})")

    def run(self, i, argv, timeout=600, env=None):
        raise Fail(f"node {i} is native: no commands to run ({argv[0]})")

    def log(self, i, name, tail=3000):
        if name != "sqlrep":   # one console per node: shown once
            return ""
        # The live serial console where ec2ctl streams one (stamped, and
        # up to the moment asked); else EC2's snapshot, which lags.
        try:
            live = self.ctl("GET", f"/serial?node={i}&lines=120", 60).get("serial", "")
            if live.strip():
                return live
        except Exception:  # noqa: BLE001
            pass
        try:
            return self.ctl("GET", f"/console?node={i}", 60)["console"][-tail * 4:]
        except Exception as e:  # noqa: BLE001
            return f"(no console: {e!r})"

    def answering(self, i):
        return self.obj_stats(i) is not None and self.sql_status(i) is not None

    def power_on(self, i):
        """Node i's instance running (launched, or started again from its disk), and both programs answering."""
        st = self.ctl("GET", f"/state?node={i}")["state"]
        if st in ("none", "terminated", "shutting-down"):
            self.ctl("POST", f"/launch?node={i}")
        elif st in ("stopped", "stopping"):
            if st == "stopping":
                wait(f"node {i} to stop", lambda: self.ctl("GET", f"/state?node={i}")["state"] == "stopped", 300, 2)
            self.ctl("POST", f"/start?node={i}")
        self.powered.add(i)
        wait(f"node {i} (the core) to boot and objstore and sqlrep to answer", lambda: self.answering(i), self.boot_s, 1)

    def stop_all(self):
        for i in list(self.apps):
            self.stop_app(i)
        for i in range(self.n):
            try:
                self.ctl("POST", f"/heal?node={i}")
            except Exception:  # noqa: BLE001
                pass

    def wipe(self, i):
        self.ctl("POST", f"/terminate?node={i}")
        self.powered.discard(i)

    def fresh(self):
        """Every node a new instance with an empty data volume, booted, and every link healed."""
        self.stop_all()
        self.ctl("POST", "/end")
        self.powered = set()
        for i in range(self.n):
            self.ctl("POST", f"/launch?node={i}")
        for i in range(self.n):
            wait(f"node {i} (the core) to boot and objstore and sqlrep to answer", lambda: self.answering(i), self.boot_s, 1)
            self.powered.add(i)
        self.primary = 0
        self.removed = set()

    # Both programs start with the node: starting either is the node's boot.
    def start_objstore(self, i):
        if i not in self.powered or not self.answering(i):
            self.power_on(i)

    def start_sqlrep(self, i, primary=None, extra=()):
        if extra or self.transport != "tcp":
            raise Fail("native nodes run sqlrep over TCP only, as the node image starts it")
        # The image names node 0 the primary; a node 0 started after a
        # failover hears the newer term from the primary and steps down.
        self.start_objstore(i)

    def signal(self, i, name, sig):
        if name == "app":
            if sig == "KILL":
                self.stop_app(i)
                return {}
            raise Fail(f"native: no {sig} for the app")
        if sig != "KILL":
            raise Fail(f"native nodes cannot be sent {sig}: no processes to stop and continue from outside")
        if i in self.powered:  # objstore and sqlrep go together: a power cut
            self.ctl("POST", f"/stop?node={i}")
            self.powered.discard(i)
        return {}

    def kill_node(self, i, sig="KILL"):
        self.signal(i, "app", sig)
        self.signal(i, "objstore", sig)

    def cut(self, i):
        self.ctl("POST", f"/cut?node={i}")

    def heal(self, i):
        self.ctl("POST", f"/heal?node={i}")

    # The order apps, here.
    def app_port(self, i):
        return self.p["app"] + i

    def start_app(self, i):
        import subprocess
        self.stop_app(i)
        nodes = ",".join(f"{j}@{self.ip(j)}:{self.p['http']}" for j in range(self.n))
        argv = [sys.executable, self.cfg["app"], f"port={self.app_port(i)}", f"id={i}", f"sqlrep=http://{self.ip(i)}:{self.p['http']}",
                f"s3=http://{self.ip(i)}:{self.p['s3']}", f"nodes={nodes}", f"key={S3KEY}", f"secret={S3SECRET}"]
        self.apps[i] = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait(f"the app for node {i}", lambda: hreq("127.0.0.1", self.app_port(i), "GET", "/stats", timeout=3)[0] == 200, 30)

    def stop_app(self, i):
        p = self.apps.pop(i, None)
        if p:
            p.kill()
            p.wait()

    def app(self, i, method, path, timeout=30):
        st, b, _ = hreq("127.0.0.1", self.app_port(i), method, path, timeout=timeout)
        try:
            return st, json.loads(b)
        except ValueError:
            return st, {"raw": b.decode(errors="replace")}

    def start_node(self, i, primary=None):
        self.start_objstore(i)
        self.start_app(i)

    def s3_put(self, i, bucket, key, body=b""):
        # A node just booted (or under emulation, local/native-rehearse.sh)
        # can lose its lease for a moment: its 503 says to try again.
        end = time.time() + 15
        while True:
            st, b, _ = labapp.s3("PUT", key, body, base=f"http://{self.ip(i)}:{self.p['s3']}", bucket=bucket, key_id=S3KEY, secret=S3SECRET)
            if st != 503 or time.time() > end:
                break
            time.sleep(0.5)
        check(st == 200, f"PUT /{bucket}/{key or ''} on node {i}: {st} {b[:200]!r}")


# -------------------------------------------------------------- workload --

class Workload:
    """App clients: each worker places orders through the apps, in turn on
    the nodes in `targets`, and records what was answered."""

    def __init__(self, c, workers=6, size=2048, targets=None):
        self.c, self.workers, self.size = c, workers, size
        self.targets = list(targets if targets is not None else range(c.n))
        self.acked, self.errors, self.lat = [], [], []
        self.lock, self.stop_ev = threading.Lock(), threading.Event()
        self.threads = []
        self.seq = random.randrange(1 << 30)

    def worker(self, w):
        k = 0
        while not self.stop_ev.is_set():
            tg = self.targets
            if not tg:
                time.sleep(0.05)
                continue
            node = tg[(w + k) % len(tg)]
            oid = f"o{self.seq:x}-{w}-{k}"
            k += 1
            t0 = time.time()
            try:
                st, d = self.c.app(node, "POST", f"/order?id={oid}&size={self.size}", timeout=15)
            except (OSError, http.client.HTTPException) as e:
                st, d = 0, {"error": repr(e), "stage": "connect"}
            dt = time.time() - t0
            with self.lock:
                if st == 200:
                    self.acked.append((oid, node, t0, dt))
                    self.lat.append(dt)
                else:
                    self.errors.append((oid, node, t0, st, d.get("stage"), d.get("status"), str(d.get("error", ""))[:120]))
            if st != 200:
                time.sleep(0.05)

    def start(self):
        self.threads = [threading.Thread(target=self.worker, args=(w,), daemon=True) for w in range(self.workers)]
        self.t0 = time.time()
        for t in self.threads:
            t.start()
        return self

    def stop(self):
        if self.stop_ev.is_set():
            return self
        self.stop_ev.set()
        for t in self.threads:
            t.join(30)
        self.t1 = time.time()
        return self

    def acked_since(self, t):
        with self.lock:
            return sum(1 for a in self.acked if a[2] >= t)

    def errors_since(self, t):
        with self.lock:
            return [e for e in self.errors if e[2] >= t]

    def summary(self):
        dur = self.t1 - self.t0
        return (f"{len(self.acked)} orders acknowledged in {dur:.0f} s ({len(self.acked) / dur:.0f}/s), {len(self.errors)} refused; "
                f"latency p50 {1000 * pct(self.lat, 50):.0f} ms, p99 {1000 * pct(self.lat, 99):.0f} ms")


def verify_orders(c, acked, nodes, what):
    """Every acknowledged order reads back, row and receipt, through the app on each of `nodes`."""
    ids = [a[0] for a in acked]
    bad = []

    def one(arg):
        oid, i = arg
        for attempt in range(10):
            try:
                st, d = c.app(i, "GET", f"/order?id={oid}")
                if st == 200:
                    return None
                # A 503, from the app or from the store behind it (a read
                # lease that lapsed for a moment), is asked again; nothing
                # else is.
                if st != 503 and not (isinstance(d, dict) and d.get("status") == 503):
                    return (oid, i, st, d)
            except (OSError, http.client.HTTPException) as e:
                d = repr(e)
            time.sleep(0.5)
        return (oid, i, "503", d)

    t0 = time.time()
    with concurrent.futures.ThreadPoolExecutor(32) as ex:
        for r in ex.map(one, [(o, i) for o in ids for i in nodes]):
            if r:
                bad.append(r)
    n = len(ids) * len(nodes)
    print(f"      read back {n} orders in {time.time() - t0:.0f} s ({n / max(time.time() - t0, 0.001):.0f}/s)", flush=True)
    check(not bad, f"{what}: {len(bad)} of {len(ids) * len(nodes)} reads of acknowledged orders failed, such as {bad[:3]}")
    return len(ids)


# ---------------------------------------------------------------- stages --

def stage_boot(c):
    """The core itself on each node: the nightly bundle's four tests (threads, hello, shootdown, resources),
    under KVM where the node has it (x86 with nested virtualization, Graviton metal), else QEMU's emulation."""
    any_ran = False
    for i in range(c.n):
        nd = c.nodes[i]
        b = (c.cfg.get("bundle") or {}).get(nd.get("arch", ""))
        if not b:
            skip(f"node {i} ({nd.get('arch')}): no core bundle for its architecture in the cluster file")
            continue
        info = c.agent(i, "GET", "/ping")
        tests = os.environ.get("LAB_BOOT_TESTS", "threads hello shootdown resources").split()
        if "resources" in tests and info.get("mem", 0) < (12 << 30) and not os.environ.get("LAB_BOOT_RESOURCES_MEM"):
            tests.remove("resources")
            skip(f"node {i}: the core's `resources` test wants an 8 GiB VM; this node has {info.get('mem', 0) >> 20} MiB (lab-aws up --big)")
        mem = os.environ.get("LAB_BOOT_RESOURCES_MEM", "")
        env = {"RESULTS": f"{c.data(i)}/boot-results", "TIMEOUT": "900"}
        if mem:
            env["VM_MEM"] = mem
        r = c.agent(i, "POST", "/run", {"argv": ["./run.sh", *tests], "timeout": 3600, "env": env, "cwd": b}, timeout=3700)
        any_ran = True
        summ = [l for l in r["out"].splitlines() if l.startswith(("pass ", "FAIL ", "run.sh:"))]
        for l in summ:
            print(f"      node {i}: {l}")
        kvm = "kvm" if info["kvm"] else "emulation (tcg)"
        check(r["rc"] == 0, f"node {i} ({nd.get('type')}, {nd['arch']}, {kvm}): the core's tests failed: {[l for l in summ if l.startswith('FAIL')]}")
        ok(f"node {i} ({nd.get('type')}, {nd['arch']}, {kvm}): the core passed {', '.join(tests)}", node=i, kvm=info["kvm"], lines=summ)
    if not any_ran:
        skip("no node had a bundle: nothing booted")


def stage_net(c):
    """Between every pair of nodes: round trip, TCP and UDP throughput; then the harness's own cut and heal."""
    pairs = [(i, (i + 1) % c.n) for i in range(c.n)]
    for i, j in pairs:
        r = c.run(i, ["ping", "-c", "20", "-i", "0.2", "-q", c.ip(j)], timeout=60)
        check(r["rc"] == 0, f"ping {i}->{j}: {r['out']} {r['err']}")
        rtt = r["out"].strip().splitlines()[-1].split("=")[-1].strip()
        c.agent(j, "POST", "/svc/start", {"name": "iperf3", "argv": ["iperf3", "-s", "-1", "-p", "5201"]})
        time.sleep(0.5)
        r = c.run(i, ["iperf3", "-c", c.ip(j), "-p", "5201", "-t", "5", "-J"], timeout=60)
        check(r["rc"] == 0, f"iperf3 TCP {i}->{j}: {r['err'] or r['out'][-300:]}")
        tcp = json.loads(r["out"])["end"]["sum_received"]["bits_per_second"] / 1e9
        c.agent(j, "POST", "/svc/wait", {"name": "iperf3", "timeout": 10})
        c.agent(j, "POST", "/svc/start", {"name": "iperf3", "argv": ["iperf3", "-s", "-1", "-p", "5201"]})
        time.sleep(0.5)
        rate = os.environ.get("LAB_UDP_RATE", "500M")
        r = c.run(i, ["iperf3", "-c", c.ip(j), "-p", "5201", "-u", "-b", rate, "-t", "5", "-J"], timeout=60)
        check(r["rc"] == 0, f"iperf3 UDP {i}->{j}: {r['err'] or r['out'][-300:]}")
        u = json.loads(r["out"])["end"]["sum"]
        c.agent(j, "POST", "/svc/wait", {"name": "iperf3", "timeout": 10})
        note(f"{i}->{j} ({c.nodes[i].get('az', '?')} to {c.nodes[j].get('az', '?')}): rtt min/avg/max/mdev {rtt}; "
             f"TCP {tcp:.2f} Gbit/s; UDP at {rate}: {u['lost_percent']:.2f}% lost, jitter {u['jitter_ms']:.3f} ms",
             pair=[i, j], rtt=rtt, tcp_gbps=tcp, udp_loss=u["lost_percent"], udp_jitter_ms=u["jitter_ms"])
    ok("every pair of nodes reaches the other over TCP, UDP and ICMP")
    # The fault the scenarios inject: a cut must drop traffic both ways and a heal undo it.
    c.cut(2)
    r = c.run(0, ["ping", "-c", "2", "-W", "1", "-q", c.ip(2)], timeout=30)
    r2 = c.run(2, ["ping", "-c", "2", "-W", "1", "-q", c.ip(1)], timeout=30)
    c.heal(2)
    r3 = c.run(0, ["ping", "-c", "2", "-W", "2", "-q", c.ip(2)], timeout=30)
    check(r["rc"] != 0 and r2["rc"] != 0 and r3["rc"] == 0, "the harness's cut did not drop traffic both ways, or its heal did not restore it")
    ok("the harness's cut drops a node's traffic with its peers both ways, and heal restores it (the agent stays reachable)")


def stage_disk(c):
    """Each node's disk: synced 4 KiB writes (what a commit waits for), and sequential throughput."""
    for i in range(c.n):
        target = c.cfg.get("fio") or f"{c.data(i)}/fio.dat"
        target = target.format(id=i)
        size = ["--size=1G"] if not target.startswith("/dev/") else ["--size=2G"]
        common = ["fio", f"--filename={target}", "--direct=1", "--output-format=json", "--time_based", f"--runtime={os.environ.get('LAB_FIO_SECS', '10')}", *size]
        r = c.run(i, [*common, "--name=sync4k", "--rw=randwrite", "--bs=4k", "--iodepth=1", "--fdatasync=1", "--ioengine=psync"], timeout=180)
        check(r["rc"] == 0, f"fio on node {i}: {r['err'][-300:]}")
        j = json.loads(r["out"])["jobs"][0]["write"]
        lat = j.get("clat_ns", j.get("lat_ns", {}))
        sync = json.loads(r["out"])["jobs"][0].get("sync", {}).get("lat_ns", {})
        p99 = sync.get("percentile", {}).get("99.000000", 0) / 1e6
        r = c.run(i, [*common, "--name=seq1m", "--rw=write", "--bs=1M", "--iodepth=16", "--ioengine=libaio"], timeout=180)
        if r["rc"] != 0:  # no libaio: the default engine
            r = c.run(i, [x for x in common] + ["--name=seq1m", "--rw=write", "--bs=1M"], timeout=180)
        check(r["rc"] == 0, f"fio seq on node {i}: {r['err'][-300:]}")
        s = json.loads(r["out"])["jobs"][0]["write"]
        note(f"node {i} ({target}): synced 4 KiB writes {j['iops']:.0f}/s (write p50 {lat.get('percentile', {}).get('50.000000', 0) / 1e3:.0f} us, "
             f"sync p99 {p99:.2f} ms); sequential 1 MiB {s['bw'] / 1024:.0f} MiB/s",
             node=i, sync_iops=j["iops"], seq_mib_s=s["bw"] / 1024, sync_p99_ms=p99)
        if not target.startswith("/dev/"):
            c.run(i, ["rm", "-f", target])
    ok("every node's disk takes synced small writes and sequential writes")


def stage_objstore(c):
    """Three objstore nodes in write-all: the S3 suite through one node, then reads through the others, then load."""
    c.fresh()
    for i in range(c.n):
        c.start_objstore(i)
    wait("every objstore node's lease", lambda: all(c.obj_lease(i) for i in range(c.n)), 60)
    ok("three objstore nodes up, each holding a lease (write-all, read-one)")
    s3test = c.cfg.get("s3test")
    if s3test and os.path.exists(s3test):
        import importlib.util, subprocess
        if importlib.util.find_spec("boto3"):
            r = subprocess.run([sys.executable, s3test], env=dict(os.environ, S3TEST_ENDPOINT=f"http://{c.ip(0)}:{c.p['s3']}"),
                               capture_output=True, text=True, timeout=900)
            last = [l for l in r.stdout.splitlines() if l.startswith(("ok", "FAIL"))]
            check(r.returncode == 0, f"the S3 suite through node 0 failed: {last[-3:]} {r.stderr[-500:]}")
            ok(f"the S3 suite (boto3) passed through node 0 of the cluster: {len(last)} checks")
        else:
            skip("the S3 suite needs boto3 on this machine (apt install python3-boto3)")
    else:
        skip("no s3test.py in the cluster file")
    c.s3_put(0, "stage", None)
    blobs = {f"k{k}": os.urandom(random.choice([100, 5000, 70000, 1 << 20, 3 << 20])) for k in range(30)}
    for n, (k, body) in enumerate(blobs.items()):
        c.s3_put(n % c.n, "stage", k, body)
        for r in range(c.n):
            st, got = c.s3_get(r, "stage", k)
            check(st == 200 and got == body, f"{k} put through node {n % c.n}, read at once through node {r}: {st}, {len(got)} bytes")
    ok("30 objects (100 B to 3 MiB), each put through one node, read back at once through every node")
    # Load: puts of 4 KiB and of 1 MiB from 6 clients across the nodes, for
    # LAB_LOAD_SECS or until LAB_LOAD_MIB have been put, whichever comes
    # first: every node keeps every object (write-all), and a fast network
    # fills a node's 1 GiB store in about 10 s of 1 MiB puts.
    budget = int(float(os.environ.get("LAB_LOAD_MIB", "256")) * 2**20)
    for size in (4096, 1 << 20):
        lat, errs, lock, stop = [], [], threading.Lock(), threading.Event()
        body = os.urandom(size)

        def w(n):
            k = 0
            while not stop.is_set():
                with lock:
                    if (len(lat) + len(errs)) * size >= budget:
                        break
                t0 = time.time()
                try:
                    c.s3_put(n % c.n, "stage", f"load-{size}-{n}-{k}", body)
                    with lock:
                        lat.append(time.time() - t0)
                except Exception as e:  # noqa: BLE001
                    with lock:
                        errs.append(repr(e))
                k += 1
        ts = [threading.Thread(target=w, args=(n,), daemon=True) for n in range(6)]
        t0 = time.time()
        for t in ts:
            t.start()
        end = t0 + float(os.environ.get("LAB_LOAD_SECS", "10"))
        while time.time() < end and any(t.is_alive() for t in ts):
            time.sleep(0.05)
        stop.set()
        for t in ts:
            t.join(60)
        dt = time.time() - t0
        check(not errs, f"{len(errs)} puts failed under load: {errs[:2]}")
        note(f"puts of {size} B from 6 clients across the 3 nodes: {len(lat) / dt:.0f}/s ({len(lat) * size / dt / 2**20:.1f} MiB/s), "
             f"p50 {1000 * pct(lat, 50):.1f} ms, p99 {1000 * pct(lat, 99):.1f} ms", size=size, rate=len(lat) / dt, p50=pct(lat, 50), p99=pct(lat, 99))
    c.stop_all()


def _stage_sqlite(c, transport):
    c.fresh()
    c.transport = transport
    try:
        if transport == "grpc":
            c.run(0, ["mkdir", "-p", c.data(0)])
            c.make_certs()
        for i in range(c.n):
            c.start_sqlrep(i, 0)
        wait("the primary to reach every replica", c.sql_ready, 60, 0.3)
        ok(f"three sqlrep nodes up in write-all over {transport}, node 0 the primary")
        st, b, _ = c.sql(0, "POST", "/exec", b"CREATE TABLE IF NOT EXISTS t(k INTEGER PRIMARY KEY, v TEXT)")
        check(st == 200, f"create table: {st} {b!r}")
        for k in range(100):
            st, b, h = c.sql(0, "POST", "/exec", f"INSERT INTO t(k, v) VALUES({k}, 'value {k}')".encode())
            check(st == 200, f"write {k}: {st} {b!r}")
            for r in range(1, c.n):
                st, b, _ = c.sql(r, "POST", "/query", f"SELECT v FROM t WHERE k = {k}".encode())
                check(st == 200 and b.decode().strip() == f"value {k}", f"write {k}, read at once on replica {r} with no bookmark: {st} {b!r}")
        ok("100 writes on the primary, each read at once on both replicas with no bookmark")
        # A write sent to a replica.
        st, b, h = c.sql(1, "POST", "/exec", b"INSERT INTO t(k, v) VALUES(1000, 'via a replica')")
        if st == 200:
            ok("a write sent to a replica is answered (forwarded to the primary)")
        elif st == 421:
            gap(f"a write sent to a replica is refused with 421, X-Leader {h.get('x-leader')}: the client must send it to the primary itself "
                f"(leader routing: the replication thread is adding forwarding)")
        else:
            raise Fail(f"a write sent to a replica: {st} {b!r}")
        # Load: 4 clients on the primary.
        lat, errs, lock, stop = [], [], threading.Lock(), threading.Event()

        def w(n):
            k = 0
            while not stop.is_set():
                t0 = time.time()
                try:
                    st, b, _ = c.sql(c.primary, "PUT", f"/kv/load-{n}-{k}", b"x" * 200)
                    with lock:
                        (lat.append(time.time() - t0) if st == 200 else errs.append(st))
                except Exception as e:  # noqa: BLE001
                    with lock:
                        errs.append(repr(e))
                k += 1
        ts = [threading.Thread(target=w, args=(n,), daemon=True) for n in range(4)]
        t0 = time.time()
        for t in ts:
            t.start()
        time.sleep(float(os.environ.get("LAB_LOAD_SECS", "10")))
        stop.set()
        for t in ts:
            t.join(60)
        dt = time.time() - t0
        check(not errs, f"{len(errs)} writes failed under load: {errs[:3]}")
        h = c.same_db(list(range(c.n)))
        note(f"over {transport}: {len(lat) / dt:.0f} writes/s from 4 clients, each on all three nodes' disks before its answer; "
             f"p50 {1000 * pct(lat, 50):.1f} ms, p99 {1000 * pct(lat, 99):.1f} ms", transport=transport, rate=len(lat) / dt,
             p50=pct(lat, 50), p99=pct(lat, 99))
        ok(f"all three databases identical page for page after the load ({h.split()[0]} commits)")
    finally:
        c.stop_all()
        c.transport = "tcp"


def stage_sqlite(c):
    """Three sqlrep nodes in write-all over TCP: read-your-write on every replica, a write sent to a replica, load, identical pages."""
    _stage_sqlite(c, "tcp")


def stage_sqlite_grpc(c):
    """The same over gRPC on UDP (QUIC, TLS 1.3 with pinned certificates)."""
    _stage_sqlite(c, "grpc")


def stage_app(c):
    """The application layer: the order app on every node, using its node's sqlrep and objstore."""
    c.fresh()
    c.start_storage()
    ok("the whole stack up: objstore, sqlrep and the order app on every node")
    wl = Workload(c, workers=int(os.environ.get("LAB_WORKERS", "6"))).start()
    time.sleep(float(os.environ.get("LAB_LOAD_SECS", "10")))
    wl.stop()
    check(not wl.errors, f"{len(wl.errors)} orders refused with every node up, such as {wl.errors[:3]}")
    note(wl.summary(), rate=len(wl.acked) / (wl.t1 - wl.t0), p50=pct(wl.lat, 50), p99=pct(wl.lat, 99))
    n = verify_orders(c, wl.acked, range(c.n), "with every node up")
    redirects = sum(c.app(i, "GET", "/stats")[1]["redirects"] for i in range(c.n))
    ok(f"every one of {n} orders reads back, row and receipt checked against each other, through the app on every node")
    if redirects:
        gap(f"apps on the replicas sent {redirects} writes to their own node, were told 421 and re-sent them to the primary "
            f"(leader routing: once replicas forward, this is 0)", redirects=redirects)
    else:
        ok("no app write needed sending again to the primary")
    c.same_db(list(range(c.n)))
    ok("the three databases are identical page for page")
    c.stop_all()


STAGES = {"boot": stage_boot, "net": stage_net, "disk": stage_disk, "objstore": stage_objstore, "sqlite": stage_sqlite,
          "sqlite-grpc": stage_sqlite_grpc, "app": stage_app}


# ------------------------------------------------------------- scenarios --

def with_stack(fn):
    def run(c):
        c.fresh()
        c.start_storage()
        # Every node in both layers' sets first: a node just booted may
        # still be catching up, and writes do not wait for it until it is in.
        for i in range(c.n):
            wait_rejoined(c, i, 120)
        wl = Workload(c, workers=int(os.environ.get("LAB_WORKERS", "6"))).start()
        time.sleep(3)
        try:
            fn(c, wl)
        finally:
            wl.stop()
        note(wl.summary())
    run.__doc__ = fn.__doc__
    return run


def refused_fast(wl, since, nodes, what):
    """Writes through the apps on `nodes` are refused (not hanging) after `since`."""
    def seen():
        errs = [e for e in wl.errors_since(since) if e[1] in nodes]
        return len(errs) >= 3
    try:
        wait(what, seen, 20)
    except Fail as e:
        # What the orders did meanwhile: answered (a write that should
        # have waited), refused, or still waiting.
        with wl.lock:
            acked = [a for a in wl.acked if a[2] >= since and a[1] in nodes]
            errs = [x for x in wl.errors if x[2] >= since and x[1] in nodes]
        per = {n: sum(1 for a in acked if a[1] == n) for n in nodes}
        slow = sorted(round(a[3], 2) for a in acked)[-5:]
        raise Fail(f"{e}; since then {len(acked)} orders answered (per node {per}, slowest {slow} s), "
                   f"{len(errs)} refused: {[(round(x[2] - since, 1),) + x[1:2] + x[3:] for x in errs[:3]]}") from None


def reads_while_down(c, wl, live, dead):
    """Reads on the live nodes with `dead` down and not yet removed: objects, and SQLite rows."""
    oid = wl.acked[0][0]
    objs = [c.s3_get(i, "orders", f"receipts/{oid}")[0] for i in live]
    check(all(s == 200 for s in objs), f"object reads on nodes {live} with node {dead} down: {objs}")
    rows = {i: c.sql(i, "POST", "/query", f"SELECT size FROM orders WHERE id = '{oid}'".encode()) for i in live}
    bad = {i: (r[0], r[1].decode(errors="replace").strip()) for i, r in rows.items() if r[0] != 200}
    if not bad:
        ok(f"node {dead} down: object and SQLite reads on nodes {live} go on")
    elif all("outcome is not known" in b or "cannot show position" in b for _, b in bad.values()):
        ok(f"node {dead} down: object reads on nodes {live} go on")
        note(f"node {dead} down and not yet removed: SQLite reads on nodes {sorted(bad)} wait (503: {'; '.join(b for _, b in bad.values())!r}). "
             f"A write was in flight when node {dead} died, so no node shows anything from it on until node {dead} is back or removed "
             f"(by design: SQLITE.md, 'Reads wait for a write in doubt'). Remove a dead node soon")
    else:
        raise Fail(f"SQLite reads on nodes {live} with node {dead} down: {bad}")


def wait_rejoined(c, i, timeout=None):
    """Node i back in both layers: in every other node's objstore set with a lease of its own, and connected to the sqlrep primary and level with it.

    By default up to LAB_REJOIN_SECS (240 s): a node started again copies
    every object written while it was away, and on AWS a forced stop and
    start keeps it away for minutes (50,000 objects behind, once)."""
    if timeout is None:
        timeout = float(os.environ.get("LAB_REJOIN_SECS", "240"))
    seen = []
    t0 = time.time()

    def rejoined():
        sets = {j: c.obj_set(j) for j in range(c.n)}
        if not seen or seen[-1] != sets:
            seen.append(sets)
        p = c.sql_status(c.primary)
        mine = c.sql_status(i)
        # A node just started (or a primary mid-change) may not answer its
        # status yet, or have no write-all state: not rejoined yet.
        if not p or not mine or not p.get("writeall") or mine.get("lsn") is None:
            return False
        # And in sqlrep's set on the primary: a node still catching up is
        # out of it, and holds less than the others (never promote it).
        in_sql = i == c.primary or any(int(m["node"]) == i and m["state"] == "in" for m in (p["writeall"].get("set") or []))
        return all(sets[j].get(i) == "in" for j in range(c.n) if j != i) and c.obj_lease(i) \
            and all(x["connected"] for x in p["peers"]) and mine["lsn"] >= p["writeall"]["commit"] - 50 and in_sql
    try:
        wait(f"node {i} to rejoin both layers", rejoined, timeout, 0.2)
    except Fail as e:
        raise Fail(f"{e}; objstore sets, as they changed (node: its view): {seen[-5:]}; sqlrep primary: {c.sql_status(c.primary)}")
    print(f"      node {i} rejoined both layers {time.time() - t0:.1f} s after it answered", flush=True)
    c.removed.discard(i)


def final_checks(c, wl, nodes, what):
    wl.stop()
    c.same_db(nodes, 120)
    n = verify_orders(c, wl.acked, nodes, what)
    ok(f"{what}: every one of {n} acknowledged orders is on nodes {list(nodes)}, row and receipt, and the databases are identical page for page")


@with_stack
def sc_steady(c, wl):
    """Every node up, the app writing through all three for a while: nothing refused, nothing lost."""
    time.sleep(float(os.environ.get("LAB_STEADY_SECS", "20")))
    wl.stop()
    check(not wl.errors, f"{len(wl.errors)} orders refused with every node up: {wl.errors[:3]}")
    final_checks(c, wl, range(c.n), "steady")


@with_stack
def sc_kill_replica(c, wl):
    """A replica node's processes killed: writes refused at once, reads go on; removed by hand, writes go on;
    started again from its disk, it catches up and rejoins, and writes wait for it again."""
    t = time.time()
    c.kill_node(2)
    wl.targets = [0, 1]
    refused_fast(wl, t, [0, 1], "writes to be refused with node 2 down")
    ok("node 2 killed: writes refused at once (503)")
    reads_while_down(c, wl, [0, 1], 2)
    t = time.time()
    c.remove(2)
    wait("writes to be answered again after the removal", lambda: wl.acked_since(t + 1.5) >= 10, 30)
    ok(f"node 2 removed by hand: writes answered again {min(a[2] for a in wl.acked if a[2] >= t) - t:.1f} s later")
    c.start_node(2)
    wait_rejoined(c, 2)
    wl.targets = [0, 1, 2]
    t = time.time()
    wait("writes through node 2's app", lambda: any(a[1] == 2 for a in wl.acked if a[2] >= t), 30)
    ok("node 2 started again from its disk: caught up, rejoined, takes writes again")
    final_checks(c, wl, range(c.n), "kill a replica")


@with_stack
def sc_cut_replica(c, wl):
    """A live replica cut off from its peers (the client still reaches it): its reads stop within a lease,
    never stale; removed, the others write on; healed, it rejoins and reads the newest data."""
    st, b, _ = c.sql(0, "PUT", "/kv/marker", b"old")
    check(st == 200, f"marker: {st}")
    t = time.time()
    c.cut(2)
    refused_fast(wl, t, [0, 1, 2], "writes to be refused with node 2 cut off")
    c.remove(2)
    st, b, _ = c.sql(0, "PUT", "/kv/marker", b"new")
    check(st == 200, f"a write after the removal: {st} {b!r}")
    stale, refused, end = 0, 0, time.time() + 4
    while time.time() < end:
        st, b, _ = c.sql(2, "GET", "/kv/marker")
        if st == 200 and b == b"old":
            stale += 1
        elif st == 503:
            refused += 1
        time.sleep(0.1)
    check(stale == 0, f"node 2, cut off and removed, answered the old value {stale} times after the new one was written")
    check(refused > 0, "node 2, cut off, never refused a read")
    ok(f"node 2 cut off: once removed, its reads were refused (503) {refused} times and never answered the old value")
    wl.targets = [0, 1]
    t = time.time()
    wait("writes on nodes 0 and 1", lambda: wl.acked_since(t) >= 10, 30)
    c.heal(2)
    wait_rejoined(c, 2)
    wait("node 2 to read the new value", lambda: c.sql(2, "GET", "/kv/marker")[1] == b"new", 30)
    c.removed.discard(2)
    wl.targets = [0, 1, 2]
    ok("healed: node 2 rejoined and reads the new value")
    final_checks(c, wl, range(c.n), "cut off a replica")


def furthest(c, nodes, within=30):
    """Of the replicas `nodes`, the one furthest ahead (term, then LSN), as a
    person would choose: one that does not answer (busy, or down) counts as
    holding nothing, after waiting `within` s for all of them to answer."""
    end = time.time() + within
    while True:
        s = {i: c.sql_status(i) for i in nodes}
        if all(s.values()) or time.time() > end:
            break
        time.sleep(0.5)
    quiet = [i for i in nodes if not s[i]]
    if quiet:
        note(f"node(s) {quiet} did not answer their status within {within} s: counted as holding nothing")
    return max(nodes, key=lambda i: (s[i]["lsn_term"], s[i]["lsn"]) if s[i] else (-1, -1))


def promote_furthest(c, nodes):
    """Promote the replica of `nodes` furthest ahead, as a person would, and
    make sure it stays the primary. The promotion is answered at once, but
    in write-all a promoted node steps down later, once another replica
    shows it holds more of the old history than this node did (sqlrep's
    resync: "No longer the primary: promote node N instead"). That can
    happen when `furthest` read a replica a moment before its last frame
    from the old primary landed. So wait until the others have heard the
    new term, give the resync a moment, and if the node stepped down,
    promote the one it names. Returns the node that is the primary."""
    def promote(i):
        st, said = c.promote(i)
        if st != 200 and "promote node" in said:
            other = next(j for j in nodes if j != i)
            note(f"node {i} declined: {said.strip()}; promoting node {other}")
            i = other
            st, said = c.promote(i)
        check(st == 200, f"promote node {i}: {st} {said}")
        return i

    best = promote(furthest(c, nodes))
    others = [j for j in nodes if j != best]

    def heard():
        s = c.sql_status(best)
        if s and s["role"] != "primary":
            return True
        return bool(s) and all((o := c.sql_status(j)) and o["term"] >= s["term"] for j in others)
    try:
        wait(f"the other replicas to hear node {best}'s new term", heard, 20)
    except Fail:
        note(f"the other replicas did not report node {best}'s new term within 20 s")
    time.sleep(2)
    s = c.sql_status(best)
    if s and s["role"] != "primary":
        other = others[0]
        note(f"node {best} stepped down after its promotion: another replica held more; promoting node {other}")
        best = promote(other)
    return best


@with_stack
def sc_failover(c, wl):
    """The primary node killed during writes: the replica furthest ahead promoted by hand, the dead primary removed
    on it; the apps' writes follow the new primary; the old primary started again rejoins as a replica."""
    t = time.time()
    c.kill_node(0)
    wl.targets = [1, 2]
    refused_fast(wl, t, [1, 2], "writes to be refused with the primary down")
    best = promote_furthest(c, (1, 2))
    c.primary = best
    c.remove(0, via_sql=best, via_obj=best)
    t1 = time.time()
    wait("writes answered by the new primary", lambda: wl.acked_since(t1) >= 10, 60)
    first = min(a[2] for a in wl.acked if a[2] >= t1)
    ok(f"node 0 (the primary) killed; node {best} promoted by hand, node 0 removed on it; writes answered again {first - t:.1f} s after the kill")
    c.start_node(0, primary=best)
    wait_rejoined(c, 0)
    check(c.sql_status(0)["role"] == "replica", "the old primary did not come back as a replica")
    wl.targets = [0, 1, 2]
    ok("the old primary started again on its disk and rejoined as a replica")
    final_checks(c, wl, range(c.n), "failover")


@with_stack
def sc_cut_primary(c, wl):
    """The primary cut off from both replicas while it keeps running: it stops answering within a lease;
    a replica promoted, the old primary removed on it; healed, the old primary becomes a replica."""
    t = time.time()
    c.cut(0)
    refused_fast(wl, t, [0, 1, 2], "writes to be refused with the primary cut off")
    wl.targets = [1, 2]
    time.sleep(c.lease / 1000 * 1.2)
    tp = time.time()
    best = promote_furthest(c, (1, 2))
    c.primary = best
    c.remove(0, via_sql=best, via_obj=best)
    wait("writes on the new primary", lambda: wl.acked_since(time.time() - 1) >= 5, 60)
    # Nothing the old primary answered after the promotion may exist only there.
    late = [a for a in wl.acked if a[1] == 0 and a[2] > tp]
    check(not late, f"the cut-off old primary acknowledged {len(late)} orders after the promotion")
    ok(f"node 0 (the primary) cut off: it stopped acknowledging; node {best} promoted, node 0 removed; writes go on")
    c.heal(0)
    wait_rejoined(c, 0)
    check(c.sql_status(0)["role"] == "replica", "the old primary did not step down")
    wl.targets = [0, 1, 2]
    ok("healed: the old primary heard the newer term, became a replica and caught up")
    final_checks(c, wl, range(c.n), "cut off the primary")


@with_stack
def sc_freeze(c, wl):
    """A replica frozen (SIGSTOP: a stalled VM, a long GC pause, a full disk) for longer than a lease, then thawed:
    writes stall or are refused while it is frozen, and go on by themselves once it is back, with no removal."""
    for name in ("objstore", "sqlrep", "app"):
        c.signal(2, name, "STOP")
    t = time.time()
    time.sleep(max(3, 3 * c.lease / 1000))
    for name in ("objstore", "sqlrep", "app"):
        c.signal(2, name, "CONT")
    stalled = sum(1 for a in wl.acked if t + c.lease / 1000 < a[2] < t + 3)
    t1 = time.time()
    wait("writes to resume by themselves", lambda: wl.acked_since(t1) >= 10, 60)
    note(f"orders acknowledged while node 2 was frozen (after its lease): {stalled}")
    ok(f"node 2 frozen {time.time() - t:.0f} s and thawed: writes resumed by themselves")
    final_checks(c, wl, range(c.n), "freeze a replica")


@with_stack
def sc_rolling_restart(c, wl):
    """Each node in turn killed and started again on its disk, under load, the primary last (a failover first)."""
    for i in (2, 1):
        c.kill_node(i)
        wl.targets = [j for j in range(c.n) if j != i]
        c.remove(i)
        c.start_node(i)
        wait_rejoined(c, i)
        wl.targets = list(range(c.n))
        ok(f"node {i} restarted under load and rejoined")
    c.kill_node(0)
    wl.targets = [1, 2]
    # The replica furthest ahead, as a person would choose (and as
    # failover does): a promoted node that holds less steps down.
    c.primary = promote_furthest(c, (1, 2))
    c.remove(0, via_sql=c.primary, via_obj=c.primary)
    c.start_node(0, primary=c.primary)
    wait_rejoined(c, 0)
    check(c.sql_status(0)["role"] == "replica", "node 0 did not come back as a replica")
    wl.targets = list(range(c.n))
    ok(f"the primary restarted last, after promoting node {c.primary}")
    final_checks(c, wl, range(c.n), "rolling restart")


@with_stack
def sc_remove_then_restart(c, wl):
    """A dead replica removed, then the primary restarted: writes should go on without the removed node.
    (Known gap: a removal is not saved, so a restarted primary waits for every node again.)"""
    c.kill_node(2)
    wl.targets = [0, 1]
    c.remove(2)
    t = time.time()
    wait("writes after the removal", lambda: wl.acked_since(t + 1.5) >= 5, 30)
    for name in ("app", "sqlrep", "objstore"):
        c.signal(0, name, "KILL")
    c.start_objstore(0)
    c.start_sqlrep(0, 0)
    c.start_app(0)
    t = time.time()
    try:
        wait("writes after the primary's restart, node 2 still down and removed", lambda: wl.acked_since(t) >= 5, 20)
        ok("a removal survives the primary's restart: writes went on without node 2")
    except Fail as e:
        st, b, _ = c.sql(c.primary, "POST", "/remove?node=2")
        if st == 400 and b"already out" in b:
            # The removal was kept (the restarted primary has node 2 out):
            # writes are only slow to come back (a node booted again, its
            # app restarted). They must, without removing anything again.
            wait("writes after the primary's restart, node 2 still out", lambda: wl.acked_since(t) >= 5, 60)
            ok(f"a removal survives the primary's restart (node 2 still out there); writes went on {time.time() - t:.0f} s after it")
        else:
            check(st == 200, f"sqlrep remove 2 on node {c.primary}: {st} {b!r}")
            gap(f"after the primary restarted, writes wait for the removed node 2 again ({e}); a removal is not saved yet "
                f"(the replication thread is making removals survive a restart)")
            c.obj_admin(next(j for j in range(c.n) if j != 2), "remove?node=2")
            c.removed.add(2)
            wait("writes after removing node 2 again", lambda: wl.acked_since(time.time() - 1) >= 3, 30)
    c.start_node(2)
    wait_rejoined(c, 2)
    wl.targets = list(range(c.n))
    final_checks(c, wl, range(c.n), "remove, then restart the primary")


@with_stack
def sc_replace_node(c, wl):
    """A replica's machine lost with its disk, and a new empty one put in its place (same id and address):
    it is removed, then joins empty and is rebuilt from its peers (a snapshot for SQLite, a refill for objects)."""
    c.kill_node(2)
    wl.targets = [0, 1]
    c.remove(2)
    c.wipe(2)
    c.start_node(2)
    wait_rejoined(c, 2, 180)
    wl.targets = list(range(c.n))
    ok("an empty node 2 joined in place of the lost one and was rebuilt from its peers")
    final_checks(c, wl, range(c.n), "replace a node")


@with_stack
def sc_slow_link(c, wl):
    """One node 50 ms (+-10) further from the others, as a far zone or a congested link: writes slow, nothing is lost."""
    before = list(wl.lat)
    ms = int(os.environ.get("LAB_DELAY_MS", "50"))
    try:
        how = c.agent(2, "POST", "/net/delay", {"peers": [c.ip(0), c.ip(1)], "ms": ms, "jitter_ms": ms // 5})["how"]
    except Fail as e:
        if "qdisc kind is unknown" in str(e):
            skip("this node's kernel has no netem (tc): no delay to inject here")
            final_checks(c, wl, range(c.n), "slow link (no delay)")
            return
        raise
    t = time.time()
    time.sleep(10)
    during = [a[3] for a in wl.acked if a[2] >= t]
    c.heal(2)
    note(f"order latency p50 {1000 * pct(before, 50):.0f} ms before, {1000 * pct(during, 50):.0f} ms with node 2 {ms} ms away "
         f"({len(during)} orders in 10 s; delayed: {how})")
    ok("a slow link to one node slows writes and loses nothing")
    final_checks(c, wl, range(c.n), "slow link")


@with_stack
def sc_quick_rejoin(c, wl):
    """A replica killed, removed by hand and started again at once (within the lease the removal waits out):
    it must rejoin both layers, with a lease, as when the restart comes later."""
    c.kill_node(2)
    wl.targets = [0, 1]
    st, said = c.obj_admin(0, "remove?node=2")
    check(st == 200, f"objstore remove: {st} {said}")
    note(f"objstore removal through node 0 answered: {said.strip()!r}")
    st, b, _ = c.sql(c.primary, "POST", "/remove?node=2")
    check(st == 200, f"sqlrep remove: {st} {b!r}")
    c.start_node(2)
    wait_rejoined(c, 2, 60)
    wl.targets = list(range(c.n))
    ok("node 2 removed and started again at once: it rejoined both layers with a lease")
    final_checks(c, wl, range(c.n), "quick rejoin")


SCENARIOS = {"steady": sc_steady, "kill-replica": sc_kill_replica, "cut-replica": sc_cut_replica, "failover": sc_failover,
             "cut-primary": sc_cut_primary, "freeze": sc_freeze, "rolling-restart": sc_rolling_restart,
             "quick-rejoin": sc_quick_rejoin, "remove-then-restart": sc_remove_then_restart, "replace-node": sc_replace_node, "slow-link": sc_slow_link}


# ------------------------------------------------------------------ main --

# What native nodes cannot do: no agent to run commands (boot, net, disk
# stages), no gRPC in the node image, no SIGSTOP or tc from outside.
NATIVE_SKIP = {"boot": "the native nodes are the core already (lab-aws boot-cluster times their boots)",
               "net": "no agent on a native node to run ping or iperf3",
               "disk": "no agent on a native node to run fio (lab-aws boot-native with ami disk times the volume)",
               "sqlite-grpc": "the node image runs sqlrep over TCP",
               "freeze": "a native node's processes cannot be stopped and continued from outside",
               "slow-link": "no tc on a native node to delay its traffic"}


def run_one(c, kind, name, fn):
    OUT.where = f"{kind} {name}"
    t0 = time.time()
    if getattr(c, "native", False) and name in NATIVE_SKIP:
        skip(NATIVE_SKIP[name])
        return True
    try:
        fn(c)
        OUT.emit("ok", f"passed in {time.time() - t0:.0f} s")
        return True
    except Fail as e:
        OUT.emit("FAIL", str(e))
    except Exception as e:  # noqa: BLE001
        OUT.emit("FAIL", f"{e!r}\n{traceback.format_exc()}")
    for i in range(c.n):
        for svc in ("sqlrep", "objstore", "app"):
            log = c.log(i, svc, 1500)
            if log.strip():
                print(f"--- node {i} {svc} (tail)\n{log}")
    return False


def main():
    global OUT
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(2)
    cfg = json.load(open(sys.argv[1]))
    OUT = Out(os.environ.get("LAB_RESULTS", cfg.get("results", "results")))
    c = NativeCluster(cfg) if cfg.get("native") else Cluster(cfg)
    what = sys.argv[2]
    names = sys.argv[3:]
    if what == "list":
        for k, f in STAGES.items():
            print(f"stage    {k:<20} {' '.join(f.__doc__.split())}")
        for k, f in SCENARIOS.items():
            print(f"scenario {k:<20} {' '.join(f.__doc__.split())}")
        return
    for i in range(c.n):
        if getattr(c, "native", False):
            print(f"node {i}: {c.ip(i)} {c.nodes[i].get('az', '')} {c.nodes[i].get('type', '')}: the core, natively (objstore and sqlrep)")
            continue
        info = c.agent(i, "GET", "/ping")
        print(f"node {i}: {c.ip(i)} {c.nodes[i].get('az', '')} {c.nodes[i].get('type', '')} {info['arch']}, {info['cpus']} CPUs, kvm={info['kvm']}")
    todo = []
    if what in ("stage", "all"):
        ns = list(STAGES) if what == "all" or names in ([], ["all"]) else names
        todo += [("stage", n, STAGES[n]) for n in ns]
    if what in ("scenario", "all"):
        ns = list(SCENARIOS) if what == "all" or names in ([], ["all"]) else names
        todo += [("scenario", n, SCENARIOS[n]) for n in ns]
    for kind, n, _ in todo:
        if n not in STAGES and n not in SCENARIOS:
            sys.exit(f"no {kind} {n}")
    passed = []
    try:
        for kind, n, fn in todo:
            passed.append((kind, n, run_one(c, kind, n, fn)))
    finally:
        OUT.where = ""
        c.stop_all()
        if getattr(c, "native", False) and not os.environ.get("LAB_NATIVE_KEEP"):
            c.ctl("POST", "/end")
    print("\n=== summary")
    for kind, n, p in passed:
        gaps = [l for l in OUT.lines if l.startswith(f"GAP   {kind} {n}:")]
        print(f"{'pass' if p else 'FAIL':<5} {kind} {n}" + (f"  ({len(gaps)} known gap{'s' * (len(gaps) > 1)})" if gaps else ""))
    print(f"{OUT.counts['ok']} ok, {OUT.counts['FAIL']} failed, {OUT.counts['GAP']} known gaps, {OUT.counts['skip']} skipped")
    sys.exit(0 if all(p for _, _, p in passed) else 1)


if __name__ == "__main__":
    main()
