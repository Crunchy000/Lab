#!/usr/bin/env python3
"""Check the lab's three storage nodes as the core runs them (objstore and
sqlrep on each, images/node-stage.sh), from outside: guest/nodes.sh on
three QEMU VMs, lab-aws boot-cluster on three native instances.

  nodecheck.py HOST:S3PORT:SQLPORT HOST:S3PORT:SQLPORT HOST:S3PORT:SQLPORT [wait=SECS] [load=SECS] [pcap=FILE]

Node N is the Nth argument (its id, which it took from its own address).
Waits up to `wait` seconds (300) for every node to answer, then:

  1. every objstore holds a lease (all three in write-all, read-one), and
     sqlrep's primary (node 0) takes writes, every replica connected;
  2. an object put on node 0 is read back whole from nodes 1 and 2, and
     one put on node 2 from node 0;
  3. a write on sqlrep's primary, and one sent to a replica (passed on to
     the primary), are on all three, the databases identical page for page;
  4. timings: 50 SQL writes one after another, 20 puts of 64 KiB (printed);
  5. load, for `load` seconds (30; 0 skips it): 6 clients putting 1 MiB
     objects round the nodes and 2 writing SQL (one to the primary, one
     through a replica), while every node's status is asked twice a
     second: no call fails, no node goes 5 s without answering, and after
     it every lease is held and the databases are identical. The live
     native nodes stalled under the driver's load this way (one vCPU, a
     polled card); this is the cheap way to see it. A put that fails says
     in which phase (connect, sending the body, waiting for the answer) and
     from which local port (a 503 is tried again on the next node, for up
     to 30 s, and counted); with pcap=FILE the load's TCP is captured
     (tcpdump, through sudo) and each failed put's packets are printed.

Lines start `ok`, `FAIL` or `time`; the exit status is 1 on a FAIL.
"""
import http.client, json, os, subprocess, sys, threading, time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../node"))
import labapp  # noqa: E402

S3KEY, S3SECRET = "objkey", "objsecret0123456789"
NODES = []
WAIT = 300
LOAD = 30
PCAP = None
for a in sys.argv[1:]:
    if a.startswith("wait="):
        WAIT = int(a[5:])
    elif a.startswith("load="):
        LOAD = int(a[5:])
    elif a.startswith("pcap="):
        PCAP = a[5:]
    else:
        h, s, q = a.rsplit(":", 2)
        NODES.append((h, int(s), int(q)))
if len(NODES) != 3:
    sys.exit(__doc__)


def fail(msg):
    print(f"FAIL  {msg}", flush=True)
    sys.exit(1)


def hreq(i, port, method, path, body=b"", headers=None, timeout=20):
    c = http.client.HTTPConnection(NODES[i][0], port, timeout=timeout)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    return r.status, r.read()


def wait(what, cond, timeout):
    end = time.time() + timeout
    while time.time() < end:
        try:
            if cond():
                return
        except (OSError, http.client.HTTPException, ValueError, KeyError):
            pass
        time.sleep(0.5)
    fail(f"{what} (not in {timeout} s)")


def stats(i):
    s, b = hreq(i, NODES[i][1], "GET", "/_objstore/stats", headers={"x-objstore-secret": S3SECRET}, timeout=3)
    return json.loads(b) if s == 200 else None


def sql(i, method, path, body=b""):
    return hreq(i, NODES[i][2], method, path, body)


def s3(i, method, key, body=b""):
    """One S3 call to node i; a 503 (a lease that lapsed for a moment) is
    tried again, for up to 30 s."""
    end = time.time() + 30
    while True:
        st, b, _ = labapp.s3(method, key, body, base=f"http://{NODES[i][0]}:{NODES[i][1]}", bucket="lab", key_id=S3KEY, secret=S3SECRET)
        if st != 503 or time.time() > end:
            return st, b
        time.sleep(0.5)


t0 = time.time()
for i in range(3):
    wait(f"node {i} ({NODES[i][0]}): objstore and sqlrep to answer", lambda: stats(i) is not None and sql(i, "GET", "/status")[0] == 200, WAIT)
    ids = (stats(i)["writeall"]["node"], json.loads(sql(i, "GET", "/status")[1]).get("id"))
    if ids[0] != i or ids[1] not in (i, None):
        fail(f"node {i} ({NODES[i][0]}): objstore says node {ids[0]}, sqlrep id {ids[1]}")
print(f"ok    nodes: all three answer, each as the node its address names (after {time.time() - t0:.0f} s)", flush=True)
wait("every objstore's lease (all three in the set)", lambda: all((stats(i) or {}).get("writeall", {}).get("lease") for i in range(3)), 120)
print("ok    objstore: every node holds a lease (write-all, read-one, three in the set)", flush=True)
wait("sqlrep's primary to take writes", lambda: sql(0, "POST", "/exec", b"CREATE TABLE IF NOT EXISTS t(k TEXT PRIMARY KEY, v TEXT)")[0] == 200, 120)
print("ok    sqlrep: the primary (node 0) takes writes, every replica connected", flush=True)

body = os.urandom(200_000)
st, b = s3(0, "PUT", None)
if st != 200:
    fail(f"objstore: create bucket on node 0: {st} {b[:200]!r}")
st, b = s3(0, "PUT", "obj", body)
if st != 200:
    fail(f"objstore: put on node 0: {st} {b[:200]!r}")
for i in (1, 2):
    st, got = s3(i, "GET", "obj")
    if st != 200 or got != body:
        fail(f"objstore: node {i} read {st}, {len(got)} bytes")
st, b = s3(2, "PUT", "back", body[:5000])
st2, got = s3(0, "GET", "back")
if st != 200 or st2 != 200 or got != body[:5000]:
    fail(f"objstore: put on node 2 ({st}), read on node 0 ({st2}, {len(got)} bytes)")
print("ok    objstore: 200 KB put on node 0, read back whole from nodes 1 and 2; 5 KB put on node 2, read on node 0", flush=True)

st, b = sql(0, "POST", "/exec", b"INSERT INTO t VALUES ('a', 'on the primary')")
if st != 200:
    fail(f"sqlrep: write on the primary: {st} {b!r}")
st, b = sql(2, "POST", "/exec", b"INSERT INTO t VALUES ('b', 'sent to node 2')")
if st != 200:
    fail(f"sqlrep: write sent to replica 2: {st} {b!r}")


def level():
    s = [json.loads(sql(i, "GET", "/status")[1]) for i in range(3)]
    return len({(x["lsn"], x["chain"]) for x in s}) == 1


wait("sqlrep's three nodes to reach one position", level, 60)
h = {i: sql(i, "GET", "/dbhash")[1].strip() for i in range(3)}
if len(set(h.values())) != 1:
    fail(f"sqlrep: databases differ page for page: {h}")
st, b = sql(1, "POST", "/query", b"SELECT count(*) FROM t")
print(f"ok    sqlrep: a write on the primary and one sent to a replica, on all three, identical page for page (node 1: {b.decode(errors='replace').strip()} rows)", flush=True)

lat = []
for k in range(50):
    a = time.time()
    st, b = sql(0, "POST", "/exec", f"INSERT INTO t VALUES ('w{k}', 'x')".encode())
    lat.append(time.time() - a)
    if st != 200:
        fail(f"sqlrep: write {k}: {st} {b!r}")
lat.sort()
print(f"time  sqlrep: 50 writes one after another, each on all three: p50 {1000 * lat[25]:.1f} ms, max {1000 * lat[-1]:.1f} ms", flush=True)
blob, lat = os.urandom(64 << 10), []
for k in range(20):
    a = time.time()
    st, b = s3(k % 3, "PUT", f"p{k}", blob)
    lat.append(time.time() - a)
    if st != 200:
        fail(f"objstore: put {k} on node {k % 3}: {st} {b[:200]!r}")
lat.sort()
print(f"time  objstore: 20 puts of 64 KiB, each on all three: p50 {1000 * lat[10]:.1f} ms, max {1000 * lat[-1]:.1f} ms", flush=True)


def pct(v, q):
    v = sorted(v)
    return 1000 * v[min(len(v) - 1, int(q * len(v)))] if v else float("nan")


def load(secs):
    """6 putters of 1 MiB, 2 SQL writers, and a status prober per node, for secs."""
    stop = time.time() + secs
    puts, sqls, errs, lock = [], [], [], threading.Lock()
    quiet = {i: 0.0 for i in range(3)}   # longest a node went without answering its status
    t_load = time.time()

    lost = []   # (local port, node) of each put that failed

    def put(i, key, blob):
        """One signed PUT, by hand, so a failure can say where it stuck:
        (status, body, phase, local port)."""
        _, method, path, body, hdrs = labapp.s3_signed("PUT", key, blob, base=f"http://{NODES[i][0]}:{NODES[i][1]}", bucket="lab",
                                                       key_id=S3KEY, secret=S3SECRET)
        c, phase, lport, t0 = http.client.HTTPConnection(NODES[i][0], NODES[i][1], timeout=20), "connect", 0, time.time()
        try:
            c.connect()
            lport = c.sock.getsockname()[1]
            phase = "sending the body"
            c.request(method, path, body=body, headers=hdrs)
            phase = "waiting for the answer"
            r = c.getresponse()
            return r.status, r.read(), phase, lport
        except (OSError, http.client.HTTPException) as e:
            return 0, f"{e!r} after {time.time() - t0:.1f} s, {phase}".encode(), phase, lport
        finally:
            c.close()

    refused = []   # (node, answer) of each 503, tried again on the next node

    def putter(w):
        blob, k = os.urandom(1 << 20), 0
        while time.time() < stop:
            i = (w + k) % 3
            a = time.time()
            # A 503 says this node cannot take writes now (its lease
            # lapsed, the set is changing): another node is tried, as
            # objstore asks, for up to 30 s.
            while True:
                st, b, phase, lport = put(i, f"load{w}-{k % 4}", blob)
                if st != 503 or time.time() - a > 30:
                    break
                with lock:
                    refused.append((i, b[:300]))
                i = (i + 1) % 3
                time.sleep(0.2)
            with lock:
                if st == 200:
                    puts.append(time.time() - a)
                else:
                    errs.append(f"put {w}/{k} on node {i} from port {lport}, started {a - t_load:.1f} s into the load: {st} {b[:160]!r}")
                    lost.append((lport, i))
            k += 1

    def writer(i):
        k = 0
        while time.time() < stop:
            a = time.time()
            try:
                st, b = sql(i, "POST", "/exec", f"INSERT OR REPLACE INTO t VALUES ('l{i}-{k % 100}', '{k}')".encode())
            except (OSError, http.client.HTTPException) as e:
                st, b = 0, repr(e).encode()
            with lock:
                (sqls if st == 200 else errs).append(time.time() - a if st == 200 else f"sql {k} via node {i}: {st} {b[:120]!r}")
            k += 1

    def prober(i):
        last = time.time()
        while time.time() < stop:
            try:
                if stats(i) is not None and sql(i, "GET", "/status")[0] == 200:
                    last = time.time()
            except (OSError, http.client.HTTPException, ValueError):
                pass
            quiet[i] = max(quiet[i], time.time() - last)
            time.sleep(0.5)

    ts = [threading.Thread(target=putter, args=(w,)) for w in range(6)]
    ts += [threading.Thread(target=writer, args=(i,)) for i in (0, 2)]
    ts += [threading.Thread(target=prober, args=(i,)) for i in range(3)]
    cap = None
    if PCAP:
        cap = subprocess.Popen(["sudo", "-n", "tcpdump", "-i", "any", "-s", "128", "-U", "-w", PCAP, "tcp and not port 22"],
                               stderr=subprocess.DEVNULL)
        time.sleep(1)
    a = t_load = time.time()
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    took = time.time() - a
    if cap:
        time.sleep(1)
        subprocess.run(["sudo", "-n", "kill", "-INT", str(cap.pid)], check=False)
        cap.wait(timeout=10)
        for lport, i in lost[:6]:
            if not lport:
                continue
            r = subprocess.run(["sudo", "-n", "tcpdump", "-nn", "-tt", "-r", PCAP, f"tcp port {lport} and host {NODES[i][0]}"],
                               capture_output=True, text=True)
            lines = r.stdout.splitlines()
            print(f"      packets of the failed put from port {lport} to node {i} ({len(lines)}; first 12, last 25):", flush=True)
            for ln in lines[:12] + (["      ..."] if len(lines) > 37 else []) + lines[max(12, len(lines) - 25):]:
                print(f"        {ln}", flush=True)
    print(f"time  load: {len(puts)} puts of 1 MiB in {took:.0f} s ({len(puts) / took:.1f} MiB/s into the cluster, x3 stored): "
          f"p50 {pct(puts, 0.5):.0f} ms, p99 {pct(puts, 0.99):.0f} ms, max {pct(puts, 1):.0f} ms", flush=True)
    print(f"time  load: {len(sqls)} SQL writes alongside: p50 {pct(sqls, 0.5):.1f} ms, p99 {pct(sqls, 0.99):.0f} ms, max {pct(sqls, 1):.0f} ms", flush=True)
    print("time  load: longest each node went without answering its status: " + ", ".join(f"node {i} {quiet[i]:.1f} s" for i in range(3)), flush=True)
    if refused:
        by = {i: sum(1 for r in refused if r[0] == i) for i in range(3)}
        print(f"time  load: {len(refused)} puts answered 503 and tried on the next node (node 0 {by[0]}, node 1 {by[1]}, node 2 {by[2]}); "
              f"the first said: {refused[0][1]!r}", flush=True)
    for e in errs[:10]:
        print(f"      {e}", flush=True)
    if errs:
        fail(f"load: {len(errs)} calls failed (first above)")
    if max(quiet.values()) > 5:
        fail("load: a node went more than 5 s without answering")
    wait("every objstore's lease after the load", lambda: all((stats(i) or {}).get("writeall", {}).get("lease") for i in range(3)), 60)
    wait("sqlrep's three nodes to reach one position after the load", level, 60)
    h = {i: sql(i, "GET", "/dbhash")[1].strip() for i in range(3)}
    if len(set(h.values())) != 1:
        fail(f"load: databases differ page for page after it: {h}")
    print(f"ok    load: {secs} s of parallel 1 MiB puts and SQL writes: none failed, no node stalled, leases held, databases identical", flush=True)


if LOAD > 0:
    load(LOAD)
print("ok    nodecheck: pass", flush=True)
