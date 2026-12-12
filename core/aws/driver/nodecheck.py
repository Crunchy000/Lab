#!/usr/bin/env python3
"""Check the lab's three storage nodes as the core runs them (objstore and
sqlrep on each, images/node-stage.sh), from outside: guest/nodes.sh on
three QEMU VMs, lab-aws boot-cluster on three native instances.

  nodecheck.py HOST:S3PORT:SQLPORT HOST:S3PORT:SQLPORT HOST:S3PORT:SQLPORT [wait=SECS]

Node N is the Nth argument (its id, which it took from its own address).
Waits up to `wait` seconds (300) for every node to answer, then:

  1. every objstore holds a lease (all three in write-all, read-one), and
     sqlrep's primary (node 0) takes writes, every replica connected;
  2. an object put on node 0 is read back whole from nodes 1 and 2, and
     one put on node 2 from node 0;
  3. a write on sqlrep's primary, and one sent to a replica (passed on to
     the primary), are on all three, the databases identical page for page;
  4. timings: 50 SQL writes one after another, 20 puts of 64 KiB (printed).

Lines start `ok`, `FAIL` or `time`; the exit status is 1 on a FAIL.
"""
import http.client, json, os, sys, time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../node"))
import labapp  # noqa: E402

S3KEY, S3SECRET = "objkey", "objsecret0123456789"
NODES = []
WAIT = 300
for a in sys.argv[1:]:
    if a.startswith("wait="):
        WAIT = int(a[5:])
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
print("ok    nodecheck: pass", flush=True)
