#!/usr/bin/env python3
"""Three objstore nodes (2-of-3 writes and reads) through boto3, each client
on its own node:

  * what is written on one node reads back on the others at once: objects,
    an overwrite, a delete, versions, a multipart upload, listings;
  * one node down: writes and reads go on; two down: 503, nothing stale;
  * the node back: it catches up on its own (its own counts match);
  * a node killed (SIGKILL) during writes to the other two: every
    acknowledged put reads back from every node;
  * a node's disk wiped and the node started empty: it fills from the
    others;
  * the fence: raised through one node, the old writer refused through
    another, the epoch read back by a probe through the third.

usage: test/cluster.py BINARY
"""
import hashlib, json, os, random, signal, subprocess, sys, tempfile, threading, time, urllib.request
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from s3test import KEY, SECRET, client, code, fenced_put  # noqa: E402

BIN = sys.argv[1]
TMP = tempfile.mkdtemp()
BASE = 20000 + os.getpid() % 1000 * 6
PORTS = [BASE + 2 * i for i in range(3)]  # S3 port; the cluster port is +1
procs = [None, None, None]
ok_count = 0


def ok(msg):
    global ok_count
    ok_count += 1
    print(f"ok    {msg}", flush=True)


def fail(msg):
    print(f"FAIL  {msg}", flush=True)
    for p in procs:
        if p:
            p.kill()
    sys.exit(1)


def check(cond, msg):
    if not cond:
        fail(msg)


def start(i):
    peers = ",".join(f"127.0.0.1:{PORTS[j] + 1}" for j in range(3) if j != i)
    log = open(os.path.join(TMP, f"node{i}.log"), "a")
    p = subprocess.Popen([BIN, f"file={TMP}/region{i}", f"size={512 << 20}", "extent=8", f"port={PORTS[i]}", f"key={KEY}", f"secret={SECRET}",
                          f"node={i}", f"peers={peers}"], stdout=log, stderr=subprocess.STDOUT)
    for _ in range(200):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{PORTS[i]}/", timeout=1)
        except urllib.error.HTTPError:
            break
        except Exception:
            time.sleep(0.05)
    procs[i] = p


def stop(i, sig=signal.SIGKILL):
    procs[i].send_signal(sig)
    procs[i].wait()
    procs[i] = None


def stats(i):
    r = urllib.request.Request(f"http://127.0.0.1:{PORTS[i]}/_objstore/stats", headers={"x-objstore-secret": SECRET})
    return json.loads(urllib.request.urlopen(r).read())


def get(c, b, k, **kw):
    return c.get_object(Bucket=b, Key=k, **kw)["Body"].read()


def missing(c, b, k):
    try:
        c.head_object(Bucket=b, Key=k)
        return False
    except ClientError as e:
        return code(e) in ("404", "NoSuchKey")


def wait_same(nodes, secs=60):
    """Until the nodes hold the same versions and tombstones."""
    t = time.time()
    while time.time() - t < secs:
        ss = [stats(i) for i in nodes]
        if all((s["versions"], s["tombstones"]) == (ss[0]["versions"], ss[0]["tombstones"]) for s in ss):
            return ss[0]
        time.sleep(0.5)
    fail(f"the nodes did not catch up: {[stats(i) for i in nodes]}")


def main():
    for i in range(3):
        start(i)
    c = [client(f"http://127.0.0.1:{p}") for p in PORTS]

    # ---------------------------------------------- read where written --
    c[0].create_bucket(Bucket="data")
    check(any(b["Name"] == "data" for b in c[2].list_buckets()["Buckets"]), "a bucket made on node 0 is listed on node 2")
    objs = {}
    for n in range(30):
        k = f"obj/{n:03}"
        body = os.urandom(random.choice([10, 3000, 200_000, 2_500_000]))
        c[n % 3].put_object(Bucket="data", Key=k, Body=body)
        objs[k] = body
        check(get(c[(n + 1) % 3], "data", k) == body, f"{k} written on node {n % 3}, read on node {(n + 1) % 3}")
    keys = [o["Key"] for p in c[2].get_paginator("list_objects_v2").paginate(Bucket="data", Prefix="obj/") for o in p.get("Contents", [])]
    check(keys == sorted(objs), f"listing on node 2: {len(keys)} keys")
    for i in range(6):
        c[i % 3].put_object(Bucket="data", Key="over", Body=f"v{i}".encode())
        check(get(c[(i + 2) % 3], "data", "over") == f"v{i}".encode(), f"overwrite {i} read on another node")
    c[1].delete_object(Bucket="data", Key="obj/000")
    check(missing(c[2], "data", "obj/000") and missing(c[0], "data", "obj/000"), "a delete on node 1 is seen on nodes 0 and 2")
    del objs["obj/000"]
    ok("written on one node, read on the others: 30 objects, 6 overwrites, a delete, a listing")

    c[1].create_bucket(Bucket="cvers")
    c[2].put_bucket_versioning(Bucket="cvers", VersioningConfiguration={"Status": "Enabled"})
    vids = []
    for i in range(6):
        vids.append(c[i % 3].put_object(Bucket="cvers", Key="k", Body=f"{i}".encode())["VersionId"])
    vs = c[0].list_object_versions(Bucket="cvers")["Versions"]
    check([v["VersionId"] for v in vs] == vids[::-1], "six versions from three nodes, newest first, on node 0")
    check(get(c[1], "cvers", "k", VersionId=vids[2]) == b"2", "an old version by id on node 1")
    c[2].delete_object(Bucket="cvers", Key="k", VersionId=vids[5])
    check(get(c[0], "cvers", "k") == b"4", "the newest version deleted on node 2: node 0 serves the one before")
    ok("versions made on three nodes: listed in order everywhere, read by id, one deleted")

    big = os.urandom(13 << 20)
    from boto3.s3.transfer import TransferConfig
    c[0].upload_fileobj(__import__("io").BytesIO(big), "data", "multi", Config=TransferConfig(multipart_threshold=5 << 20, multipart_chunksize=5 << 20))
    check(get(c[2], "data", "multi") == big, "a multipart upload to node 0 read on node 2")
    ok("multipart: 13 MiB in 3 parts through node 0, read through node 2")

    # ------------------------------------------------------- node down --
    stop(2)
    for n in range(10):
        c[n % 2].put_object(Bucket="data", Key=f"down1/{n}", Body=b"x" * n)
        check(get(c[(n + 1) % 2], "data", f"down1/{n}") == b"x" * n, "with node 2 down, written on one, read on the other")
    ok("node 2 down: writes and reads go on with two nodes")
    stop(1)
    try:
        c[0].put_object(Bucket="data", Key="alone", Body=b"?")
        fail("a write with one node of three was acknowledged")
    except ClientError as e:
        check(e.response["ResponseMetadata"]["HTTPStatusCode"] == 503, code(e))
    try:
        get(c[0], "data", "obj/001")
        fail("a read with one node of three was answered")
    except ClientError as e:
        check(e.response["ResponseMetadata"]["HTTPStatusCode"] == 503, code(e))
    ok("two nodes down: writes and reads get 503 (the one left may be stale)")
    start(1)
    c[1].put_object(Bucket="data", Key="down1/back", Body=b"back")
    check(get(c[0], "data", "down1/back") == b"back", "node 1 back: writes again")
    start(2)
    s = wait_same([0, 1, 2])
    ok(f"node 2 back: it caught up on its own ({s['versions']} versions, {s['tombstones']} tombstones on each node)")

    # ------------------------------------------------- kill in writes --
    acked = {}
    stop_ev = threading.Event()

    def writer(n):
        cl = client(f"http://127.0.0.1:{PORTS[n % 2]}")
        i = 0
        while not stop_ev.is_set():
            k = f"crash/{n}/{i}"
            body = os.urandom(random.choice([100, 5000, 1_500_000]))
            try:
                cl.put_object(Bucket="data", Key=k, Body=body)
                acked[k] = hashlib.sha256(body).hexdigest()
            except Exception:
                pass
            i += 1

    ts = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
    for t in ts:
        t.start()
    time.sleep(2)
    stop(2)
    time.sleep(1)
    stop(1)  # now writes fail; the acknowledged ones are on two nodes
    stop_ev.set()
    for t in ts:
        t.join()
    start(1)
    start(2)
    for i in range(3):
        for k, h in acked.items():
            check(hashlib.sha256(get(c[i], "data", k)).hexdigest() == h, f"{k} on node {i} after the kills")
    ok(f"node 2 then node 1 killed during writes: all {len(acked)} acknowledged puts read back from every node")
    wait_same([0, 1, 2])

    # ------------------------------------------------------ wiped node --
    stop(0)
    os.remove(f"{TMP}/region0")
    start(0)
    s = wait_same([0, 1, 2], 120)
    for k, body in objs.items():
        check(get(c[0], "data", k) == body, f"{k} on the rebuilt node")
    ok(f"node 0's disk wiped: started empty, it filled from the others ({s['versions']} versions)")

    # ----------------------------------------------------------- fence --
    c[0].create_bucket(Bucket="cfence")
    r1, r2 = 2 << 8 | 1, 3 << 8 | 2
    check(fenced_put(c[0], "cfence", f"db/fence/{r1:020}", f"db/={r1}")[0] is None, "raise on node 0")
    check(fenced_put(c[1], "cfence", "db/log/1", f"db/={r1}", b"a")[0] is None, "the writer through node 1")
    check(fenced_put(c[2], "cfence", f"db/fence/{r2:020}", f"db/={r2}")[0] is None, "a new term raised on node 2")
    cc, m = fenced_put(c[0], "cfence", "db/log/2", f"db/={r1}", b"stale")
    check(cc == "FencedOut" and f"epoch={r2}" in m, f"the old writer through node 0: {cc} {m}")
    cc, m = fenced_put(c[1], "cfence", "db/fence/probe", "db/=0")
    check(cc == "FencedOut" and f"epoch={r2}" in m, f"a probe through node 1: {cc} {m}")
    ok("fence: raised through one node, the old writer refused through another, read by a probe through the third")

    # ------------------------------------- the whole S3 suite, 3 nodes --
    env = dict(os.environ, S3TEST_ENDPOINT=f"http://127.0.0.1:{PORTS[1]}")
    here = os.path.dirname(os.path.abspath(__file__))
    r = subprocess.run([sys.executable, os.path.join(here, "s3test.py")], env=env)
    check(r.returncode == 0, "the S3 suite through node 1")
    ok("the whole S3 suite through node 1 of 3")
    if os.environ.get("CLUSTER_BENCH", "1") != "0":
        subprocess.run([sys.executable, os.path.join(here, "s3test.py"), "bench"], env=env)

    for i in range(3):
        stop(i, signal.SIGTERM)
    __import__("shutil").rmtree(TMP, ignore_errors=True)
    print(f"ok    {ok_count} checks")


if __name__ == "__main__":
    main()
