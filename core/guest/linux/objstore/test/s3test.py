#!/usr/bin/env python3
"""objstore through boto3, the AWS SDK for Python, as a real S3 client uses
it: buckets, objects (small, chunked, empty), ranges and conditions,
metadata, listing (v1, v2, prefixes, pages, url encoding), copy, batch
delete, versioning (versions, delete markers, null versions), multipart
uploads (boto3's transfer manager), presigned URLs, refused signatures;
then a crash (SIGKILL) during writes and a restart: every acknowledged
write is there. Then a small benchmark.

usage: test/s3test.py BINARY            (a fresh store in a temp file)
       S3TEST_ENDPOINT=http://h:p test/s3test.py   (a running server; no crash test)
       S3TEST_ENDPOINT=http://h:p test/s3test.py bench   (the benchmark only, after the suite)
"""
import hashlib, os, random, signal, subprocess, sys, tempfile, threading, time, urllib.request
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from boto3.s3.transfer import TransferConfig

KEY, SECRET = "objkey", "objsecret0123456789"
ok_count = 0


def ok(msg):
    global ok_count
    ok_count += 1
    print(f"ok    {msg}", flush=True)


def fail(msg):
    print(f"FAIL  {msg}", flush=True)
    sys.exit(1)


def check(cond, msg):
    if not cond:
        fail(msg)


def code(e):
    return e.response["Error"]["Code"] if isinstance(e, ClientError) else str(e)


def client(endpoint, **kw):
    return boto3.client("s3", endpoint_url=endpoint, aws_access_key_id=KEY, aws_secret_access_key=SECRET,
                        region_name="us-east-1", config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}, signature_version="s3v4", **kw))


def start(binary, path, port):
    p = subprocess.Popen([binary, f"file={path}", f"size={1 << 30}", "extent=8", f"port={port}", f"key={KEY}", f"secret={SECRET}"],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    line = p.stdout.readline()
    for _ in range(100):
        if "listening" in line:
            break
        line = p.stdout.readline()
    check("listening" in line, f"the server did not start: {line}")
    threading.Thread(target=lambda: [None for _ in p.stdout], daemon=True).start()
    return p


def fenced_put(s3, bucket, key, fence, body=b""):
    """A put carrying x-objstore-fence (signed, as sqlrep sends it); the
    error code and body on a refusal."""
    def add(request, **_):
        request.headers["x-objstore-fence"] = fence
    s3.meta.events.register_first("before-sign.s3.PutObject", add)
    try:
        s3.put_object(Bucket=bucket, Key=key, Body=body)
        return None, ""
    except ClientError as e:
        return code(e), e.response["Error"].get("Message", "")
    finally:
        s3.meta.events.unregister("before-sign.s3.PutObject", add)


def rnd(n, seed):
    r = random.Random(seed)
    return bytes(r.getrandbits(8) for _ in range(n)) if n < 1 << 16 else r.randbytes(n)


def main():
    endpoint = os.environ.get("S3TEST_ENDPOINT")
    proc = None
    tmp = tempfile.mkdtemp()
    path = os.path.join(tmp, "region")
    if not endpoint:
        port = 19000 + os.getpid() % 1000
        proc = start(sys.argv[1], path, port)
        endpoint = f"http://127.0.0.1:{port}"
    s3 = client(endpoint)
    if sys.argv[1:] == ["bench"]:
        benchmarks(endpoint, [(4096, 1), (4096, 8), (64 << 10, 8), (1 << 20, 4)], 5)
        return

    # ---------------------------------------------------------- buckets --
    s3.create_bucket(Bucket="alpha")
    try:
        s3.create_bucket(Bucket="alpha")
        fail("a second create_bucket was accepted")
    except ClientError as e:
        check(code(e) == "BucketAlreadyOwnedByYou", code(e))
    try:
        s3.create_bucket(Bucket="Bad_Name")
        fail("a bad bucket name was accepted")
    except ClientError as e:
        check(code(e) == "InvalidBucketName", code(e))
    names = [b["Name"] for b in s3.list_buckets()["Buckets"]]
    check("alpha" in names, names)
    s3.head_bucket(Bucket="alpha")
    ok("buckets: create, a second create refused, bad names refused, list, head")

    # ---------------------------------------------------------- objects --
    small = b"hello, objects"
    big = rnd(3 * (1 << 20) + 12345, 1)
    s3.put_object(Bucket="alpha", Key="small.txt", Body=small, ContentType="text/plain", Metadata={"colour": "blue"})
    s3.put_object(Bucket="alpha", Key="dir/big.bin", Body=big)
    s3.put_object(Bucket="alpha", Key="empty", Body=b"")
    g = s3.get_object(Bucket="alpha", Key="small.txt")
    check(g["Body"].read() == small and g["ContentType"] == "text/plain" and g["Metadata"] == {"colour": "blue"}, g)
    check(g["ETag"] == '"%s"' % hashlib.md5(small).hexdigest(), g["ETag"])
    check(s3.get_object(Bucket="alpha", Key="dir/big.bin")["Body"].read() == big, "big object")
    check(s3.get_object(Bucket="alpha", Key="empty")["Body"].read() == b"", "empty object")
    h = s3.head_object(Bucket="alpha", Key="dir/big.bin")
    check(h["ContentLength"] == len(big) and h["ETag"] == '"%s"' % hashlib.md5(big).hexdigest(), h)
    ok("objects: small (inline), 3 MiB (chunked), empty; content type, metadata, ETag = MD5")

    for rng, want in [("bytes=0-9", big[:10]), ("bytes=1048570-1048590", big[1048570:1048591]), ("bytes=-100", big[-100:]),
                      (f"bytes={len(big) - 5}-", big[-5:]), ("bytes=2097100-3145800", big[2097100:3145801])]:
        r = s3.get_object(Bucket="alpha", Key="dir/big.bin", Range=rng)
        check(r["Body"].read() == want and r["ResponseMetadata"]["HTTPStatusCode"] == 206, rng)
    try:
        s3.get_object(Bucket="alpha", Key="dir/big.bin", Range=f"bytes={len(big)}-")
        fail("a range past the end was served")
    except ClientError as e:
        check(code(e) == "InvalidRange", code(e))
    try:
        s3.get_object(Bucket="alpha", Key="small.txt", IfNoneMatch=g["ETag"])
        fail("If-None-Match did not give 304")
    except ClientError as e:
        check(e.response["ResponseMetadata"]["HTTPStatusCode"] == 304, e.response)
    try:
        s3.get_object(Bucket="alpha", Key="small.txt", IfMatch='"nope"')
        fail("If-Match did not fail")
    except ClientError as e:
        check(code(e) == "PreconditionFailed", code(e))
    try:
        s3.get_object(Bucket="alpha", Key="missing")
        fail("a missing key was served")
    except ClientError as e:
        check(code(e) == "NoSuchKey", code(e))
    ok("ranges across chunk edges, a range past the end refused, If-None-Match, If-Match, NoSuchKey")

    # ---------------------------------------------------------- listing --
    for k in ["a/1", "a/2", "a/b/3", "b/4", "c", "sp ace+plus&amp"]:
        s3.put_object(Bucket="alpha", Key=k, Body=k.encode())
    keys = [o["Key"] for o in s3.list_objects_v2(Bucket="alpha")["Contents"]]
    check(keys == sorted(["a/1", "a/2", "a/b/3", "b/4", "c", "dir/big.bin", "empty", "small.txt", "sp ace+plus&amp"]), keys)
    r = s3.list_objects_v2(Bucket="alpha", Prefix="a/", Delimiter="/")
    check([o["Key"] for o in r["Contents"]] == ["a/1", "a/2"] and [p["Prefix"] for p in r["CommonPrefixes"]] == ["a/b/"], r)
    r = s3.list_objects_v2(Bucket="alpha", Delimiter="/")
    check([p["Prefix"] for p in r["CommonPrefixes"]] == ["a/", "b/", "dir/"], r.get("CommonPrefixes"))
    pages = list(s3.get_paginator("list_objects_v2").paginate(Bucket="alpha", PaginationConfig={"PageSize": 2}))
    got = [o["Key"] for p in pages for o in p.get("Contents", [])]
    check(got == keys and len(pages) == 5, (len(pages), got))
    pages = list(s3.get_paginator("list_objects_v2").paginate(Bucket="alpha", Delimiter="/", PaginationConfig={"PageSize": 2}))
    got = [o["Key"] for p in pages for o in p.get("Contents", [])] + [c["Prefix"] for p in pages for c in p.get("CommonPrefixes", [])]
    check(sorted(got) == ["a/", "b/", "c", "dir/", "empty", "small.txt", "sp ace+plus&amp"], got)
    v1 = [o["Key"] for o in s3.list_objects(Bucket="alpha", Prefix="a")["Contents"]]
    check(v1 == ["a/1", "a/2", "a/b/3"], v1)
    ok("listing: v2, prefix and delimiter, pages of 2 (with and without delimiter), v1, odd characters")

    # ----------------------------------------------------- copy, delete --
    s3.copy_object(Bucket="alpha", Key="copy.bin", CopySource={"Bucket": "alpha", "Key": "dir/big.bin"})
    check(s3.get_object(Bucket="alpha", Key="copy.bin")["Body"].read() == big, "copy")
    s3.copy_object(Bucket="alpha", Key="copy.txt", CopySource="alpha/small.txt", MetadataDirective="REPLACE", Metadata={"x": "y"}, ContentType="a/b")
    g = s3.get_object(Bucket="alpha", Key="copy.txt")
    check(g["Body"].read() == small and g["Metadata"] == {"x": "y"} and g["ContentType"] == "a/b", g)
    s3.delete_object(Bucket="alpha", Key="c")
    r = s3.delete_objects(Bucket="alpha", Delete={"Objects": [{"Key": "a/1"}, {"Key": "a/2"}, {"Key": "nothere"}]})
    check(len(r["Deleted"]) == 3, r)
    keys = [o["Key"] for o in s3.list_objects_v2(Bucket="alpha", Prefix="a")["Contents"]]
    check(keys == ["a/b/3"], keys)
    try:
        s3.delete_bucket(Bucket="alpha")
        fail("a bucket with objects was deleted")
    except ClientError as e:
        check(code(e) == "BucketNotEmpty", code(e))
    ok("copy (chunks shared, metadata kept or replaced), delete, batch delete, a non-empty bucket kept")

    # ------------------------------------------------------- versioning --
    s3.create_bucket(Bucket="vers")
    s3.put_object(Bucket="vers", Key="k", Body=b"before versioning")
    s3.put_bucket_versioning(Bucket="vers", VersioningConfiguration={"Status": "Enabled"})
    check(s3.get_bucket_versioning(Bucket="vers")["Status"] == "Enabled", "versioning status")
    v1 = s3.put_object(Bucket="vers", Key="k", Body=b"one")["VersionId"]
    v2 = s3.put_object(Bucket="vers", Key="k", Body=b"two")["VersionId"]
    check(v1 != v2, (v1, v2))
    check(s3.get_object(Bucket="vers", Key="k")["Body"].read() == b"two", "latest")
    check(s3.get_object(Bucket="vers", Key="k", VersionId=v1)["Body"].read() == b"one", "by version")
    check(s3.get_object(Bucket="vers", Key="k", VersionId="null")["Body"].read() == b"before versioning", "null version")
    d = s3.delete_object(Bucket="vers", Key="k")
    check(d.get("DeleteMarker") is True, d)
    try:
        s3.get_object(Bucket="vers", Key="k")
        fail("a deleted key was served")
    except ClientError as e:
        check(code(e) == "NoSuchKey", code(e))
    vs = s3.list_object_versions(Bucket="vers")
    check(len(vs["Versions"]) == 3 and len(vs["DeleteMarkers"]) == 1 and vs["DeleteMarkers"][0]["IsLatest"], vs)
    s3.delete_object(Bucket="vers", Key="k", VersionId=d["VersionId"])
    check(s3.get_object(Bucket="vers", Key="k")["Body"].read() == b"two", "the marker removed: two again")
    s3.delete_object(Bucket="vers", Key="k", VersionId=v2)
    check(s3.get_object(Bucket="vers", Key="k")["Body"].read() == b"one", "v2 removed: one again")
    s3.put_bucket_versioning(Bucket="vers", VersioningConfiguration={"Status": "Suspended"})
    s3.put_object(Bucket="vers", Key="k", Body=b"suspended 1")
    s3.put_object(Bucket="vers", Key="k", Body=b"suspended 2")
    vs = s3.list_object_versions(Bucket="vers")["Versions"]
    check(sorted(v["VersionId"] for v in vs) == sorted([v1, "null"]), vs)
    pages = list(s3.get_paginator("list_object_versions").paginate(Bucket="vers", PaginationConfig={"PageSize": 1}))
    check(sum(len(p.get("Versions", [])) for p in pages) == 2, pages)
    ok("versioning: versions kept, get by id, the null version, delete markers, deleting a version, suspended, paged list")

    # -------------------------------------------------------- multipart --
    data = rnd(23 * (1 << 20) + 777, 2)
    src = os.path.join(tmp, "up.bin")
    open(src, "wb").write(data)
    cfg = TransferConfig(multipart_threshold=8 << 20, multipart_chunksize=5 << 20, max_concurrency=4)
    s3.upload_file(src, "alpha", "multi.bin", Config=cfg)
    h = s3.head_object(Bucket="alpha", Key="multi.bin")
    check(h["ContentLength"] == len(data) and h["ETag"].endswith('-5"'), h)
    dst = os.path.join(tmp, "down.bin")
    s3.download_file("alpha", "multi.bin", dst, Config=cfg)
    check(open(dst, "rb").read() == data, "multipart round trip")
    u = s3.create_multipart_upload(Bucket="alpha", Key="aborted")
    s3.upload_part(Bucket="alpha", Key="aborted", UploadId=u["UploadId"], PartNumber=1, Body=b"x" * 1000)
    check(len(s3.list_parts(Bucket="alpha", Key="aborted", UploadId=u["UploadId"])["Parts"]) == 1, "list parts")
    check(len(s3.list_multipart_uploads(Bucket="alpha").get("Uploads", [])) == 1, "list uploads")
    s3.abort_multipart_upload(Bucket="alpha", Key="aborted", UploadId=u["UploadId"])
    check(len(s3.list_multipart_uploads(Bucket="alpha").get("Uploads", [])) == 0, "aborted")
    u = s3.create_multipart_upload(Bucket="alpha", Key="small-parts")
    e1 = s3.upload_part(Bucket="alpha", Key="small-parts", UploadId=u["UploadId"], PartNumber=1, Body=b"x" * 1000)["ETag"]
    e2 = s3.upload_part(Bucket="alpha", Key="small-parts", UploadId=u["UploadId"], PartNumber=2, Body=b"y" * 1000)["ETag"]
    try:
        s3.complete_multipart_upload(Bucket="alpha", Key="small-parts", UploadId=u["UploadId"],
                                     MultipartUpload={"Parts": [{"PartNumber": 1, "ETag": e1}, {"PartNumber": 2, "ETag": e2}]})
        fail("a part under 5 MiB that is not the last was accepted")
    except ClientError as e:
        check(code(e) == "EntityTooSmall", code(e))
    ok("multipart: 23 MiB in 5 parts with 4 at once (ETag -5), download, list parts and uploads, abort, EntityTooSmall")

    # ------------------------------------------------------------- auth --
    url = s3.generate_presigned_url("get_object", Params={"Bucket": "alpha", "Key": "small.txt"}, ExpiresIn=300)
    check(urllib.request.urlopen(url).read() == small, "presigned GET")
    bad = boto3.client("s3", endpoint_url=endpoint, aws_access_key_id=KEY, aws_secret_access_key="wrong", region_name="us-east-1",
                       config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}))
    try:
        bad.list_buckets()
        fail("a wrong secret was accepted")
    except ClientError as e:
        check(code(e) == "SignatureDoesNotMatch", code(e))
    try:
        urllib.request.urlopen(endpoint + "/alpha/small.txt")
        fail("an unsigned GET was served")
    except urllib.error.HTTPError as e:
        check(e.code == 403, e.code)
    ok("auth: presigned URL, wrong secret refused, unsigned request refused")

    # ------------------------------------------------------------ fence --
    # The database archives' fence (sqlrep's durable mode): a put under a
    # prefix with a lower writer epoch than the prefix has seen is refused,
    # and the refusal names the epoch.
    s3.create_bucket(Bucket="fence")
    check(fenced_put(s3, "fence", "db/fence/probe", "db/=0") == (None, ""), "a probe at epoch 0 with no fence yet is accepted")
    r1 = 2 << 8 | 1
    check(fenced_put(s3, "fence", f"db/fence/{r1:020}", f"db/={r1}") == (None, ""), "raising the fence")
    check(fenced_put(s3, "fence", "db/log/1", f"db/={r1}", b"frames")[0] is None, "the writer's own put")
    c, m = fenced_put(s3, "fence", "db/fence/probe", "db/=0")
    check(c == "FencedOut" and f"epoch={r1}" in m, f"a probe reads the epoch: {c} {m}")
    r2 = 3 << 8 | 2
    check(fenced_put(s3, "fence", f"db/fence/{r2:020}", f"db/={r2}")[0] is None, "a newer term raises it again")
    c, m = fenced_put(s3, "fence", "db/log/2", f"db/={r1}", b"stale")
    check(c == "FencedOut" and f"epoch={r2}" in m, f"the old writer is refused: {c} {m}")
    try:
        s3.head_object(Bucket="fence", Key="db/log/2")
        fail("a fenced-out put was stored")
    except ClientError as e:
        check(code(e) in ("404", "NoSuchKey"), code(e))
    check(fenced_put(s3, "fence", "db2/log/1", "db2/=1")[0] is None, "another prefix has its own fence")
    check(fenced_put(s3, "fence", "db/log/3", "other/=9")[0] == "InvalidArgument", "a fence prefix that is not the key's")
    keys = [o["Key"] for o in s3.list_objects_v2(Bucket="fence", Prefix="db/log/")["Contents"]]
    check(keys == ["db/log/1"], keys)
    ok("fence: probe at epoch 0 reads the epoch, raise, the old writer refused (409 FencedOut epoch=N), per prefix")

    if proc is None:
        print(f"ok    {ok_count} checks against {endpoint}")
        return

    # ------------------------------------------------------------ crash --
    # Writers put objects as fast as they can; the server is killed; every
    # put that was answered must be there after the restart.
    acked = {}
    stop = threading.Event()

    def writer(n):
        c = client(endpoint)
        i = 0
        while not stop.is_set():
            k = f"crash/{n}/{i}"
            body = rnd(random.choice([100, 5000, 200_000, 1_500_000]), n * 100000 + i)
            try:
                c.put_object(Bucket="alpha", Key=k, Body=body)
                acked[k] = hashlib.sha256(body).hexdigest()
            except Exception:
                return
            i += 1

    ts = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
    for t in ts:
        t.start()
    time.sleep(3)
    proc.send_signal(signal.SIGKILL)
    proc.wait()
    stop.set()
    for t in ts:
        t.join()
    proc = start(sys.argv[1], path, port)
    s3 = client(endpoint)
    for k, h in acked.items():
        b = s3.get_object(Bucket="alpha", Key=k)["Body"].read()
        check(hashlib.sha256(b).hexdigest() == h, f"{k} after the crash")
    check(s3.get_object(Bucket="alpha", Key="multi.bin")["Body"].read() == data, "multipart object after the crash")
    check(s3.get_object(Bucket="vers", Key="k", VersionId=v1)["Body"].read() == b"one", "versions after the crash")
    c, m = fenced_put(s3, "fence", "db/log/9", f"db/={r1}")
    check(c == "FencedOut" and f"epoch={r2}" in m, f"the fence after the crash: {c} {m}")
    ok(f"crash: SIGKILL during 4 writers; all {len(acked)} acknowledged puts and the fence are there after the restart")

    benchmarks(endpoint, [(4096, 1), (4096, 8), (64 << 10, 8), (4 << 20, 4)], 3)
    proc.kill()
    print(f"ok    {ok_count} checks")


def benchmarks(endpoint, cases, secs):
    def bench(size, writers):
        n = [0]
        lock = threading.Lock()
        stop = time.time() + secs
        body = rnd(size, 7)

        def w(j):
            c = client(endpoint)
            i = 0
            while time.time() < stop:
                c.put_object(Bucket="alpha", Key=f"bench/{j}/{i % 8}", Body=body)
                i += 1
            with lock:
                n[0] += i

        ts = [threading.Thread(target=w, args=(j,)) for j in range(writers)]
        t0 = time.time()
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        return n[0] / (time.time() - t0)

    for size, w in cases:
        r = bench(size, w)
        print(f"      bench: {size >> 10} KiB puts, {w} writers: {r:.0f}/s ({r * size / (1 << 20):.1f} MiB/s)", flush=True)
    c = client(endpoint)
    t0 = time.time()
    n = 0
    while time.time() - t0 < secs:
        c.get_object(Bucket="alpha", Key="multi.bin")["Body"].read()
        n += 1
    print(f"      bench: GET of a 23 MiB object: {n * 23 / (time.time() - t0):.1f} MiB/s", flush=True)


if __name__ == "__main__":
    main()
