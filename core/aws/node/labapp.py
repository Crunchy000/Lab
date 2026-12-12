#!/usr/bin/env python3
"""The lab's application: an order service that runs beside the storage on
every node and uses both layers the way an app on the core would, through
its node's own sqlrep and objstore.

  labapp.py port=8081 id=N sqlrep=http://127.0.0.1:8080 s3=http://127.0.0.1:9000
            nodes=0@10.0.1.10:8080,1@10.0.2.10:8080,2@10.0.3.10:8080
            key=K secret=S [bucket=orders]

An order is two writes: its receipt (an object, its bytes derived from the
order id) and then its row in SQLite (id, the receipt's SHA-256, size, the
node that took it). The row is written only after the receipt is
acknowledged, so a row that exists always names a receipt that exists: the
driver checks that on every node.

Writes go to the node's own sqlrep. Today a replica answers 421 with
X-Leader naming the primary; the app then sends the write there itself and
counts it (`redirects` in /stats). When replicas forward writes to the
primary, that count stays 0 and the app needs no list of nodes.

  POST /order?id=ID&size=BYTES    the receipt, then the row; 200 {"id","lsn","via"}
  GET  /order?id=ID               the row from this node's sqlrep and the receipt
                                  from this node's objstore, checked against each other
  GET  /stats                     counts
Python 3 standard library only (the S3 calls are signed here, SigV4).
"""
import datetime, hashlib, hmac, http.client, http.server, json, sys, threading
from urllib.parse import urlparse, parse_qs, quote

CFG = {}
ME, NODES, BUCKET = 0, {}, "orders"
STATS = {"orders": 0, "redirects": 0, "s3_errors": 0, "sql_errors": 0, "reads": 0, "read_mismatch": 0}
LOCK = threading.Lock()


def bump(k, n=1):
    with LOCK:
        STATS[k] += n


def receipt(oid, size):
    out, h = bytearray(), hashlib.sha256(oid.encode()).digest()
    while len(out) < size:
        out += h
        h = hashlib.sha256(h).digest()
    return bytes(out[:size])


def hreq(base, method, path, body=b"", headers=None, timeout=20):
    u = urlparse(base if "://" in base else "http://" + base)
    c = http.client.HTTPConnection(u.hostname, u.port, timeout=timeout)
    try:
        c.request(method, path, body=body, headers=headers or {})
        r = c.getresponse()
        return r.status, r.read(), {k.lower(): v for k, v in r.getheaders()}
    finally:
        c.close()


def s3(method, key, body=b"", base=None, bucket=None, key_id=None, secret=None):
    """One S3 call to this node's objstore (or `base`), signed with AWS Signature V4."""
    return hreq(*s3_signed(method, key, body, base, bucket, key_id, secret))


def s3_signed(method, key, body=b"", base=None, bucket=None, key_id=None, secret=None):
    """The S3 call `s3` makes, signed: (base, method, path, body, headers)."""
    base, bucket = base or CFG["s3"], bucket or BUCKET
    key_id, secret = key_id or CFG["key"], secret or CFG["secret"]
    u = urlparse(base)
    host = f"{u.hostname}:{u.port}"
    path = "/" + quote(f"{bucket}/{key}" if key is not None else bucket, safe="/-_.~")
    now = datetime.datetime.now(datetime.timezone.utc)
    amz, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    ph = hashlib.sha256(body).hexdigest()
    hdrs = {"host": host, "x-amz-content-sha256": ph, "x-amz-date": amz}
    signed = ";".join(sorted(hdrs))
    canon = "\n".join([method, path, "", "".join(f"{k}:{hdrs[k]}\n" for k in sorted(hdrs)), signed, ph])
    scope = f"{day}/us-east-1/s3/aws4_request"
    sts = "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(canon.encode()).hexdigest()])
    k = ("AWS4" + secret).encode()
    for part in (day, "us-east-1", "s3", "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    hdrs["authorization"] = f"AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders={signed}, Signature={sig}"
    del hdrs["host"]
    return base, method, path, body, hdrs


def sql_write(stmt):
    """A write to this node's sqlrep; a 421 is followed to the primary it names."""
    base, via = CFG["sqlrep"], ME
    for _ in range(3):
        st, body, h = hreq(base, "POST", "/exec", stmt.encode())
        if st == 421 and h.get("x-leader") is not None and int(h["x-leader"]) in NODES:
            via = int(h["x-leader"])
            base = NODES[via]
            bump("redirects")
            continue
        return st, body, h, via
    return st, body, h, via


def order(oid, size):
    if not oid.replace("-", "").isalnum():
        return 400, {"error": "id: letters, digits and dashes"}
    data = receipt(oid, size)
    st, b, _ = s3("PUT", f"receipts/{oid}", data)
    if st != 200:
        bump("s3_errors")
        return 502 if st < 500 else st, {"error": f"receipt: {st} {b[:200].decode(errors='replace')}", "stage": "s3", "status": st}
    sha = hashlib.sha256(data).hexdigest()
    st, b, h, via = sql_write(f"INSERT INTO orders(id, sha, size, node) VALUES('{oid}', '{sha}', {size}, {ME})")
    if st != 200:
        bump("sql_errors")
        return 502 if st < 500 else st, {"error": f"row: {st} {b[:200].decode(errors='replace')}", "stage": "sql", "status": st}
    bump("orders")
    return 200, {"id": oid, "lsn": int(h.get("x-lsn", 0)), "via": via}


def read(oid):
    bump("reads")
    st, b, h = hreq(CFG["sqlrep"], "POST", "/query", f"SELECT sha, size FROM orders WHERE id = '{oid}'".encode())
    if st != 200:
        return st, {"error": f"row: {st} {b[:200].decode(errors='replace')}", "stage": "sql", "status": st}
    rows = [r.split("\t") for r in b.decode().splitlines() if r]
    if not rows:
        return 404, {"found": False}
    sha, size = rows[0][0], int(rows[0][1])
    st, data, _ = s3("GET", f"receipts/{oid}")
    if st != 200:
        bump("read_mismatch")
        return 500, {"found": True, "error": f"the row names a receipt this node's store answers {st} for", "stage": "s3", "status": st}
    if hashlib.sha256(data).hexdigest() != sha or len(data) != size:
        bump("read_mismatch")
        return 500, {"found": True, "error": "the receipt's bytes do not match the row"}
    return 200, {"found": True, "size": size, "lsn": int(h.get("x-lsn", 0))}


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

    def handle_any(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        try:
            if u.path == "/order" and self.command == "POST":
                return self.reply(*order(q["id"], int(q.get("size", 4096))))
            if u.path == "/order":
                return self.reply(*read(q["id"]))
            if u.path == "/stats":
                with LOCK:
                    return self.reply(200, dict(STATS, id=ME))
            self.reply(404, {"error": "no such path"})
        except (OSError, http.client.HTTPException) as e:
            self.reply(503, {"error": repr(e), "stage": "connect"})

    do_GET = do_POST = do_PUT = handle_any


if __name__ == "__main__":
    CFG.update(a.split("=", 1) for a in sys.argv[1:])
    ME = int(CFG.get("id", 0))
    NODES.update({int(k): v for k, v in (n.split("@", 1) for n in CFG.get("nodes", "").split(",") if n)})
    BUCKET = CFG.get("bucket", "orders")
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", int(CFG.get("port", 8081))), H)
    srv.daemon_threads = True
    print(f"labapp {ME}: listening on {CFG.get('port', 8081)}", flush=True)
    srv.serve_forever()
