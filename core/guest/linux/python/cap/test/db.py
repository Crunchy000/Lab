# A registry function for guest/db.sh: the function's own SQL database
# (lab_db, through the node's db task), at most 32 database calls a
# request. The same routes, and the same JSON, as ../../../jsrt/test/db.js
# (but /together, which runs its writes one after another: a Python run
# has one thread).
import lab_db as db
import wasi_http


def failed(e):
    return {"ok": False, "error": str(e), "kind": getattr(e, "kind", None), "retryable": bool(getattr(e, "retryable", False))}


def route(request):
    q = request.query
    p = request.path
    if p == "/setup":
        return {"ok": db.prepare("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v)").run().success}
    if p == "/put":
        r = db.prepare("INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)").bind(q.get("k"), q.get("v")).run()
        return {"ok": True, "meta": r.meta}
    if p == "/get":
        row = db.prepare("SELECT k, v FROM kv WHERE k = ?").bind(q.get("k")).first()
        v = db.prepare("SELECT v FROM kv WHERE k = ?").bind(q.get("k")).first("v")
        return {"ok": True, "row": row, "v": v}
    if p == "/count":
        r = db.prepare("SELECT count(*) AS n, coalesce(sum(length(v)), 0) AS bytes FROM kv").first()
        return {"ok": True, "n": r["n"], "bytes": r["bytes"]}
    if p == "/types":
        db.prepare("CREATE TABLE IF NOT EXISTS t (i, r, s, b, n, f)").run()
        db.prepare("DELETE FROM t").run()
        db.prepare("INSERT INTO t VALUES (?, ?, ?, ?, ?, ?)").bind(-42, 2.5, "héllo ✓", bytes([0, 1, 2, 254, 255]), None, True).run()
        row = db.prepare("SELECT i, r, s, b, n, f, typeof(b) AS tb FROM t").first()
        return {"ok": True, "i": row["i"], "r": row["r"], "s": row["s"], "b": list(row["b"]), "bIsBytes": isinstance(row["b"], bytes),
                "n": row["n"], "f": row["f"], "tb": row["tb"]}
    if p == "/batch":
        good = q.get("ok") == "1"
        tag = q.get("tag", "b")
        ins = db.prepare("INSERT INTO kv (k, v) VALUES (?, ?)")
        stmts = [ins.bind(tag + "1", "x"), ins.bind(tag + "2", "y"), ins.bind(tag + "3", "z") if good else ins.bind(tag + "1", "duplicate")]
        rs = db.batch(stmts)
        return {"ok": True, "n": len(rs), "changes": [r.meta["changes"] for r in rs]}
    if p == "/together":
        n = int(q["n"])
        ins = db.prepare("INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)")
        rs = db.batch([ins.bind(f"t{i}", f"together {i}") for i in range(n)])
        return {"ok": True, "answered": len(rs), "changes": sum(r.meta["changes"] for r in rs)}
    if p == "/many":
        n, done, error = int(q["n"]), 0, None
        for _ in range(n):
            try:
                db.prepare("SELECT 1").first()
                done += 1
            except Exception as e:  # noqa: BLE001 (the test reads it back)
                error = error or str(e)
        return {"ok": done, "failed": n - done, "error": error}
    if p == "/refused":
        out = {"ok": True}
        for name, sql in [("begin", "BEGIN"), ("pragma", "PRAGMA writable_schema = 1"), ("attach", "ATTACH 'x' AS y")]:
            try:
                db.prepare(sql).run()
                out[name] = "ran"
            except db.DbError as e:
                out[name] = e.kind
        return out
    if p == "/raw":
        return {"ok": True, "raw": db.prepare("SELECT k, v FROM kv WHERE k IN ('a', 'b') ORDER BY k").raw(column_names=True)}
    if p == "/call":
        r = wasi_http.call(q["fn"], q["path"])
        return {"ok": True, "status": r.status_code, "body": r.json()}
    if p == "/hello":
        return {"ok": True, "hello": "from a function without a database"}
    return {"ok": False, "error": f"no route {p}"}


def handle(request):
    try:
        return route(request)
    except Exception as e:  # noqa: BLE001 (the test reads it back)
        return failed(e)
