"""The function's own SQL database (SQLSHARD.md; CAPABI.md, "Databases").

Each call is one batch on a link to the machine's db task (`db_open`, call
89), which runs it on this function's database (SQLite, in memory on the
node that holds its shard) and answers once its commit is stored in the
database's log in object storage. No transaction is held open between
calls: a batch is all or nothing. The function's line must say `db=SHARD`;
each request it serves may make 32 calls. In the shape of a D1 binding:

    import lab_db as db

    def handle(request):
        db.prepare("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v)").run()
        r = db.prepare("INSERT INTO kv VALUES (?, ?)").bind("a", "apple").run()
        r.meta["changes"], r.meta["last_row_id"]
        db.prepare("SELECT * FROM kv WHERE k = ?").bind("a").first()   # a dict, or None
        db.prepare("SELECT v FROM kv WHERE k = ?").bind("a").first("v")
        db.prepare("SELECT * FROM kv").all().results                   # a list of dicts
        db.prepare("SELECT k, v FROM kv").raw(column_names=True)       # lists
        ins = db.prepare("INSERT INTO kv VALUES (?, ?)")
        db.batch([ins.bind("b", 1), ins.bind("c", 2)])                 # one transaction

A value is None, an int, a float, a str, or bytes (a blob); True and False
are 1 and 0. A call that fails raises `DbError`: `.kind` is "sql" (the
batch's own error; nothing of it kept), "retry" (certainly not applied:
this node does not hold the database's shard just now; tried twice more
here first, then raised, with `.retryable` true) or "unknown" (the store
did not confirm the commit: it may or may not have been applied).
"""

import base64 as _b64
import json as _json
import time as _time

import wasi_http as _http

__all__ = ["DbError", "Result", "Statement", "prepare", "batch"]

_EAGAIN, _EBUSY, _EDQUOT, _ENOTCAPABLE = 6, 10, 19, 76


class DbError(Exception):
    """A batch the db task refused, or could not confirm: `kind` says
    which ("sql", "retry", "unknown")."""

    def __init__(self, message, kind):
        super().__init__(message)
        self.kind = kind
        self.retryable = kind == "retry"


class Result:
    """A statement's rows (`results`, a dict for each), and `meta`:
    changes, last_row_id, changed_db, duration (ms), rows_read,
    rows_written."""

    def __init__(self, x, ms):
        cols = x["columns"]
        self.results = [dict(zip(cols, map(_value, row))) for row in x["rows"]]
        self.success = True
        self.meta = {
            "changes": x["changes"],
            "last_row_id": x["last_row_id"],
            "changed_db": x["changes"] > 0,
            "duration": ms,
            "rows_read": len(x["rows"]),
            "rows_written": x["changes"],
        }

    def __repr__(self):
        return f"Result({len(self.results)} rows, {self.meta['changes']} changes)"


def _param(v):
    if v is None or isinstance(v, (str, float)):
        return v
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, int):
        if not -(1 << 63) <= v < (1 << 63):
            raise ValueError("db: an int parameter beyond 64 bits")
        return v
    if isinstance(v, (bytes, bytearray, memoryview)):
        return {"blob": _b64.b64encode(bytes(v)).decode("ascii")}
    raise TypeError(f"db: a parameter is None, an int, a float, a str, a bool or bytes, not {type(v).__name__}")


def _value(v):
    if isinstance(v, dict) and isinstance(v.get("blob"), str):
        return _b64.b64decode(v["blob"])
    return v


def _open():
    import _lab

    for _ in range(100):
        fd = _lab.db_open()
        if fd >= 0:
            return fd
        if -fd in (_EAGAIN, _EBUSY):
            _time.sleep(0.02)
            continue
        if -fd == _EDQUOT:
            raise DbError("db: too many database calls: this request has made all it may (32)", "refused")
        if -fd == _ENOTCAPABLE:
            raise DbError("db: this function has no database (no db= on its tenant's line, or no db task)", "refused")
        raise DbError(f"db: db_open: errno {-fd}", "refused")
    raise DbError("db: too many database calls open at once", "refused")


def _run(stmts, timeout=60):
    body = _json.dumps({"batch": [{"sql": s.sql, "params": s.params} for s in stmts]}, separators=(",", ":")).encode("utf-8")
    wire = f"POST / HTTP/1.1\r\ncontent-type: application/json\r\ncontent-length: {len(body)}\r\n\r\n".encode("ascii") + body
    tries = 0
    while True:
        t0 = _time.monotonic()
        _, _, answer = _http._down(_http._exchange(wire, timeout, opener=_open))
        ms = int((_time.monotonic() - t0) * 1000)
        try:
            j = _json.loads(answer)
        except ValueError:
            raise DbError("db: an answer that is not JSON", "unknown") from None
        if "results" in j:
            return [(x, ms) for x in j["results"]]
        if j.get("kind") == "retry" and tries < 2:
            tries += 1
            _time.sleep(0.25)
            continue
        raise DbError(f"db: {j.get('error')}", j.get("kind", "unknown"))


class Statement:
    """A statement and its parameters (`bind` gives a new one)."""

    def __init__(self, sql, params=()):
        if not isinstance(sql, str) or not sql:
            raise TypeError("db: prepare takes the statement's SQL, a non-empty str")
        self.sql = sql
        self.params = [*params]

    def bind(self, *values):
        return Statement(self.sql, [_param(v) for v in values])

    def all(self):
        return Result(*_run([self])[0])

    def run(self):
        return self.all()

    def first(self, column=None):
        x, _ = _run([self])[0]
        if not x["rows"]:
            return None
        row = dict(zip(x["columns"], map(_value, x["rows"][0])))
        if column is None:
            return row
        if column not in row:
            raise DbError(f"db: no column {column}", "sql")
        return row[column]

    def raw(self, column_names=False):
        x, _ = _run([self])[0]
        rows = [[*map(_value, r)] for r in x["rows"]]
        return [x["columns"], *rows] if column_names else rows

    def __repr__(self):
        return f"Statement({self.sql!r}, {self.params!r})"


def prepare(sql):
    """A statement to `bind`, then `all`, `run`, `first` or `raw`."""
    return Statement(sql)


def batch(statements):
    """Run `statements` (from `prepare`) as one transaction: a Result for
    each, or DbError and none of them kept."""
    statements = [*statements]
    if not statements or not all(isinstance(s, Statement) for s in statements):
        raise TypeError("db: batch takes a non-empty list of statements (prepare)")
    return [Result(x, ms) for x, ms in _run(statements)]
