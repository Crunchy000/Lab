"""The tenant's own object storage (CAPABI.md, "Object storage").

Each call is one object call (`obj_open`, call 91) to the machine's objects
task, which holds the object store's keys and puts every key beneath this
tenant's own prefix: no function reaches another tenant's objects, and
every function of the same tenant (`tenant=` on its line) shares them. The
tenant's line must say `obj=N`: the object calls each request may make.

    import lab_objects as objects

    def handle(request):
        objects.put("greetings/hello.txt", "hello", content_type="text/plain")
        o = objects.get("greetings/hello.txt")      # None if there is none
        o.body, o.etag, o.size, o.content_type, o.last_modified
        objects.head("greetings/hello.txt")         # the same, no body
        objects.put("n", b"1", if_none_match="*")   # None if one is there
        objects.put("n", b"2", if_match=o.etag)     # None if it changed
        objects.delete("greetings/hello.txt")
        page = objects.list(prefix="greetings/", delimiter="/", limit=100)
        page.objects, page.prefixes, page.truncated, page.cursor
        objects.list(prefix="greetings/", cursor=page.cursor)

A key is 1 to 1024 bytes of UTF-8 with no control character or backslash,
and no empty, "." or ".." part between slashes (a trailing slash is
allowed). An object is at most the objects task's max_mib (8 MiB unless
the operator says otherwise). A call that cannot be made raises
`ObjectError` (with `.status`: 400, 413, 429, 502, 503), or `HTTPError`
from wasi_http when the link itself failed.
"""

import builtins as _builtins
import json as _json
import time as _time
from urllib.parse import quote as _quote

import wasi_http as _http

__all__ = ["Object", "Listing", "ObjectError", "get", "head", "put", "delete", "list"]

_EAGAIN, _EBUSY, _EDQUOT, _ENOTCAPABLE = 6, 10, 19, 76


class ObjectError(Exception):
    """A call the objects task or the store refused: `status` and why."""

    def __init__(self, status, message):
        super().__init__(f"{status}: {message}")
        self.status = status


class Object:
    """An object's fields, and its bytes for a `get`."""

    def __init__(self, key, fields, body=None):
        self.key = key
        self.etag = fields.get("etag", "")
        self.size = int(fields.get("size", "0") or 0)
        self.content_type = fields.get("content-type")
        self.last_modified = fields.get("last-modified")
        self.body = body

    def text(self):
        return (self.body or b"").decode("utf-8")

    def json(self):
        return _json.loads(self.text())

    def __repr__(self):
        return f"Object({self.key!r}, {self.size} bytes, etag {self.etag})"


class Listing:
    """A page of a listing: `objects` (each with key, size, etag,
    last_modified), `prefixes` (with a delimiter), and, if `truncated`,
    the `cursor` to list on from."""

    def __init__(self, d):
        self.objects = [Object(o["key"], {"etag": o["etag"], "size": str(o["size"]), "last-modified": o["uploaded"]}) for o in d["objects"]]
        self.prefixes = [*d["prefixes"]]
        self.truncated = bool(d["truncated"])
        self.cursor = d.get("cursor")

    def __repr__(self):
        return f"Listing({len(self.objects)} objects, {len(self.prefixes)} prefixes, truncated={self.truncated})"


def _open():
    import _lab

    for _ in range(100):
        fd = _lab.obj_open()
        if fd >= 0:
            return fd
        if -fd in (_EAGAIN, _EBUSY):
            _time.sleep(0.02)
            continue
        if -fd == _EDQUOT:
            raise ObjectError(429, "too many object calls: this request has made all its tenant allows (obj=)")
        if -fd == _ENOTCAPABLE:
            raise ObjectError(403, "this function may not use object storage (no obj= on its tenant's line, or no objects task)")
        raise ObjectError(503, f"obj_open: errno {-fd}")
    raise ObjectError(429, "too many object calls open at once")


def _call(method, target, fields=(), body=b"", timeout=60):
    lines = [f"{method} {target} HTTP/1.1"]
    for k, v in fields:
        if any(c in str(v) for c in "\r\n\0"):
            raise ValueError(f"{k}: a CR, LF or NUL in its value")
        lines.append(f"{k}: {v}")
    if body:
        lines.append(f"content-length: {len(body)}")
    wire = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body
    return _http._down(_http._exchange(wire, timeout, opener=_open))


def _target(key):
    if not isinstance(key, str) or not key:
        raise ValueError("a key is a non-empty str")
    return "/" + _quote(key, safe="/")


def _failed(what, status, body):
    return ObjectError(status, f"{what}: {body.decode('utf-8', 'replace')}")


def get(key):
    """The object `key` with its bytes, or None if there is none."""
    status, fields, body = _call("GET", _target(key))
    if status == 404:
        return None
    if status != 200:
        raise _failed("get", status, body)
    return Object(key, fields, body)


def head(key):
    """The object `key`'s fields (no bytes), or None if there is none."""
    status, fields, body = _call("HEAD", _target(key))
    if status == 404:
        return None
    if status != 200:
        raise _failed("head", status, body)
    return Object(key, fields)


def put(key, data, content_type=None, if_match=None, if_none_match=None):
    """Store `data` (bytes, str, or a dict or list as JSON) as `key`. Its
    new fields; None if a condition was not met (`if_match=ETAG`: only if
    the object is that version; `if_none_match="*"`: only if there is
    none)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
        content_type = content_type or "text/plain; charset=utf-8"
    elif isinstance(data, (dict, _builtins.list)):
        data = _json.dumps(data, separators=(",", ":")).encode("utf-8")
        content_type = content_type or "application/json"
    else:
        data = bytes(data)
    fields = []
    if content_type:
        fields.append(("content-type", content_type))
    if if_match is not None and if_none_match is not None:
        raise ValueError("if_match or if_none_match, not both")
    if if_match is not None:
        e = str(if_match)
        fields.append(("if-match", e if e.startswith('"') else f'"{e}"'))
    if if_none_match is not None:
        if if_none_match != "*":
            raise ValueError('if_none_match is only "*"')
        fields.append(("if-none-match", "*"))
    status, f, body = _call("PUT", _target(key), fields, data)
    if status == 412:
        return None
    if status != 200:
        raise _failed("put", status, body)
    o = Object(key, f)
    o.content_type = content_type
    return o


def delete(key):
    """Remove `key` (or each of a list of keys); no error if it was not
    there."""
    for k in [key] if isinstance(key, str) else [*key]:
        status, _, body = _call("DELETE", _target(k))
        if status != 204:
            raise _failed("delete", status, body)


def list(prefix="", cursor=None, limit=1000, delimiter=None):  # noqa: A001 (the binding's name)
    """A page of the keys beginning with `prefix`, after `cursor`."""
    q = [f"prefix={_quote(prefix, safe='')}", f"limit={int(limit)}"]
    if cursor:
        q.append(f"after={_quote(cursor, safe='')}")
    if delimiter is not None:
        q.append(f"delimiter={_quote(delimiter, safe='')}")
    status, _, body = _call("GET", "/?" + "&".join(q))
    if status != 200:
        raise _failed("list", status, body)
    return Listing(_json.loads(body))
