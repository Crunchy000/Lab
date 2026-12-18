# A registry tenant for guest/objects.sh: the tenant's own object storage
# (lab_objects, through the node's objects task), at most the tenant's obj=
# calls a request. The same routes, and the same JSON, as
# ../../../jsrt/test/objects.js.
import lab_objects as objects


def failed(e):
    return {"ok": False, "error": str(e), "status": getattr(e, "status", None), "code": getattr(e, "code", None)}


def fields(o):
    return {"ok": True, "found": True, "key": o.key, "etag": o.etag.strip('"'), "httpEtag": o.etag, "size": o.size,
            "type": o.content_type, "uploaded": o.last_modified}


def pattern(n):
    """n bytes, i & 255 at byte i: made in C, not a byte at a time (a
    generator of 3 MiB takes seconds of CPU under QEMU, past the core's
    3 s watchdog for a run that makes no call)."""
    return (bytes(range(256)) * (n // 256 + 1))[:n]


def route(request):
    q = request.query
    k = q.get("k")
    p = request.path
    if p == "/put":
        o = objects.put(k, q.get("v", ""), content_type=q.get("ct"), if_match=q.get("match"),
                        if_none_match="*" if q.get("absent") else None)
        return dict(fields(o), stored=True) if o else {"ok": True, "stored": False}
    if p == "/putbig":
        n = int(q["n"])
        return dict(fields(objects.put(k, pattern(n))), stored=True)
    if p == "/get":
        o = objects.get(k)
        if o is None:
            return {"ok": True, "found": False}
        out = fields(o)
        if q.get("sum"):
            b = o.body
            out.update(len=len(b), sum=sum(b), pattern=b == pattern(len(b)))
        else:
            out["body"] = o.text()
        return out
    if p == "/head":
        o = objects.head(k)
        return fields(o) if o else {"ok": True, "found": False}
    if p == "/del":
        objects.delete(k)
        return {"ok": True}
    if p == "/list":
        page = objects.list(prefix=q.get("prefix", ""), cursor=q.get("cursor"), limit=int(q.get("limit", "1000")),
                            delimiter=q.get("delim"))
        return {"ok": True, "keys": [o.key for o in page.objects], "sizes": [o.size for o in page.objects],
                "prefixes": page.prefixes, "truncated": page.truncated, "cursor": page.cursor}
    if p == "/all":
        keys, cursor, pages = [], None, 0
        while True:
            page = objects.list(prefix=q.get("prefix", ""), cursor=cursor, limit=int(q["limit"]))
            pages += 1
            keys += [o.key for o in page.objects]
            if not page.truncated:
                break
            cursor = page.cursor
        return {"ok": True, "keys": keys, "pages": pages}
    if p == "/many":
        n, ok, bad = int(q["n"]), 0, None
        for _ in range(n):
            try:
                objects.head(k)
                ok += 1
            except Exception as e:  # noqa: BLE001 (the test reads it back)
                bad = bad or failed(e)
        return {"ok": ok, "failed": n - ok, "error": bad and bad["error"], "code": bad and bad["code"]}
    return None


def handle(request):
    try:
        return route(request)
    except Exception as e:  # noqa: BLE001 (the test reads it back)
        return failed(e)
