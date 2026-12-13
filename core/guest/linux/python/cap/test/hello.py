# A tenant's app for guest/pyhttp.sh: a template's (a fresh clone of the
# set-up interpreter per request).
import errno
import hashlib
import random

from wasi_http import Response

COUNT = 0
SETUP = "ran once, before the freeze"
print("hello app: top-level code", SETUP, flush=True)


def handle(request):
    global COUNT
    COUNT += 1
    p = request.path
    if p == "/":
        return f"hello from python, {request.query.get('name', 'world')}\n"
    if p == "/json":
        return {"count": COUNT, "method": request.method, "random": random.getrandbits(64), "setup": SETUP}
    if p == "/echo":
        return request.body
    if p == "/sha":
        return hashlib.sha256(request.body).hexdigest()
    if p == "/teapot":
        return "short and stout\n", 418, {"x-kind": "teapot"}
    if p == "/none":
        return None
    if p == "/crash":
        raise RuntimeError("asked to fail")
    if p == "/write":
        try:
            open("/app/new.txt", "w")
            return "written\n"
        except OSError as e:
            return f"refused {errno.errorcode.get(e.errno, e.errno)}\n"
    if p == "/escape":
        try:
            return open("/app/../../etc/tenants").read()
        except OSError as e:
            return f"refused {errno.errorcode.get(e.errno, e.errno)}\n"
    if p == "/split":
        return Response("x\n", 200, {"x-bad": "a\r\nset-cookie: forged"})
    return Response("no such page\n", 404)
