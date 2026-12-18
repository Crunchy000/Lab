# A tenant's app for guest/pyhttp.sh: a template's (a fresh clone of the
# set-up interpreter per request).
import errno
import hashlib
import os
import random

from wasi_http import Response, WebSocket

COUNT = 0
SETUP = "ran once, before the freeze"
print("hello app: top-level code", SETUP, flush=True)


class Echo(WebSocket):
    """/ws: a greeting, then each message back; "n" is how many came."""

    def on_open(self):
        self.n = 0
        self.send(f"hello from python, {self.protocol or 'no protocol'}")

    def on_message(self, message):
        self.n += 1
        if message == "n":
            self.send(str(self.n))
        elif message == "close":
            self.close(4000, "asked to close")
        elif message == "crash":
            raise RuntimeError("asked to crash the socket")
        else:
            self.send(message)

    def on_close(self, code, reason):
        print(f"hello app: socket closed {code} after {self.n} messages", flush=True)


def handle(request):
    global COUNT
    COUNT += 1
    p = request.path
    if p == "/ws":
        # Returned for a handshake: the socket; for a plain GET, a 500.
        return Echo("echo" if "echo" in request.protocols else None, {"x-app": "hello"})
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
    if p == "/tmp":
        # The run's own /tmp (tmp=): empty in each fresh clone.
        try:
            with open("/tmp/count") as f:
                n = int(f.read())
        except FileNotFoundError:
            n = 0
        os.makedirs("/tmp/d/e", exist_ok=True)
        with open("/tmp/d/e/count", "w") as f:
            f.write(str(n + 1))
        os.rename("/tmp/d/e/count", "/tmp/count")
        with open("/tmp/log", "a") as f:
            f.write("x" * 1000)
        return {"count": n + 1, "files": sorted(os.listdir("/tmp")), "log": os.path.getsize("/tmp/log")}
    if p == "/escape":
        try:
            return open("/app/../../etc/tenants").read()
        except OSError as e:
            return f"refused {errno.errorcode.get(e.errno, e.errno)}\n"
    if p == "/split":
        return Response("x\n", 200, {"x-bad": "a\r\nset-cookie: forged"})
    return Response("no such page\n", 404)
