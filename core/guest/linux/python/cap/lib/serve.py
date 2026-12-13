"""Serve a Python handler over HTTP/1.1 on the connections the core gives
this task's listener (`listen=`): CPython on the native wasi-libc under
abi=cap, one thread, one poll loop, as linux/dispatch is in Rust.

    python /usr/lib/lab/serve.py /app/app.py

/app/app.py defines `handle(request)` (or `async def handle(request)`),
see wasi_http.py. Its top-level code runs once; then:

  * as a template (`template=NAME`) the task freezes, set up and
    listening, and each clone resumes in the poll loop below with the
    connections of its run, exiting when the core hangs the listener up
    and its connections are done, or after a second with none;
  * as a shared runtime (`shared=1`: no listener, and no app on its
    command line), it freezes with the interpreter warm and the runtime
    imported; each layer (a registry tenant) resumes with its own command
    line, directories and listener, loads its app, and freezes again as
    its tenant's template;
  * as an ordinary task, it serves until it is stopped.

The gateway in front is the strict HTTP/1.1 parser; this one is strict
too and answers anything else with an error and a close. Limits: 120
connections, a head of 16 KiB (431), a body of 1 MiB (413), Content-Length
bodies only (chunked: 501), 30 s idle.
"""

import os
import select
import stat
import sys
import time

import _lab
import wasi_http
from wasi_http import Request, Response, to_response

MAX_CONNS = 120
MAX_HEAD = 16 * 1024
MAX_BODY = 1 << 20
IDLE_S = 30.0
CLONE_IDLE_S = 1.0
TOKEN = frozenset(b"!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
REASONS = {
    200: "OK", 201: "Created", 202: "Accepted", 204: "No Content", 301: "Moved Permanently",
    302: "Found", 303: "See Other", 304: "Not Modified", 307: "Temporary Redirect",
    308: "Permanent Redirect", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
    404: "Not Found", 405: "Method Not Allowed", 409: "Conflict", 410: "Gone",
    413: "Content Too Large", 415: "Unsupported Media Type", 422: "Unprocessable Content",
    429: "Too Many Requests", 431: "Request Header Fields Too Large", 500: "Internal Server Error",
    501: "Not Implemented", 502: "Bad Gateway", 503: "Service Unavailable",
}


def log(msg):
    print(f"pyserve: {msg}", flush=True)


def listener():
    """The first descriptor that is a socket: the listener (descriptors
    after stdio are the listeners, then the directories, but a layer's
    listener comes after its runtime's directories)."""
    for fd in range(3, 64):
        try:
            st = os.fstat(fd)
        except OSError:
            return None
        if stat.S_ISSOCK(st.st_mode):
            return fd
    return None


def app_path(argv):
    """The app: the first argument after this script that ends in .py."""
    rest = argv[1:]
    for i, a in enumerate(rest):
        if a.endswith("serve.py"):
            rest = rest[i + 1:]
            break
    for a in rest:
        if a.endswith(".py"):
            return a
    return None


def load(path):
    """Run the app's top-level code once; its handle()."""
    import importlib.util
    d = os.path.dirname(path)
    if d not in sys.path:
        sys.path.insert(0, d)
    spec = importlib.util.spec_from_file_location("app", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["app"] = mod
    spec.loader.exec_module(mod)
    h = getattr(mod, "handle", None)
    if not callable(h):
        raise SystemExit(f"pyserve: {path} defines no handle(request)")
    return h


# ------------------------------------------------------------------ HTTP --

class Bad(Exception):
    def __init__(self, status):
        self.status = status


def parse(buf):
    """One request from the front of buf: (used, Request, close), or None
    for more bytes. Raises Bad(status) for what is not strict HTTP/1.1."""
    end = buf.find(b"\r\n\r\n", 0, MAX_HEAD + 4)
    if end < 0:
        if len(buf) > MAX_HEAD:
            raise Bad(431)
        return None
    lines = bytes(buf[:end]).split(b"\r\n")
    parts = lines[0].split(b" ")
    if len(parts) != 3 or parts[2] != b"HTTP/1.1" or not parts[0] or not set(parts[0]) <= TOKEN:
        raise Bad(400)
    target = parts[1]
    if not target.startswith(b"/") or any(c <= 0x20 or c >= 0x7f for c in target):
        raise Bad(400)
    headers = []
    length = None
    close = False
    for line in lines[1:]:
        name, sep, value = line.partition(b":")
        if not sep or not name or not set(name) <= TOKEN:
            raise Bad(400)
        value = value.strip(b" \t")
        if any((c < 0x20 and c != 0x09) or c == 0x7f for c in value):
            raise Bad(400)
        n = name.lower()
        if n == b"transfer-encoding":
            raise Bad(501)
        if n == b"content-length":
            if not value.isdigit() or len(value) > 10 or (length is not None and int(value) != length):
                raise Bad(400)
            length = int(value)
        if n == b"connection" and b"close" in value.lower():
            close = True
        headers.append((n.decode("latin-1"), value.decode("latin-1")))
    length = length or 0
    if length > MAX_BODY:
        raise Bad(413)
    if len(buf) < end + 4 + length:
        return None
    body = bytes(buf[end + 4:end + 4 + length])
    req = Request(parts[0].decode("ascii"), target.decode("ascii"), headers, body)
    return end + 4 + length, req, close


def safe(s):
    return "\r" not in s and "\n" not in s and "\0" not in s


def render(resp, head_only, close):
    status = resp.status_code if 100 <= resp.status_code <= 599 else 500
    out = [f"HTTP/1.1 {status} {REASONS.get(status, 'Status')}\r\n"]
    for k, v in resp.headers:
        if k in ("content-length", "connection", "transfer-encoding"):
            continue
        if not k or not set(k.encode("latin-1", "replace")) <= TOKEN or not safe(v):
            return render(Response("a response header is not valid HTTP\n", 500), head_only, close)
        out.append(f"{k}: {v}\r\n")
    out.append(f"content-length: {len(resp.body)}\r\n")
    if close:
        out.append("connection: close\r\n")
    out.append("\r\n")
    head = "".join(out).encode("latin-1", "replace")
    return head if head_only else head + resp.body


def error(status):
    return render(Response(f"{REASONS.get(status, 'error').lower()}\n", status), False, True)


# --------------------------------------------------------------- handler --

def make_runner():
    """Run handle() for a request, async ones too. An event loop made now,
    before the freeze, is in every clone."""
    try:
        import asyncio

        class Loop(asyncio.SelectorEventLoop):
            """asyncio's loop without its self-pipe: a socket pair other
            threads and signal handlers write to wake it, and WASI has
            neither the pair nor the threads nor the signals."""

            def _make_self_pipe(self):
                self._ssock = self._csock = None

            def _close_self_pipe(self):
                pass

            def _write_to_self(self):
                pass

            def _process_self_data(self, data):
                pass

        loop = Loop()
        asyncio.set_event_loop(loop)
    except Exception as e:  # no event loop on this platform: drive by hand
        log(f"no asyncio event loop ({e!r}); async handlers may not wait on I/O")
        loop = None

    def drive(coro):
        if loop is not None:
            return loop.run_until_complete(coro)
        try:
            coro.send(None)
        except StopIteration as stop:
            return stop.value
        coro.close()
        raise RuntimeError("an async handler waited on something; no event loop here")

    def run(handle, req):
        try:
            r = handle(req)
            if hasattr(r, "__await__"):
                r = drive(r)
            return to_response(r)
        except Exception:
            import traceback
            traceback.print_exc()
            return Response("internal server error\n", 500)

    return run


# ------------------------------------------------------------- the loop --

class Conn:
    __slots__ = ("fd", "inb", "out", "closing", "eof", "last")

    def __init__(self, fd, now):
        self.fd = fd
        self.inb = bytearray()
        self.out = bytearray()
        self.closing = False
        self.eof = False
        self.last = now


def serve(lfd, handle, run, clone):
    os.set_blocking(lfd, False)
    conns = []
    spent = False
    busy_at = time.monotonic()
    served = 0
    poller = select.poll
    while True:
        p = poller()
        now = time.monotonic()
        room = len(conns) < MAX_CONNS
        if room:
            p.register(lfd, select.POLLIN)
        for c in conns:
            ev = 0
            if not c.eof and not c.closing:
                ev |= select.POLLIN
            if c.out:
                ev |= select.POLLOUT
            p.register(c.fd, ev or select.POLLIN)
        wait = min([c.last + IDLE_S - now for c in conns] or [IDLE_S])
        if clone and not conns:
            wait = min(wait, busy_at + CLONE_IDLE_S - now)
        events = dict(p.poll(max(0, int(wait * 1000))))
        now = time.monotonic()

        ev = events.get(lfd, 0) if room else 0
        if ev & select.POLLHUP:
            spent = True
        if ev & select.POLLIN:
            while len(conns) < MAX_CONNS:
                fd = _lab.accept(lfd)
                if fd is None:
                    break
                conns.append(Conn(fd, now))

        for c in conns:
            r = events.get(c.fd, 0)
            if r & (select.POLLIN | select.POLLHUP | select.POLLERR) and not c.eof and not c.closing:
                while True:
                    try:
                        b = os.read(c.fd, 65536)
                    except BlockingIOError:
                        break
                    except OSError:
                        c.eof = True
                        break
                    if not b:
                        c.eof = True
                        break
                    c.inb += b
                    c.last = now
                    if len(c.inb) > MAX_HEAD + MAX_BODY + 4:
                        break
                while not c.closing:
                    try:
                        got = parse(c.inb)
                    except Bad as e:
                        c.out += error(e.status)
                        c.closing = True
                        break
                    if got is None:
                        break
                    used, req, close = got
                    del c.inb[:used]
                    resp = run(handle, req)
                    served += 1
                    c.out += render(resp, req.method == "HEAD", close)
                    c.closing |= close
                if c.eof and c.inb and not c.closing:
                    c.closing = True
            if r & select.POLLNVAL:
                c.eof = c.closing = True
                c.out.clear()
            while c.out:
                try:
                    k = os.write(c.fd, c.out)
                except BlockingIOError:
                    break
                except OSError:
                    c.out.clear()
                    c.closing = True
                    break
                del c.out[:k]
                c.last = now
            if not c.out and c.closing:
                try:
                    _lab.shutdown(c.fd)
                except OSError:
                    pass

        keep = []
        for c in conns:
            if (not c.out and (c.closing or c.eof)) or now - c.last >= IDLE_S:
                os.close(c.fd)
            else:
                keep.append(c)
        conns = keep
        if conns:
            busy_at = now
        if clone and not conns and (spent or now - busy_at >= CLONE_IDLE_S):
            os._exit(0)


def main():
    run = make_runner()
    lfd = listener()
    path = app_path(sys.argv)
    if lfd is None and path is None:
        # A shared runtime: freeze warm; each layer resumes here as its
        # tenant, with its own command line, environment and directories.
        if _lab.freeze() != 0:
            raise SystemExit("pyserve: no listener (listen=NAME) and no app to serve")
        argv = _lab.args()
        sys.argv[:] = argv
        os.environ.update(_lab.environ())
        _lab.rescan()
        path = app_path(argv)
        if path is None:
            raise SystemExit(f"pyserve: a layer with no app on its command line: {argv}")
        lfd = listener()
    if lfd is None:
        raise SystemExit("pyserve: no listener (listen=NAME)")
    t = time.monotonic()
    handle = load(path)
    log(f"serving {path} on fd {lfd} (CPython {sys.version.split()[0]}, abi=cap, set up in {int((time.monotonic() - t) * 1000)} ms)")
    clone = _lab.freeze() == 0
    if clone and "random" in sys.modules:
        sys.modules["random"].seed()  # each clone its own, not its template's
    serve(lfd, handle, run, clone)


if __name__ == "__main__":
    main()
