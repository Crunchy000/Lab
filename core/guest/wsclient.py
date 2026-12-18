"""A WebSocket client written from RFC 6455, for the gateway's tests
(websocket.sh, pyhttp.sh, jsrt.sh): it can send what a browser never would
(unmasked frames, reserved bits, bad lengths), and it checks what the
gateway sends back byte by byte.

    python3 wsclient.py dispatch PORT    # the checks against linux/dispatch's echo
    python3 wsclient.py python PORT LOG  # the Python SDK's, in guest/pyhttp.sh
    python3 wsclient.py js PORT LOG [clone]  # jsrt's WebSocketPair, in guest/jsrt.sh
"""

import base64
import hashlib
import os
import socket
import struct
import sys
import time

GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def accept_of(key):
    return base64.b64encode(hashlib.sha1(key + GUID).digest())


class Closed(Exception):
    pass


class WS:
    def __init__(self, port, host, path="/ws", key=None, extra=b"", timeout=20, expect=101):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        self.key = key or base64.b64encode(os.urandom(16))
        req = (b"GET " + path.encode() + b" HTTP/1.1\r\nHost: " + host.encode() + b"\r\n"
               b"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + self.key + b"\r\n"
               b"Sec-WebSocket-Version: 13\r\n" + extra + b"\r\n")
        self.s.sendall(req)
        self.buf = b""
        while b"\r\n\r\n" not in self.buf:
            k = self.s.recv(65536)
            if not k:
                raise Closed(f"no answer to the handshake: {self.buf!r}")
            self.buf += k
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        lines = head.split(b"\r\n")
        self.status = int(lines[0].split(b" ")[1])
        self.headers = [tuple(x.strip() for x in l.split(b":", 1)) for l in lines[1:]]
        if expect is not None:
            assert self.status == expect, (self.status, head)
        if self.status == 101:
            assert self.header(b"upgrade").lower() == b"websocket", head
            assert self.header(b"connection").lower() == b"upgrade", head
            assert self.all(b"sec-websocket-accept") == [accept_of(self.key)], head
            assert not self.all(b"sec-websocket-extensions"), head

    def header(self, name):
        v = self.all(name)
        return v[0] if v else None

    def all(self, name):
        return [v for k, v in self.headers if k.lower() == name]

    # --- frames out
    def raw(self, b):
        self.s.sendall(b)

    def frame(self, op, payload=b"", fin=True, mask=True, rsv=0, form=None):
        b0 = (0x80 if fin else 0) | (rsv << 4) | op
        n = len(payload)
        form = form or (7 if n < 126 else 16 if n < 65536 else 64)
        m = 0x80 if mask else 0
        if form == 7:
            h = bytes([b0, m | n])
        elif form == 16:
            h = bytes([b0, m | 126]) + struct.pack(">H", n)
        else:
            h = bytes([b0, m | 127]) + struct.pack(">Q", n)
        if mask:
            k = os.urandom(4)
            payload = bytes(c ^ k[i % 4] for i, c in enumerate(payload)) if n < 4096 else _xor(payload, k)
            h += k
        return h + payload

    def send(self, op, payload=b"", **kw):
        self.raw(self.frame(op, payload, **kw))

    def text(self, t):
        self.send(1, t.encode())

    # --- frames in
    def _need(self, n):
        while len(self.buf) < n:
            k = self.s.recv(1 << 20)
            if not k:
                raise Closed(f"the connection ended (held {self.buf!r})")
            self.buf += k

    def recv_frame(self):
        self._need(2)
        b0, b1 = self.buf[0], self.buf[1]
        assert b1 & 0x80 == 0, "a server frame is never masked"
        assert b0 & 0x70 == 0, "no reserved bits"
        n, h = b1 & 0x7F, 2
        if n == 126:
            self._need(4)
            n, h = struct.unpack(">H", self.buf[2:4])[0], 4
            assert n >= 126, "the fewest bytes"
        elif n == 127:
            self._need(10)
            n, h = struct.unpack(">Q", self.buf[2:10])[0], 10
            assert n >= 65536, "the fewest bytes"
        self._need(h + n)
        p, self.buf = self.buf[h:h + n], self.buf[h + n:]
        return bool(b0 & 0x80), b0 & 0x0F, p

    def recv(self, pongs=None):
        """The next data message (op, payload), fragments joined; pings
        answered; pongs noted in `pongs`; a close raises Closed(code)."""
        op0, data = None, b""
        while True:
            fin, op, p = self.recv_frame()
            if op == 9:
                self.send(10, p)
                continue
            if op == 10:
                if pongs is not None:
                    pongs.append(p)
                continue
            if op == 8:
                code = struct.unpack(">H", p[:2])[0] if len(p) >= 2 else None
                raise Closed(code, p[2:])
            if op0 is None:
                assert op in (1, 2), op
                op0 = op
            else:
                assert op == 0, op
            data += p
            if fin:
                return op0, data

    def recv_text(self):
        op, d = self.recv()
        assert op == 1, (op, d)
        return d.decode()

    def expect_close(self, codes):
        """Read until the server's close; its code must be in `codes`."""
        try:
            while True:
                self.recv()
        except Closed as e:
            code = e.args[0]
            assert code in codes, (code, codes, e.args)
            return code

    def ended(self, timeout=15):
        """The TCP connection ends (the server closes after the close)."""
        self.s.settimeout(timeout)
        try:
            while self.s.recv(65536):
                pass
        except ConnectionResetError:
            pass
        self.s.close()

    def close(self, code=1000):
        self.send(8, struct.pack(">H", code) + b"done")


def _xor(p, k):
    m = (k * (len(p) // 4 + 1))[:len(p)]
    return (int.from_bytes(p, "big") ^ int.from_bytes(m, "big")).to_bytes(len(p), "big")


def wait_up(port, host, path="/"):
    end = time.time() + 180
    while True:
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
            if s.recv(100).startswith(b"HTTP/1.1 200"):
                s.close()
                return
        except OSError:
            pass
        if time.time() > end:
            raise SystemExit(f"FAIL  no answer at boot from {host}")
        time.sleep(0.5)


def raw_http(port, req, timeout=10):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.sendall(req)
    out = b""
    try:
        while True:
            k = s.recv(65536)
            if not k:
                break
            out += k
    except socket.timeout:
        pass
    s.close()
    return out


def ok(msg):
    print(f"ok    {msg}", flush=True)


def dispatch(port):
    wait_up(port, "acme.example")
    assert accept_of(b"dGhlIHNhbXBsZSBub25jZQ==") == b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="

    # The handshake: the RFC's own key, the accept value, the handler's own
    # accept and extension dropped, its other lines kept.
    w = WS(port, "acme.example", key=b"dGhlIHNhbXBsZSBub25jZQ==", extra=b"Sec-WebSocket-Protocol: chat, echo\r\n")
    assert w.header(b"sec-websocket-accept") == b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    assert w.header(b"x-tenant") == b"acme" and w.header(b"sec-websocket-protocol") == b"echo", w.headers
    assert w.recv_text() == "hello from acme"
    ok("handshake: 101 with the gateway's accept value (RFC 6455's example key), the handler's own accept and extension dropped, its subprotocol kept")

    # Echo: text, binary, every length encoding, up to the 1 MiB limit.
    w.text("héllo ✓")
    assert w.recv_text() == "héllo ✓"
    for n in (0, 1, 125, 126, 127, 65535, 65536, 300_000, 1 << 20):
        p = os.urandom(n)
        w.send(2, p)
        op, d = w.recv()
        assert op == 2 and d == p, (n, op, len(d))
    ok("echo: text, and binary of 0, 1, 125, 126, 127, 65535, 65536, 300000 and 1048576 bytes (7, 16 and 64-bit lengths)")

    # Fragments, a ping between them answered by the gateway; the echo
    # sends the fragments back as they came.
    w.send(1, b"one ", fin=False)
    w.send(9, b"are you there")
    w.send(0, b"two ", fin=False)
    w.send(0, b"three")
    pongs = []
    assert w.recv(pongs) == (1, b"one two three")
    assert pongs == [b"are you there"], pongs
    ok("fragments: a message in three frames, a ping between them answered at once with its payload")

    # Pieces: a frame written a byte at a time, and many frames in one write.
    f = w.frame(1, b"slowly")
    for i in range(len(f)):
        w.raw(f[i:i + 1])
        time.sleep(0.005)
    assert w.recv_text() == "slowly"
    w.raw(b"".join(w.frame(1, f"m{i}".encode()) for i in range(50)))
    for i in range(50):
        assert w.recv_text() == f"m{i}"
    ok("a frame a byte at a time, and fifty frames in one write")

    # Two sockets at once, to two tenants, interleaved.
    b = WS(port, "beta.example")
    assert b.recv_text() == "hello from beta"
    for i in range(5):
        w.text("who")
        b.text("who")
        assert w.recv_text() == "tenant acme"
        assert b.recv_text() == "tenant beta"
    ok("two sockets to two tenants at once: each message answered by its own tenant")

    # The close from the client: the gateway answers with the same code and
    # closes the connection.
    w.close(1000)
    assert w.expect_close({1000}) == 1000
    w.ended()
    # From the handler: its code and reason; then the client answers.
    b.text("bye")
    try:
        while True:
            b.recv()
    except Closed as e:
        assert e.args == (1000, b"bye"), e.args
    b.close(1000)
    b.ended()
    ok("the close handshake from the client (1000 echoed, then the TCP close) and from the handler (its code and reason)")

    # A fresh clone takes the socket, and another socket another clone.
    f1 = WS(port, "fresh.example")
    assert f1.recv_text() == "hello from fresh"
    f1.text("who")
    assert f1.recv_text() == "tenant fresh"
    f1.close(1001)
    assert f1.expect_close({1001}) == 1001
    f1.ended()
    ok("a template's tenant: a clone takes the socket and keeps it")

    # What the gateway refuses from a client: closed with 1002 or 1009.
    bad = [
        ("an unmasked frame", lambda w: w.send(1, b"x", mask=False), 1002),
        ("a reserved bit", lambda w: w.send(1, b"x", rsv=4), 1002),
        ("an unknown opcode", lambda w: w.send(3, b"x"), 1002),
        ("a continuation with no message", lambda w: w.send(0, b"x"), 1002),
        ("a new message inside a fragmented one", lambda w: (w.send(1, b"a", fin=False), w.send(1, b"b")), 1002),
        ("a ping of 126 bytes", lambda w: w.send(9, b"p" * 126), 1002),
        ("a fragmented ping", lambda w: w.send(9, b"p", fin=False), 1002),
        ("a length not in the fewest bytes", lambda w: w.send(1, b"x" * 10, form=16), 1002),
        ("a 64-bit length with its top bit set", lambda w: w.raw(bytes([0x82, 0xFF, 0x80, 0, 0, 0, 0, 0, 0, 1]) + b"kkkk"), 1002),
        ("a frame over 1 MiB", lambda w: w.raw(bytes([0x82, 0xFF]) + struct.pack(">Q", (1 << 20) + 1) + b"kkkk"), 1009),
        ("a message over 1 MiB in two fragments", lambda w: (w.send(2, b"a" * (1 << 19), fin=False), w.send(0, b"b" * ((1 << 19) + 1))), 1009),
        ("a close with code 1005", lambda w: w.send(8, struct.pack(">H", 1005)), 1002),
        ("a close of one byte", lambda w: w.send(8, b"\x03"), 1002),
    ]
    for what, act, code in bad:
        w = WS(port, "acme.example")
        assert w.recv_text() == "hello from acme"
        act(w)
        got = w.expect_close({code})
        w.ended()
    ok("refused, each closed with its code: " + "; ".join(f"{what} ({code})" for what, _, code in bad))

    # A handler's mistakes: closed with 1011.
    w = WS(port, "acme.example", path="/ws/forge")
    w.expect_close({1011})
    w.ended()
    w = WS(port, "acme.example")
    assert w.recv_text() == "hello from acme"
    w.text("bad")
    w.expect_close({1011})
    w.ended()
    w = WS(port, "beta.example")
    assert w.recv_text() == "hello from beta"
    w.text("crash")
    w.expect_close({1011})
    w.ended()
    # The tenant that crashed is restarted and answers again.
    wait_up(port, "beta.example")
    w = WS(port, "beta.example")
    assert w.recv_text() == "hello from beta"
    w.close()
    w.expect_close({1000})
    ok("a handler's bad record, a frame of its own and a crash: 1011 to the client; the crashed tenant answers again")

    # Handshakes the gateway refuses, and one the handler refuses.
    k = b"dGhlIHNhbXBsZSBub25jZQ=="
    def hs(extra, method=b"GET", path=b"/ws"):
        return raw_http(port, method + b" " + path + b" HTTP/1.1\r\nHost: acme.example\r\n" + extra + b"\r\n")
    base = b"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
    assert hs(base + b"Sec-WebSocket-Key: " + k + b"\r\n").startswith(b"HTTP/1.1 101 ")
    cases = [
        (b"Upgrade: h2c\r\nConnection: Upgrade\r\n", b"400"),
        (base, b"400"),
        (base + b"Sec-WebSocket-Key: short==\r\n", b"400"),
        (base + b"Sec-WebSocket-Key: " + k + b"\r\nSec-WebSocket-Key: " + k + b"\r\n", b"400"),
        (b"Upgrade: websocket\r\nConnection: keep-alive\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + k + b"\r\n", b"400"),
        (b"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 8\r\nSec-WebSocket-Key: " + k + b"\r\n", b"426"),
        (base + b"Sec-WebSocket-Key: " + k + b"\r\nUpgrade: websocket\r\n", b"400"),
        (base + b"Sec-WebSocket-Key: " + k + b"\r\nContent-Length: 2\r\n", b"400"),
    ]
    for extra, code in cases:
        r = hs(extra)
        assert r.startswith(b"HTTP/1.1 " + code), (extra, r[:200])
    r = hs(base + b"Sec-WebSocket-Key: " + k + b"\r\n", method=b"POST")
    assert r.startswith(b"HTTP/1.1 400"), r[:100]
    assert b"Sec-WebSocket-Version: 13" in hs(cases[5][0])
    r = hs(base + b"Sec-WebSocket-Key: " + k + b"\r\n", path=b"/ws/deny")
    assert r.startswith(b"HTTP/1.1 403") and b"no sockets here" in r, r[:300]
    # A handler's 101 to a request that asked for no upgrade is not passed on.
    r = raw_http(port, b"GET /ws HTTP/1.1\r\nHost: acme.example\r\n\r\n")
    assert r.startswith(b"HTTP/1.1 404"), r[:100]
    ok("handshakes refused: another protocol, no key, a short key, two keys, no Connection: upgrade, two Upgrade lines, a body, POST (400), version 8 (426, naming 13); the handler's 403 passed on")

    if os.environ.get("WS_PING") == "1":
        w = WS(port, "acme.example")
        assert w.recv_text() == "hello from acme"
        w.s.settimeout(45)
        t = time.time()
        fin, op, p = w.recv_frame()
        assert op == 9 and 28 <= time.time() - t <= 40, (op, time.time() - t)
        w.send(10, p)
        w.text("who")
        assert w.recv_text() == "tenant acme"
        w.close()
        w.expect_close({1000})
        ok(f"a quiet socket pinged by the gateway after {time.time() - t:.0f} s (under an ALB's 60 s), the pong taken, the socket still open")


def python(port, log):
    """The checks against linux/python/cap/test/hello.py's /ws, behind the
    gateway: the SDK's WebSocket class (wasi_http.py) in a template's clone."""
    def logged(text, secs=10):
        end = time.time() + secs
        while text not in open(log, "rb").read().decode("utf-8", "replace"):
            assert time.time() < end, f"not logged: {text}"
            time.sleep(0.1)

    w = WS(port, "hello.example", extra=b"Sec-WebSocket-Protocol: chat, echo\r\n")
    assert w.header(b"sec-websocket-protocol") == b"echo" and w.header(b"x-app") == b"hello", w.headers
    assert w.recv_text() == "hello from python, echo"
    for t in ("hi", "é ü ☃ 🐍", "x" * 70000):
        w.text(t)
        assert w.recv_text() == t
    for n in (0, 1, 300 << 10):
        b = os.urandom(n)
        w.send(2, b)
        assert w.recv() == (2, b)
    w.send(1, "fragmented ".encode(), fin=False)
    w.send(9, b"between")
    w.send(0, "text ☃".encode(), fin=False)
    w.send(0, b"", fin=True)
    pongs = []
    assert w.recv(pongs) == (1, "fragmented text ☃".encode())
    w.text("n")
    assert w.recv_text() == "8"
    w.close()
    w.expect_close({1000})
    w.ended()
    logged("hello app: socket closed 1000 after 8 messages")
    ok("python: a WebSocket handler: its protocol and header in the 101, a greeting, text, binary up to 300 KiB, a fragmented message (a ping between), the socket's state kept, the client's close (on_close 1000)")

    w = WS(port, "hello.example")
    assert w.recv_text() == "hello from python, no protocol"
    assert w.header(b"sec-websocket-protocol") is None
    w.text("close")
    assert w.expect_close({4000}) == 4000
    w.close()
    w.ended()
    w = WS(port, "hello.example")
    w.recv_text()
    w.text("crash")
    w.expect_close({1011})
    w.ended()
    logged("RuntimeError: asked to crash the socket")
    w = WS(port, "hello.example")
    w.recv_text()
    w.send(1, b"\xff\xfe not utf-8")
    w.expect_close({1007})
    w.ended()
    r = raw_http(port, b"GET /ws HTTP/1.1\r\nHost: hello.example\r\nConnection: close\r\n\r\n")
    assert r.startswith(b"HTTP/1.1 500"), r[:100]
    r = raw_http(port, b"GET /?name=after HTTP/1.1\r\nHost: hello.example\r\nConnection: close\r\n\r\n")
    assert r.startswith(b"HTTP/1.1 200") and b"hello from python, after\n" in r, r[:300]
    ok("python: the app's close (4000), an exception in on_message (1011, its traceback logged), text that is not UTF-8 (1007), a WebSocket for a plain GET (500), and the next request answered")


def js(port, log, clone=False):
    """The checks against linux/jsrt/test/app.js's /ws, behind the gateway:
    the runtime's WebSocketPair (prelude.js), Workers-style. `clone`: the
    handler is a template, each connection a fresh clone."""
    def logged(text, secs=10):
        end = time.time() + secs
        while text not in open(log, "rb").read().decode("utf-8", "replace"):
            assert time.time() < end, f"not logged: {text}"
            time.sleep(0.1)

    w = WS(port, "js.example", extra=b"Sec-WebSocket-Protocol: chat, echo\r\n")
    assert w.header(b"sec-websocket-protocol") == b"echo" and w.header(b"x-app") == b"jsrt", w.headers
    hello = w.recv_text()
    assert hello.startswith("hello from jsrt, "), hello
    if clone:
        assert hello == "hello from jsrt, 1", hello
        w.text("n")
        assert w.recv_text() == "1"
        w.close()
        w.expect_close({1000})
        w.ended()
        ok("jsrt: a WebSocket in a fresh clone of the frozen handler (its handler's first request), kept open past the request")
        return
    for t in ("hi", "é ü ☃ 🐍", "x" * 70000):
        w.text(t)
        assert w.recv_text() == t
    for n in (0, 1, 300 << 10):
        b = os.urandom(n)
        w.send(2, b)
        assert w.recv() == (2, b)
    w.send(1, "fragmented ".encode(), fin=False)
    w.send(9, b"between")
    w.send(0, "text ☃".encode(), fin=False)
    w.send(0, b"", fin=True)
    assert w.recv([]) == (1, "fragmented text ☃".encode())
    w.text("later")
    assert w.recv_text() == "later 8"
    w.text("n")
    assert w.recv_text() == "9"
    w.close()
    w.expect_close({1000})
    w.ended()
    logged("js: socket closed 1000 true after 9 messages")
    ok("jsrt: a WebSocketPair: its protocol and header in the 101, a greeting, text, binary up to 300 KiB, a fragmented message (a ping between), an async listener, the client's close (a close event, wasClean)")

    w = WS(port, "js.example")
    w.recv_text()
    assert w.header(b"sec-websocket-protocol") is None
    w.text("close")
    assert w.expect_close({4000}) == 4000
    w.close()
    w.ended()
    w = WS(port, "js.example")
    w.recv_text()
    w.text("throw")
    w.expect_close({1011})
    w.ended()
    logged("Error: asked to throw in a listener")
    w = WS(port, "js.example")
    w.recv_text()
    w.send(1, b"\xff\xfe not utf-8")
    w.expect_close({1007})
    w.ended()
    w = WS(port, "js.example")
    w.recv_text()
    w.s.close()
    logged("js: socket closed 1006 false after 0 messages")
    r = raw_http(port, b"GET /ws/plain HTTP/1.1\r\nHost: js.example\r\nConnection: close\r\n\r\n")
    assert r.startswith(b"HTTP/1.1 500"), r[:100]
    r = raw_http(port, b"GET /ws HTTP/1.1\r\nHost: js.example\r\nConnection: close\r\n\r\n")
    assert r.startswith(b"HTTP/1.1 426"), r[:100]
    ok("jsrt: the handler's close (4000), a listener that throws (1011, logged), text that is not UTF-8 (1007), a client gone (close event 1006), a WebSocket's Response for a plain GET (500)")


if __name__ == "__main__":
    if sys.argv[1] == "js":
        js(int(sys.argv[2]), sys.argv[3], len(sys.argv) > 4)
        sys.exit(0)
    if sys.argv[1] == "python":
        python(int(sys.argv[2]), sys.argv[3])
        sys.exit(0)
    {"dispatch": dispatch}[sys.argv[1]](int(sys.argv[2]))
