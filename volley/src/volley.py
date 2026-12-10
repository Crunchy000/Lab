"""volley: scripting for the volley load generator.

Python never touches HTTP here. `client.get()` builds a request object that
the Rust engine sends on the VU's own connection; `await` hands control
back to the engine until the response is in. The engine owns connections,
parsing, timing and stats.

Two ways to write a script:

Declared (fastest): build a `Scenario` once. The engine loops through it
natively and calls Python only for `extract` hooks.

    import volley
    scenario = volley.Scenario(
        on_start=[volley.post("/login", json={"user": "u${vu}"},
                              extract=lambda r: {"token": r.json()["token"]})],
        tasks=[
            (8, volley.get("/items", headers={"Authorization": "Bearer ${token}"})),
            (2, [volley.get("/cart"), volley.post("/checkout", expect=[200, 201])]),
        ],
    )

Users (most flexible): Locust-style classes whose tasks are coroutines.

    class Shopper(volley.User):
        wait_time = volley.between(0.5, 2)

        async def on_start(self):
            r = await self.client.post("/login", json={"user": f"u{self.vu}"})
            self.client.headers["Authorization"] = "Bearer " + r.json()["token"]

        @volley.task(3)
        async def browse(self):
            await self.client.get("/items")

Only volley's own awaitables (requests and `volley.sleep`) may be awaited
inside a task; asyncio is not running.
"""

import json as _json
import random as _random

from _volley import Request as _Request, Sleep as _Sleep, WsOp as _WsOp, Response, WebSocket  # noqa: F401

__all__ = [
    "User", "task", "between", "constant", "sleep", "Response", "WebSocket",
    "Scenario", "Step", "get", "post", "put", "patch", "delete", "head", "request",
]


# ------------------------------------------------------------------ users

def task(weight=1):
    """Mark a coroutine method as a task, picked with this weight."""
    if callable(weight):  # used bare: @task
        weight._volley_weight = 1
        return weight

    def mark(f):
        f._volley_weight = int(weight)
        return f
    return mark


class _Between:
    __slots__ = ("lo", "hi")
    _volley_between = True

    def __init__(self, lo, hi):
        self.lo, self.hi = float(lo), float(hi)

    def __call__(self, _user=None):
        return _random.uniform(self.lo, self.hi)


def between(lo, hi):
    """Think time between tasks, uniform in [lo, hi] seconds (timed by the engine)."""
    return _Between(lo, hi)


def constant(s):
    return _Between(s, s)


def sleep(seconds):
    """`await volley.sleep(s)` inside a task."""
    return _Sleep(float(seconds))


class Client:
    """A VU's HTTP client. Each call returns an awaitable the engine sends."""
    __slots__ = ("headers",)

    def __init__(self):
        self.headers = {}

    def request(self, method, path, *, headers=None, json=None, data=None, name=None, expect=None):
        body = None
        if self.headers:
            headers = {**self.headers, **headers} if headers else self.headers
        if json is not None:
            body = _json.dumps(json, separators=(",", ":")).encode()
            headers = {"Content-Type": "application/json", **(headers or {})}
        elif data is not None:
            body = data.encode() if isinstance(data, str) else bytes(data)
        if expect is not None and isinstance(expect, int):
            expect = [expect]
        return _Request(method, path, list(headers.items()) if headers else None, body, name, expect)

    def get(self, path, **kw):
        if not kw and not self.headers:
            return _Request("GET", path)
        return self.request("GET", path, **kw)

    def post(self, path, **kw):
        return self.request("POST", path, **kw)

    def put(self, path, **kw):
        return self.request("PUT", path, **kw)

    def patch(self, path, **kw):
        return self.request("PATCH", path, **kw)

    def delete(self, path, **kw):
        return self.request("DELETE", path, **kw)

    def head(self, path, **kw):
        return self.request("HEAD", path, **kw)

    def websocket(self, path, *, headers=None, name=None):
        """`ws = await self.client.websocket("/ws")`: a WebSocket on its own
        connection (ws:// or wss:// as the base URL is http or https). Then
        `await ws.send(m)`, `await ws.recv()`, `await ws.request(m)` (send and
        wait for the reply, timed like a request), `await ws.close()`."""
        if self.headers:
            headers = {**self.headers, **(headers or {})}
        return _WsOp.connect(path, list(headers.items()) if headers else None, name)


class User:
    """Subclass this. Each VU is one instance with its own connection.

    weight     how many VUs run this class relative to other User classes
    wait_time  think time after each task: volley.between(a, b), constant(s),
               or any callable taking the user and returning seconds
    """
    weight = 1
    wait_time = None

    def __init__(self, client, vu):
        self.client = client
        self.vu = vu

    async def on_start(self):
        pass


def _tasks(cls):
    """[(weight, method name)] of a User class."""
    out, seen = [], set()
    for klass in cls.__mro__:
        for name, f in vars(klass).items():
            if name not in seen and callable(f) and hasattr(f, "_volley_weight"):
                seen.add(name)
                out.append((f._volley_weight, name))
    if not out:
        raise TypeError(f"{cls.__name__} has no tasks: mark coroutine methods with @volley.task")
    return out


# ------------------------------------------------------------------ declared scenarios

class Step:
    """One request in a declared scenario.

    path, header values and a str body may use ${name} placeholders, filled
    from the VU's variables: vu, worker, iter, and whatever `extract` hooks
    returned. `extract(response)` returns a dict of variables to set.
    `expect` lists the statuses that count as success (default: below 400).
    """
    __slots__ = ("method", "path", "headers", "body", "name", "expect", "extract", "think")

    def __init__(self, method, path, *, headers=None, json=None, data=None, name=None,
                 expect=None, extract=None, think=0.0):
        self.method = method.upper()
        self.path = path
        self.headers = dict(headers or {})
        self.body = None
        if json is not None:
            self.body = _json.dumps(json, separators=(",", ":"))
            self.headers.setdefault("Content-Type", "application/json")
        elif data is not None:
            self.body = data if isinstance(data, str) else bytes(data).decode("latin-1")
        self.name = name or f"{self.method} {path}"
        if isinstance(expect, int):
            expect = [expect]
        self.expect = list(expect) if expect is not None else None
        self.extract = extract
        self.think = float(think)


def request(method, path, **kw):
    return Step(method, path, **kw)


def get(path, **kw):
    return Step("GET", path, **kw)


def post(path, **kw):
    return Step("POST", path, **kw)


def put(path, **kw):
    return Step("PUT", path, **kw)


def patch(path, **kw):
    return Step("PATCH", path, **kw)


def delete(path, **kw):
    return Step("DELETE", path, **kw)


def head(path, **kw):
    return Step("HEAD", path, **kw)


class Scenario:
    """What every VU does: `on_start` once, then tasks picked by weight.

    tasks: a list whose items are a Step, a list of Steps (run in order), or
    (weight, Step or list of Steps).
    headers: added to every step (values may use placeholders).
    think: think time after each task, a number or (lo, hi) seconds.
    """

    def __init__(self, tasks, *, on_start=(), headers=None, think=None):
        self.tasks = tasks
        self.on_start = on_start
        self.headers = dict(headers or {})
        self.think = think

    def _step(self, s):
        if not isinstance(s, Step):
            raise TypeError(f"expected a volley Step, got {s!r}")
        h = {**self.headers, **s.headers}
        return {
            "method": s.method, "path": s.path, "headers": list(h.items()), "body": s.body,
            "name": s.name, "expect": s.expect, "extract": s.extract, "think": s.think,
        }

    def _steps(self, x):
        return [self._step(s) for s in (x if isinstance(x, (list, tuple)) else [x])]

    def _compile(self):
        tasks = []
        items = self.tasks if isinstance(self.tasks, (list, tuple)) else [self.tasks]
        for t in items:
            if isinstance(t, tuple) and len(t) == 2 and isinstance(t[0], (int, float)):
                tasks.append((int(t[0]), self._steps(t[1])))
            else:
                tasks.append((1, self._steps(t)))
        if not tasks:
            raise ValueError("a Scenario needs at least one task")
        think = self.think
        if isinstance(think, (int, float)):
            think = (float(think), float(think))
        elif isinstance(think, _Between):
            think = (think.lo, think.hi)
        return {"on_start": self._steps(list(self.on_start)), "tasks": tasks, "think": think}
