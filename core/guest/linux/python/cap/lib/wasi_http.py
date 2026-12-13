"""The request and response a handler sees: shaped after wasi:http 0.3's
`handler.handle(request) -> response` (its `fields`, `request` and
`response` resources), with plain Python values in place of streams: the
gateway (one strict HTTP/1.1 parser, trusted) hands over a whole request,
and the whole response goes back.

    def handle(request):            # or: async def handle(request)
        return {"hello": request.query.get("name", "world")}

A handler may return a `Response`, or, the friendly way:

    str              200, text/plain; charset=utf-8
    bytes            200, application/octet-stream
    dict or list     200, application/json
    None             204, no body
    (body, status)   or (body, status, headers): any of the above, with
                     that status and those headers added
"""

import json as _json
from urllib.parse import parse_qsl as _parse_qsl

__all__ = ["Fields", "Request", "Response", "to_response"]


class Fields:
    """Header fields (wasi:http `fields`): names compared without case,
    each name may hold several values, order kept."""

    __slots__ = ("_items",)

    def __init__(self, items=None):
        self._items = []
        if items is None:
            return
        if isinstance(items, dict):
            items = items.items()
        for name, value in items:
            self.append(name, value)

    def append(self, name, value):
        self._items.append((str(name).lower(), str(value)))

    def set(self, name, value):
        self.delete(name)
        self.append(name, value)

    def delete(self, name):
        n = name.lower()
        self._items = [(k, v) for k, v in self._items if k != n]

    def get(self, name, default=None):
        n = name.lower()
        for k, v in self._items:
            if k == n:
                return v
        return default

    def get_all(self, name):
        n = name.lower()
        return [v for k, v in self._items if k == n]

    def has(self, name):
        return self.get(name) is not None

    __contains__ = has

    def __getitem__(self, name):
        v = self.get(name)
        if v is None:
            raise KeyError(name)
        return v

    def __setitem__(self, name, value):
        self.set(name, value)

    def items(self):
        return list(self._items)

    def __iter__(self):
        return iter(self._items)

    def __len__(self):
        return len(self._items)

    def __repr__(self):
        return f"Fields({self._items!r})"


class Request:
    """An incoming request (wasi:http `incoming-request`)."""

    __slots__ = ("method", "path_with_query", "scheme", "authority", "headers", "body", "_query")

    def __init__(self, method, path_with_query, headers, body=b"", scheme="http", authority=None):
        self.method = method
        self.path_with_query = path_with_query
        self.scheme = scheme
        self.headers = headers if isinstance(headers, Fields) else Fields(headers)
        self.authority = authority if authority is not None else self.headers.get("host")
        self.body = body
        self._query = None

    @property
    def path(self):
        return self.path_with_query.split("?", 1)[0]

    @property
    def query(self):
        """The query string as a dict (the last value of a repeated name)."""
        if self._query is None:
            q = self.path_with_query.partition("?")[2]
            self._query = dict(_parse_qsl(q, keep_blank_values=True))
        return self._query

    def text(self):
        return self.body.decode("utf-8")

    def json(self):
        return _json.loads(self.body)

    def __repr__(self):
        return f"Request({self.method} {self.path_with_query}, {len(self.body)} bytes)"


class Response:
    """An outgoing response (wasi:http `outgoing-response`)."""

    __slots__ = ("status_code", "headers", "body")

    def __init__(self, body=b"", status=200, headers=None):
        self.status_code = int(status)
        self.headers = headers if isinstance(headers, Fields) else Fields(headers)
        if isinstance(body, str):
            body = body.encode("utf-8")
            if "content-type" not in self.headers:
                self.headers.append("content-type", "text/plain; charset=utf-8")
        elif isinstance(body, (dict, list)):
            body = _json.dumps(body, separators=(",", ":")).encode("utf-8")
            if "content-type" not in self.headers:
                self.headers.append("content-type", "application/json")
        elif isinstance(body, (bytes, bytearray, memoryview)):
            body = bytes(body)
            if body and "content-type" not in self.headers:
                self.headers.append("content-type", "application/octet-stream")
        else:
            raise TypeError(f"a response body is str, bytes, dict or list, not {type(body).__name__}")
        self.body = body

    @classmethod
    def json(cls, value, status=200, headers=None):
        return cls(value, status, headers)

    def __repr__(self):
        return f"Response({self.status_code}, {len(self.body)} bytes)"


def to_response(result):
    """What a handler returned, as a Response (the friendly wrapper)."""
    if isinstance(result, Response):
        return result
    if result is None:
        return Response(b"", 204)
    if isinstance(result, tuple) and 2 <= len(result) <= 3:
        body, status = result[0], result[1]
        headers = result[2] if len(result) == 3 else None
        if isinstance(body, Response):
            body.status_code = int(status)
            for k, v in Fields(headers or ()):
                body.headers.set(k, v)
            return body
        return Response(b"" if body is None else body, status, headers)
    return Response(result)
