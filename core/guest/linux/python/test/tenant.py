# A typical small tenant handler (guest/layers.sh): routing, a signed
# token check, JSON in and out, a few tables built at import.
import json, re, hmac, hashlib, base64, datetime, urllib.parse
from dataclasses import dataclass, field, asdict
from typing import Optional

SECRET = b"tenant-secret-key-0123456789"

@dataclass
class Order:
    id: int
    customer: str
    items: list = field(default_factory=list)
    status: str = "open"

    @property
    def total(self) -> float:
        return round(sum(q * p for _, q, p in self.items), 2)

PRODUCTS = {f"sku-{i:04d}": {"name": f"Product {i}", "price": round(1 + (i * 37 % 1000) / 10, 2)} for i in range(500)}
ORDERS = {i: Order(i, f"cust-{i % 50}", [(f"sku-{(i * 7 + j) % 500:04d}", 1 + j, PRODUCTS[f"sku-{(i * 7 + j) % 500:04d}"]["price"]) for j in range(3)]) for i in range(200)}

ROUTES = []

def route(method, pattern):
    rx = re.compile("^" + re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", pattern) + "$")
    def deco(fn):
        ROUTES.append((method, rx, fn))
        return fn
    return deco

def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def sample_token():
    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = b64(json.dumps({"sub": "cust-2", "exp": 4102444800}).encode())
    sig = b64(hmac.new(SECRET, f"{head}.{body}".encode(), hashlib.sha256).digest())
    return f"Bearer {head}.{body}.{sig}"

def verify(auth: Optional[str]):
    if not auth or not auth.startswith("Bearer "):
        return None
    try:
        head, body, sig = auth[7:].split(".")
    except ValueError:
        return None
    want = b64(hmac.new(SECRET, f"{head}.{body}".encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(want, sig):
        return None
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    if claims.get("exp", 0) < datetime.datetime.now(datetime.timezone.utc).timestamp():
        return None
    return claims

@route("GET", "/orders/{oid}")
def get_order(req, claims, oid):
    o = ORDERS.get(int(oid))
    if o is None:
        return 404, {"error": "no such order"}
    fields = urllib.parse.parse_qs(req.get("query", "")).get("fields", ["id,customer,total,status"])[0].split(",")
    d = asdict(o) | {"total": o.total}
    return 200, {k: d[k] for k in fields if k in d}

@route("GET", "/products")
def list_products(req, claims):
    return 200, [{"sku": k, **v} for k, v in list(PRODUCTS.items())[:20]]

@route("POST", "/orders")
def new_order(req, claims):
    data = json.loads(req["body"] or b"{}")
    oid = max(ORDERS) + 1
    ORDERS[oid] = Order(oid, claims["sub"], [(s, q, PRODUCTS[s]["price"]) for s, q in data.get("items", []) if s in PRODUCTS])
    return 201, {"id": oid}

def handle(req):
    claims = verify(req["headers"].get("authorization"))
    if claims is None:
        return {"status": 401, "body": json.dumps({"error": "unauthorized"})}
    for method, rx, fn in ROUTES:
        m = rx.match(req["path"])
        if m and method == req["method"]:
            status, body = fn(req, claims, **m.groupdict())
            return {"status": status, "body": json.dumps(body)}
    return {"status": 404, "body": json.dumps({"error": "not found"})}
