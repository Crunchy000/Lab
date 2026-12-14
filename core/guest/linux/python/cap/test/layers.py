# Layered templates (guest/layers.sh), on the capability ABI (frozen with
# task_freeze, through _lab). This one program is three things:
# 1. the base (a shared runtime, template=py shared=1): CPython with the
#    modules handlers commonly use imported, then frozen;
# 2. a tenant's layer (a clone of the base that is a template too): it
#    resumes from the base's freeze, imports the tenant's app
#    (/app/tenant.py), and freezes again, keeping only the pages it wrote;
# 3. the tenant's clones: each resumes from the layer's freeze, answers
#    one request and exits; the run is discarded.
import _lab, os, sys, gc, time
import json, re, datetime, hashlib, hmac, base64, urllib.parse, dataclasses, typing, collections, functools, itertools, html, uuid, math, random, string, struct, io, enum

gc.collect()
gc.freeze()  # the base's objects are never scanned again: a layer's GC leaves their pages alone
print(f"py: base ready at={time.monotonic() * 1000:.1f}", flush=True)
if _lab.freeze() != 0:  # the base freezes; each layer resumes here
    raise SystemExit("py: the base could not freeze")

# A layer: its own command line, environment and directories.
sys.argv[:] = _lab.args()
os.environ.update(_lab.environ())
_lab.rescan()
t0 = time.monotonic()
sys.path.insert(0, "/app")
import tenant  # the tenant's code: its module, routes and tables
gc.collect()
gc.freeze()
print(f"py: layer ready, tenant imported in {(time.monotonic() - t0) * 1000:.1f} ms", flush=True)
if _lab.freeze() != 0:  # the layer freezes; each clone resumes here
    raise SystemExit("py: the layer could not freeze")

t1 = time.monotonic()
# A run's own memory: 2 MiB written, more than a layer's pool=1 lets one
# of its clones hold (guest/layers.sh).
scratch = bytearray(2 << 20)
scratch[::4096] = b"x" * len(scratch[::4096])
token = os.urandom(8).hex()
out = tenant.handle({"method": "GET", "path": "/orders/42", "query": "fields=id,total", "headers": {"authorization": tenant.sample_token()}, "body": b""})
tenant.ORDERS[999] = token  # a run's write: no later run may see it
print(f"py: request {(time.monotonic() - t1) * 1000:.1f} ms status={out['status']} body={out['body']} seen={len(tenant.ORDERS)} token={token}", flush=True)
sys.stdout.flush()
os._exit(0)
