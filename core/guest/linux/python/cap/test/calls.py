# The registry tenants of guest/calls.sh: calls to the tenant's other
# functions (wasi_http.call), each through the node's egress task, which
# routes it and retries what cannot have reached the function yet. Every
# tenant runs this file; each route answers what the test reads.
#
#   /call?to=NAME&p=PATH[&m=METHOD&b=BODY]   one call: its status, body,
#                       content type, x-callee field; or the error's code
#   /many?to=NAME&n=N   N calls to NAME's /whoami one after another: how
#                       many worked, and the first error's code
#   /whoami             (called) the method, Host, path and body it got,
#                       status 201, x-callee: yes
#   /chain              (called) a call of its own, to leaf's /whoami
#   /flaky?u=URL        (called) asks URL (the host's switch) whether to
#                       end its run without answering (spins until the
#                       core ends it, run_cpu_ms=), else "survived"
from wasi_http import HTTPError, call, fetch


def one(name, path, **kw):
    try:
        r = call(name, path, **kw)
    except HTTPError as e:
        return {"ok": False, "error": str(e), "code": e.code}
    return {"ok": True, "status": r.status_code, "body": r.text()[:300], "type": r.headers.get("content-type"),
            "x": r.headers.get("x-callee")}


def handle(request):
    q = request.query
    p = request.path
    if p == "/call":
        kw = {}
        if q.get("m"):
            kw["method"] = q["m"]
        if q.get("b"):
            kw["body"] = q["b"]
        return one(q.get("to"), q.get("p", "/"), **kw)
    if p == "/many":
        n = int(q.get("n", "1"))
        rs = [one(q.get("to"), "/whoami") for _ in range(n)]
        bad = next((r for r in rs if not r["ok"]), None)
        ok = sum(r["ok"] for r in rs)
        return {"ok": ok, "failed": n - ok, "code": bad and bad["code"], "error": bad and bad["error"]}
    if p == "/whoami":
        body = request.body.decode("utf-8", "replace")
        return (f"{request.method} host={request.headers.get('host')} path={request.path_with_query} body={body}", 201,
                {"x-callee": "yes"})
    if p == "/chain":
        return {"via": request.headers.get("host"), "leaf": one("leaf", "/whoami")}
    if p == "/flaky":
        if fetch(q["u"]).text() == "crash":
            while True:
                pass
        return "survived"
    return None
