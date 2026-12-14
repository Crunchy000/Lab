# A registry tenant for guest/fetch.sh: outgoing requests (wasi_http.fetch)
# from a request, through the node's egress task, at most the tenant's
# fetch= a request. Each route answers JSON the test reads.
#
#   /one?u=URL        one fetch: its status, body (its first 200
#                     characters), length, url, redirected
#   /many?u=URL&n=N   N fetches one after another: how many worked, and
#                     the first error's code
#   /post?u=URL       a POST with a JSON body, the reply's body
from wasi_http import HTTPError, fetch


def one(u, **kw):
    try:
        r = fetch(u, **kw)
    except HTTPError as e:
        return {"ok": False, "error": str(e), "code": e.code}
    body = r.text()
    return {"ok": True, "status": r.status_code, "body": body[:200], "len": len(body), "url": r.url,
            "redirected": r.redirected, "type": r.headers.get("content-type")}


def handle(request):
    u = request.query.get("u")
    n = int(request.query.get("n", "1"))
    if request.path == "/one":
        return one(u)
    if request.path == "/many":
        rs = [one(u) for _ in range(n)]
        bad = next((r for r in rs if not r["ok"]), None)
        ok = sum(r["ok"] for r in rs)
        return {"ok": ok, "failed": n - ok, "code": bad and bad["code"], "error": bad and bad["error"]}
    if request.path == "/post":
        return one(u, method="POST", body={"k": 1})
    return None
