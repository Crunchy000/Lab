// The module of guest/fetch.sh's tenants: outgoing requests (fetch) from a
// request, through the node's egress task, at most the tenant's fetch=
// a request. Each route answers JSON the test reads.
//
//   /one?u=URL           one fetch: its status, body (its first 200
//                        characters), length, url, redirected
//   /many?u=URL&n=N      N fetches one after another: how many worked, and
//                        the first error's code
//   /par?u=URL&n=N       N fetches at once: the same
//   /post?u=URL          a POST with a JSON body, the reply's body
async function one(u, init) {
  try {
    const r = await fetch(u, init);
    const body = await r.text();
    return { ok: true, status: r.status, body: body.length > 200 ? body.slice(0, 200) : body, len: body.length, url: r.url, redirected: r.redirected, type: r.headers.get("content-type") };
  } catch (e) {
    return { ok: false, error: String(e && e.message), code: e && e.code };
  }
}

function tally(results) {
  const ok = results.filter((r) => r.ok).length;
  const bad = results.find((r) => !r.ok);
  return { ok, failed: results.length - ok, code: bad ? bad.code : null, error: bad ? bad.error : null };
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const u = url.searchParams.get("u");
    const n = Number(url.searchParams.get("n") || "1");
    let out;
    if (url.pathname === "/one") {
      out = await one(u);
    } else if (url.pathname === "/many") {
      const rs = [];
      for (let i = 0; i < n; i++) rs.push(await one(u));
      out = tally(rs);
    } else if (url.pathname === "/par") {
      out = tally(await Promise.all(Array.from({ length: n }, () => one(u))));
    } else if (url.pathname === "/post") {
      out = await one(u, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ k: 1 }) });
    } else {
      return new Response("not found\n", { status: 404 });
    }
    return new Response(JSON.stringify(out), { headers: { "content-type": "application/json" } });
  },
};
