// The module of guest/calls.sh's registry tenants: calls to the tenant's
// other functions (call), each through the node's egress task, which
// routes it and retries what cannot have reached the function yet. Every
// tenant runs this module; each route answers what the test reads.
//
//   /call?to=NAME&p=PATH[&m=METHOD&b=BODY]   one call: its status, body,
//                       content type, x-callee field; or the error's code
//   /many?to=NAME&n=N   N calls to NAME's /whoami one after another: how
//                       many worked, and the first error's code
//   /par?to=NAME&p=PATH&n=N   N calls at once: the same
//   /whoami             (called) the method, Host, path and body it got,
//                       status 201, x-callee: yes
//   /slow               (called) answers after a second
//   /chain              (called) a call of its own, to leaf's /whoami
//   /flaky?u=URL        (called) asks URL (the host's switch) whether to
//                       end its run without answering (spins until the
//                       core ends it, run_cpu_ms=), else "survived"
async function one(name, path, init) {
  try {
    const r = await call(name, path, init);
    const body = await r.text();
    return { ok: true, status: r.status, body: body.slice(0, 300), type: r.headers.get("content-type"), x: r.headers.get("x-callee") };
  } catch (e) {
    return { ok: false, error: String(e && e.message), code: e && e.code };
  }
}

function tally(results) {
  const ok = results.filter((r) => r.ok).length;
  const bad = results.find((r) => !r.ok);
  return { ok, failed: results.length - ok, code: bad ? bad.code : null, error: bad ? bad.error : null };
}

const json = (o) => new Response(JSON.stringify(o), { headers: { "content-type": "application/json" } });

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const q = url.searchParams;
    const n = Number(q.get("n") || "1");
    switch (url.pathname) {
      case "/call": {
        const init = {};
        if (q.get("m")) init.method = q.get("m");
        if (q.get("b")) init.body = q.get("b");
        return json(await one(q.get("to"), q.get("p") || "/", init));
      }
      case "/many": {
        const rs = [];
        for (let i = 0; i < n; i++) rs.push(await one(q.get("to"), "/whoami"));
        return json(tally(rs));
      }
      case "/par":
        return json(tally(await Promise.all(Array.from({ length: n }, () => one(q.get("to"), q.get("p") || "/whoami")))));
      case "/whoami": {
        const body = await request.text();
        return new Response(`${request.method} host=${request.headers.get("host")} path=${url.pathname}${url.search} body=${body}`, { status: 201, headers: { "x-callee": "yes" } });
      }
      case "/slow":
        await new Promise((r) => setTimeout(r, 1000));
        return new Response("slow");
      case "/chain":
        return json({ via: request.headers.get("host"), leaf: await one("leaf", "/whoami") });
      case "/flaky": {
        if ((await (await fetch(q.get("u"))).text()) === "crash") for (;;) {}
        return new Response("survived");
      }
      default:
        return new Response("not found\n", { status: 404 });
    }
  },
};
