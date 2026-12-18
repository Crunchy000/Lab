// The module of guest/objects.sh's tenants: the tenant's own object
// storage (env.OBJECTS, through the node's objects task), at most the
// tenant's obj= calls a request. Each route answers JSON the test reads.
//
//   /put?k=KEY&v=TEXT[&ct=TYPE][&match=ETAG|&absent=1]   put: its fields, or
//                         {stored: false} when the condition was not met
//   /putbig?k=KEY&n=N     put N bytes (i & 255 at byte i)
//   /get?k=KEY            get: found, body (or, with &sum=1, its length and
//                         a checksum), etag, size, type
//   /head?k=KEY           head: found, etag, size
//   /del?k=KEY            delete
//   /list?[prefix=P][&cursor=C][&limit=N][&delim=/]   one page
//   /all?prefix=P&limit=N every page, one after another: the keys, the pages
//   /many?n=N&k=KEY       N heads in a row: how many worked, the first error
//
// A call that fails answers {ok: false, error, status, code}.
const O = (env) => env.OBJECTS;

function failed(e) {
  return { ok: false, error: String(e && e.message), status: e && e.status, code: e && e.code };
}

function fields(o) {
  return o && { ok: true, found: true, key: o.key, etag: o.etag, httpEtag: o.httpEtag, size: o.size, type: o.httpMetadata.contentType || null, uploaded: o.uploaded.toISOString() };
}

async function route(url, env) {
  const p = url.searchParams;
  const k = p.get("k");
  switch (url.pathname) {
    case "/put": {
      const opts = {};
      if (p.get("ct")) opts.httpMetadata = { contentType: p.get("ct") };
      if (p.get("match")) opts.onlyIf = { etagMatches: p.get("match") };
      if (p.get("absent")) opts.onlyIf = { etagDoesNotMatch: "*" };
      const o = await O(env).put(k, p.get("v"), opts);
      return o ? Object.assign(fields(o), { stored: true }) : { ok: true, stored: false };
    }
    case "/putbig": {
      const n = Number(p.get("n"));
      const b = new Uint8Array(n);
      for (let i = 0; i < n; i++) b[i] = i & 255;
      return Object.assign(fields(await O(env).put(k, b)), { stored: true });
    }
    case "/get": {
      const o = await O(env).get(k);
      if (!o) return { ok: true, found: false };
      const out = fields(o);
      if (p.get("sum")) {
        const b = await o.bytes();
        let s = 0;
        let good = true;
        for (let i = 0; i < b.length; i++) {
          s = (s + b[i]) >>> 0;
          if (b[i] !== (i & 255)) good = false;
        }
        Object.assign(out, { len: b.length, sum: s, pattern: good });
      } else {
        out.body = await o.text();
      }
      return out;
    }
    case "/head": {
      const o = await O(env).head(k);
      return o ? fields(o) : { ok: true, found: false };
    }
    case "/del":
      await O(env).delete(k);
      return { ok: true };
    case "/list": {
      const opts = {};
      if (p.get("prefix")) opts.prefix = p.get("prefix");
      if (p.get("cursor")) opts.cursor = p.get("cursor");
      if (p.get("limit")) opts.limit = Number(p.get("limit"));
      if (p.get("delim")) opts.delimiter = p.get("delim");
      const l = await O(env).list(opts);
      return { ok: true, keys: l.objects.map((o) => o.key), sizes: l.objects.map((o) => o.size), prefixes: l.delimitedPrefixes, truncated: l.truncated, cursor: l.cursor || null };
    }
    case "/all": {
      const keys = [];
      let cursor;
      let pages = 0;
      for (;;) {
        const l = await O(env).list({ prefix: p.get("prefix"), limit: Number(p.get("limit")), cursor });
        pages++;
        keys.push(...l.objects.map((o) => o.key));
        if (!l.truncated) break;
        cursor = l.cursor;
      }
      return { ok: true, keys, pages };
    }
    case "/many": {
      const n = Number(p.get("n"));
      let ok = 0;
      let bad = null;
      for (let i = 0; i < n; i++) {
        try {
          await O(env).head(k);
          ok++;
        } catch (e) {
          bad = bad || failed(e);
        }
      }
      return { ok, failed: n - ok, error: bad && bad.error, code: bad && bad.code };
    }
    default:
      return null;
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    let out;
    try {
      out = await route(url, env);
    } catch (e) {
      out = failed(e);
    }
    if (out === null) return new Response("not found\n", { status: 404 });
    return new Response(JSON.stringify(out), { headers: { "content-type": "application/json" } });
  },
};
