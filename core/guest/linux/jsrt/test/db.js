// The module of guest/db.sh's tenants: the function's own SQL database
// (env.DB, through the node's db task), at most 32 database calls a
// request. Each route answers JSON the test reads.
//
//   /setup                 CREATE TABLE IF NOT EXISTS kv (k PRIMARY KEY, v)
//   /put?k=K&v=V           INSERT OR REPLACE: its meta
//   /get?k=K               first(): the row, or null; and first("v")
//   /count                 SELECT count(*), sum(length(v))
//   /types                 a row of each kind of value, read back
//   /batch?ok=1            a batch of three inserts; with ok=0 the third
//                          fails, and none of the three is kept
//   /together?n=N          N inserts at once (Promise.all): each answered
//   /many?n=N              N reads in a row: how many worked, the error
//   /refused               BEGIN, PRAGMA writable_schema, ATTACH: refused
//   /raw                   raw() with column names
//   /fill?from=A&n=N       N rows of 1000 random bytes into big, keys A+1..A+N
//   /big                   big's rows and their bytes (a scan of all of it)
//   /bigget?k=K            one row of big by its key: its length
//   /call?fn=F&path=P      call function F (call=) at path P: its status
//                          and JSON
//   /hello                 no database: {ok: true}
//
// A call that fails answers {ok: false, error, kind}.
const D = (env) => env.DB;

function failed(e) {
  return { ok: false, error: String(e && e.message), kind: e && e.kind, retryable: !!(e && e.retryable) };
}

async function route(url, env) {
  const p = url.searchParams;
  const db = D(env);
  switch (url.pathname) {
    case "/setup": {
      const r = await db.prepare("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v)").run();
      return { ok: r.success };
    }
    case "/put": {
      const r = await db.prepare("INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)").bind(p.get("k"), p.get("v")).run();
      return { ok: true, meta: r.meta };
    }
    case "/get": {
      const row = await db.prepare("SELECT k, v FROM kv WHERE k = ?").bind(p.get("k")).first();
      const v = await db.prepare("SELECT v FROM kv WHERE k = ?").bind(p.get("k")).first("v");
      return { ok: true, row, v };
    }
    case "/count": {
      const r = await db.prepare("SELECT count(*) AS n, coalesce(sum(length(v)), 0) AS bytes FROM kv").first();
      return { ok: true, n: r.n, bytes: r.bytes };
    }
    case "/types": {
      await db.prepare("CREATE TABLE IF NOT EXISTS t (i, r, s, b, n, f)").run();
      await db.prepare("DELETE FROM t").run();
      const blob = new Uint8Array([0, 1, 2, 254, 255]);
      await db.prepare("INSERT INTO t VALUES (?, ?, ?, ?, ?, ?)").bind(-42, 2.5, "héllo ✓", blob, null, true).run();
      const row = await db.prepare("SELECT i, r, s, b, n, f, typeof(b) AS tb FROM t").first();
      return { ok: true, i: row.i, r: row.r, s: row.s, b: Array.from(row.b), bIsBytes: row.b instanceof Uint8Array, n: row.n, f: row.f, tb: row.tb };
    }
    case "/batch": {
      const good = p.get("ok") === "1";
      const tag = p.get("tag") || "b";
      const ins = db.prepare("INSERT INTO kv (k, v) VALUES (?, ?)");
      const stmts = [ins.bind(tag + "1", "x"), ins.bind(tag + "2", "y"), good ? ins.bind(tag + "3", "z") : ins.bind(tag + "1", "duplicate")];
      const rs = await db.batch(stmts);
      return { ok: true, n: rs.length, changes: rs.map((r) => r.meta.changes) };
    }
    case "/together": {
      const n = Number(p.get("n"));
      const ins = db.prepare("INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)");
      const rs = await Promise.all(Array.from({ length: n }, (_, i) => ins.bind(`t${i}`, `together ${i}`).run()));
      return { ok: true, answered: rs.length, changes: rs.reduce((a, r) => a + r.meta.changes, 0) };
    }
    case "/many": {
      const n = Number(p.get("n"));
      let done = 0, error = null;
      for (let i = 0; i < n; i++) {
        try {
          await db.prepare("SELECT 1").first();
          done++;
        } catch (e) {
          error = error || String(e.message);
        }
      }
      return { ok: done, failed: n - done, error };
    }
    case "/refused": {
      const out = {};
      for (const [name, sql] of [["begin", "BEGIN"], ["pragma", "PRAGMA writable_schema = 1"], ["attach", "ATTACH 'x' AS y"]]) {
        try {
          await db.prepare(sql).run();
          out[name] = "ran";
        } catch (e) {
          out[name] = e.kind;
        }
      }
      return { ok: true, ...out };
    }
    case "/fill": {
      await db.prepare("CREATE TABLE IF NOT EXISTS big (k INTEGER PRIMARY KEY, v BLOB)").run();
      const r = await db
        .prepare("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < ?2) INSERT INTO big SELECT ?1 + x, randomblob(1000) FROM n")
        .bind(Number(p.get("from")), Number(p.get("n")))
        .run();
      return { ok: r.success, changes: r.meta.changes };
    }
    case "/big": {
      const r = await db.prepare("SELECT count(*) AS n, sum(length(v)) AS bytes FROM big").first();
      return { ok: true, n: r.n, bytes: r.bytes };
    }
    case "/bigget": {
      const r = await db.prepare("SELECT length(v) AS len FROM big WHERE k = ?").bind(Number(p.get("k"))).first();
      return { ok: true, len: r && r.len };
    }
    case "/call": {
      const r = await call(p.get("fn"), p.get("path"));
      return { ok: true, status: r.status, body: await r.json() };
    }
    case "/hello":
      return { ok: true, hello: "from a function without a database" };
    case "/raw": {
      const r = await db.prepare("SELECT k, v FROM kv WHERE k IN ('a', 'b') ORDER BY k").raw({ columnNames: true });
      return { ok: true, raw: r };
    }
  }
  return { ok: false, error: `no route ${url.pathname}` };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    let body;
    try {
      body = await route(url, env);
    } catch (e) {
      body = failed(e);
    }
    return new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });
  },
};
