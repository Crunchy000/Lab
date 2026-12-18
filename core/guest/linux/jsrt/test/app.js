// The handler guest/jsrt.sh serves: each route checks part of the runtime.
import { Buffer } from "node:buffer";
import { createHash, createHmac } from "node:crypto";
import { gzipSync, gunzipSync } from "node:zlib";
const started = performance.now();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let served = 0;

export default {
  async fetch(request, env, ctx) {
    served++;
    const url = new URL(request.url);
    switch (url.pathname) {
      case "/":
        return new Response("hello from jsrt\n");
      case "/json":
        return Response.json({
          method: request.method,
          path: url.pathname,
          q: url.searchParams.get("q"),
          ua: request.headers.get("user-agent"),
          served,
        });
      case "/echo": {
        const body = await request.arrayBuffer();
        return new Response(body, { headers: { "content-type": request.headers.get("content-type") || "application/octet-stream", "x-length": String(body.byteLength) } });
      }
      case "/text": {
        const t = await request.text();
        return new Response(`${t.length}:${[...t].reverse().join("")}`);
      }
      case "/b64":
        return new Response(Buffer.from(await request.arrayBuffer()).toString("base64"));
      case "/sha": {
        // node:crypto and crypto.subtle over the same body.
        const b = new Uint8Array(await request.arrayBuffer());
        const subtle = Buffer.from(await crypto.subtle.digest("SHA-256", b)).toString("hex");
        return Response.json({
          sha256: createHash("sha256").update(b).digest("hex"),
          subtle,
          hmac: createHmac("sha512", env.GREETING).update(b).digest("base64"),
        });
      }
      case "/gzip": {
        // A gzip body in, its gzip back out, with node:zlib.
        const b = gunzipSync(new Uint8Array(await request.arrayBuffer()));
        return new Response(gzipSync(b), { headers: { "content-encoding": "gzip", "x-plain-length": String(b.length) } });
      }
      case "/ws": {
        // A WebSocket: a greeting, then each message back; "n" is how many
        // came, "close" closes (4000), "throw" throws in the listener.
        if (request.headers.get("upgrade") !== "websocket") return new Response("a WebSocket handshake, please\n", { status: 426 });
        const [client, server] = Object.values(new WebSocketPair());
        server.accept();
        let n = 0;
        server.addEventListener("message", async (ev) => {
          n++;
          if (ev.data === "n") server.send(String(n));
          else if (ev.data === "close") server.close(4000, "asked to close");
          else if (ev.data === "throw") throw new Error("asked to throw in a listener");
          else if (ev.data === "later") { await sleep(20); server.send("later " + n); }
          else server.send(ev.data);
        });
        server.addEventListener("close", (ev) => console.log(`js: socket closed ${ev.code} ${ev.wasClean} after ${n} messages`));
        server.send(`hello from jsrt, ${served}`);
        const offered = (request.headers.get("sec-websocket-protocol") || "").split(",").map((s) => s.trim());
        const headers = offered.includes("echo") ? { "sec-websocket-protocol": "echo", "x-app": "jsrt" } : { "x-app": "jsrt" };
        return new Response(null, { status: 101, webSocket: client, headers });
      }
      case "/ws/plain":
        // A WebSocket's Response to a request that is no handshake: a 500.
        { const p = new WebSocketPair(); p[1].accept(); return new Response(null, { status: 101, webSocket: p[0] }); }
      case "/sleep": {
        // Requests overlap: each waits on its own timer.
        const ms = Number(url.searchParams.get("ms") || 50);
        const t = performance.now();
        await sleep(ms);
        return Response.json({ slept: Math.round(performance.now() - t) });
      }
      case "/apis": {
        const enc = new TextEncoder().encode("héllo €");
        const dec = new TextDecoder().decode(enc);
        const rnd = crypto.getRandomValues(new Uint8Array(16));
        let order = [];
        queueMicrotask(() => order.push("micro"));
        await new Promise((r) => setTimeout(() => { order.push("timer"); r(); }, 0));
        const h = new Headers({ "X-A": "1" });
        h.append("x-a", "2");
        h.append("Set-Cookie", "a=1");
        h.append("Set-Cookie", "b=2");
        const u = new URL("../b/c?x=1 2#f", "https://Example.COM:443/a/d");
        return Response.json({
          enc: enc.length, dec, rnd: rnd.some((x) => x !== 0), uuid: /^[0-9a-f-]{36}$/.test(crypto.randomUUID()),
          order: order.join(","), headers: [...h].map((p) => p.join("=")).join(";"),
          url: u.href, origin: u.origin, b64: btoa("hi!"), unb64: atob("aGkh"),
          env: env.GREETING || null, big: (2n ** 70n).toString(), clone: structuredClone({ a: [1] }).a[0],
          math: [Math.sqrt(2), Math.hypot(3, 4), Math.floor(-2.5), Math.cbrt(27), Math.trunc(-0.5) === 0],
        });
      }
      case "/headers":
        return new Response(null, {
          status: 204,
          headers: [["x-one", "1"], ["set-cookie", "s=1"], ["set-cookie", "t=2"]],
        });
      case "/status":
        return new Response("teapot\n", { status: 418, statusText: "I'm a teapot" });
      case "/redirect":
        return Response.redirect("https://example.com/elsewhere", 307);
      case "/throw":
        throw new Error("thrown on purpose");
      case "/reject":
        return Promise.reject(new Error("rejected on purpose"));
      case "/notresponse":
        return "a string, not a Response";
      case "/spin":
        // Runs past the runtime's limit: interrupted, answered 500.
        for (;;) {}
      case "/hang":
        // Never answers: the runtime answers 504 after its deadline.
        return new Promise(() => {});
      case "/wait":
        ctx.waitUntil(sleep(10));
        return new Response("ok\n");
      case "/rand":
        return Response.json({ served, math: Math.random(), uuid: crypto.randomUUID() });
      case "/info":
        return Response.json({ served, up: Math.round(performance.now() - started) });
      default:
        return new Response("not found\n", { status: 404 });
    }
  },
};
