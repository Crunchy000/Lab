// Script mode (no listener): guest/jsrt.sh checks each "js:" line.
const t0 = performance.now();
const log = [];
setTimeout(() => log.push("t20"), 20);
setTimeout(() => log.push("t0"), 0);
const cancelled = setTimeout(() => log.push("cancelled"), 5);
clearTimeout(cancelled);
queueMicrotask(() => log.push("micro"));
Promise.resolve().then(() => log.push("then"));
let ticks = 0;
const iv = setInterval(() => { if (++ticks === 3) clearInterval(iv); }, 5);
log.push("sync");

let sum = 0;
for (let i = 0; i < 1000000; i++) sum += i;
console.log("js: engine", typeof globalThis.Atomics, sum, (2n ** 64n).toString(), "axc".replace(/x/, "-"));
console.log("js: format %s=%d %j", "n", 42, { a: [1, "b"] }, new Map([[1, 2]]));

await new Promise((r) => setTimeout(r, 40));
console.log("js: order", log.join(","), "ticks", ticks);

const enc = new TextEncoder().encode("€ and \u{1F600}");
let fatal = "no";
try { new TextDecoder("utf-8", { fatal: true }).decode(new Uint8Array([0xff])); } catch (e) { fatal = e.name; }
console.log("js: text", enc.length, new TextDecoder().decode(enc), fatal);
const u = new URL("/p/../q?a=1&b=two%20words#h", "https://Host.Example:8443/x/y");
u.searchParams.append("c", "3 4");
console.log("js: url", u.href, u.searchParams.get("b"), [...new URLSearchParams({ x: "1", y: "2" }).keys()].join(""));
const r = new Response(JSON.stringify({ ok: true }), { status: 201, headers: { "X-Y": "z" } });
console.log("js: response", r.status, r.ok, r.headers.get("x-y"), r.headers.get("content-type"), (await r.json()).ok);
const req = new Request("http://a.example/x", { method: "post", body: "hi" });
console.log("js: request", req.method, req.url, await req.text());
console.log("js: random", crypto.getRandomValues(new Uint32Array(4)).length, crypto.randomUUID().length);
{
  const { Buffer: B } = await import("node:buffer");
  const b = Buffer.from("héllo wörld");
  const c = Buffer.concat([b, Buffer.from([0x21])]);
  const n = Buffer.alloc(8);
  n.writeUInt32BE(0xdeadbeef, 0);
  n.writeInt16LE(-2, 4);
  console.log("js: buffer", B === Buffer, Buffer.isBuffer(c), c.length, c.toString("base64"), c.toString("hex").slice(0, 10),
    Buffer.from("aGVsbG8=", "base64").toString(), n.readUInt32BE(0).toString(16), n.readInt16LE(4), c.subarray(1, 3).toString("latin1").length,
    c instanceof Uint8Array, Buffer.byteLength("€"), Buffer.compare(Buffer.from("a"), Buffer.from("b")),
    c.indexOf("wö"), c.includes("zz"), c.equals(Buffer.concat([b, Buffer.from("!")])), JSON.stringify(Buffer.from([1, 2])), Buffer.isBuffer(c.slice(0, 2)));
}
{
  const url = await import("node:url");
  const u = new URL("https://user:pw@EXAMPLE.com:443/a/./b/../c?z=1&a=2#frag");
  const sp = new URLSearchParams("b=2&a=1&a=3");
  sp.sort();
  console.log("js: node:url", url.URL === URL, u.href, u.hostname, url.domainToUnicode("xn--espaol-zwa.com"),
    url.pathToFileURL("/tmp/a b.txt").href, url.fileURLToPath("file:///tmp/a%20b.txt"), sp.toString(), sp.size,
    URL.canParse("nope"), new URL("?q=1", "http://h/p").href);
}
{
  const nc = await import("node:crypto");
  const hex = (b) => Buffer.from(b).toString("hex");
  const S = crypto.subtle;
  const data = new TextEncoder().encode("abc");
  const key = await S.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = await S.encrypt({ name: "AES-GCM", iv }, key, data);
  const opened = new TextDecoder().decode(await S.decrypt({ name: "AES-GCM", iv }, key, sealed));
  const ec = await S.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const sig = await S.sign({ name: "ECDSA", hash: "SHA-256" }, ec.privateKey, data);
  const hk = await S.importKey("raw", new TextEncoder().encode("key"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = hex(await S.sign("HMAC", hk, new TextEncoder().encode("The quick brown fox jumps over the lazy dog")));
  let bad = "no";
  await S.digest("SHA-0", data).catch((e) => { bad = e.name; });
  console.log("js: crypto", nc.createHash("sha256").update("abc").digest("hex"),
    nc.createHmac("sha256", "key").update("The quick brown fox jumps over the lazy dog").digest("hex") === mac,
    nc.createHash("md5").update("").digest("base64"), hex(await S.digest("SHA-1", data)), opened,
    await S.verify({ name: "ECDSA", hash: "SHA-256" }, ec.publicKey, sig, data), bad,
    nc.randomBytes(16).length, nc.randomUUID() !== crypto.randomUUID(), nc.webcrypto === crypto);
}
{
  const z = await import("node:zlib");
  const text = Buffer.from("jsrt ".repeat(2000) + "end");
  const rt = (c, d, o) => d(c(text, o)).equals(text);
  const gz = z.gzipSync(text, { level: 9 });
  const two = Buffer.concat([z.gzipSync("ab"), z.gzipSync("cd")]);
  let bad = "no", long = "no";
  try { z.inflateSync(Buffer.from("not deflate")); } catch (e) { bad = e.message; }
  try { z.gunzipSync(gz, { maxOutputLength: 100 }); } catch (e) { long = e.name; }
  const cb = await new Promise((res) => z.deflate(text, (err, out) => res(err ? String(err) : z.inflateSync(out).length)));
  console.log("js: zlib", rt(z.deflateSync, z.inflateSync), rt(z.deflateRawSync, z.inflateRawSync), rt(z.gzipSync, z.gunzipSync),
    rt(z.brotliCompressSync, z.brotliDecompressSync, { level: 5 }), rt(z.zstdCompressSync, z.zstdDecompressSync),
    gz.length < 100, gz[0] === 0x1f && gz[1] === 0x8b, z.gunzipSync(two).toString(), bad, long, cb);
}
{
  const { EventEmitter } = await import("node:events");
  const path = (await import("node:path")).default;
  const util = await import("node:util");
  const { StringDecoder } = await import("node:string_decoder");
  const fs = await import("node:fs");
  const os = await import("os");
  const e = new EventEmitter();
  const got = [];
  e.on("x", (a) => got.push(a));
  e.once("x", (a) => got.push(`once${a}`));
  e.emit("x", 1);
  e.emit("x", 2);
  const et = new EventTarget();
  et.addEventListener("ping", (ev) => got.push(ev.type));
  et.dispatchEvent(new Event("ping"));
  const sd = new StringDecoder("utf8");
  const euro = Buffer.from("€");
  const parts = sd.write(euro.subarray(0, 1)) + "|" + sd.write(euro.subarray(1)) + sd.end();
  let unsupported = "no";
  try { fs.readFileSync("/etc/passwd"); } catch (err) { unsupported = err.code; }
  const sleepCb = (ms, cb) => setTimeout(() => cb(null, ms), ms);
  console.log("js: node", got.join(","), e.listenerCount("x"),
    path.join("/a/b", "../c", "./d.txt"), path.resolve("x/y", "..", "z"), path.relative("/a/b/c", "/a/d"),
    path.extname("f.tar.gz"), path.basename("/p/q.js", ".js"), JSON.stringify(path.parse("/home/u/f.txt")),
    util.format("%s=%d", "n", 7), util.isDeepStrictEqual({ a: [1, { b: 2 }] }, { a: [1, { b: 2 }] }), await util.promisify(sleepCb)(5),
    util.types.isPromise(Promise.resolve()), parts, unsupported, fs.existsSync("/x"), os.platform(), os.EOL === "\n",
    process.env.GREETING === undefined ? "noenv" : "env", typeof process.nextTick, (await import("node:path")).default === path);
}
console.error("js: to stderr");
Promise.reject(new Error("nobody catches this"));
console.log(`js: done in ${Math.round(performance.now() - t0)} ms`);
