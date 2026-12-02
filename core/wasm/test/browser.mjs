// Containers talking to each other, in a real browser: several Go
// containers alive at once on one core, each suspended in poll_oneoff while
// another runs (WebAssembly JSPI, Chrome 137+). The pages in test/browser/
// are served with web/ and check themselves; this opens each in headless
// Chromium and fails unless it reaches its last line and the checks hold.
//
// Usage: node test/browser.mjs        (needs `playwright`, and the Go wasm
//        files from go/build.sh kubectl)
import { createServer } from "node:http";
import { createReadStream, existsSync, statSync } from "node:fs";
import { join, extname } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const here = fileURLToPath(new URL(".", import.meta.url));
const roots = [join(here, "browser"), join(here, "..", "web")];
const types = { ".wasm": "application/wasm", ".js": "text/javascript", ".html": "text/html" };
// (require, not import: honours NODE_PATH, so a global playwright works)
const { chromium } = createRequire(import.meta.url)("playwright");

const srv = createServer((q, s) => {
  const rel = q.url.split("?")[0];
  const f = roots.map((r) => join(r, rel)).find((p) => existsSync(p) && statSync(p).isFile());
  if (!f) { s.writeHead(404); return s.end(); }
  s.writeHead(200, { "content-type": types[extname(f)] ?? "application/octet-stream" });
  createReadStream(f).pipe(s);
});
await new Promise((r) => srv.listen(0, r));
const port = srv.address().port;
const browser = await chromium.launch();

// page, then [what the output must contain]
const checks = [
  ["net.html", [
    "JSPI: function function",
    "server exit 0",
    "client1 exit 0",
    "hello /one from 10.0.0.1:8080",
    "hello /two from 10.0.0.1:8080",
    "connect: Connection refused",
  ]],
  ["svc.html", [
    "dns failed (WASI errno 63)",
    "hello v1 from hello-2 (10.244.0.2), request 2",
    "hello v1 from hello-3 (10.244.0.3), request 2",
    "hello v1 from hello-4 (10.244.0.4), request 2",
    "dial tcp 10.244.0.2:8080: connect: Connection refused",
  ]],
  ["apiserver.html", [
    "apiserver is serving",
    "deployment.apps/web created",
    "kube-system       Active",
  ]],
  ["kube.html", [
    "Server Version: v1.34.0-miniapi",
    "pod/web created",
    "db     1/1     Running",
    'pod "web" deleted',
  ]],
];
let bad = 0;
for (const [page, want] of checks) {
  if (page === "apiserver.html" && !existsSync(join(here, "..", "web", "images", "kube-apiserver.wasm"))) { console.log("skip apiserver.html (no web/images/kube-apiserver.wasm: go/build-cluster.sh)"); continue; }
  if (page === "kube.html" && !existsSync(join(here, "..", "web", "kubectl.wasm"))) { console.log("skip kube.html (no web/kubectl.wasm)"); continue; }
  const p = await browser.newPage();
  p.on("pageerror", (e) => console.log("pageerror:", e.message));
  await p.goto(`http://localhost:${port}/${page}`);
  await p.waitForFunction(() => /DONE|ERROR/.test(document.getElementById("o").textContent), null, { timeout: 120000 }).catch(() => {});
  const out = await p.textContent("#o");
  const missing = want.filter((w) => !out.includes(w));
  console.log(`${missing.length || /ERROR/.test(out) ? "FAIL" : "ok  "} ${page}\n${out.replace(/^/gm, "     ")}`);
  if (missing.length || /ERROR/.test(out)) { bad++; console.log("     missing:", missing); }
  await p.close();
}
await browser.close();
srv.close();
if (bad) process.exit(1);
console.log("browser containers: PASS");
