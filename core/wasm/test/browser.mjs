// Tasks that need a real browser: cooperative threads, each a suspended
// WebAssembly JSPI call (Chrome 137+), and tasks in a worker: stopped at the
// time limit by fuel, or (built without fuel) by killing the worker. The pages in test/browser/ are served
// with web/ and check themselves; this opens each in headless Chromium and
// fails unless it reaches its last line and the checks hold.
//
// Usage: node test/browser.mjs        (needs `playwright`,
//        web/threads-p3.p3b from p3/threads/build.sh, and
//        web/compat-p{1,2}.p3b from p3/compat/build.sh)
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
  ["tasks.html", [
    "fuel: spin exit 134 not killed time limit",
    "fuel: a task beside it finished while it spun",
    "service: spin still running after 1 s | beside it 0,0 correct",
    "no fuel: spin exit 137 killed",
    "no fuel: next exit 0 correct",
    "next exit 0 total 1998000 order [3, 2, 1, 0] returns [0, 10, 20, 30]",
    "three at once 0,0,0 all correct",
  ]],
  ["compat.html", [
    "p1 two sleeps slept", "p1 two sleeps", "overlapped",
    "p1 tree deep file 9 true / b / 0 / NotFound",
    "p2 tree deep file 9 true / b / 0 / NotFound",
  ]],
  ["threads.html", [
    "exit 0 total 1998000 order [3, 2, 1, 0] returns [0, 10, 20, 30]",
    "exec exit 134",
    "limit exit 0 spawned 63 threads, then: operation would block | joined 63",
  ]],
];
let bad = 0;
for (const [page, want] of checks) {
  if ((page === "threads.html" || page === "tasks.html") && !existsSync(join(here, "..", "web", "threads-p3.p3b"))) { console.log(`skip ${page} (no web/threads-p3.p3b)`); continue; }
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
console.log("browser tasks: PASS");
