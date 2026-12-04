// The Kubernetes lab in the real demo page, in headless Chromium: the
// walkthrough typed into the terminal (build, push, apply), then checks on
// the cluster (pods spread over the three node workers), requests through
// a service and the Gateway, a long-running process pod in its own worker
// that `kubectl delete` stops, and the live cluster view.
// Usage: node test/browser-kube.mjs [screenshot.png]   (web/ built, playwright)
import { createServer } from "node:http";
import { createReadStream, existsSync, statSync } from "node:fs";
import { join, extname } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const here = fileURLToPath(new URL(".", import.meta.url));
const web = join(here, "..", "web");
const types = { ".wasm": "application/wasm", ".js": "text/javascript", ".html": "text/html", ".css": "text/css" };
const { chromium } = createRequire(import.meta.url)("playwright");
const srv = createServer((q, s) => {
  const f = join(web, q.url.split("?")[0].replace(/\/$/, "/index.html"));
  if (!f.startsWith(web) || !existsSync(f) || !statSync(f).isFile()) { s.writeHead(404); return s.end(); }
  s.writeHead(200, { "content-type": types[extname(f)] ?? "application/octet-stream" });
  createReadStream(f).pipe(s);
});
await new Promise((r) => srv.listen(0, r));
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1320, height: 1500 } });
const errors = [];
page.on("pageerror", (e) => errors.push(e.message));
await page.goto(`http://localhost:${srv.address().port}/`);
await page.waitForFunction(() => window.__demo?.ready && window.__lab, null, { timeout: 60_000 });

let bad = 0;
const report = (ok, what, detail = "") => { console.log(`${ok ? "ok  " : "FAIL"} ${what}${ok ? "" : "\n" + String(detail).replace(/^/gm, "     ")}`); if (!ok) bad++; };
// Type a line into the terminal and wait for the prompt.
async function type(line, timeout = 120_000) {
  await page.evaluate((l) => { for (const c of l) window.__demo.key(c); window.__demo.key("\r"); }, line);
  await page.waitForFunction(() => !window.__demo.busy, null, { timeout });
}
const lab = (fn, arg) => page.evaluate(fn, arg);
const cmd = (line) => lab(async (l) => {
  const [c, ...a] = l.match(/'[^']*'|\S+/g).map((w) => w.replace(/^'|'$/g, ""));
  const r = await window.__lab.commands[c](a, new Uint8Array());
  const d = new TextDecoder();
  return { code: r.code, out: d.decode(r.stdout), err: d.decode(r.stderr) };
}, line);

const t0 = Date.now();
// Tap a command button and wait for the prompt.
async function tap(label) {
  await page.locator("#cmds button", { hasText: label }).first().click();
  await page.waitForFunction(() => !window.__demo.busy, null, { timeout: 120_000 });
}
await tap("build");
report(await lab(() => window.__lab.engine.catalog().join(",")) === "hello-py,hello-rb", "tap build: both apps built and pushed to the registry");
await tap("kubectl apply");
let r = await cmd("kubectl rollout status deploy/hello-py -n demo --timeout=90s");
const r2 = await cmd("kubectl rollout status deploy/hello-rb -n demo --timeout=90s");
report(r.code === 0 && r2.code === 0, "kubectl apply, then both deployments roll out (python and ruby fetched by the node workers)", r.out + r.err + r2.out + r2.err);
r = await cmd("kubectl get pods -n demo -o wide");
report(new Set(r.out.match(/lab-worker\d?/g)).size === 3, "pods on all three worker nodes", r.out);
const pods = new Set();
for (let i = 0; i < 6; i++) { const x = await cmd("curl -s hello-py.demo/api"); try { pods.add(JSON.parse(x.out).pod); } catch { pods.add("bad: " + x.out + x.err); } }
report(pods.size === 3 && ![...pods].some((p) => p.startsWith("bad")), "a service spreads requests over its three pods", [...pods].join("\n"));
r = await cmd("curl -s http://hello.lab.test/rb");
report(/Hello from hello-rb/.test(r.out), "through the Gateway to Ruby", r.out + r.err);

// A process pod: one long task in its own worker; delete stops it.
await cmd("kubectl run ticker --image=python -n demo -- python -c 'import time\nwhile True: time.sleep(1)'");
await page.waitForTimeout(3000);
r = await cmd("kubectl get pod ticker -n demo");
report(/Running/.test(r.out), "a long-running process pod stays Running (a service task)", r.out + r.err);
r = await cmd("kubectl delete pod ticker -n demo");
await page.waitForTimeout(1500);
r = await cmd("kubectl get pods -n demo");
report(!/ticker/.test(r.out), "kubectl delete stops it (its worker is terminated)", r.out);

// The view.
await page.waitForTimeout(300);
const view = await lab(() => ({ chips: document.querySelectorAll(".kv-pod").length, deps: document.querySelectorAll("#kv-deploy tbody tr").length, svcs: document.querySelector("#kv-svc").textContent, gw: document.querySelector("#kv-gw").textContent, reg: document.querySelector("#kv-reg").textContent }));
report(view.chips === 5 && view.deps === 2 && /hello-py/.test(view.svcs) && /lab-gateway/.test(view.gw) && /accepted/.test(view.gw) && /hello-rb/.test(view.reg), "the cluster view: 5 pods, 2 deployments, services, gateway, registry", JSON.stringify(view));
await page.waitForTimeout(200);
const logs = await lab(() => document.querySelector("#kv-log").textContent);
const onePod = await lab(() => [...document.querySelectorAll("#kv-logpod option")].map((o) => o.value).find((v) => v.includes("hello-rb")));
await page.selectOption("#kv-logpod", onePod);
await page.waitForTimeout(100);
const oneLog = await lab(() => document.querySelector("#kv-log").textContent);
report(/hello-py-\S+ GET \/api 200/.test(logs) && /GET \/healthz 200/.test(oneLog) && !/hello-py/.test(oneLog), "the log pane: every pod's lines, and one pod's from the dropdown", logs.slice(-300) + "\n---\n" + oneLog.slice(-300));
await page.selectOption("#kv-logpod", "");
await page.selectOption("#kv-ns", "kube-system");
const sys = await lab(() => document.querySelectorAll(".kv-pod").length);
await page.selectOption("#kv-ns", "demo");
report(sys === 0, "the namespace filter");
const before = await lab(() => window.__lab.cluster.list("Pod", "demo").length);
await tap("delete pod");
r = await cmd("kubectl rollout status deploy/hello-py -n demo --timeout=60s");
const r3 = await cmd("kubectl rollout status deploy/hello-rb -n demo --timeout=60s");
report(r.code === 0 && r3.code === 0 && before === 5, "tap delete pod: its deployment replaces it", r.out + r3.out);
await tap("get pods");
if (process.argv[2]) {
  await page.locator(".kube").scrollIntoViewIfNeeded();
  await page.screenshot({ path: process.argv[2], fullPage: true });
}
report(!errors.length, "no page errors", errors.join("\n"));
console.log(`${((Date.now() - t0) / 1000).toFixed(1)} s`);
await browser.close();
srv.close();
console.log(bad ? `${bad} FAILED` : "all passed");
process.exit(bad ? 1 : 0);
