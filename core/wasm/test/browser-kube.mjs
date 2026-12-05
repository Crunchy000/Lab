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
const web = process.env.WEB_DIR ?? join(here, "..", "web");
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
// A stand-in PyPI for `pip install` in the terminal (no network in tests).
const { zip } = await import("../web/kube/pip.js");
const labWheel = Buffer.from(await zip([{ name: "labhello/__init__.py", data: new TextEncoder().encode("GREETING = 'hi from a wheel'\n") }, { name: "labhello-1.0.dist-info/METADATA", data: new TextEncoder().encode("Metadata-Version: 2.1\nName: labhello\nVersion: 1.0\n\n") }]));
const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
await page.route("https://pypi.org/pypi/labhello/json", (r) => r.fulfill({ contentType: "application/json", headers: { "access-control-allow-origin": "*" }, body: JSON.stringify({ info: { name: "labhello" }, releases: { "1.0": [{ filename: "labhello-1.0-py3-none-any.whl", packagetype: "bdist_wheel", url: "https://files.pythonhosted.org/labhello-1.0-py3-none-any.whl", size: labWheel.length, digests: {}, yanked: false }] } }) }));
await page.route("https://files.pythonhosted.org/labhello-1.0-py3-none-any.whl", (r) => r.fulfill({ contentType: "application/octet-stream", headers: { "access-control-allow-origin": "*" }, body: labWheel }));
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
// Tap a command button of a course stage (by id) and wait for the prompt.
async function tap(label, stage) {
  if (stage) {
    const ok = await lab((id) => { const c = window.__demo.course; const i = c.stages.findIndex((s) => s.id === id); c.go(i); return c.at === i; }, stage);
    if (!ok) report(false, `the course opens stage ${stage}`, await lab(() => window.__demo.course.done.join(",")));
  }
  await page.locator("#cmds button[data-act=cmd]", { hasText: label }).first().click();
  await page.waitForFunction(() => !window.__demo.busy, null, { timeout: 120_000 });
}
// The editor lints YAML as you type.
await type("edit k8s/manifests/hello-py.yaml");
await page.waitForFunction(() => /no problems/.test(document.querySelector("#ed-lint").textContent), null, { timeout: 15_000 });
await lab(() => { const e = window.__demo.editor; e.set(e.text.replace("replicas: 3", "replica: three").replace("app: hello-py\n  template", "app: other\n  template"), "yaml"); });
await page.waitForFunction(() => /error/.test(document.querySelector("#ed-lint").textContent), null, { timeout: 15_000 }).catch(() => {});
const lint = await lab(() => ({ st: document.querySelector("#ed-lint").title, marks: document.querySelectorAll(".cm-lint-marker").length }));
report(/unknown field "replica"/.test(lint.st) && /selector wants app=other/.test(lint.st) && lint.marks >= 2, "the editor lints YAML as you type: marks in the gutter, problems in the status bar", JSON.stringify(lint));
if (process.argv[2]) await page.screenshot({ path: process.argv[2].replace(/(\.png)?$/, "-lint.png") });
// The course: a stage, its goal, Next locked until the goal is met.
const s1 = await lab(() => ({ title: document.querySelector(".cs-title")?.textContent, next: document.querySelector(".cs-next")?.disabled, locked: [...document.querySelectorAll(".cs-dot")].slice(1).every((d) => d.disabled), n: document.querySelectorAll(".cs-dot").length }));
report(s1.title === "Build and push images" && s1.next === true && s1.locked && s1.n >= 11, "the course starts at stage 1, Next and later stages locked", JSON.stringify(s1));
await tap("build", "build");
report(await lab(() => window.__lab.engine.catalog().join(",")) === "hello-py,hello-rb", "tap build: both apps built and pushed to the registry");
await page.waitForFunction(() => document.querySelector(".cs-goal.met") && !document.querySelector(".cs-next").disabled, null, { timeout: 5000 }).catch(() => {});
const s2 = await lab(() => ({ met: !!document.querySelector(".cs-goal.met"), ticks: document.querySelectorAll(".cs-goal li.ok").length, next: document.querySelector(".cs-next")?.textContent }));
report(s2.met && s2.ticks === 2 && s2.next === "Next: Deploy with manifests", "the goal is detected from the registry: both checks met, Next unlocked", JSON.stringify(s2));
await page.locator(".cs-next").click();
await tap("yamllint", "deploy");
await tap("kubectl apply", "deploy");
let r = await cmd("kubectl rollout status deploy/hello-py -n demo --timeout=90s");
const r2 = await cmd("kubectl rollout status deploy/hello-rb -n demo --timeout=90s");
report(r.code === 0 && r2.code === 0, "kubectl apply, then both deployments roll out (python and ruby fetched by the node workers)", r.out + r.err + r2.out + r2.err);
r = await cmd("kubectl get pods -n demo -o wide");
report(new Set(r.out.match(/lab-worker\d?/g)).size === 3, "pods on all three worker nodes", r.out);
const pods = new Set();
for (let i = 0; i < 6; i++) { const x = await cmd("curl -s hello-py.demo/api"); try { pods.add(JSON.parse(x.out).pod); } catch { pods.add("bad: " + x.out + x.err); } }
report(pods.size === 3 && ![...pods].some((p) => p.startsWith("bad")), "a service spreads requests over its three pods", [...pods].join("\n"));
r = await cmd("curl -s http://hello-rb.lab.test/");
report(/Hello from hello-rb/.test(r.out), "through the Gateway to Ruby, on its own hostname", r.out + r.err);

// The browser tab: a page from a pod, in a sandboxed frame.
await tap("browse hello-py", "open");
const fr = page.frameLocator(".br-frame");
await fr.locator("h1").waitFor({ timeout: 30_000 });
const shown = await lab(() => ({ tab: document.querySelector("#tab-browser").getAttribute("aria-selected"), doc: document.querySelector(".br-frame").srcdoc, sandbox: document.querySelector(".br-frame").getAttribute("sandbox"), st: document.querySelector(".br-st").textContent }));
const h1 = await fr.locator("h1").textContent();
const bg = await fr.locator(".card").evaluate((e) => getComputedStyle(e).borderTopWidth);
report(shown.tab === "true" && h1 === "Hello from hello-py" && bg === "8px" && !/<link/i.test(shown.doc) && /Content-Security-Policy/.test(shown.doc) && shown.sandbox === "allow-scripts allow-forms" && /^200/.test(shown.st),
  "browse: the Python app's page in the Browser tab, its stylesheet inlined through the lab, CSP and sandbox on", JSON.stringify({ h1, bg, st: shown.st, sandbox: shown.sandbox }));
const frame = page.frames().find((f) => f !== page.mainFrame());
const probe = await frame.evaluate(async () => {
  const out = {};
  try { out.parent = parent.document ? "reached" : "?"; } catch { out.parent = "blocked"; }
  try { await fetch("/x"); out.fetch = "reached"; } catch { out.fetch = "blocked"; }
  try { localStorage.length; out.storage = "reached"; } catch { out.storage = "blocked"; }
  out.origin = origin;
  return out;
});
report(probe.parent === "blocked" && probe.fetch === "blocked" && probe.storage === "blocked" && probe.origin === "null", "the page cannot reach the demo page, its storage or the network", JSON.stringify(probe));
await fr.locator('a[href*="hello-rb"]').click();
await page.waitForFunction(() => /hello-rb\.lab\.test/.test(document.querySelector(".br-url input").value) && /^200/.test(document.querySelector(".br-st").textContent), null, { timeout: 30_000 });
report(await fr.locator("h1").textContent() === "Hello from hello-rb", "a link in the page goes through the lab to the Ruby app");
await page.locator(".br-b[data-a=back]").click();
await page.waitForFunction(() => /hello-py/.test(document.querySelector(".br-url input").value), null, { timeout: 30_000 });
await fr.locator("h1", { hasText: "hello-py" }).waitFor({ timeout: 30_000 });
report(true, "back");
const leave = page.frames().find((f) => f !== page.mainFrame());
await leave.evaluate((u) => { location.href = u; }, `http://localhost:${srv.address().port}/index.html`).catch(() => {});
await page.waitForFunction(() => /blocked/.test(document.querySelector(".br-st").textContent), null, { timeout: 10_000 }).catch(() => {});
const after = await lab(() => document.querySelector(".br-st").textContent);
report(/blocked/.test(after) && await fr.locator("h2").textContent() === "Blocked", "a script that navigates the frame out of the lab is put back", after);
await lab(() => window.__demo.showTab("cluster"));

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
const routeLinks = await lab(() => [...document.querySelectorAll("#kv-gw a[data-open]")].map((a) => a.dataset.open).join(" "));
report(/hello-py\.lab\.test/.test(routeLinks) && /hello-rb\.lab\.test/.test(routeLinks), "route hostnames in the cluster view open in the browser", routeLinks);
const view = await lab(() => ({ chips: document.querySelectorAll(".kv-pod").length, deps: document.querySelectorAll("#kv-deploy tbody tr").length, svcs: document.querySelector("#kv-svc").textContent, gw: document.querySelector("#kv-gw").textContent, reg: document.querySelector("#kv-reg").textContent }));
report(view.chips === 5 && view.deps === 2 && /hello-py/.test(view.svcs) && /lab-gateway/.test(view.gw) && /accepted/.test(view.gw) && /hello-rb/.test(view.reg), "the cluster view: 5 pods, 2 deployments, services, gateway, registry", JSON.stringify(view));
await page.waitForTimeout(200);
await page.locator("#tab-logs").click();
const logs = await lab(() => document.querySelector("#kv-log").textContent);
const onePod = await lab(() => [...document.querySelectorAll("#kv-logpod option")].map((o) => o.value).find((v) => v.includes("hello-rb")));
await page.selectOption("#kv-logpod", onePod);
await page.waitForTimeout(100);
const oneLog = await lab(() => document.querySelector("#kv-log").textContent);
report(/hello-py-\S+ GET \/api 200/.test(logs) && /GET \/healthz 200/.test(oneLog) && !/hello-py/.test(oneLog), "the log pane: every pod's lines, and one pod's from the dropdown", logs.slice(-300) + "\n---\n" + oneLog.slice(-300));
await page.selectOption("#kv-logpod", "");
await page.locator("#tab-cluster").click();
await page.selectOption("#kv-ns", "kube-system");
const sys = await lab(() => document.querySelectorAll(".kv-pod").length);
await page.selectOption("#kv-ns", "demo");
report(sys === 0, "the namespace filter");
const before = await lab(() => window.__lab.cluster.list("Pod", "demo").length);
// Stage "look": describe, logs and events; then "heal" opens.
for (const b of ["describe pod", "get log", "get events"]) await tap(b, "look");
await page.waitForTimeout(300);
const done = await lab(() => window.__demo.course.done);
report(["build", "deploy", "look"].every((x) => done.includes(x)) && done.includes("open") === true, "stages detected as done: build, deploy, open (Gateway, Service name), look", done.join(","));
await tap("delete pod", "heal");
r = await cmd("kubectl rollout status deploy/hello-py -n demo --timeout=60s");
const r3 = await cmd("kubectl rollout status deploy/hello-rb -n demo --timeout=60s");
report(r.code === 0 && r3.code === 0 && before === 5, "tap delete pod: its deployment replaces it", r.out + r3.out);
await tap("get pods", "heal");

// A worker crashes (docker stop): its Web Worker is terminated, the cluster
// view shows the core stopped and then NotReady; docker start brings it back
// and its pods run again in a fresh worker.
await page.locator("#tab-cluster").click();
r = await cmd("docker stop lab-worker3");
await page.waitForTimeout(400);
let card = await lab(() => [...document.querySelectorAll(".kv-node")].find((n) => n.textContent.includes("lab-worker3"))?.className + " | " + [...document.querySelectorAll(".kv-node")].find((n) => n.textContent.includes("lab-worker3"))?.textContent.replace(/\s+/g, " "));
report(r.code === 0 && /down/.test(card) && /core stopped/.test(card), "docker stop lab-worker3: the cluster view shows its core stopped", card);
await page.waitForFunction(() => /NotReady/.test([...document.querySelectorAll(".kv-node")].find((n) => n.textContent.includes("lab-worker3"))?.textContent ?? ""), null, { timeout: 15_000 }).catch(() => {});
card = await lab(() => [...document.querySelectorAll(".kv-node")].find((n) => n.textContent.includes("lab-worker3"))?.textContent.replace(/\s+/g, " "));
report(/NotReady/.test(card) && /unreachable:NoExecute/.test(card), "…then NotReady, tainted unreachable", card);
if (process.argv[2]) await page.screenshot({ path: process.argv[2].replace(/(\.png)?$/, "-node-down.png") });
r = await cmd("docker start lab-worker3");
await cmd("kubectl rollout status deploy/hello-py -n demo --timeout=60s");
r = await cmd("kubectl get nodes");
const onW3 = await lab(() => window.__lab.cluster.list("Pod", "demo").filter((p) => p.spec.nodeName === "lab-worker3" && !p.metadata.deletionTimestamp).map((p) => window.__lab.cluster.container(p)?.state));
report(!/NotReady/.test(r.out) && onW3.every((s) => s?.running), "docker start: Ready, and its pods run again in a new worker", r.out + JSON.stringify(onW3));

// pip in the terminal, then the package in python there.
await type("pip install labhello", 60_000);
await type("python -c 'import labhello; print(labhello.GREETING)' > pip-out.txt", 60_000);
await type("edit pip-out.txt");
const piped = await lab(() => window.__demo.editor.text);
report(piped.trim() === "hi from a wheel", "pip install in the terminal (a stand-in PyPI), then import it in python", piped);
if (process.argv[2]) {
  await page.screenshot({ path: process.argv[2] });
  await page.locator("#tab-browser").click();
  await lab(() => window.__demo.browser.open("http://hello-py.lab.test/"));
  await page.waitForTimeout(300);
  await page.locator("#tab-logs").click();
  await page.waitForTimeout(300);
  await page.screenshot({ path: process.argv[2].replace(/(\.png)?$/, "-browser.png") });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForTimeout(300);
  await page.screenshot({ path: process.argv[2].replace(/(\.png)?$/, "-phone.png"), fullPage: true });
}
// A short laptop screen: the terminal fits its pane, above the status bar.
await page.setViewportSize({ width: 1280, height: 600 });
await page.locator("#tab-terminal").click();
await page.waitForTimeout(400);
const fits = await lab(() => {
  const scr = (document.querySelector("#term .xterm-screen") ?? document.querySelector("#term")).getBoundingClientRect();
  const sb = document.querySelector("#pane-terminal .statusbar").getBoundingClientRect();
  return { screen: scr.bottom, status: sb.top, page: document.documentElement.scrollHeight };
});
report(fits.screen <= fits.status + 0.5 && fits.page <= 600, "1280x600: the terminal stops above its status bar, no page scroll", JSON.stringify(fits));
report(!errors.length, "no page errors", errors.join("\n"));
console.log(`${((Date.now() - t0) / 1000).toFixed(1)} s`);
await browser.close();
srv.close();
console.log(bad ? `${bad} FAILED` : "all passed");
process.exit(bad ? 1 : 0);
