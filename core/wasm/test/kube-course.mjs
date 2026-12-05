// The Kubernetes course's goal checks, against a real lab cluster: each
// stage's commands (as its buttons run them; `browse` as curl), then its
// checks must all be met; a stage's checks are not met before its work is
// done (pip stage: not here, it needs PyPI); and the troubleshooting stage's broken app answers once its four
// mistakes are fixed.
// Usage: node test/kube-course.mjs web/core.wasm web/rbox-p3.p3b web/python.p3b web/ruby.p3b
import { readFileSync } from "node:fs";
import { compileP3 } from "../web/p3.js";
import { makeTasks } from "../web/task.js";
import { inlineNode } from "../web/kube/node.js";
import { makeLab } from "../web/kube/cli.js";
import { diskIo, SAMPLE_FILES, SAMPLE_DIRS } from "../web/kube/samples.js";
import { WORKERS } from "../web/kube/cluster.js";
import { STAGES, labState } from "../web/kube/course.js";

const [coreP, rboxP, pyP, rbP] = process.argv.slice(2).length ? process.argv.slice(2) : ["web/core.wasm", "web/rbox-p3.p3b", "web/python.p3b", "web/ruby.p3b"];
const enc = new TextEncoder(), dec = new TextDecoder();
const coreModule = await WebAssembly.compile(readFileSync(coreP));
const files = { rbox: rboxP, python: pyP, ruby: rbP };
const compiled = {};
const bundles = (n) => (compiled[n] ??= compileP3(readFileSync(files[n])));
const sh = await makeTasks(coreModule, await bundles("rbox"));
const runners = Object.fromEntries(WORKERS.map((w) => [w, inlineNode(w, coreModule, bundles)]));
const lab = makeLab({ runners, buildNode: inlineNode("build", coreModule, bundles), io: diskIo((a) => sh.exec(a)) });
const t0 = Date.now();

let bad = 0;
function report(ok, what, detail = "") {
  console.log(`${ok ? "ok  " : "FAIL"} ${what} (${((Date.now() - t0) / 1000).toFixed(0)} s)${ok ? "" : "\n" + String(detail).replace(/^/gm, "     ")}`);
  if (!ok) bad++;
}
// The course's view of the lab: command lines run, requests answered.
const log = { lines: [], requests: [] };
const c = labState(lab, log);
const req = lab.net.request;
lab.net.request = async (r, o) => { const out = await req(r, o); log.requests.push({ url: r.url, status: out.res?.status ?? 0 }); return out; };
async function run(line) {
  log.lines.push(line);
  if (/^(edit|browse)\b/.test(line)) { if (line.startsWith("browse")) await run("curl -s " + line.slice(7)); return { code: 0, out: "" }; }
  const [cmd, ...args] = line.match(/'[^']*'|"[^"]*"|\S+/g).map((w) => w.replace(/^['"]|['"]$/g, ""));
  const k = lab.commands[cmd];
  if (!k) { const r = await sh.exec([cmd, ...args]); return { code: r.code, out: dec.decode(r.stdout) + dec.decode(r.stderr) }; }
  const r = await k(args, new Uint8Array());
  return { code: r.code, out: dec.decode(r.stdout) + dec.decode(r.stderr) };
}
const runAll = async (s) => { for (const p of s.split(";").map((x) => x.trim()).filter(Boolean)) await run(p); };
const stage = (id) => STAGES.find((s) => s.id === id);
const mem = {};
// A stage's checks, with its watch, latched as the course does.
const met = {};
function checks(id) {
  const s = stage(id), m = (mem[id] ??= {}), got = (met[id] ??= new Set());
  s.watch?.(c, m);
  s.checks.forEach((k, j) => { if (!got.has(j) && k.ok(c, m)) got.add(j); });
  return s.checks.map((k, j) => (got.has(j) ? "✓ " : "○ ") + k.text);
}
async function until(id, ms) {
  const end = Date.now() + ms;
  for (;;) {
    const l = checks(id);
    if (l.every((x) => x.startsWith("✓")) || Date.now() > end) return l;
    await new Promise((r) => setTimeout(r, 250));
  }
}
const cmd = (id, label) => { const x = stage(id).cmds.find((b) => b[1] === label)[0]; return typeof x === "function" ? x(c) : x; };
async function press(id, ...labels) { for (const l of labels) await runAll(cmd(id, l)); }
async function expectDone(id, ms = 20_000) {
  const l = await until(id, ms);
  report(l.every((x) => x.startsWith("✓")), `stage ${id}: goal met`, l.join("\n"));
}

for (const d of SAMPLE_DIRS) await sh.exec(["mkdir", "-p", d]);
for (const [p, x] of Object.entries(SAMPLE_FILES)) await sh.put(p, enc.encode(x));

report(STAGES.length >= 11 && new Set(STAGES.map((s) => s.id)).size === STAGES.length && STAGES.every((s) => s.lesson.length && s.goal && s.checks.length && s.cmds.length), "every stage has a lesson, a goal, checks and commands", STAGES.map((s) => s.id).join(","));
report(stage("deploy").ready(c) !== true && typeof stage("deploy").setup === "string", "a stage whose starting point is missing says what it needs", String(stage("deploy").ready(c)));
report(checks("build").every((x) => x.startsWith("○")), "stage build: nothing met before the work");

await press("build", "build");
await expectDone("build");
await press("deploy", "yamllint", "kubectl apply");
await run("kubectl rollout status deploy/hello-py -n demo --timeout=60s");
await run("kubectl rollout status deploy/hello-rb -n demo --timeout=60s");
await expectDone("deploy");
await press("open", "browse hello-py", "browse hello-rb", "curl api");
await expectDone("open");
await press("look", "describe pod", "get log", "get events");
await expectDone("look");

checks("heal");
await press("heal", "delete pod");
await run("kubectl rollout status deploy/hello-py -n demo --timeout=60s");
await press("heal", "scale to 5");
await run("kubectl rollout status deploy/hello-py -n demo --timeout=60s");
await expectDone("heal");
await run("kubectl scale deploy/hello-py -n demo --replicas=3");

checks("rollout");
await press("rollout", "build v2", "set image v2");
await run("kubectl rollout status deploy/hello-py -n demo --timeout=60s");
let l = checks("rollout");
report(l[0].startsWith("✓") && l[2].startsWith("○"), "stage rollout: v2 counted; the rollback not yet", l.join("\n"));
await press("rollout", "set image v9");
await new Promise((r) => setTimeout(r, 3000));
l = checks("rollout");
report(l[1].startsWith("✓") && l[2].startsWith("○"), "stage rollout: the stall seen, while it is stalled the rollback is not met", l.join("\n"));
await press("rollout", "rollout undo");
await run("kubectl rollout status deploy/hello-py -n demo --timeout=60s");
await expectDone("rollout");

await press("config", "create secret", "build guestbook", "deploy guestbook");
await run("kubectl rollout status deploy/guestbook -n demo --timeout=60s");
await run("curl -s -X POST -d text=hi http://guestbook.lab.test/sign");
checks("config");
await press("config", "kill its pod");
await run("kubectl rollout status deploy/guestbook -n demo --timeout=60s");
await expectDone("config");

await press("drain", "apply budgets", "drain");
checks("drain");
await press("drain", "reboot it", "uncordon");
await expectDone("drain");

await press("crash", "crash its node");
await new Promise((r) => setTimeout(r, 9000));
checks("crash");
await run("kubectl rollout status deploy/guestbook -n demo --timeout=60s");
checks("crash");
await press("crash", "bring it back");
await expectDone("crash", 10_000);

// The challenge: broken as shipped; fixed, it answers.
let y = await run("yamllint k8s/broken");
report(/app=hellofix/.test(y.out) && /no port 8080/.test(y.out), "stage fix: yamllint points at two of the four mistakes", y.out);
await press("fix", "apply it");
await new Promise((r) => setTimeout(r, 4000));
await run("curl -s http://fix.lab.test/");
l = checks("fix");
report(l.every((x) => x.startsWith("○")), "stage fix: the broken app does not answer", l.join("\n") + "\n" + (await run("kubectl get pods,endpoints -n demo -l app=hello-fix")).out);
const fixed = SAMPLE_FILES["k8s/broken/k8s.yaml"].replace("hello-py:v1.0", "hello-py:v1").replace("app: hellofix", "app: hello-fix").replace("targetPort: 8000", "targetPort: http").replace("port: 8080\n`", "port: 80\n`").replace(/port: 8080\n$/, "port: 80\n");
const fixes = [fixed.includes("hello-py:v1\n"), !fixed.includes("hellofix"), fixed.includes("targetPort: http"), /backendRefs:\n\s+- name: hello-fix\n\s+port: 80\n/.test(fixed)];
report(fixes.every(Boolean), "the four fixes apply to the shipped file", JSON.stringify(fixes));
await sh.put("k8s/broken/k8s.yaml", enc.encode(fixed));
await press("fix", "apply it");
await run("kubectl rollout status deploy/hello-fix -n demo --timeout=60s");
await lab.cluster.settle(2000);
await press("fix", "curl -v");
await expectDone("fix");
y = await run("yamllint k8s/broken");
report(!/error/.test(y.out), "and the fixed file lints without errors", y.out);

console.log(bad ? `${bad} failed` : "all passed");
lab.stop?.();
process.exit(bad ? 1 : 0);
