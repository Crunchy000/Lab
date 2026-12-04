// Worker resets in the Kubernetes lab. Planned: kubectl drain evicts a
// node's pods through PodDisruptionBudgets (refused evictions are retried),
// docker restart reboots the node, kubectl uncordon lets pods back.
// Unplanned: docker stop takes a node down; the control plane marks it
// NotReady and taints it, evicts its pods after their tolerationSeconds,
// replacements start elsewhere, a ReadWriteOnce volume waits (Multi-Attach)
// until it is force-detached, and the data is still there; docker start
// brings the node back. Also --force deletion, the out-of-service taint,
// and a node restart that restarts its pods' containers in place.
// Usage: node test/kube-nodes.mjs web/core.wasm web/rbox-p3.p3b web/python.p3b web/ruby.p3b
import { readFileSync } from "node:fs";
import { compileP3 } from "../web/p3.js";
import { makeTasks } from "../web/task.js";
import { inlineNode } from "../web/kube/node.js";
import { makeLab } from "../web/kube/cli.js";
import { diskIo, SAMPLE_FILES, SAMPLE_DIRS } from "../web/kube/samples.js";
import { WORKERS, NODE_GRACE_MS, DETACH_MS } from "../web/kube/cluster.js";
import { lintYaml } from "../web/kube/lint.js";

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
async function run(line, stdin = new Uint8Array()) {
  const [cmd, ...args] = line.match(/'[^']*'|"[^"]*"|\S+/g).map((w) => w.replace(/^['"]|['"]$/g, ""));
  const r = await lab.commands[cmd](args, stdin);
  return { code: r.code, out: dec.decode(r.stdout), err: dec.decode(r.stderr) };
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const curl = async (url, extra = "") => (await run(`curl -s ${extra} ${url}`)).out;
const live = (app) => lab.cluster.list("Pod", "demo").filter((p) => p.metadata.labels?.app === app && !p.metadata.deletionTimestamp);
const onNode = (n) => lab.cluster.list("Pod").filter((p) => p.spec.nodeName === n);
async function until(f, ms, step = 250) {
  const end = Date.now() + ms;
  for (;;) { const v = await f(); if (v || Date.now() > end) return v; await sleep(step); }
}

for (const d of SAMPLE_DIRS) await sh.exec(["mkdir", "-p", d]);
for (const [p, c] of Object.entries(SAMPLE_FILES)) await sh.put(p, enc.encode(c));

// yamllint knows PodDisruptionBudgets.
let r = await run("yamllint k8s/resilience");
report(r.code === 0, "yamllint: the budgets are clean", r.out + r.err);
const lint = (t) => lintYaml(t).map((p) => `${p.line}:${p.severity}:${p.message}`).join("\n");
const dep = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  replicas: 2\n  selector:\n    matchLabels:\n      app: web\n  template:\n    metadata:\n      labels:\n        app: web\n    spec:\n      containers:\n        - name: c\n          image: x:1\n---\n";
let l = lint(dep + "apiVersion: policy/v1\nkind: PodDisruptionBudget\nmetadata:\n  name: b\nspec:\n  minAvailable: 2\n  selector:\n    matchLabels:\n      app: web\n");
report(/minAvailable: 2 allows no disruption: kubectl drain will wait forever/.test(l), "yamllint: a budget that allows no disruption", l);
l = lint(dep + "apiVersion: policy/v1\nkind: PodDisruptionBudget\nmetadata:\n  name: b\nspec:\n  minAvailable: 1\n  maxUnavailable: 1\n  selector:\n    matchLabels:\n      app: wbe\n");
report(/not both/.test(l) && /protects nothing/.test(l), "yamllint: both limits set, a selector that matches no Deployment", l);

// The apps: hello-py (3 replicas), hello-rb (2), the guestbook (1, a claim).
for (const app of ["hello-py", "hello-rb", "guestbook"]) {
  r = await run(`docker build -t registry.lab/${app}:v1 k8s/${app}`);
  if (r.code) report(false, `docker build ${app}`, r.out + r.err);
  await run(`docker push registry.lab/${app}:v1`);
}
await run("kubectl apply -f k8s/manifests");
await run("kubectl create secret generic guestbook-admin -n demo --from-literal=token=s3cret");
// The guestbook tolerates a lost node for 3 s instead of the default 20.
const gb = SAMPLE_FILES["k8s/guestbook/k8s.yaml"].replace("    spec:\n      containers:", "    spec:\n      tolerations:\n        - key: node.kubernetes.io/unreachable\n          operator: Exists\n          effect: NoExecute\n          tolerationSeconds: 3\n      containers:");
await sh.put("k8s/gb.yaml", enc.encode(gb));
r = await run("kubectl apply -f k8s/gb.yaml");
for (const d of ["hello-py", "hello-rb", "guestbook"]) {
  r = await run(`kubectl rollout status deploy/${d} -n demo --timeout=60s`);
  if (r.code) report(false, `rollout ${d}`, r.out + r.err);
}
r = await run("kubectl get pods -n demo -l app=hello-py -o jsonpath={.items[0].spec.tolerations}");
report(/"node.kubernetes.io\/unreachable","operator":"Exists","effect":"NoExecute","tolerationSeconds":20/.test(r.out) && /not-ready/.test(r.out), "pods get the default tolerations for a lost node", r.out);
r = await run("kubectl apply -f k8s/resilience");
report(/poddisruptionbudget.policy\/hello-py created/.test(r.out), "kubectl apply: PodDisruptionBudgets", r.out + r.err);
await lab.cluster.settle(2000);
r = await run("kubectl get pdb -n demo");
report(/hello-py\s+2\s+N\/A\s+1/.test(r.out) && /hello-rb\s+N\/A\s+1\s+1/.test(r.out), "kubectl get pdb: one disruption allowed for each", r.out);

// ------------------------------------------------------------- planned --
const N = live("hello-py")[0].spec.nodeName;
await sh.put("k8s/solo.yaml", enc.encode(`apiVersion: v1\nkind: Pod\nmetadata:\n  name: solo\n  namespace: demo\nspec:\n  nodeName: ${N}\n  containers:\n    - name: web\n      image: registry.lab/hello-py:v1\n`));
await run("kubectl apply -f k8s/solo.yaml");
await lab.cluster.settle(3000);
r = await run(`kubectl drain ${N}`);
report(r.code === 1 && r.out === `node/${N} cordoned\n` && /cannot delete Pods that declare no controller \(use --force to override\): demo\/solo/.test(r.err), "drain refuses a pod no controller would replace", r.out + r.err);
r = await run("kubectl get nodes");
report(new RegExp(`${N}\\s+Ready,SchedulingDisabled`).test(r.out), "…but the node is cordoned", r.out);
// A budget that allows nothing: drain retries, then gives up.
await sh.put("k8s/strict.yaml", enc.encode(SAMPLE_FILES["k8s/resilience/pdb.yaml"].replace("minAvailable: 2 ", "minAvailable: 3 ")));
await run("kubectl apply -f k8s/strict.yaml");
r = await run(`kubectl drain ${N} --force --timeout=7s`);
report(r.code === 1 && /evicting pod demo\/solo/.test(r.out) && /Warning: deleting Pods that declare no controller: demo\/solo/.test(r.err) && /error when evicting pods\/"hello-py-[\w-]+" -n "demo" \(will retry after 5s\): Cannot evict pod as it would violate the pod's disruption budget\./.test(r.err) && /global timeout reached: 7s/.test(r.err), "a budget that allows no disruption holds drain until its timeout", r.out + r.err);
r = await run("kubectl describe pdb hello-py -n demo");
report(/Allowed disruptions:\s+0/.test(r.out) && /CannotEvict/.test(r.out), "describe pdb: no disruptions allowed, the refused evictions", r.out);
// The real budget: one at a time.
r = await run("kubectl apply -f k8s/resilience");
r = await run(`kubectl drain ${N} --force`);
report(r.code === 0 && /pod\/hello-py-[\w-]+ evicted/.test(r.out) && r.out.endsWith(`node/${N} drained\n`), "drain with the budget: evicted, drained", r.out + r.err);
r = await run("kubectl rollout status deploy/hello-py -n demo --timeout=30s");
report(r.code === 0 && live("hello-py").every((p) => p.spec.nodeName !== N) && !onNode(N).some((p) => !p.metadata.deletionTimestamp), "hello-py is back to 3 ready pods, none on the drained node", r.out + r.err + JSON.stringify(live("hello-py").map((p) => p.spec.nodeName)));
r = await run(`docker restart ${N}`);
report(r.code === 0 && r.out === N + "\n", "docker restart: the node reboots", r.out + r.err);
r = await run(`kubectl uncordon ${N}`);
r = await run("kubectl get nodes");
report(new RegExp(`${N}\\s+Ready\\s`).test(r.out) && !/NotReady/.test(r.out), "uncordoned: every node Ready", r.out);
r = await run("docker ps");
report(WORKERS.every((w) => r.out.includes(w)) && /kindest\/node/.test(r.out), "docker ps lists the cluster's nodes, as kind runs them", r.out);

// ----------------------------------------------------------- unplanned --
await run("curl -s -X POST -d text=before http://guestbook.lab.test/sign");
const old = live("guestbook")[0];
const G = old.spec.nodeName;
const gonePy = live("hello-py").filter((p) => p.spec.nodeName === G).length;
r = await run(`docker stop ${G}`);
report(r.code === 0 && r.out === G + "\n", `docker stop ${G}: the guestbook's node goes down`, r.out + r.err);
r = await run("kubectl get nodes");
report(new RegExp(`${G}\\s+Ready`).test(r.out), "at first the control plane does not know", r.out);
r = await run("docker ps");
report(!r.out.includes(G) && (await run("docker ps -a")).out.match(new RegExp(`Exited \\(137\\).*${G}`)), "docker ps -a: the node's container exited", r.out);
await sleep(NODE_GRACE_MS + 500);
r = await run("kubectl get nodes");
report(new RegExp(`${G}\\s+NotReady`).test(r.out), "after its heartbeats stop: NotReady", r.out);
r = await run(`kubectl describe node ${G}`);
report(/Taints:\s+node.kubernetes.io\/unreachable:NoSchedule/.test(r.out) && /node.kubernetes.io\/unreachable:NoExecute/.test(r.out) && /Ready\s+Unknown.*NodeStatusUnknown\s+Kubelet stopped posting node status\./.test(r.out) && /NodeNotReady/.test(r.out), "describe node: Unknown, unreachable taints, the event", r.out);
r = await run("kubectl get pods -n demo -l app=guestbook");
report(/0\/1/.test(r.out), "its pods are no longer ready", r.out);
const fresh = await until(() => live("guestbook").find((p) => p.metadata.uid !== old.metadata.uid && p.spec.nodeName), 8000);
r = await run("kubectl get pods -n demo -l app=guestbook -o wide");
report(fresh && fresh.spec.nodeName !== G && new RegExp(`${old.metadata.name}\\s+0/1\\s+Terminating`).test(r.out), "after its tolerationSeconds: evicted, Terminating, a replacement elsewhere", r.out);
r = await run(`kubectl describe pod ${old.metadata.name} -n demo`);
report(/TaintManagerEviction\s.*Marking for deletion Pod demo\//.test(r.out), "the eviction event", r.out);
await sleep(1500);
r = await run(`kubectl describe pod ${fresh?.metadata.name} -n demo`);
report(/ContainerCreating/.test(r.out) && /FailedAttachVolume.*Multi-Attach error for volume "pvc-/.test(r.out), "the replacement waits: its ReadWriteOnce volume is still attached to the lost node", r.out);
r = await run("kubectl rollout status deploy/guestbook -n demo --timeout=30s");
let api = JSON.parse(await curl("http://guestbook.lab.test/api"));
report(r.code === 0 && api.pod === fresh?.metadata.name && api.entries.includes("before"), "force-detached: the guestbook is back on another node, its entries intact", r.out + r.err + JSON.stringify(api));
r = await run(`kubectl describe pod ${fresh?.metadata.name} -n demo`);
report(/SuccessfulAttachVolume/.test(r.out), "describe: SuccessfulAttachVolume", r.out);
// hello-py's pods there tolerate it for the default 20 s.
r = await run("kubectl rollout status deploy/hello-py -n demo --timeout=40s");
report(r.code === 0 && live("hello-py").length === 3 && live("hello-py").every((p) => p.spec.nodeName !== G), `hello-py's ${gonePy} pod(s) there are replaced after the default 20 s`, r.out + r.err);
r = await run(`docker start ${G}`);
await lab.cluster.settle(3000);
r = await run("kubectl get pods -A");
report(!/Terminating/.test(r.out) && new RegExp(`${G}\\s+Ready`).test((await run("kubectl get nodes")).out), "docker start: Ready again, and the pods it held are deleted", r.out);

// A node restart without a drain: its pods' containers restart in place.
const rb = live("hello-rb")[0], X = rb.spec.nodeName;
r = await run(`docker restart ${X}`);
await lab.cluster.settle(5000);
await run("kubectl rollout status deploy/hello-rb -n demo --timeout=20s");
r = await run(`kubectl get pod ${rb.metadata.name} -n demo`);
report(new RegExp(`${rb.metadata.name}\\s+1/1\\s+Running\\s+1\\s`).test(r.out), "a restarted node restarts its pods' containers (RESTARTS 1)", r.out);

// A pod stuck on a lost node: --force; the out-of-service taint.
const Y = live("hello-py")[0].spec.nodeName;
await run(`docker stop ${Y}`);
const stuck = onNode(Y).filter((p) => p.metadata.namespace === "demo")[0];
r = await run(`kubectl delete pod ${stuck.metadata.name} -n demo --force --grace-period=0`);
report(r.code === 0 && /Warning: Immediate deletion does not wait/.test(r.err) && !lab.cluster.get("Pod", "demo", stuck.metadata.name), "kubectl delete --force removes a pod its lost node can't confirm", r.out + r.err);
await sleep(NODE_GRACE_MS + 500);
r = await run(`kubectl taint nodes ${Y} node.kubernetes.io/out-of-service=nodeshutdown:NoExecute`);
report(r.out === `node/${Y} tainted\n`, "kubectl taint: out-of-service", r.out + r.err);
await sleep(600);
report(!onNode(Y).length, "out-of-service: the lost node's pods are deleted at once", JSON.stringify(onNode(Y).map((p) => p.metadata.name)));
r = await run(`kubectl taint nodes ${Y} node.kubernetes.io/out-of-service=nodeshutdown:NoExecute-`);
report(r.out === `node/${Y} untainted\n`, "kubectl taint ...-: untainted", r.out + r.err);
await run(`docker start ${Y}`);
r = await run("kubectl rollout status deploy/hello-py -n demo --timeout=30s");
report(r.code === 0, "and hello-py is whole again", r.out + r.err);

console.log(bad ? `${bad} failed` : "all passed");
lab.stop?.();
process.exit(bad ? 1 : 0);
