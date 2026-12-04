// The Kubernetes lab under Node: build the sample images with the lab's
// docker, push them, apply the manifests, and call the apps through a
// service, a NodePort, a pod IP and the Gateway; scale, roll out a new
// image, roll back, drain a node, and the usual mistakes (an image that was
// never pushed, a crashing container, a wrong targetPort, a route from
// another namespace). Every container process is a task on a core.
// Usage: node test/kube.mjs web/core.wasm web/rbox-p3.p3b web/python.p3b web/ruby.p3b
import { readFileSync } from "node:fs";
import { compileP3 } from "../web/p3.js";
import { makeTasks } from "../web/task.js";
import { inlineNode } from "../web/kube/node.js";
import { makeLab } from "../web/kube/cli.js";
import { diskIo, SAMPLE_FILES, SAMPLE_DIRS } from "../web/kube/samples.js";
import { WORKERS } from "../web/kube/cluster.js";
import { makeContainer, cgiRequest, baseDisk } from "../web/kube/runtime.js";

const [coreP, rboxP, pyP, rbP] = process.argv.slice(2).length ? process.argv.slice(2) : ["web/core.wasm", "web/rbox-p3.p3b", "web/python.p3b", "web/ruby.p3b"];
const enc = new TextEncoder(), dec = new TextDecoder();
const coreModule = await WebAssembly.compile(readFileSync(coreP));
const files = { rbox: rboxP, python: pyP, ruby: rbP };
const compiled = {};
const bundles = (n) => (compiled[n] ??= compileP3(readFileSync(files[n])));
const sh = await makeTasks(coreModule, await bundles("rbox"));
const runners = Object.fromEntries(WORKERS.map((w) => [w, inlineNode(w, coreModule, bundles)]));
const lab = makeLab({ runners, buildNode: inlineNode("build", coreModule, bundles), io: diskIo((a) => sh.exec(a)) });

let bad = 0;
function report(ok, what, detail = "") {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}${ok ? "" : "\n" + String(detail).replace(/^/gm, "     ")}`);
  if (!ok) bad++;
}
async function run(line) {
  const [cmd, ...args] = line.match(/'[^']*'|"[^"]*"|\S+/g).map((w) => w.replace(/^['"]|['"]$/g, ""));
  const r = await lab.commands[cmd](args, new Uint8Array());
  return { code: r.code, out: dec.decode(r.stdout), err: dec.decode(r.stderr) };
}
const t0 = performance.now();

for (const d of SAMPLE_DIRS) await sh.exec(["mkdir", "-p", d]);
for (const [p, c] of Object.entries(SAMPLE_FILES)) await sh.put(p, enc.encode(c));

// Images.
let r = await run("docker build -t registry.lab/hello-py:v1 k8s/hello-py");
report(r.code === 0 && /naming to registry\.lab\/hello-py:v1/.test(r.out), "docker build (FROM python, WORKDIR, COPY, ENV, EXPOSE, CMD)", r.out + r.err);
r = await run("podman build -t registry.lab/hello-rb:v1 k8s/hello-rb");
report(r.code === 0, "podman build (FROM ruby)", r.out + r.err);
r = await run("docker images");
report(/registry\.lab\/hello-py\s+v1/.test(r.out) && /registry\.lab\/hello-rb\s+v1/.test(r.out), "docker images lists both", r.out);
r = await run("docker run --rm registry.lab/hello-py:v1 python -c 'import os; print(os.getcwd(), sorted(os.listdir()))'");
report(r.out.trim() === "/app ['app.py']", "docker run: a command in the image, in its WORKDIR", r.out + r.err);
await sh.exec(["mkdir", "-p", "k8s/run", "k8s/crash"]);
await sh.put("k8s/run/Dockerfile", enc.encode("FROM python\nRUN mkdir -p /data && echo built > /data/x\nRUN python -c \"open('/data/y','w').write(open('/data/x').read().upper())\"\nCMD cat /data/y\n"));
r = await run("buildah bud -t runtest k8s/run");
const r2 = await run("docker run --rm runtest");
report(r.code === 0 && r2.out === "BUILT\n", "RUN steps are tasks; their files stay in the image (shell-form CMD)", r.out + r.err + r2.out + r2.err);
r = await run("docker build -t bad k8s/nothere");
report(r.code !== 0 && /no such file/.test(r.err), "docker build without a Dockerfile fails", r.err);

// yamllint.
r = await run("yamllint k8s/manifests");
report(r.code === 0 && /4 files checked, no problems/.test(r.out), "yamllint: the sample manifests are clean", r.out + r.err);
await sh.put("k8s/bad.yaml", enc.encode("apiVersion: v1\nkind: Deployment\nmetadata:\n  name: Bad_Name\nspec:\n  replica: 2\n  selector:\n    matchLabels:\n      app: a\n  template:\n    metadata:\n      labels:\n        app: b\n    spec:\n      containers:\n        - name: web\n          image: registry.lab/x:v1\n          env:\n            - name: PORT\n              value: 8080\n---\nkind: Service\napiVersion: v1\nmetadata:\n  name: s\nspec:\n  ports:\n    - port: 80\n   bad: 1\n"));
r = await run("yamllint k8s/bad.yaml");
r.out = r.out.replace(/\x1b\[\d+m/g, "");
report(r.code === 1 && /1:1 .*Deployment is in apiVersion apps\/v1/.test(r.out) && /4:3 .*not a valid name/.test(r.out) && /6:3 .*unknown field "replica".*did you mean "replicas"/.test(r.out) && /12:7 .*selector wants app=a/.test(r.out) && /20:15 .*env values are strings/.test(r.out) && /29:\d+ .*error .*\(syntax\)/.test(r.out),
  "yamllint: api version, name, unknown field, selector against labels, a number where a string is needed, a syntax error in the second document", r.out + r.err);
await sh.exec(["rm", "k8s/bad.yaml"]);

// Deploy before pushing: ErrImagePull.
r = await run("kubectl apply -f k8s/manifests");
report(r.code === 0 && /namespace\/demo created/.test(r.out) && /deployment\.apps\/hello-py created/.test(r.out) && /httproute\.gateway\.networking\.k8s\.io\/hello-rb created/.test(r.out), "kubectl apply -f DIR (multi-document YAML)", r.out + r.err);
await lab.cluster.settle(3000);
r = await run("kubectl get pods -n demo");
report(/ErrImagePull|ImagePullBackOff/.test(r.out), "pods of an image not in the registry: ErrImagePull", r.out);

r = await run("docker push registry.lab/hello-py:v1");
report(r.code === 0 && /Pushed/.test(r.out), "docker push to the lab registry", r.out + r.err);
await run("docker push registry.lab/hello-rb:v1");
r = await run("kubectl rollout status deployment/hello-py -n demo --timeout=60s");
report(r.code === 0 && /successfully rolled out/.test(r.out), "kubectl rollout status (after the push, the back-off retry pulls it)", r.out + r.err);
r = await run("kubectl rollout status deploy/hello-rb -n demo --timeout=60s");
report(r.code === 0, "hello-rb rolled out", r.out + r.err);

r = await run("kubectl get pods -n demo -o wide");
const nodesUsed = new Set([...r.out.matchAll(/lab-worker\d?/g)].map((m) => m[0]));
report((r.out.match(/Running/g) ?? []).length === 5 && nodesUsed.size === 3, "5 pods Running, spread over 3 worker nodes", r.out);

// Requests.
r = await run("curl -s http://hello-py.demo/");
report(/^Hello from hello-py on pod hello-py-/.test(r.out), "curl a service by DNS name (Python pod)", r.out + r.err);
r = await run("curl -s http://hello-py.demo.svc.cluster.local/api?x=1");
let j = null; try { j = JSON.parse(r.out); } catch {}
report(j?.query === "x=1" && WORKERS.includes(j?.node), "the full DNS name, a query string, env from fieldRef", r.out + r.err);
const pods = new Set();
for (let i = 0; i < 6; i++) pods.add(JSON.parse((await run("curl -s hello-py.demo/api")).out).pod);
report(pods.size === 3, "the service spreads requests over the 3 endpoints", [...pods].join(" "));
r = await run("curl -s -X POST -d name=lab http://hello-py.demo/api");
report(JSON.parse(r.out || "{}").body === "name=lab" && JSON.parse(r.out).method === "POST", "POST with a body (stdin of the task)", r.out + r.err);
r = await run("curl -i http://hello-rb.lab.test/");
report(/^HTTP\/1\.1 200 OK/.test(r.out) && /Ruby 3\.4/.test(r.out), "through the Gateway: the Ruby app on its own hostname", r.out + r.err);
r = await run("curl -s http://hello-py.lab.test/healthz");
report(r.out === "ok\n", "the Python app on its own hostname", r.out + r.err);
r = await run("curl -s -o /dev/null -w %{http_code} http://hello-py.lab.test/missing");
report(r.out === "404", "the app's own 404 through the gateway", r.out + r.err);
r = await run("curl -s -H 'Accept: text/html' http://hello-rb.lab.test/");
const css = await run("curl -s http://hello-py.lab.test/style.css");
report(/^<!doctype html>/.test(r.out) && /<h1>Hello from hello-rb<\/h1>/.test(r.out) && /href="\/style\.css"/.test(r.out) && /\.card/.test(css.out), "a browser's Accept: text/html gets an HTML page, with its stylesheet", r.out + r.err + css.out);
await sh.put("k8s/rewrite.yaml", enc.encode("apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata:\n  name: legacy\n  namespace: demo\nspec:\n  parentRefs:\n    - name: lab-gateway\n  hostnames: [legacy.lab.test]\n  rules:\n    - matches:\n        - path: {type: PathPrefix, value: /rb}\n      filters:\n        - type: URLRewrite\n          urlRewrite:\n            path: {type: ReplacePrefixMatch, replacePrefixMatch: /}\n      backendRefs:\n        - name: hello-rb\n          port: 80\n"));
await run("kubectl apply -f k8s/rewrite.yaml");
await lab.cluster.settle();
r = await run("curl -s http://legacy.lab.test/rb/api");
report(/"ruby":"3\.4/.test(r.out), "an HTTPRoute URLRewrite: /rb/api rewritten to /api on the Ruby service", r.out + r.err);
const podIp = lab.cluster.list("Pod", "demo").find((p) => p.metadata.name.startsWith("hello-rb")).status.podIP;
r = await run(`curl -s http://${podIp}:8080/api`);
report(/"ruby":"3\.4/.test(r.out), "curl a pod IP and container port", r.out + r.err);
r = await run(`curl http://${podIp}:9999/`);
report(r.code === 7, "a port nothing listens on: connection refused (exit 7)", r.err);
r = await run("curl http://nope.demo/");
report(r.code === 6, "an unknown name: could not resolve host (exit 6)", r.err);
r = await run("http hello-py.demo/api a=1 n:=2");
report(/HTTP\/1\.1 200 OK/.test(r.out) && /"a=1"|"body": "\{/.test(r.out), "http (HTTPie style) posts JSON", r.out + r.err);

// Logs and exec.
r = await run("kubectl logs deploy/hello-py -n demo");
report(/GET \/healthz 200/.test(r.out), "kubectl logs: the app's own stderr per request", r.out + r.err);
const pyPod = lab.cluster.list("Pod", "demo").find((p) => p.metadata.name.startsWith("hello-py")).metadata.name;
r = await run(`kubectl exec ${pyPod} -n demo -- ls`);
report(r.out === "app.py\n", "kubectl exec runs a command in the pod's container (its WORKDIR)", r.out + r.err);

// Scale, update, undo.
r = await run("kubectl scale deploy/hello-py -n demo --replicas=1");
await lab.cluster.settle();
r = await run("kubectl get deploy hello-py -n demo");
report(/hello-py\s+1\/1/.test(r.out), "kubectl scale down to 1", r.out + r.err);
await sh.put("k8s/hello-py/app.py", enc.encode(SAMPLE_FILES["k8s/hello-py/app.py"].replaceAll("Hello from", "Howdy from")));
await run("docker build -t registry.lab/hello-py:v2 k8s/hello-py");
await run("docker push registry.lab/hello-py:v2");
r = await run("kubectl set image deployment/hello-py web=registry.lab/hello-py:v2 -n demo");
const rs = await run("kubectl rollout status deployment/hello-py -n demo --timeout=60s");
r = await run("curl -s hello-py.demo");
report(rs.code === 0 && /^Howdy from/.test(r.out), "build :v2, set image, rolling update", rs.out + r.out + r.err);
await run("kubectl rollout undo deployment/hello-py -n demo");
await run("kubectl rollout status deployment/hello-py -n demo --timeout=60s");
r = await run("curl -s hello-py.demo");
report(/^Hello from/.test(r.out), "kubectl rollout undo", r.out + r.err);

// Drain a node.
await run("kubectl scale deploy/hello-py -n demo --replicas=3");
await run("kubectl rollout status deployment/hello-py -n demo --timeout=60s");
r = await run("kubectl drain lab-worker2");
await lab.cluster.settle();
await run("kubectl rollout status deployment/hello-py -n demo --timeout=60s");
const on2 = lab.cluster.list("Pod", "demo").filter((p) => p.spec.nodeName === "lab-worker2" && !p.metadata.deletionTimestamp);
report(/drained/.test(r.out) && on2.length === 0, "kubectl drain: the node's pods are rescheduled elsewhere", r.out + r.err);
await run("kubectl uncordon lab-worker2");

// Mistakes.
await sh.put("k8s/crash/Dockerfile", enc.encode("FROM python\nEXPOSE 8080\nCMD [\"python\", \"-c\", \"raise SystemExit('boom')\"]\n"));
await run("docker build -t registry.lab/crash:v1 k8s/crash");
await run("docker push registry.lab/crash:v1");
await run("kubectl create deployment crash --image=registry.lab/crash:v1 -n demo");
await lab.cluster.settle(5000);
r = await run("kubectl get pods -n demo -l app=crash");
const lg = await run("kubectl logs deploy/crash -n demo");
report(/CrashLoopBackOff|Error/.test(r.out) && /boom/.test(lg.out), "a crashing server: CrashLoopBackOff, and its error in kubectl logs", r.out + lg.out + lg.err);
await sh.put("k8s/bad-svc.yaml", enc.encode("apiVersion: v1\nkind: Service\nmetadata:\n  name: wrong-port\n  namespace: demo\nspec:\n  selector:\n    app: hello-py\n  ports:\n    - port: 80\n      targetPort: 5000\n"));
await run("kubectl apply -f k8s/bad-svc.yaml");
await lab.cluster.settle();
r = await run("curl -v wrong-port.demo");
report(r.code === 7 && /no container listening on port 5000/.test(r.err), "a Service with the wrong targetPort: refused, and -v says why", r.err);
await run("kubectl create namespace other");
await sh.put("k8s/other-route.yaml", enc.encode("apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata:\n  name: sneaky\n  namespace: other\nspec:\n  parentRefs:\n    - name: lab-gateway\n      namespace: demo\n  hostnames: [sneaky.lab.test]\n  rules:\n    - backendRefs:\n        - name: x\n          port: 80\n"));
await run("kubectl apply -f k8s/other-route.yaml");
await lab.cluster.settle();
r = await run("kubectl get httproute sneaky -n other -o jsonpath={.status.parents[0].conditions[0].reason}");
report(r.out === "NotAllowedByListeners", "a route from another namespace is not allowed by a Same-namespace listener", r.out + r.err);

// Process pods.
r = await run("kubectl run once --image=python --restart=Never -n demo -- python -c 'print(6*7)'");
await lab.cluster.settle();
r = await run("kubectl logs once -n demo");
const st = await run("kubectl get pod once -n demo");
report(r.out === "42\n" && /Completed/.test(st.out), "a process pod (no port): runs once, output in kubectl logs, Completed", r.out + r.err + st.out);

// Describe, get all, yaml, delete namespace.
r = await run("kubectl describe deploy hello-py -n demo");
report(/RollingUpdateStrategy/.test(r.out) && /ScalingReplicaSet/.test(r.out), "kubectl describe deployment (with events)", r.out.slice(0, 400));
r = await run("kubectl get all -n demo");
report(/deployment\.apps\/hello-py/.test(r.out) && /service\/hello-rb/.test(r.out), "kubectl get all", r.out);
r = await run("kubectl get svc hello-py -n demo -o yaml");
report(/clusterIP: 10\.96\./.test(r.out), "kubectl get -o yaml", r.out.slice(0, 300));
r = await run("kubectl get gtw -n demo");
report(/lab-gateway\s+lab\s+172\.18\.255\.\d+\s+True/.test(r.out), "kubectl get gateway: address, Programmed", r.out);
r = await run("curl -s http://registry.lab/v2/_catalog");
report(JSON.parse(r.out).repositories.includes("hello-py"), "the registry's /v2/_catalog", r.out);
r = await run("kubectl delete namespace demo");
await lab.cluster.settle();
r = await run("kubectl get pods -n demo");
report(/No resources found/.test(r.err) && !lab.cluster.get("Namespace", null, "demo"), "kubectl delete namespace removes everything in it", r.out + r.err);

// Each request to a server runs on a throwaway copy of the container's
// disk: a file one request writes is gone for the next caller. A path with
// a bad %-escape is a 400, not a crash.
{
  const node = runners[WORKERS[0]];
  const ct = makeContainer({ node, image: { config: { programs: ["rbox"], env: {}, workdir: "/" }, disk: await baseDisk(node, "rbox") } });
  const script = ["sh", "-c", "cat /tmp/seen; echo hit >> /tmp/seen; printf 'Content-Type: text/plain\\n\\nok\\n'"];
  const req = { method: "GET", url: "http://app/", headers: [] };
  const r1 = await cgiRequest(ct, script, req), r2 = await cgiRequest(ct, script, req);
  report(r1.status === 200 && r2.status === 200 && !/hit/.test(dec.decode(r2.body)), "a CGI request sees no file an earlier request wrote", dec.decode(r2.body) + dec.decode(r2.stderr ?? new Uint8Array()));
  const r3 = await cgiRequest(ct, script, { ...req, url: "http://app/%E0%A4" });
  report(r3.status === 400, "a path with a bad %-escape gets 400", String(r3.status));
}

lab.stop();
console.log(`${((performance.now() - t0) / 1000).toFixed(1)} s`);
console.log(bad ? `${bad} FAILED` : "all passed");
process.exit(bad ? 1 : 0);
