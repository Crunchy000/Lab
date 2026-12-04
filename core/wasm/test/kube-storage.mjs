// The Kubernetes lab's configuration and storage: ConfigMaps and Secrets as
// env and as mounted files (which follow changes), kubectl create secret,
// PersistentVolumeClaims bound by the default StorageClass, data that
// survives a pod being deleted, an emptyDir, and the mistakes (a missing
// Secret, a missing claim, a missing key), with the guestbook sample.
// Usage: node test/kube-storage.mjs web/core.wasm web/rbox-p3.p3b web/python.p3b
import { readFileSync } from "node:fs";
import { compileP3 } from "../web/p3.js";
import { makeTasks } from "../web/task.js";
import { inlineNode } from "../web/kube/node.js";
import { makeLab } from "../web/kube/cli.js";
import { diskIo, SAMPLE_FILES, SAMPLE_DIRS } from "../web/kube/samples.js";
import { WORKERS } from "../web/kube/cluster.js";
import { lintYaml } from "../web/kube/lint.js";

const [coreP, rboxP, pyP] = process.argv.slice(2).length ? process.argv.slice(2) : ["web/core.wasm", "web/rbox-p3.p3b", "web/python.p3b"];
const enc = new TextEncoder(), dec = new TextDecoder();
const coreModule = await WebAssembly.compile(readFileSync(coreP));
const files = { rbox: rboxP, python: pyP };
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
async function run(line, stdin = new Uint8Array()) {
  const [cmd, ...args] = line.match(/'[^']*'|"[^"]*"|\S+/g).map((w) => w.replace(/^['"]|['"]$/g, ""));
  const r = await lab.commands[cmd](args, stdin);
  return { code: r.code, out: dec.decode(r.stdout), err: dec.decode(r.stderr) };
}
const curl = async (url, extra = "") => (await run(`curl -s ${extra} ${url}`)).out;
const pods = (app) => lab.cluster.list("Pod", "demo").filter((p) => p.metadata.labels?.app === app && !p.metadata.deletionTimestamp);

for (const d of SAMPLE_DIRS) await sh.exec(["mkdir", "-p", d]);
for (const [p, c] of Object.entries(SAMPLE_FILES)) await sh.put(p, enc.encode(c));

// yamllint knows the new kinds.
let r = await run("yamllint k8s/guestbook/k8s.yaml");
report(r.code === 0, "yamllint: the guestbook manifest is clean", r.out + r.err);
const bad1 = lintYaml("apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\ndata:\n  token: plain text\n---\napiVersion: v1\nkind: PersistentVolumeClaim\nmetadata:\n  name: d\nspec:\n  accessModes: [ReadWriteOne]\n  resources:\n    requests:\n      storage: 1G\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: a\n      image: x:1\n      env:\n        - name: T\n          valueFrom:\n            secretKeyRef:\n              name: s\n              key: nope\n      volumeMounts:\n        - name: data\n          mountPath: /data\n").map((p) => `${p.line}:${p.severity}:${p.message}`).join("\n");
report(/6:error:Secret data is base64/.test(bad1) && /ReadWriteOne" is not an access mode.*did you mean "ReadWriteOnce"/.test(bad1) && /1G is a decimal size/.test(bad1) && /no key "nope"/.test(bad1) && /no volume named "data"/.test(bad1),
  "yamllint: base64 in a Secret, access modes, sizes, a missing key, a mount with no volume", bad1);

// The guestbook, before its Secret exists: CreateContainerConfigError.
r = await run("docker build -t registry.lab/guestbook:v1 k8s/guestbook");
report(r.code === 0, "docker build guestbook", r.out + r.err);
await run("docker push registry.lab/guestbook:v1");
for (const f of ["00-namespace.yaml", "gateway.yaml"]) await run(`kubectl apply -f k8s/manifests/${f}`);
r = await run("kubectl apply -f k8s/guestbook/k8s.yaml");
report(r.code === 0 && /configmap\/guestbook-config created/.test(r.out) && /persistentvolumeclaim\/guestbook-data created/.test(r.out), "kubectl apply: ConfigMap, PersistentVolumeClaim, Deployment", r.out + r.err);
await lab.cluster.settle(3000);
r = await run("kubectl get pvc -n demo");
report(/guestbook-data\s+Bound\s+pvc-[0-9a-f-]+\s+100Mi\s+RWO\s+standard/.test(r.out), "the claim is Bound to a volume the default StorageClass made", r.out + r.err);
r = await run("kubectl get pv");
report(/pvc-[0-9a-f-]+\s+100Mi\s+RWO\s+Delete\s+Bound\s+demo\/guestbook-data\s+standard/.test(r.out), "kubectl get pv: its volume, Bound to demo/guestbook-data", r.out);
r = await run("kubectl get sc");
report(/standard \(default\)\s+disk\.lab\.dev\s+Delete\s+Immediate/.test(r.out), "kubectl get storageclass", r.out);
r = await run("kubectl get pods -n demo");
report(/CreateContainerConfigError/.test(r.out), "without its Secret the pod is CreateContainerConfigError", r.out);
r = await run("kubectl describe pod -n demo " + pods("guestbook")[0]?.metadata.name);
report(/secret "guestbook-admin" not found/.test(r.out) && /ADMIN_TOKEN:\s+<set to the key 'token' in secret 'guestbook-admin'>/.test(r.out) && /\/data from data \(rw\)/.test(r.out) && /ClaimName:\s+guestbook-data/.test(r.out), "describe pod: the event, env from the Secret, mounts and volumes", r.out);

// The Secret.
r = await run("kubectl create secret generic guestbook-admin -n demo --from-literal=token=s3cret");
report(r.code === 0 && r.out === "secret/guestbook-admin created\n", "kubectl create secret generic --from-literal", r.out + r.err);
r = await run("kubectl get secret guestbook-admin -n demo");
report(/guestbook-admin\s+Opaque\s+1/.test(r.out), "kubectl get secret: TYPE and DATA", r.out);
r = await run("kubectl get secret guestbook-admin -n demo -o jsonpath={.data.token}");
report(r.out === "czNjcmV0", "the value is base64 in the API", r.out);
r = await run("kubectl describe secret guestbook-admin -n demo");
report(/token:\s+6 bytes/.test(r.out) && !/s3cret/.test(r.out), "describe secret shows sizes, not values", r.out);
r = await run("kubectl rollout status deploy/guestbook -n demo --timeout=60s");
report(r.code === 0, "with the Secret, the guestbook rolls out (the kubelet retries)", r.out + r.err);

// The app: config from env and a mounted file, writes to the claim.
let page = await curl("http://guestbook.lab.test/", "-H 'Accept: text/html'");
report(/<h1>Welcome, visitor!<\/h1>/.test(page) && /border-top: 8px solid darkorange/.test(page) && /admin token set/.test(page), "GREETING from the ConfigMap (env), theme.css from it (a mounted file), the token from the Secret", page);
for (const t of ["first", "second"]) await run("curl -s -X POST -d text=" + t + " http://guestbook.lab.test/sign");
let api = JSON.parse(await curl("http://guestbook.lab.test/api"));
report(JSON.stringify(api.entries) === '["first","second"]', "two entries written to /data on the claim", JSON.stringify(api));
r = await run("curl -s -X POST -d token=wrong http://guestbook.lab.test/clear");
report(/Wrong admin token/.test(r.out), "the admin token is checked", r.out);

// The pod goes; the data stays.
const before = pods("guestbook")[0].metadata.name;
await run("kubectl delete pod -n demo -l app=guestbook");
r = await run("kubectl rollout status deploy/guestbook -n demo --timeout=60s");
await lab.cluster.settle(2000);
api = JSON.parse(await curl("http://guestbook.lab.test/api"));
report(api.pod !== before && JSON.stringify(api.entries) === '["first","second"]', "a new pod has the same entries: they are on the claim, not in the container", JSON.stringify(api) + " was " + before);
r = await run("kubectl describe pvc guestbook-data -n demo");
report(/Used By:\s+guestbook-/.test(r.out) && /Data:\s+1 file, 13 bytes/.test(r.out), "describe pvc: who uses it and what is on it", r.out);

// A ConfigMap change: the mounted file follows, env does not.
const cm = SAMPLE_FILES["k8s/guestbook/k8s.yaml"].replace("darkorange", "seagreen").replace("GREETING: Welcome", "GREETING: Hiya");
await sh.put("k8s/gb2.yaml", enc.encode(cm));
r = await run("kubectl apply -f k8s/gb2.yaml");
report(/configmap\/guestbook-config configured/.test(r.out), "kubectl apply: the ConfigMap configured", r.out + r.err);
page = await curl("http://guestbook.lab.test/", "-H 'Accept: text/html'");
report(/seagreen/.test(page) && /Welcome, visitor/.test(page), "the mounted file follows at once; env keeps the old GREETING until a restart", page.slice(0, 600));
await run("kubectl rollout restart deploy/guestbook -n demo");
await run("kubectl rollout status deploy/guestbook -n demo --timeout=60s");
await lab.cluster.settle(2000);
page = await curl("http://guestbook.lab.test/", "-H 'Accept: text/html'");
report(/Hiya, visitor/.test(page) && /2 entries on the volume/.test(page), "after kubectl rollout restart: the new GREETING, the same entries", page.slice(0, 600));

// A Secret mounted as files, envFrom a Secret, an emptyDir, a subPath.
await sh.exec(["mkdir", "-p", "k8s/cfg"]);
await sh.put("k8s/cfg/app.ini", enc.encode("[app]\nmode = lab\n"));
r = await run("kubectl create configmap files -n demo --from-file=k8s/cfg/app.ini --from-literal=LEVEL=debug");
report(r.code === 0, "kubectl create configmap --from-file --from-literal", r.out + r.err);
await sh.put("k8s/vols.yaml", enc.encode(`apiVersion: v1
kind: Pod
metadata:
  name: vols
  namespace: demo
spec:
  restartPolicy: Never
  containers:
    - name: c
      image: python:3.12
      command: ["python", "-c", "import os; print(open('/etc/app/app.ini').read().strip().replace(chr(10), ' ')); print(open('/secrets/token').read()); print(os.environ['token'], os.environ['LEVEL']); print(open('/opt/level').read()); open('/scratch/x','w').write('y'); print(sorted(os.listdir('/scratch')))"]
      envFrom:
        - secretRef:
            name: guestbook-admin
        - configMapRef:
            name: files
      volumeMounts:
        - { name: cfg, mountPath: /etc/app }
        - { name: sec, mountPath: /secrets, readOnly: true }
        - { name: cfg, mountPath: /opt/level, subPath: LEVEL }
        - { name: tmp, mountPath: /scratch }
  volumes:
    - { name: cfg, configMap: { name: files } }
    - { name: sec, secret: { secretName: guestbook-admin } }
    - { name: tmp, emptyDir: {} }
`));
r = await run("kubectl apply -f k8s/vols.yaml");
await lab.cluster.settle(8000);
r = await run("kubectl logs vols -n demo");
report(r.out === "[app] mode = lab\ns3cret\ns3cret debug\ndebug\n['x']\n", "a Secret as files, envFrom a Secret and a ConfigMap, a subPath file, an emptyDir", JSON.stringify(r.out) + r.err);

// Mistakes: a claim that does not exist; a claim deleted while in use.
await sh.put("k8s/noclaim.yaml", enc.encode("apiVersion: v1\nkind: Pod\nmetadata:\n  name: noclaim\n  namespace: demo\nspec:\n  containers:\n    - name: c\n      image: python:3.12\n      volumeMounts:\n        - { name: d, mountPath: /d }\n  volumes:\n    - { name: d, persistentVolumeClaim: { claimName: nothere } }\n"));
await run("kubectl apply -f k8s/noclaim.yaml");
await lab.cluster.settle(1000);
r = await run("kubectl describe pod noclaim -n demo");
report(/FailedScheduling.*persistentvolumeclaim "nothere" not found/.test(r.out) && /Status:\s+Pending/.test(r.out), "a pod whose claim does not exist stays Pending (FailedScheduling)", r.out);
await sh.put("k8s/vols-bad.yaml", enc.encode("apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\n  namespace: demo\nspec:\n  containers:\n    - name: c\n      image: python:3.12\n      volumeMounts:\n        - { name: nope, mountPath: /d }\n"));
r = await run("kubectl apply -f k8s/vols-bad.yaml");
report(/volumeMounts\[nope\]\.name: Not found/.test(r.err), "a mount of a volume the pod does not have is refused", r.out + r.err);
r = await run("kubectl delete pvc guestbook-data -n demo --wait=false");
r = await run("kubectl get pvc -n demo");
report(/guestbook-data\s+Terminating/.test(r.out), "a claim in use is Terminating, not gone (pvc-protection)", r.out);
await run("kubectl delete deploy guestbook -n demo");
await lab.cluster.settle(4000);
r = await run("kubectl get pvc,pv -n demo");
report(!/guestbook-data/.test(r.out), "once no pod uses it, the claim goes, and its volume with it (reclaim policy Delete)", r.out + r.err);

console.log(bad ? `${bad} failed` : "all passed");
process.exit(bad ? 1 : 0);
