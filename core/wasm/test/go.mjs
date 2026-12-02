// Headless check of Go programs (GOOS=wasip1, see go/build.sh) as the core's
// WASI clients, under Node: goroutines, timers and files in hello-go.wasm,
// and kubectl's offline commands when kubectl.wasm was built.
// Usage: node test/go.mjs web/core.wasm web/hello-go.wasm [web/kubectl.wasm]
import { readFileSync, existsSync } from "node:fs";
import { loadCore, makeRbox } from "../web/rbox.js";

const core = await loadCore(readFileSync(process.argv[2] ?? "web/core.wasm"));
core.exports.boot();
const dec = new TextDecoder(), enc = new TextEncoder();
let bad = 0;
function check(sh, argv, want) {
  const t0 = performance.now();
  const r = sh.exec(argv);
  const out = dec.decode(r.stdout), err = dec.decode(r.stderr);
  const ok = r.code === 0 && (typeof want === "string" ? out.includes(want) : want.test(out));
  console.log(`${ok ? "ok  " : "FAIL"} ${argv.join(" ")}  (${(performance.now() - t0).toFixed(0)} ms)\n${(out + err).slice(0, 2000).replace(/^/gm, "     ")}`);
  if (!ok) bad++;
}

const hello = makeRbox(core, await WebAssembly.compile(readFileSync(process.argv[3] ?? "web/hello-go.wasm")));
check(hello, ["hello", "a"], /hello from go \[hello a\]\nx <nil>\ngoroutine ok/);

// Sockets: an http server and client in one container, over the core's
// in-memory sockets (two containers at once need the browser, browser.mjs).
if (existsSync("web/nettest-go.wasm")) {
  const n = makeRbox(core, await WebAssembly.compile(readFileSync("web/nettest-go.wasm")));
  check(n, ["nettest", "self"], /hello \/c from 127\.0\.0\.1:\d+ \(127\.0\.0\.1:\d+\)[\s\S]*self ok/);
}

const kpath = process.argv[4] ?? "web/kubectl.wasm";
if (existsSync(kpath)) {
  const k = makeRbox(core, await WebAssembly.compile(readFileSync(kpath)));
  k.put("kustomization.yaml", enc.encode("resources:\n- cm.yaml\nnamePrefix: demo-\n"));
  k.put("cm.yaml", enc.encode("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: cm}\ndata: {a: b}\n"));
  k.put("kubeconfig", enc.encode("apiVersion: v1\nkind: Config\nclusters:\n- {name: c, cluster: {server: 'https://10.0.0.1:6443'}}\ncontexts:\n- {name: x, context: {cluster: c, user: u}}\ncurrent-context: x\nusers:\n- {name: u, user: {token: abc}}\n"));
  check(k, ["kubectl", "version", "--client"], "Kustomize Version");
  check(k, ["kubectl", "create", "deployment", "web", "--image=nginx", "--dry-run=client", "-o", "yaml"], "kind: Deployment");
  check(k, ["kubectl", "kustomize", "."], "name: demo-cm");
  check(k, ["kubectl", "--kubeconfig", "kubeconfig", "config", "view", "--minify"], "server: https://10.0.0.1:6443");
} else {
  console.log(`(no ${kpath}; run go/build.sh kubectl to include kubectl)`);
}
if (bad) { console.log(`${bad} failed`); process.exit(1); }
console.log("go containers: PASS");
