// The rbox page: rbox (uutils coreutils, a wasm32-wasip3 component) runs
// natively, each command a task on a fresh core in a worker, and the core
// answers its WASI 0.3 calls. `python` and `ruby` are prebuilt WASI 0.1
// interpreters (p3/prebuilt.sh) on the same core, through its WASI 0.2
// layer; each is fetched the first time it is used.
import { workerTasks } from "./task.js";
import { makeShell } from "./core.js";
import { makeConsole, diskGet, diskPut, wireCommands, wireWipe } from "./term.js";
import { compileP3 } from "./p3.js";
import { workerNode } from "./kube/node.js";
import { makeLab } from "./kube/cli.js";
import { diskIo, SAMPLE_FILES, SAMPLE_DIRS } from "./kube/samples.js";
import { makeClusterView } from "./kube/view.js";
import { WORKERS } from "./kube/cluster.js";

const st = (id, html) => { const e = document.getElementById(id); e.replaceChildren(); e.append(...html); };
const b = (t) => { const x = document.createElement("b"); x.textContent = t; return x; };
const tx = (t) => document.createTextNode(t);
const nl = (s) => s.replace(/\r?\n/g, "\r\n");

const HELP = `rbox: uutils coreutils built for wasm32-wasip3 (a WASI 0.3 component),
running natively as its own WebAssembly instance, each command a task on a
fresh copy of the core, in a worker that is killed at the 10 s time limit;
128 MiB memory budget. The verified core answers every WASI call and checks
every pointer it is handed.
applets: base64 basename cat comm cp cut date dirname echo expr factor false
  fold head ls mkdir mv nl od paste printf pwd rm rmdir seq sort tac tail
  tee touch tr true uniq wc yes uname
interpreters (prebuilt WASI 0.1 builds, about 25 MB each, fetched on first use):
  python   CPython 3.12 with its standard library: python -c '...', python f.py
  ruby     CRuby 3.4, no standard library: ruby -e '...', ruby f.rb
kubernetes lab (k8s/README.txt has a walkthrough):
  docker | podman | buildah   build -t registry.lab/NAME:TAG DIR, images, push,
                              run [-d -p 8080:8080], ps, logs, exec, rm
  kubectl                     apply -f, get, describe, logs, exec, scale, set image,
                              rollout status|undo|restart, delete, drain, wait...
  curl | http                 to services (NAME.NS), pod IPs, NodePorts, gateway
                              hostnames, localhost ports from docker run -p
  three worker nodes, each a core in its own Web Worker; a server container
  runs its command once per request (CGI), a process container as one task.
shell: pipes (a | b), redirects (< > >>), 'quotes', ';', history (up/down).
built in: help, clear, edit FILE (opens FILE in the editor below).
editor: Save writes the file to the disk; Run (or Ctrl/Cmd-Enter) saves and
  runs it here: .py with python, .rb with ruby, .sh line by line.
`;
// The command buttons: [command, label, what it does]. A tap types the
// command into the terminal and runs it. A function is resolved at tap time.
const firstPod = () => window.__lab?.cluster.list("Pod", "demo").find((p) => !p.metadata.deletionTimestamp)?.metadata.name;
const CMDS = [
  ["docker build -t registry.lab/hello-py:v1 k8s/hello-py; docker push registry.lab/hello-py:v1; docker build -t registry.lab/hello-rb:v1 k8s/hello-rb; docker push registry.lab/hello-rb:v1", "build", "build both apps, push to the registry"],
  ["kubectl apply -f k8s/manifests", "kubectl apply", "namespace, deployments, services, gateway"],
  ["kubectl get pods -n demo -o wide", "get pods", "pods, their IPs and nodes"],
  ["kubectl get svc -n demo", "get svc", "services and cluster IPs"],
  ["kubectl get gateway,httproute -n demo", "get gw", "the gateway and its routes"],
  ["kubectl get deployment -n demo", "get deployment", "ready replicas"],
  ["kubectl get nodes -o wide", "get nodes", "three workers, each a core"],
  ["kubectl logs deploy/hello-py -n demo", "get log", "the Python app's log"],
  [() => (firstPod() ? `kubectl delete pod ${firstPod()} -n demo` : "kubectl get pods -n demo"), "delete pod", "the deployment replaces it"],
  ["kubectl delete namespace demo", "delete namespace", "remove everything in demo"],
];
// Interpreters: argv[0] -> bundle and the arguments it always gets.
const PROGRAMS = { python: { file: "python.p3b" }, ruby: { file: "ruby.p3b", args: ["--disable-gems"] } };

const termEl = document.getElementById("term");
let line = "", ready = false;
const hist = [];
let hpos = 0, sh, saved = null, busy = false;
const con = makeConsole(termEl, key);
const prompt = () => con.write("\x1b[38;5;208mrbox\x1b[0m:/$ ");
con.write("\x1b[2mloading the core and rbox…\x1b[0m\r\n");

// Every file on the disk (paths from the root), from `ls -R1p /`: a header
// per directory ("/notes:"), then its entries, directories ending in "/".
async function files() {
  try {
    const r = await sh.exec(["ls", "-R1p", "/"]);
    const list = [];
    let dir = "";
    for (const l of new TextDecoder().decode(r.stdout).split("\n")) {
      if (!l) continue;
      if (l.endsWith(":")) { dir = l.slice(0, -1).replace(/^\/+/, ""); continue; }
      if (!l.endsWith("/")) list.push(dir ? `${dir}/${l}` : l);
    }
    st("st-files", [tx(`files: ${list.length}`)]);
    fillPicker(list.sort());
  } catch {}
}

// Split a line at `;` outside quotes.
function splitSemis(l) {
  const out = []; let cur = "", q = null;
  for (const c of l) {
    if (q) { if (c === q) q = null; } else if (c === "'" || c === '"') q = c; else if (c === ";") { out.push(cur); cur = ""; continue; }
    cur += c;
  }
  out.push(cur);
  return out.filter((x) => x.trim());
}

async function runLine(l) {
  const t = l.trim();
  if (t === "help") con.write(nl(HELP));
  else if (t === "clear") con.clear();
  else if (/^edit(\s|$)/.test(t)) await editFile(t.slice(4).trim());
  else if (t) {
    for (const part of splitSemis(t)) {
      const t0 = performance.now();
      const r = await sh.run(part.trim());
      if (r.out) con.write(nl(r.out));
      if (r.err) con.write("\x1b[31m" + nl(r.err) + "\x1b[0m");
      st("st-main", [b("ready"), tx(` · last command ${(performance.now() - t0).toFixed(1)} ms`)]);
    }
    if (sh.disk !== saved) { saved = sh.disk; diskPut(saved ?? new Uint8Array()); }
    await files();
  }
  busy = false;
  prompt();
}

function key(s) {
  if (!ready || busy) return;
  if (s === "\x1b[A" || s === "\x1b[B") {
    hpos = Math.max(0, Math.min(hist.length, hpos + (s === "\x1b[A" ? -1 : 1)));
    con.write("\b \b".repeat(line.length));
    line = hist[hpos] ?? "";
    con.write(line);
    return;
  }
  for (const c of s) {
    if (c === "\r") {
      con.write("\r\n");
      if (line.trim()) hist.push(line);
      hpos = hist.length;
      const l = line; line = "";
      busy = true;
      runLine(l);
    } else if (c === "\x7f" || c === "\b") {
      if (line) { line = line.slice(0, -1); con.write("\b \b"); }
    } else if (c === "\x03") { line = ""; con.write("^C\r\n"); prompt(); }
    else if (c >= " ") { line += c; con.write(c); }
  }
}

// Type a command into the terminal and run it, as if typed.
function typeCmd(cmd, focus = true) {
  if (!ready || busy) return;
  con.write("\b \b".repeat(line.length));
  line = cmd; con.write(cmd); key("\r");
  if (focus) con.focus();
}
wireCommands(document.getElementById("cmds"), CMDS, typeCmd);

// ----------------------------------------------------------- editor --
// CodeMirror (editor.js, bundled by build.sh). It reads and writes files
// through the same tasks as the shell: `cat` to open, the shell's `>` to
// save, so a file goes through the verified store like any other.
const SAMPLE = `# Edit me, then press Run (or Ctrl/Cmd-Enter).
import sys, json

def fib(n):
    a, b = 0, 1
    for _ in range(n):
        a, b = b, a + b
    return a

print(sys.version.split()[0], [fib(i) for i in range(12)])
print(json.dumps({"files": __import__("os").listdir("/")}))
`;
const edName = document.getElementById("ed-name");
const edFiles = document.getElementById("ed-files");
// The file picker: the disk's files, the open one selected.
function fillPicker(list) {
  const cur = cleanName();
  edFiles.replaceChildren(new Option(list.length ? "open a file from the disk…" : "no files on the disk yet", ""), ...list.map((f) => new Option(f, f, false, f === cur)));
  edFiles.append(new Option("+ new file", "\u0000new"));
}
edFiles.addEventListener("change", async () => {
  const f = edFiles.value;
  if (!f) return;
  if (edDirty && !confirmDiscard(f)) { edFiles.value = cleanName(); return; }
  if (f === "\u0000new") {
    edFiles.value = "";
    edName.value = "";
    if (ed) { ed.set("", "text"); edDirty = false; }
    edStatus("new file: type its name (.py or .rb), then Save");
    edName.focus();
    return;
  }
  if (!ready || busy) { edStatus("busy: try again in a moment"); return; }
  busy = true;
  try { await editFile(f); } finally { busy = false; }
});
// Unsaved changes: keep them unless the user picks again within 3 s.
let discardFor = null, discardAt = 0;
function confirmDiscard(f) {
  const now = performance.now();
  if (discardFor === f && now - discardAt < 3000) { discardFor = null; return true; }
  discardFor = f; discardAt = now;
  edStatus(`${cleanName()} has unsaved changes: Save, or pick again to discard them`);
  return false;
}
let ed = null, edDirty = false;
const langOf = (f) => (/\.py$/.test(f) ? "python" : /\.rb$/.test(f) ? "ruby" : /\.ya?ml$/.test(f) ? "yaml" : /(^|\/)(Docker|Container)file$/.test(f) ? "dockerfile" : "text");
const edStatus = (t) => { document.getElementById("ed-st").textContent = t; };
const cleanName = () => edName.value.trim().replace(/^\/+/, "");
async function saveFile() {
  const f = cleanName();
  if (!f || /[\s'"|<>;]/.test(f)) { edStatus("file name: no spaces, quotes or | < > ;"); return null; }
  if (!ready || busy) { edStatus("busy: try again in a moment"); return null; }
  busy = true;
  try {
    const e = await sh.put(f, new TextEncoder().encode(ed.text), false);
    if (e) { edStatus(`could not save ${f} (error ${e}: disk full, or no such directory?)`); return null; }
    if (sh.disk !== saved) { saved = sh.disk; diskPut(saved ?? new Uint8Array()); }
    edDirty = false;
    edStatus(`saved ${f} · ${ed.text.length} bytes`);
    await files();
    edFiles.value = f;
    return f;
  } finally { busy = false; }
}
async function runFile() {
  const f = await saveFile();
  if (!f) return;
  const lang = langOf(f);
  if (lang === "python") typeCmd(`python ${f}`, false);
  else if (lang === "ruby") typeCmd(`ruby ${f}`, false);
  else if (lang === "yaml") typeCmd(`kubectl apply -f ${f}`, false);
  else if (lang === "dockerfile") { const dir = f.includes("/") ? f.slice(0, f.lastIndexOf("/")) : "."; typeCmd(`docker build -t registry.lab/${(dir === "." ? "app" : dir.split("/").pop()).toLowerCase().replace(/[^a-z0-9-]/g, "-")}:dev ${dir}`, false); }
  else typeCmd(`cat ${f}`, false);
}
// `edit FILE`: open it (an empty buffer if it does not exist yet).
async function editFile(f) {
  if (!ed) { con.write("edit: the editor has not loaded\r\n"); return; }
  if (!f) { con.write("usage: edit FILE\r\n"); return; }
  const r = await sh.exec(["cat", f]);
  const text = r.code ? "" : new TextDecoder().decode(r.stdout);
  edName.value = f;
  if ([...edFiles.options].some((o) => o.value === f)) edFiles.value = f;
  ed.set(text, langOf(f));
  edDirty = false;
  edStatus(r.code ? `new file ${f}` : `opened ${f} · ${text.length} bytes`);
  document.getElementById("ed").scrollIntoView({ block: "nearest", behavior: "smooth" });
}
import("./editor.js").then(({ makeEditor }) => {
  ed = makeEditor(document.getElementById("ed"), {
    doc: SAMPLE, lang: "python",
    onRun: (run = true) => (run ? runFile() : saveFile()),
    onChange: () => { if (!edDirty) { edDirty = true; edStatus(`${cleanName()} · not saved`); } },
  });
  edStatus("hello.py · not saved");
  edName.addEventListener("change", () => { ed.setLang(langOf(cleanName())); });
  document.getElementById("ed-save").onclick = saveFile;
  document.getElementById("ed-run").onclick = runFile;
}, (e) => edStatus(`the editor could not load (${e.message})`));
wireWipe(document.getElementById("wipe"));

try {
  const t0 = performance.now();
  const [coreBytes, rboxBytes, disk] = await Promise.all([
    fetch("core.wasm").then((r) => r.arrayBuffer()),
    fetch("rbox-p3.p3b").then((r) => r.arrayBuffer()),
    diskGet(),
  ]);
  // Every command is a task on a fresh core, in a worker that is killed if a
  // task overruns its time limit. The files are a disk image held here.
  const rbox = await workerTasks(coreBytes, rboxBytes);
  // One disk image, carried from task to task whichever program runs it.
  const runners = {};
  const runner = async (name) => {
    const p = PROGRAMS[name];
    if (!p) return rbox;
    runners[name] ??= (async () => {
      st("st-main", [b("loading"), tx(` · fetching ${name}…`)]);
      const bytes = await fetch(p.file).then((r) => { if (!r.ok) throw new Error(`${p.file}: ${r.status}`); return r.arrayBuffer(); });
      return workerTasks(coreBytes, bytes);
    })();
    return runners[name];
  };
  sh = { disk: disk && disk.length ? disk : null };
  saved = sh.disk;
  sh.exec = async (argv, stdin, lim) => {
    let t;
    try { t = await runner(argv[0]); } catch (e) {
      delete runners[argv[0]];
      return { code: 127, stdout: new Uint8Array(), stderr: new TextEncoder().encode(`${argv[0]}: could not load (${e.message})\n`), disk: sh.disk };
    }
    const extra = PROGRAMS[argv[0]]?.args ?? [];
    t.disk = sh.disk;
    const r = await t.exec([argv[0], ...extra, ...argv.slice(1)], stdin, lim);
    sh.disk = t.disk;
    return r;
  };
  sh.put = async (path, data, append) => { rbox.disk = sh.disk; const e = await rbox.put(path, data, append); sh.disk = rbox.disk; return e; };

  // The Kubernetes lab: three worker nodes and a build node, each a core in
  // its own Web Worker; programs are compiled here once and posted to them.
  const compiled = {};
  const bundles = (name) => (compiled[name] ??= (async () => {
    const file = name === "rbox" ? "rbox-p3.p3b" : PROGRAMS[name].file;
    if (name !== "rbox") st("st-main", [b("loading"), tx(` · fetching ${name} for the cluster…`)]);
    const bytes = name === "rbox" ? rboxBytes : await fetch(file).then((r) => { if (!r.ok) throw new Error(`${file}: ${r.status}`); return r.arrayBuffer(); });
    return compileP3(bytes);
  })().catch((e) => { delete compiled[name]; throw e; }));
  const coreModule = await WebAssembly.compile(coreBytes);
  const nodes = Object.fromEntries(WORKERS.map((w) => [w, workerNode(w, coreModule, bundles)]));
  let forks = 0;
  const io = diskIo((argv) => rbox.exec(argv));
  const lab = makeLab({
    runners: nodes, buildNode: workerNode("build", coreModule, bundles),
    forkRunner: (n) => workerNode(`${n}-proc${++forks}`, coreModule, bundles),
    io: { read: async (p) => { rbox.disk = sh.disk; return io.read(p); }, list: async (p) => { rbox.disk = sh.disk; return io.list(p); }, put: (p, d) => sh.put(p, d, false) },
  });
  const shellExec = sh.exec;
  sh.exec = async (argv, stdin, lim) => {
    const k = lab.commands[argv[0]];
    if (!k) return shellExec(argv, stdin, lim);
    const r = await k(argv.slice(1), stdin ?? new Uint8Array());
    return { ...r, disk: sh.disk };
  };
  sh.run = makeShell(sh.exec, sh.put).run;
  // The sample apps and manifests, the first time.
  rbox.disk = sh.disk;
  if ((await rbox.exec(["cat", "k8s/README.txt"])).code !== 0) {
    sh.disk = rbox.disk;
    await sh.exec(["mkdir", "-p", ...SAMPLE_DIRS]);
    for (const [p, c] of Object.entries(SAMPLE_FILES)) await sh.put(p, new TextEncoder().encode(c));
    saved = sh.disk; diskPut(saved ?? new Uint8Array());
  }
  makeClusterView(document.getElementById("kube"), lab, { run: (c) => typeCmd(c) });
  window.__lab = lab;
  ready = true;
  const ms = (performance.now() - t0).toFixed(0);
  con.write(`\x1b[2mcore up, rbox compiled in ${ms} ms. Type help. New: a Kubernetes lab, see k8s/README.txt.\x1b[0m\r\n`);
  st("st-main", [b("ready"), tx(` · loaded in ${ms} ms`)]);
  files();
  prompt();
  con.focus();
} catch (e) {
  st("st-main", [b("failed"), tx(" · " + e.message)]);
  con.write(`\r\n\x1b[31mcould not start: ${e.message}\x1b[0m\r\n`);
}
window.__demo = { key, get ready() { return ready; }, get busy() { return busy; }, get editor() { return ed; }, get dirty() { return edDirty; } };
