// The rbox page: rbox (uutils coreutils, a wasm32-wasip3 component) runs
// natively, each command a task on a fresh core in a worker, and the core
// answers its WASI 0.3 calls.
import { workerTasks } from "./task.js";
import { makeConsole, diskGet, diskPut, wireCommands, wireWipe } from "./term.js";

const st = (id, html) => { const e = document.getElementById(id); e.replaceChildren(); e.append(...html); };
const b = (t) => { const x = document.createElement("b"); x.textContent = t; return x; };
const tx = (t) => document.createTextNode(t);
const nl = (s) => s.replace(/\r?\n/g, "\r\n");

const HELP = `rbox: uutils coreutils built for wasm32-wasip3 (a WASI 0.3 component),
running natively as its own WebAssembly instance, each command a task on a
fresh copy of the core, in a worker that is killed at the 10 s time limit;
64 MiB memory budget. The verified core answers every WASI call and checks
every pointer it is handed.
applets: base64 basename cat comm cp cut date dirname echo expr factor false
  fold head ls mkdir mv nl od paste printf pwd rm rmdir seq sort tac tail
  tee touch tr true uniq wc yes uname
shell: pipes (a | b), redirects (< > >>), 'quotes', ';', history (up/down).
built in: help, clear.
`;
const CMDS = [
  ["help", "what's here"],
  ["seq 1 20 | sort -rn | head -n 5", "a pipeline"],
  ["mkdir -p notes", "make a directory"],
  ["echo 'hello from rbox' > notes/hi.txt", "write a file"],
  ["ls -l notes", "list it"],
  ["cat notes/hi.txt | tr a-z A-Z", "read, transform"],
  ["factor 2026 9973 65537", "arithmetic"],
  ["date -u", "the browser's clock"],
];

const termEl = document.getElementById("term");
let line = "", ready = false;
const hist = [];
let hpos = 0, sh, saved = null, busy = false;
const con = makeConsole(termEl, key);
const prompt = () => con.write("\x1b[38;5;208mrbox\x1b[0m:/$ ");
con.write("\x1b[2mloading the core and rbox…\x1b[0m\r\n");

async function files() {
  try {
    const r = await sh.exec(["ls", "-R"]);
    const n = new TextDecoder().decode(r.stdout).split("\n").filter((l) => l && !l.endsWith(":")).length;
    st("st-files", [tx(`files: ${n}`)]);
  } catch {}
}

async function runLine(l) {
  const t = l.trim();
  if (t === "help") con.write(nl(HELP));
  else if (t === "clear") con.clear();
  else if (t) {
    for (const part of t.split(";")) {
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

wireCommands(document.getElementById("cmds"), CMDS, (cmd) => {
  if (!ready) return;
  con.write("\b \b".repeat(line.length));
  line = cmd; con.write(cmd); key("\r"); con.focus();
});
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
  sh = await workerTasks(coreBytes, rboxBytes);
  sh.disk = saved = disk && disk.length ? disk : null;
  ready = true;
  const ms = (performance.now() - t0).toFixed(0);
  con.write(`\x1b[2mcore up, rbox compiled in ${ms} ms. Type help.\x1b[0m\r\n`);
  st("st-main", [b("ready"), tx(` · loaded in ${ms} ms`)]);
  files();
  prompt();
  con.focus();
} catch (e) {
  st("st-main", [b("failed"), tx(" · " + e.message)]);
  con.write(`\r\n\x1b[31mcould not start: ${e.message}\x1b[0m\r\n`);
}
window.__demo = { key, get ready() { return ready; } };
