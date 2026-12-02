// The aarch64 page: wsh, a static aarch64 ELF embedded in the core, runs on
// the core's A64 interpreter under the verified page map. rbox is not loaded.
import { loadCore } from "./rbox.js";
import { makeConsole, attachDisk, wireCommands, wireWipe } from "./term.js";

const enc = new TextEncoder();
const st = (id, nodes) => { const e = document.getElementById(id); e.replaceChildren(...nodes); };
const b = (t) => { const x = document.createElement("b"); x.textContent = t; return x; };
const tx = (t) => document.createTextNode(t);
const CMDS = [
  ["help", "list commands"],
  ["selftest", "CPU vs compiler"],
  ["ls", "files (shared with rbox)"],
  ["uname", "who is this"],
  ["badptr", "syscall into core memory"],
  ["poke", "store into core memory"],
];

const termEl = document.getElementById("term");
let k = null, waiting = false, save = () => {};
const con = makeConsole(termEl, (s) => feed(s));

function feed(s) {
  if (!k) return;
  for (const c of enc.encode(s)) k.key(c);
  if (waiting) { waiting = false; setTimeout(slice, 0); }
}
function flush() {
  const n = k.out_len();
  if (n) { con.write(new Uint8Array(k.memory.buffer, k.out_ptr(), n).slice()); k.out_clear(); }
  save();
}
function slice() {
  const s = k.run(2_000_000);
  flush();
  const r = k.restarts();
  st("st-main", [b(s === 1 ? "ready" : "running")]);
  st("st-files", [tx(`restarts: ${r}`)]);
  if (s === 1) waiting = true; else setTimeout(slice, 0);
}

wireCommands(document.getElementById("cmds"), CMDS, (cmd) => { feed(cmd + "\r"); con.focus(); });
wireWipe(document.getElementById("wipe"));

try {
  const core = await loadCore(await fetch("core.wasm").then((r) => r.arrayBuffer()));
  k = core.exports;
  k.boot();
  save = await attachDisk(k);
  k.start();
  setTimeout(slice, 0);
  con.focus();
} catch (e) {
  st("st-main", [b("failed"), tx(" · " + e.message)]);
}
window.__demo = { feed };
