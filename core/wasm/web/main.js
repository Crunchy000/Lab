// The JavaScript side of the browser core: the devices, and two ways to run
// a container.
//   wasm mode (default): rbox, a busybox-style container (uutils coreutils
//     built for wasm32-wasip1), runs natively; the core is its WASI host.
//   aarch64 mode: the wsh shell, a static aarch64 ELF, runs on the core's
//     A64 interpreter under the verified page map.
// Devices: console -> xterm.js (plain <pre> fallback), clock ->
// performance.now() and Date.now(), disk -> IndexedDB (saved after each
// change, restored at boot), timer -> the interpreter's instruction budget.
import { loadCore, makeRbox } from "./rbox.js";

const statusEl = document.getElementById("status");
const termEl = document.getElementById("term");
const enc = new TextEncoder(), dec = new TextDecoder();

// ---------------------------------------------------------------- disk ----
const DB = "verified-core", STORE = "disk", KEY = "files2";
function idb() {
  return new Promise((ok, err) => {
    try {
      const r = indexedDB.open(DB, 1);
      r.onupgradeneeded = () => r.result.createObjectStore(STORE);
      r.onsuccess = () => ok(r.result);
      r.onerror = () => err(r.error);
    } catch (e) { err(e); }
  });
}
async function diskGet() {
  try {
    const db = await idb();
    return await new Promise((ok) => {
      const q = db.transaction(STORE).objectStore(STORE).get(KEY);
      q.onsuccess = () => ok(q.result ?? null);
      q.onerror = () => ok(null);
    });
  } catch { return null; }
}
async function diskPut(bytes) {
  try { const db = await idb(); db.transaction(STORE, "readwrite").objectStore(STORE).put(bytes, KEY); } catch {}
}

// ------------------------------------------------------------- console ----
function makeConsole(onKey) {
  if (window.Terminal) {
    const t = new Terminal({ fontSize: 14, cursorBlink: true, theme: { background: "#0c0d0e", cursor: "#ff4f00" } });
    t.open(termEl);
    t.onData((s) => onKey(s));
    t.focus();
    return { write: (s) => t.write(s), focus: () => t.focus(), clear: () => t.clear() };
  }
  const pre = document.createElement("pre");
  pre.id = "plain"; pre.tabIndex = 0; termEl.append(pre); pre.focus();
  termEl.onclick = () => pre.focus();
  pre.addEventListener("keydown", (e) => {
    let s = e.key.length === 1 ? e.key : { Enter: "\r", Backspace: "\x7f" }[e.key];
    if (e.ctrlKey && e.key === "c") s = "\x03";
    if (s) { e.preventDefault(); onKey(s); }
  });
  let text = "";
  return {
    write(s) {
      if (typeof s !== "string") s = dec.decode(s);
      s = s.replace(/\x1b\[[0-9;]*[a-zA-Z]/g, "");
      for (const c of s) { if (c === "\r") continue; if (c === "\b") text = text.slice(0, -1); else text += c; }
      pre.textContent = text; termEl.scrollTop = termEl.scrollHeight;
    },
    focus: () => pre.focus(),
    clear: () => { text = ""; pre.textContent = ""; },
  };
}

// ---------------------------------------------------------------- boot ----
const [coreBytes, rboxMod] = await Promise.all([
  fetch("core.wasm").then((r) => r.arrayBuffer()),
  WebAssembly.compileStreaming(fetch("rbox.wasm")),
]);
const core = await loadCore(coreBytes);
const k = core.exports;
k.boot();
const saved = await diskGet();
if (saved && saved.length) {
  const p = k.scratch(saved.length);
  new Uint8Array(k.memory.buffer, p, saved.length).set(saved);
  k.restore();
}
const sh = makeRbox(core, rboxMod);

function save() {
  if (k.dirty()) {
    const len = k.snapshot();
    diskPut(new Uint8Array(k.memory.buffer, k.scratch_ptr(), len).slice());
  }
}

let mode = location.hash === "#aarch64" ? "aarch64" : "wasm";
let line = "";
const history = [];
let hpos = 0;
const nl = (s) => s.replace(/\r?\n/g, "\r\n");

// ------------------------------------------------------------ wasm mode ----
const WASM_HELP = `rbox: uutils coreutils built for wasm32-wasip1, running natively as its own
WebAssembly instance; the verified core answers every WASI call.
applets: base64 basename cat comm cp cut date dirname echo expr factor false
  fold head ls mkdir mv nl od paste printf pwd rm rmdir seq sort tac tail
  tee touch tr true uniq wc yes uname
shell: pipes (a | b), redirects (< > >>), 'quotes'. Built in: help, clear.
try: seq 1 20 | sort -rn | head -n 5     echo hi > a.txt; cat a.txt
`;
function prompt() { con.write("\x1b[38;5;208mrbox\x1b[0m:/$ "); }
function wasmLine(l) {
  const t = l.trim();
  if (t === "help") con.write(nl(WASM_HELP));
  else if (t === "clear") con.clear();
  else if (t) {
    for (const part of t.split(";")) {
      const t0 = performance.now();
      const r = sh.run(part.trim());
      if (r.out) con.write(nl(r.out));
      if (r.err) con.write("\x1b[31m" + nl(r.err) + "\x1b[0m");
      statusEl.firstChild.textContent = `wasm container · last command ${(performance.now() - t0).toFixed(1)} ms · `;
    }
    save();
  }
  prompt();
}
function wasmKey(s) {
  for (const c of s) {
    if (c === "\r") { con.write("\r\n"); history.push(line); hpos = history.length; const l = line; line = ""; wasmLine(l); }
    else if (c === "\x7f" || c === "\b") { if (line) { line = line.slice(0, -1); con.write("\b \b"); } }
    else if (c === "\x03") { line = ""; con.write("^C\r\n"); prompt(); }
    else if (c >= " ") { line += c; con.write(c); }
  }
  if (s === "\x1b[A" || s === "\x1b[B") {
    hpos = Math.max(0, Math.min(history.length, hpos + (s === "\x1b[A" ? -1 : 1)));
    con.write("\b \b".repeat(line.length));
    line = history[hpos] ?? ""; con.write(line);
  }
}

// --------------------------------------------------------- aarch64 mode ----
let started = false, waiting = false;
function flush() {
  const n = k.out_len();
  if (n) { con.write(new Uint8Array(k.memory.buffer, k.out_ptr(), n).slice()); k.out_clear(); }
  save();
}
function slice() {
  if (mode !== "aarch64") return;
  const s = k.run(2_000_000);
  flush();
  statusEl.firstChild.textContent = `aarch64 interpreter · ${k.restarts()} restart(s) · `;
  if (s === 1) waiting = true; else setTimeout(slice, 0);
}
function interpKey(s) {
  for (const b of enc.encode(s)) k.key(b);
  if (waiting) { waiting = false; setTimeout(slice, 0); }
}

// ---------------------------------------------------------------- run ----
const con = makeConsole((s) => (mode === "wasm" ? wasmKey(s) : interpKey(s)));
function enter(m) {
  mode = m;
  document.querySelectorAll("[data-mode]").forEach((b) => b.setAttribute("aria-pressed", b.dataset.mode === m));
  if (m === "wasm") {
    con.write("\r\n\x1b[2mcore: wasm mode. rbox runs natively in its own wasm sandbox;\r\nthe verified core checks every pointer it hands over. Type help.\x1b[0m\r\n");
    prompt();
  } else {
    con.write("\r\n\x1b[2mcore: aarch64 mode. wsh runs on the A64 interpreter under the verified page map.\x1b[0m\r\n");
    if (!started) { started = true; k.start(); }
    else k.key(13);
    waiting = false; setTimeout(slice, 0);
  }
  con.focus();
}
document.querySelectorAll("[data-mode]").forEach((b) => (b.onclick = () => { if (b.dataset.mode !== mode) enter(b.dataset.mode); }));
flush();
enter(mode);
statusEl.firstChild.textContent = mode === "wasm" ? "wasm container · " : statusEl.firstChild.textContent;

const wipe = document.getElementById("wipe");
wipe.hidden = false;
wipe.onclick = async () => { await diskPut(new Uint8Array()); location.reload(); };
window.__core = { k, sh, type: (s) => con && (mode === "wasm" ? wasmKey(s) : interpKey(s)) };
