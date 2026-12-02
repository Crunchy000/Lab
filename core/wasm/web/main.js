// The JavaScript side of the browser core: the devices.
//   console  -> xterm.js (or a plain <pre> if xterm.js could not load)
//   clock    -> performance.now(), imported as host.now_ms
//   disk     -> IndexedDB: the files are saved after each change, restored at boot
//   timer    -> the run loop: a budget of instructions per slice, then yield to the page

const status = document.getElementById("status");
const termEl = document.getElementById("term");
const t0 = performance.now();

// ---------------------------------------------------------------- disk ----
const DB = "verified-core", STORE = "disk", KEY = "files";
function idb() {
  return new Promise((ok, err) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    r.onsuccess = () => ok(r.result);
    r.onerror = () => err(r.error);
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
  try {
    const db = await idb();
    db.transaction(STORE, "readwrite").objectStore(STORE).put(bytes, KEY);
  } catch {}
}

// ------------------------------------------------------------- console ----
function makeConsole(onKey) {
  if (window.Terminal) {
    const t = new Terminal({ convertEol: false, fontSize: 14, cursorBlink: true, theme: { background: "#111111" } });
    t.open(termEl);
    t.onData((s) => onKey(new TextEncoder().encode(s)));
    t.focus();
    return { write: (bytes) => t.write(bytes) };
  }
  // Fallback: a plain text area that understands \r\n, backspace and colour codes (dropped).
  const pre = document.createElement("pre");
  pre.id = "plain"; pre.tabIndex = 0; termEl.append(pre); pre.focus();
  termEl.onclick = () => pre.focus();
  pre.addEventListener("keydown", (e) => {
    let s = e.key.length === 1 ? e.key : { Enter: "\r", Backspace: "\x7f" }[e.key];
    if (e.ctrlKey && e.key === "c") s = "\x03";
    if (s) { e.preventDefault(); onKey(new TextEncoder().encode(s)); }
  });
  let text = "";
  return {
    write(bytes) {
      const s = new TextDecoder().decode(bytes).replace(/\x1b\[[0-9;]*m/g, "");
      for (const c of s) {
        if (c === "\r") continue;
        if (c === "\b") text = text.slice(0, -1); else text += c;
      }
      pre.textContent = text; termEl.scrollTop = termEl.scrollHeight;
    },
  };
}

// ----------------------------------------------------------------- run ----
const { instance } = await WebAssembly.instantiateStreaming(fetch("core.wasm"), {
  host: { now_ms: () => performance.now() - t0 },
});
const k = instance.exports;
let waiting = false;
const con = makeConsole((bytes) => {
  for (const b of bytes) k.key(b);
  if (waiting) { waiting = false; schedule(); }
});

function flush() {
  const n = k.out_len();
  if (n) {
    con.write(new Uint8Array(k.memory.buffer, k.out_ptr(), n).slice());
    k.out_clear();
  }
  if (k.dirty()) {
    const len = k.snapshot();
    diskPut(new Uint8Array(k.memory.buffer, k.scratch_ptr(), len).slice());
  }
}

let slices = 0;
function slice() {
  const s = k.run(2_000_000);  // one "timer tick" of guest instructions
  slices++;
  flush();
  status.firstChild.textContent = `running · ${k.restarts()} restart(s) · ` + (s === 1 ? "waiting for input " : "busy ");
  if (s === 1) waiting = true; else schedule();
}
function schedule() { setTimeout(slice, 0); }

k.boot();
const saved = await diskGet();
if (saved && saved.length) {
  const p = k.scratch(saved.length);
  new Uint8Array(k.memory.buffer, p, saved.length).set(saved);
  k.restore();
}
k.start();
schedule();

const wipe = document.getElementById("wipe");
wipe.hidden = false;
wipe.onclick = async () => { await diskPut(new Uint8Array()); location.reload(); };
window.__core = { k, typed: (s) => { for (const b of new TextEncoder().encode(s)) k.key(b); if (waiting) { waiting = false; schedule(); } } };
