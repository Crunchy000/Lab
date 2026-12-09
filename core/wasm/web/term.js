// Shared by both pages: the terminal (xterm.js, or a plain <pre> when the
// CDN is unreachable) and the disk (the core's files, saved to IndexedDB).

const enc = new TextEncoder(), dec = new TextDecoder();

export function makeConsole(termEl, onKey) {
  if (window.Terminal) {
    const t = new Terminal({
      fontSize: 14, fontFamily: '"Geist Mono", ui-monospace, monospace', cursorBlink: true,
      theme: { background: "#0c0d0e", cursor: "#ff4f00", yellow: "#ff8a4c" },
    });
    t.open(termEl);
    t.write("\x1b[?45h"); // reverse wraparound: \b moves back across a wrapped row (line editing)
    t.onData((s) => onKey(s));
    t.focus();
    const fit = () => {
      const cell = t._core?._renderService?.dimensions?.css?.cell;
      if (!cell || !cell.width || !termEl.clientWidth) return;
      // Only as many rows as fit: a floor here made the terminal taller than
      // its pane on short screens, over the status bar.
      const cols = Math.max(20, Math.floor(termEl.clientWidth / cell.width));
      const rows = Math.max(2, Math.floor(termEl.clientHeight / cell.height));
      if (cols !== t.cols || rows !== t.rows) t.resize(cols, rows);
    };
    const ro = new ResizeObserver(fit);
    ro.observe(termEl);
    setTimeout(fit, 50);
    return { write: (s) => t.write(s), focus: () => t.focus(), clear: () => t.clear(), cols: () => t.cols };
  }
  const pre = document.createElement("pre");
  pre.id = "plain"; pre.tabIndex = 0; termEl.append(pre);
  termEl.onclick = () => pre.focus();
  pre.addEventListener("keydown", (e) => {
    let s = e.key.length === 1 ? e.key : { Enter: "\r", Backspace: "\x7f", ArrowUp: "\x1b[A", ArrowDown: "\x1b[B", Tab: "\t" }[e.key];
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
    cols: () => 80,
  };
}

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
export async function diskGet() {
  try {
    const db = await idb();
    return await new Promise((ok) => {
      const q = db.transaction(STORE).objectStore(STORE).get(KEY);
      q.onsuccess = () => ok(q.result ?? null);
      q.onerror = () => ok(null);
    });
  } catch { return null; }
}
export async function diskPut(bytes) {
  try { const db = await idb(); db.transaction(STORE, "readwrite").objectStore(STORE).put(bytes, KEY); } catch {}
}

// Command buttons: [command, label?, description]; a command may be a
// function, called at tap time. A tap runs it.
export function wireCommands(box, list, run) {
  const esc = (x) => x.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");
  box.innerHTML = list.map((e, i) => {
    // { step, text }: a heading between groups of buttons.
    if (e.step) return `<h3>${esc(e.step)}</h3>${e.text ? `<p>${esc(e.text)}</p>` : ""}`;
    const [c, label, d] = e.length > 2 ? e : [e[0], null, e[1]];
    const name = label ?? (c.length > 20 ? c.split(" ")[0] + " …" : c);
    return `<button type="button" data-i="${i}"${typeof c === "string" ? ` title="${esc(c)}"` : ""}>${esc(name)}<span>${esc(d)}</span></button>`;
  }).join("");
  box.addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    const c = list[+b.dataset.i][0];
    run(typeof c === "function" ? c() : c);
  });
}

export function wireWipe(btn) {
  btn.onclick = async () => { await diskPut(new Uint8Array()); location.reload(); };
}
