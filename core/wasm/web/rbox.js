// The wasm-container mode: rbox (uutils coreutils, wasm32-wasip1) runs
// natively as its own WebAssembly instance, one per command, and every WASI
// call it makes is answered by the core (core.wasm's `wasi_*` exports, see
// src/wasi.rs). JS only copies bytes between the two memories when the core
// asks, after the core's verified pointer checks.
//
// Shell: words with '…' and "…" quoting, pipes (a | b), and < > >> on files.

const enc = new TextEncoder(), dec = new TextDecoder();
class Exit { constructor(code) { this.code = code; } }

export function makeRbox(core, rboxModule) {
  const k = core.exports;
  let guest = null; // the running container's exports
  // host.* imports the core uses to reach the container's memory.
  core.guestHost.guest_read_into = (src, len, dst) => {
    new Uint8Array(k.memory.buffer, dst, len).set(new Uint8Array(guest.memory.buffer, src, len));
  };
  core.guestHost.guest_write_from = (dst, src, len) => {
    new Uint8Array(guest.memory.buffer, dst, len).set(new Uint8Array(k.memory.buffer, src, len));
  };
  core.guestHost.guest_size = () => guest.memory.buffer.byteLength;

  const wasi = {};
  for (const imp of WebAssembly.Module.imports(rboxModule)) {
    if (imp.module !== "wasi_snapshot_preview1") continue;
    const f = k["wasi_" + imp.name];
    if (imp.name === "proc_exit") wasi.proc_exit = (c) => { f(c); throw new Exit(c); };
    else if (f) wasi[imp.name] = f;
    else wasi[imp.name] = () => 52; // ENOSYS
  }
  const imports = { wasi_snapshot_preview1: wasi };
  const applets = [];

  function scratchPut(bytes) {
    const p = k.scratch(bytes.length);
    new Uint8Array(k.memory.buffer, p, bytes.length).set(bytes);
  }
  function scratchGet(len) { return new Uint8Array(k.memory.buffer, k.scratch_ptr(), len).slice(); }

  // Run one command: argv (strings), stdin (bytes) -> { code, stdout, stderr }.
  function exec(argv, stdin = new Uint8Array()) {
    const parts = argv.map((a) => enc.encode(a));
    const head = new Uint8Array(4 + parts.reduce((n, p) => n + 4 + p.length, 0) + stdin.length);
    const dv = new DataView(head.buffer);
    dv.setUint32(0, parts.length, true);
    let o = 4;
    for (const p of parts) { dv.setUint32(o, p.length, true); head.set(p, o + 4); o += 4 + p.length; }
    head.set(stdin, o);
    scratchPut(head);
    k.wasi_begin();
    let trap = null;
    try {
      const inst = new WebAssembly.Instance(rboxModule, imports);
      guest = inst.exports;
      inst.exports._start();
    } catch (e) {
      if (!(e instanceof Exit)) trap = e;
    } finally {
      guest = null;
    }
    const n = k.wasi_end();
    const r = scratchGet(n);
    const v = new DataView(r.buffer);
    let code = v.getInt32(0, true);
    const ol = v.getUint32(4, true);
    let stderr = r.slice(8 + ol);
    if (trap) {
      code = 134;
      stderr = new Uint8Array([...stderr, ...enc.encode(`rbox: the container trapped (${trap.message}); the core is unharmed\n`)]);
    }
    return { code, stdout: r.slice(8, 8 + ol), stderr };
  }

  function put(path, data, append) {
    const p = enc.encode(path);
    const b = new Uint8Array(4 + p.length + data.length);
    new DataView(b.buffer).setUint32(0, p.length, true);
    b.set(p, 4); b.set(data, 4 + p.length);
    scratchPut(b);
    return k.fs_put(append ? 1 : 0);
  }

  function words(line) {
    const out = []; let cur = null, q = null;
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (q) { if (c === q) q = null; else cur += c; continue; }
      if (c === "'" || c === '"') { q = c; cur = cur ?? ""; continue; }
      if (c === " " || c === "\t") { if (cur !== null) out.push(cur); cur = null; continue; }
      if (c === "|" || c === "<" || c === ">") {
        if (cur !== null) out.push(cur); cur = null;
        if (c === ">" && line[i + 1] === ">") { out.push({ op: ">>" }); i++; } else out.push({ op: c });
        continue;
      }
      cur = (cur ?? "") + c;
    }
    if (q) throw new Error("unterminated quote");
    if (cur !== null) out.push(cur);
    return out;
  }

  // Run a command line; returns { out, err } as text for the terminal.
  function run(line) {
    let toks;
    try { toks = words(line); } catch (e) { return { out: "", err: `sh: ${e.message}\n` }; }
    if (!toks.length) return { out: "", err: "" };
    const stages = [[]]; let redirect = null, input = null;
    for (let i = 0; i < toks.length; i++) {
      const t = toks[i];
      if (typeof t === "string") { stages[stages.length - 1].push(t); continue; }
      if (t.op === "|") { stages.push([]); continue; }
      const f = toks[++i];
      if (typeof f !== "string") return { out: "", err: `sh: missing file after ${t.op}\n` };
      if (t.op === "<") input = f; else redirect = { path: f, append: t.op === ">>" };
    }
    if (stages.some((s) => !s.length)) return { out: "", err: "sh: empty command in pipeline\n" };
    let data = new Uint8Array(), err = "";
    if (input) {
      const r = exec(["cat", input]);
      if (r.code) return { out: "", err: dec.decode(r.stderr) };
      data = r.stdout;
    }
    for (const argv of stages) {
      const r = exec(argv, data);
      data = r.stdout; err += dec.decode(r.stderr);
    }
    if (redirect) {
      const e = put(redirect.path, data, redirect.append);
      if (e) err += `sh: ${redirect.path}: cannot write (WASI errno ${e})\n`;
      return { out: "", err };
    }
    return { out: dec.decode(data), err };
  }

  return { exec, run, put };
}

// Instantiate core.wasm with the host imports both modes need.
export async function loadCore(bytes, t0 = performance.now()) {
  const guestHost = {};
  const host = {
    now_ms: () => performance.now() - t0,
    wall_ms: () => Date.now(),
    guest_read_into: (...a) => guestHost.guest_read_into(...a),
    guest_write_from: (...a) => guestHost.guest_write_from(...a),
    guest_size: () => guestHost.guest_size(),
  };
  const { instance } = await WebAssembly.instantiate(bytes, { host });
  return { exports: instance.exports, guestHost };
}
