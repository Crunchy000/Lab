// The core in the page: loading core.wasm, and the small shell the demo and
// the tests run tasks with.
const dec = new TextDecoder();

// The shell, over a task runner's `exec`: words with '…' and "…" quoting,
// pipes (a | b), and < > >> on files. Stages run one after another, each a
// task with the whole stdout of the last as its stdin.
export function makeShell(exec, put) {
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

  // Run a command line; returns { out, err, code } (text for the terminal,
  // and the last stage's exit code).
  // `exec` and `put` may return promises (tasks in a worker).
  async function run(line) {
    let toks;
    try { toks = words(line); } catch (e) { return { out: "", err: `sh: ${e.message}\n`, code: 2 }; }
    if (!toks.length) return { out: "", err: "", code: 0 };
    const stages = [[]]; let redirect = null, input = null;
    for (let i = 0; i < toks.length; i++) {
      const t = toks[i];
      if (typeof t === "string") { stages[stages.length - 1].push(t); continue; }
      if (t.op === "|") { stages.push([]); continue; }
      const f = toks[++i];
      if (typeof f !== "string") return { out: "", err: `sh: missing file after ${t.op}\n`, code: 2 };
      if (t.op === "<") input = f; else redirect = { path: f, append: t.op === ">>" };
    }
    if (stages.some((s) => !s.length)) return { out: "", err: "sh: empty command in pipeline\n", code: 2 };
    let data = new Uint8Array(), err = "", code = 0;
    if (input) {
      const r = await exec(["cat", input]);
      if (r.code) return { out: "", err: dec.decode(r.stderr), code: 1 };
      data = r.stdout;
    }
    for (const argv of stages) {
      const r = await exec(argv, data);
      data = r.stdout; err += dec.decode(r.stderr); code = r.code;
    }
    if (redirect) {
      const e = await put(redirect.path, data, redirect.append);
      if (e) { err += `sh: ${redirect.path}: cannot write (error ${e})\n`; code = 1; }
      return { out: "", err, code };
    }
    return { out: dec.decode(data), err, code };
  }
  return { run };
}

// Instantiate core.wasm (bytes, or a compiled WebAssembly.Module) with its
// host imports (clock, randomness, and the task-memory copies `p3.js` fills
// in).
export async function loadCore(bytes, t0 = performance.now()) {
  const guestHost = {};
  const nowMs = () => performance.now() - t0;
  let inst = null;
  const host = {
    now_ms: nowMs,
    wall_ms: () => Date.now(),
    // wasi:random/random: the platform's cryptographic generator, into the
    // core's own memory (getRandomValues takes at most 64 KiB a call).
    random_fill: (ptr, len) => {
      for (let o = 0; o < len; o += 65536) {
        crypto.getRandomValues(new Uint8Array(inst.exports.memory.buffer, ptr + o, Math.min(65536, len - o)));
      }
    },
    guest_read_into: (...a) => guestHost.guest_read_into(...a),
    guest_write_from: (...a) => guestHost.guest_write_from(...a),
    guest_size: () => guestHost.guest_size(),
    // Allocate in the task (its cabi_realloc).
    guest_alloc: (align, size) => guestHost.guest_alloc ? guestHost.guest_alloc(align, size) : 0,
  };
  const made = await WebAssembly.instantiate(bytes, { host });
  const instance = made.instance ?? made;
  inst = instance;
  // Resolve after `ms` (never, for Infinity).
  const waitFor = (ms) => new Promise((res) => { if (ms !== Infinity) setTimeout(res, Math.max(0, ms)); });
  const sab = typeof SharedArrayBuffer === "function" ? new Int32Array(new SharedArrayBuffer(4)) : null;
  const sleepSync = (ms) => { if (sab) Atomics.wait(sab, 0, 0, ms); else for (const e = performance.now() + ms; performance.now() < e;); };
  return { exports: instance.exports, guestHost, nowMs, waitFor, sleepSync };
}
