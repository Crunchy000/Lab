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
  // `core.current` is the container whose WASI call the core is answering (see
  // `enter`), shared by every makeRbox on this core: containers of different
  // modules can be alive at once when they run suspended (`spawn`), and the
  // core and the memory-copy imports below are pointed at the right one on
  // every call.
  // host.* imports the core uses to reach the container's memory.
  core.guestHost.guest_read_into = (src, len, dst) => {
    new Uint8Array(k.memory.buffer, dst, len).set(new Uint8Array(core.current.exports.memory.buffer, src, len));
  };
  core.guestHost.guest_write_from = (dst, src, len) => {
    new Uint8Array(core.current.exports.memory.buffer, dst, len).set(new Uint8Array(k.memory.buffer, src, len));
  };
  core.guestHost.guest_size = () => core.current.exports.memory.buffer.byteLength;
  const enter = (c) => { core.current = c; k.wasi_switch(c.id); };

  const imps = WebAssembly.Module.imports(rboxModule);
  const applets = [];

  function scratchPut(bytes) {
    const p = k.scratch(bytes.length);
    new Uint8Array(k.memory.buffer, p, bytes.length).set(bytes);
  }
  function scratchGet(len) { return new Uint8Array(k.memory.buffer, k.scratch_ptr(), len).slice(); }

  // Imports for one container: the core's `wasi_*` exports (and `net_*` for
  // the Go overlay's `core_net` module), each entering the container first.
  // poll_oneoff is where a container waits: for a clock or for a socket. The
  // core never waits itself; it says EAGAIN and when the next clock is due.
  function importsFor(c, suspendable) {
    const wasi = {}, cnet = {};
    for (const imp of imps) {
      if (imp.module === "core_net") {
        const f = k["net_" + imp.name];
        cnet[imp.name] = f ? (...a) => { enter(c); return f(...a); } : () => 52;
        continue;
      }
      if (imp.module !== "wasi_snapshot_preview1") continue;
      const f = k["wasi_" + imp.name];
      if (imp.name === "proc_exit") wasi.proc_exit = (code) => { enter(c); f(code); throw new Exit(code); };
      else if (imp.name === "poll_oneoff") {
        const once = (a) => { enter(c); return f(...a); };
        if (suspendable) {
          wasi.poll_oneoff = new WebAssembly.Suspending(async (...a) => {
            for (;;) {
              if (c.rec?.killed) { enter(c); k.wasi_proc_exit(137); throw new Exit(137); }
              const e = once(a);
              if (e !== 6) return e;
              const w = k.wasi_poll_wake_ms();
              await core.waitFor(w < 0 ? Infinity : w - core.nowMs());
              if (c.rec?.killed) { enter(c); k.wasi_proc_exit(137); throw new Exit(137); }
            }
          });
        } else {
          wasi.poll_oneoff = (...a) => {
            for (;;) {
              const e = once(a);
              if (e !== 6) return e;
              const w = k.wasi_poll_wake_ms();
              // Nothing else can run while this container waits, so a wait
              // with no clock can never end.
              if (w < 0) throw new Error("deadlock: waiting for a socket with no other container able to run (use spawn)");
              const dt = w - core.nowMs();
              if (dt > 0) core.sleepSync(dt);
            }
          };
        }
      } else if (f) wasi[imp.name] = (...a) => { enter(c); return f(...a); };
      else wasi[imp.name] = () => 52; // ENOSYS
    }
    return { wasi_snapshot_preview1: wasi, core_net: cnet };
  }

  const ipNum = (ip) => (typeof ip === "number" ? ip : ip.split(".").reduce((n, x) => n * 256 + Number(x), 0)) >>> 0;

  // opts: { ip: "10.244.0.5" (the container's network identity; default the
  // node's), env: ["K=V"], priv: may program services/DNS and start containers,
  // rec: the runtime's record of it (see loadCore) }
  function begin(argv, stdin, opts = {}) {
    const env = (opts.env ?? []).map((e) => enc.encode(e));
    const parts = argv.map((a) => enc.encode(a));
    const size = 12 + env.reduce((n, p) => n + 4 + p.length, 0) + 4 + parts.reduce((n, p) => n + 4 + p.length, 0) + stdin.length;
    const head = new Uint8Array(size);
    const dv = new DataView(head.buffer);
    dv.setUint32(0, opts.priv ? 1 : 0, true);
    dv.setUint32(4, ipNum(opts.ip ?? "10.0.0.1"), true);
    dv.setUint32(8, env.length, true);
    let o = 12;
    for (const p of env) { dv.setUint32(o, p.length, true); head.set(p, o + 4); o += 4 + p.length; }
    dv.setUint32(o, parts.length, true); o += 4;
    for (const p of parts) { dv.setUint32(o, p.length, true); head.set(p, o + 4); o += 4 + p.length; }
    head.set(stdin, o);
    scratchPut(head);
    const id = k.wasi_begin();
    if (opts.rec) opts.rec.id = id;
    return { id, exports: null, rec: opts.rec ?? null };
  }

  function finish(c, trap) {
    enter(c);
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
    core.current = null;
    return { code, stdout: r.slice(8, 8 + ol), stderr };
  }

  // Run one command to completion: argv (strings), stdin (bytes) ->
  // { code, stdout, stderr }. Nothing else runs meanwhile.
  function exec(argv, stdin = new Uint8Array(), opts = {}) {
    const c = begin(argv, stdin, opts);
    let trap = null;
    try {
      const inst = new WebAssembly.Instance(rboxModule, importsFor(c, false));
      c.exports = inst.exports;
      enter(c);
      inst.exports._start();
    } catch (e) {
      if (!(e instanceof Exit)) trap = e;
    }
    return finish(c, trap);
  }

  // The same, suspendable (WebAssembly JSPI): while this container waits in
  // poll_oneoff, others started with `spawn` run. Returns a promise.
  async function spawn(argv, stdin = new Uint8Array(), opts = {}) {
    if (typeof WebAssembly.Suspending !== "function") throw new Error("this browser has no WebAssembly JSPI");
    const c = begin(argv, stdin, opts);
    let trap = null;
    try {
      // (Async: the main thread may not compile big modules synchronously.)
      const inst = await WebAssembly.instantiate(rboxModule, importsFor(c, true));
      c.exports = inst.exports;
      enter(c);
      await WebAssembly.promising(inst.exports._start)();
    } catch (e) {
      if (!(e instanceof Exit)) trap = e;
    }
    return finish(c, trap);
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

  // What a running container (started with opts.rec) has printed since the
  // last drain: { stdout, stderr } as strings.
  function drain(rec) {
    const n = k.wasi_drain(rec.id);
    if (!n) return { stdout: "", stderr: "" };
    const r = scratchGet(n);
    const ol = new DataView(r.buffer).getUint32(0, true);
    const dec = new TextDecoder();
    return { stdout: dec.decode(r.slice(4, 4 + ol)), stderr: dec.decode(r.slice(4 + ol)) };
  }

  return { exec, spawn, run, put, drain };
}

// Instantiate core.wasm with the host imports both modes need.
export async function loadCore(bytes, t0 = performance.now()) {
  const guestHost = {};
  const waiters = new Set();
  const nowMs = () => performance.now() - t0;
  const wakeAll = () => { for (const w of [...waiters]) w(); waiters.clear(); };
  let k = null; // the core's exports, once instantiated
  const dec = new TextDecoder();
  const core = { exports: null, guestHost, nowMs, wakeAll, waiters };

  // What a privileged container (the demo's kubelet) can ask of the page: keep
  // an image (a wasm module) under its digest, start a container from it,
  // stop one. A started container is a `spawn` of its module; `byCid` is the
  // record of each, `rec.killed` is what stops it at its next wait.
  const runtime = {
    modules: new Map(), // digest -> Promise<WebAssembly.Module>
    byCid: new Map(),   // container id -> { cid, killed, done, result }
    boxes: new Map(),   // WebAssembly.Module -> makeRbox(core, module)
    nextCid: 1,
    onExit: null,       // (rec) => void, for the page's log
    box(mod) {
      let b = this.boxes.get(mod);
      if (!b) { b = makeRbox(core, mod); this.boxes.set(mod, b); }
      return b;
    },
  };
  core.runtime = runtime;

  const host = {
    now_ms: nowMs,
    // A socket changed: let containers waiting in poll_oneoff look again.
    net_wake: wakeAll,
    wall_ms: () => Date.now(),
    guest_read_into: (...a) => guestHost.guest_read_into(...a),
    guest_write_from: (...a) => guestHost.guest_write_from(...a),
    guest_size: () => guestHost.guest_size(),
    container_load: (dp, dl, bp, bl) => {
      const digest = dec.decode(new Uint8Array(k.memory.buffer, dp, dl));
      const data = new Uint8Array(k.memory.buffer, bp, bl).slice();
      runtime.modules.set(digest, WebAssembly.compile(data));
      return 0;
    },
    container_spawn: (p, l) => {
      let spec;
      try { spec = JSON.parse(dec.decode(new Uint8Array(k.memory.buffer, p, l))); } catch { return -28; }
      const modp = runtime.modules.get(spec.digest);
      if (!modp) return -44; // ENOENT: load the image first
      const rec = { cid: runtime.nextCid++, spec, killed: false, done: false, result: null };
      runtime.byCid.set(rec.cid, rec);
      // Not now: we are inside a call from the container that asked, and the
      // new one must not enter the core until that returns.
      Promise.resolve().then(async () => {
        try {
          if (!rec.killed) {
            const box = runtime.box(await modp);
            rec.result = await box.spawn(spec.argv ?? [], new Uint8Array(), { ip: spec.ip, env: spec.env, priv: !!spec.priv, rec });
          }
        } catch (e) { rec.result = { code: 134, stdout: new Uint8Array(), stderr: new TextEncoder().encode(String(e)) }; }
        rec.done = true;
        runtime.onExit?.(rec);
        wakeAll();
      });
      return rec.cid;
    },
    container_state: (cid) => {
      const rec = runtime.byCid.get(cid);
      if (!rec) return -2;
      return rec.done ? (rec.result?.code ?? 0) : -1;
    },
    container_kill: (cid) => {
      const rec = runtime.byCid.get(cid);
      if (!rec) return 44;
      rec.killed = true;
      wakeAll();
      return 0;
    },
  };
  const { instance } = await WebAssembly.instantiate(bytes, { host });
  k = instance.exports;
  core.exports = k;
  // Resolve after `ms` or when a socket changes, whichever is first.
  core.waitFor = (ms) => new Promise((res) => {
    let t = null;
    const done = () => { if (t !== null) clearTimeout(t); waiters.delete(done); res(); };
    waiters.add(done);
    if (ms !== Infinity) t = setTimeout(done, Math.max(0, ms));
  });
  const sab = typeof SharedArrayBuffer === "function" ? new Int32Array(new SharedArrayBuffer(4)) : null;
  core.sleepSync = (ms) => { if (sab) Atomics.wait(sab, 0, 0, ms); else for (const e = performance.now() + ms; performance.now() < e;); };
  return core;
}
