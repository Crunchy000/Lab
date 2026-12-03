// Tasks, each on a fresh core.
//
// Every task gets its own instance of core.wasm, made for it and dropped
// after it. So whatever a task does to the core (fill its memory, trap it
// halfway through a call), the next task starts from a core in its initial
// state, and two tasks never share the core's state. The core's own memory
// has a maximum (see .cargo/config.toml), so one task cannot make it grow
// without bound either.
//
// The files are a disk image the caller holds: restored into the task's
// core before it runs (through the verified `files::Store`, so the disk
// limits hold), and taken back afterwards. A task that trapped keeps none of
// its file changes. The demo shell passes its image from one task to the
// next; a lambda-style caller gives each task its own.
//
// `makeTasks` runs tasks in this thread (Node, tests); `workerTasks` runs
// them in a Web Worker it can terminate, so a task stuck in a loop that
// makes no calls is still stopped at its time limit.

import { loadCore, makeShell } from "./core.js";
import { makeP3 } from "./p3.js";

const enc = new TextEncoder();
const DEFAULT_LIMITS = { timeMs: 10_000 };

async function freshCore(coreModule, disk) {
  const core = await loadCore(coreModule);
  const k = core.exports;
  k.boot();
  if (disk && disk.length) {
    const p = k.scratch(disk.length);
    new Uint8Array(k.memory.buffer, p, disk.length).set(disk);
    k.restore();
  }
  return core;
}

function takeDisk(k, disk) {
  if (!k.dirty()) return disk;
  const len = k.snapshot();
  return new Uint8Array(k.memory.buffer, k.scratch_ptr(), len).slice();
}

// Run one task on a fresh core. Returns { code, stdout, stderr, trapped, disk }.
export async function runTask(coreModule, comp, argv, { stdin = new Uint8Array(), disk = null, limits = DEFAULT_LIMITS, jspi = true } = {}) {
  let core;
  try {
    core = await freshCore(coreModule, disk);
    const t = makeP3(core, comp, limits);
    const r = jspi && typeof WebAssembly.Suspending === "function" ? await t.spawn(argv, stdin, limits) : t.exec(argv, stdin, limits);
    return { ...r, disk: r.trapped ? disk : takeDisk(core.exports, disk) };
  } catch (e) {
    // The core itself trapped (or could not start): the instance is dropped.
    return { code: 134, stdout: new Uint8Array(), stderr: enc.encode(`the task stopped the core (${e.message}); that core is discarded\n`), trapped: true, disk };
  }
}

// Write a file into a disk image (the shell's `>` and `>>`). Returns { err, disk }.
export async function putFile(coreModule, disk, path, data, append) {
  const core = await freshCore(coreModule, disk);
  const k = core.exports;
  const p = enc.encode(path);
  const b = new Uint8Array(4 + p.length + data.length);
  new DataView(b.buffer).setUint32(0, p.length, true);
  b.set(p, 4); b.set(data, 4 + p.length);
  const at = k.scratch(b.length); // may grow the core's memory: take the buffer after
  new Uint8Array(k.memory.buffer, at, b.length).set(b);
  const err = k.fs_put(append ? 1 : 0);
  return { err, disk: err ? disk : takeDisk(k, disk) };
}

// A task runner in this thread, holding one disk image across tasks.
export async function makeTasks(coreBytes, comp, { limits = DEFAULT_LIMITS, jspi = false } = {}) {
  const mod = coreBytes instanceof WebAssembly.Module ? coreBytes : await WebAssembly.compile(coreBytes);
  const self = {
    disk: null,
    async exec(argv, stdin = new Uint8Array(), lim = limits) {
      const r = await runTask(mod, comp, argv, { stdin, disk: self.disk, limits: lim, jspi });
      self.disk = r.disk;
      return r;
    },
    async put(path, data, append) {
      const r = await putFile(mod, self.disk, path, data, append);
      self.disk = r.disk;
      return r.err;
    },
  };
  self.run = makeShell(self.exec, self.put).run;
  return self;
}

// The same, in a Web Worker (`task-worker.js`). A task still running
// `graceMs` after its time limit is stopped by terminating the worker; a
// new one is started for the next task.
export async function workerTasks(coreBytes, bundleBytes, { limits = DEFAULT_LIMITS, graceMs = 1000 } = {}) {
  let worker = null, ready = null, seq = 0;
  const pending = new Map();
  function start() {
    worker = new Worker(new URL("./task-worker.js", import.meta.url), { type: "module" });
    worker.onmessage = ({ data: m }) => {
      const p = pending.get(m.id);
      if (!p) return;
      pending.delete(m.id);
      if (m.err) p.rej(new Error(m.err)); else p.res(m.r);
    };
    worker.onerror = (e) => { for (const p of pending.values()) p.rej(new Error(e.message || "task worker failed")); pending.clear(); };
    ready = call({ op: "init", core: coreBytes, bundle: bundleBytes });
  }
  function call(msg) {
    const id = ++seq;
    return new Promise((res, rej) => { pending.set(id, { res, rej }); worker.postMessage({ ...msg, id }); });
  }
  function kill() {
    worker.terminate();
    for (const p of pending.values()) p.rej(new Error("killed"));
    pending.clear();
    worker = null;
  }
  async function send(msg, timeMs) {
    if (!worker) start();
    await ready;
    let timer;
    const timeout = new Promise((res) => { timer = setTimeout(() => res(null), timeMs + graceMs); });
    const r = await Promise.race([call(msg), timeout]);
    clearTimeout(timer);
    if (r === null) {
      kill();
      return { code: 137, stdout: new Uint8Array(), stderr: enc.encode(`the task ran past its time limit (${timeMs} ms) and was killed\n`), trapped: true, disk: msg.disk, killed: true };
    }
    return r;
  }
  start();
  await ready;
  const self = {
    disk: null,
    async exec(argv, stdin = new Uint8Array(), lim = limits) {
      const r = await send({ op: "run", argv, stdin, disk: self.disk, limits: lim }, lim.timeMs ?? limits.timeMs);
      self.disk = r.disk;
      return r;
    },
    async put(path, data, append) {
      const r = await send({ op: "put", path, data, append, disk: self.disk }, limits.timeMs);
      self.disk = r.disk;
      return r.err ?? 1;
    },
    terminate: () => worker && kill(),
  };
  self.run = makeShell(self.exec, self.put).run;
  return self;
}
