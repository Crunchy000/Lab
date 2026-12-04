// Tasks: many on one core, each with its own memory, files and handles.
//
// A core hosts many tasks at once (up to 1024). Each task has its own wasm
// instances and linear memory (the engine keeps them apart), and everything
// the core keeps for it (handle table, streams, threads, files, budgets) is
// in its own slot of the verified task table (`core/src/tasks.rs`): a call
// for one task can only reach that task's slot, and an ended task's id never
// names anything again. The page tells the core which task is calling
// (`p3_switch`) and gives the core's copies that task's memory; that wiring
// is trusted.
//
// The files are a disk image the caller holds: restored into the task's
// slot when it starts (through the verified `files::Store`, so the disk
// limits hold) and taken back when it ends. A task that trapped keeps none
// of its file changes. The demo shell passes its image from one task to the
// next; a lambda-style caller gives each task its own.
//
// If a task traps, the core instance may have been cut off mid-call, so the
// next task gets a new one (tasks already running finish on the old one).
//
// `makeTasks` runs tasks in this thread (Node, tests); `workerTasks` runs
// them in a Web Worker it can terminate, so a task stuck in a loop that
// makes no calls is still stopped at its time limit.

import { loadCore, makeShell } from "./core.js";
import { makeP3 } from "./p3.js";

const enc = new TextEncoder();
const DEFAULT_LIMITS = { timeMs: 10_000 };

// A host: one core instance and the p3 runner over it; replaced after a trap.
export async function makeHost(coreModule, comp) {
  let cur = null;
  async function fresh() {
    const core = await loadCore(coreModule);
    core.exports.boot();
    cur = { core, p3: makeP3(core, comp) };
  }
  await fresh();
  return {
    // Run one task. Returns { code, stdout, stderr, trapped, disk }.
    // `env` and `cwd` (optional) set the task's environment and initial-cwd.
    async run(argv, { stdin = new Uint8Array(), disk = null, limits = DEFAULT_LIMITS, jspi = true, env = null, cwd = null } = {}) {
      const h = cur;
      let r;
      try {
        r = jspi && typeof WebAssembly.Suspending === "function" ? await h.p3.spawn(argv, stdin, limits, disk, { env, cwd }) : h.p3.exec(argv, stdin, limits, disk, { env, cwd });
      } catch (e) {
        r = { code: 134, stdout: new Uint8Array(), stderr: enc.encode(`the task stopped the core (${e.message})\n`), trapped: true, disk };
      }
      if (r.trapped && h === cur) await fresh();
      return r;
    },
    async put(disk, path, data, append) {
      try { return cur.p3.putFile(disk, path, data, append); } catch (e) { await fresh(); return { err: 1, disk }; }
    },
  };
}

// Two classes of task. A lambda task (the default) runs one request under a
// time limit and ends. A service task (`limits: { service: true }`) is long
// running: no time limit and no kill, while fuel makes it yield so the
// tasks beside it keep running; it ends when it exits (or the worker is
// terminated). Both have their own memory under the same memory maximum
// and their own slot in the core's verified task table.

// A task runner in this thread, holding one disk image across tasks.
export async function makeTasks(coreBytes, comp, { limits = DEFAULT_LIMITS, jspi = false } = {}) {
  const mod = coreBytes instanceof WebAssembly.Module ? coreBytes : await WebAssembly.compile(coreBytes);
  const host = await makeHost(mod, comp);
  const self = {
    disk: null,
    host,
    // `opts`: { env, cwd } for the task (optional).
    async exec(argv, stdin = new Uint8Array(), lim = limits, { env = null, cwd = null } = {}) {
      const r = await host.run(argv, { stdin, disk: self.disk, limits: lim, jspi, env, cwd });
      self.disk = r.disk;
      return r;
    },
    async put(path, data, append) {
      const r = await host.put(self.disk, path, data, append);
      self.disk = r.disk;
      return r.err;
    },
  };
  self.run = makeShell(self.exec, self.put).run;
  return self;
}

// The same, in a Web Worker (`task-worker.js`), one host per worker. A task
// still running `graceMs` after its time limit is stopped by terminating the
// worker; a new one is started for the next task.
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
    // A service task has no time limit: nothing kills the worker for it.
    const timeout = Number.isFinite(timeMs) ? new Promise((res) => { timer = setTimeout(() => res(null), timeMs + graceMs); }) : new Promise(() => {});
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
    async exec(argv, stdin = new Uint8Array(), lim = limits, { env = null, cwd = null } = {}) {
      const r = await send({ op: "run", argv, stdin, disk: self.disk, limits: lim, env, cwd }, lim.service ? Infinity : lim.timeMs ?? limits.timeMs);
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
