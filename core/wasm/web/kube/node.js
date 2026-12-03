// A node of the lab cluster: one core (core.wasm) hosting tasks for any of
// the programs (bundles) its containers need. In the page each node is a
// Web Worker with its own core; `inlineNode` runs the same in this thread
// (Node tests). Containers on a node are tasks on its core: each task has
// its own wasm instances and memory, and its own slot in the core's
// verified task table, as everywhere else in the demo.
//
//   node.run(bundle, argv, { stdin, disk, env, limits }) -> { code, stdout, stderr, disk, trapped }
//   node.put(disk, path, data, append) -> { err, disk }
//
// `bundles(name)` returns the compiled bundle ({ plan, modules }) for a
// program name ("rbox", "python", "ruby"), fetched and compiled once per page.
import { makeHost } from "../task.js";

const enc = new TextEncoder();
const LAMBDA = { timeMs: 10_000 };

export function inlineNode(name, coreModule, bundles) {
  const hosts = {};
  const host = (b) => (hosts[b] ??= bundles(b).then((comp) => makeHost(coreModule, comp)));
  return {
    name,
    async run(bundle, argv, { stdin = new Uint8Array(), disk = null, env = null, limits = LAMBDA } = {}) {
      const h = await host(bundle);
      return h.run(argv, { stdin, disk, env, limits, jspi: false });
    },
    async put(disk, path, data, append = false) {
      return (await host("rbox")).put(disk, path, data, append);
    },
    terminate() {},
  };
}

// The same in a Web Worker (`node-worker.js`). A task still running
// `graceMs` past its time limit is stopped by terminating the worker, as in
// `workerTasks`; the node's other in-flight tasks fail with it and the next
// task starts a fresh worker. A service task (`limits.service`) has no time
// limit.
export function workerNode(name, coreModule, bundles, { graceMs = 1000, onRestart = () => {} } = {}) {
  let worker = null, seq = 0, loaded = new Map();
  const pending = new Map();
  function start() {
    worker = new Worker(new URL("./node-worker.js", import.meta.url), { type: "module" });
    loaded = new Map();
    worker.onmessage = ({ data: m }) => {
      const p = pending.get(m.id);
      if (!p) return;
      pending.delete(m.id);
      if (m.err) p.rej(new Error(m.err)); else p.res(m.r);
    };
    worker.onerror = (e) => { for (const p of pending.values()) p.rej(new Error(e.message || "node worker failed")); pending.clear(); };
    loaded.set("\0core", call({ op: "init", core: coreModule }));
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
    onRestart(name);
  }
  async function ensure(bundle) {
    if (!worker) start();
    await loaded.get("\0core");
    if (!loaded.has(bundle)) loaded.set(bundle, bundles(bundle).then((comp) => call({ op: "bundle", name: bundle, comp })));
    await loaded.get(bundle);
  }
  async function send(bundle, msg, timeMs) {
    await ensure(bundle);
    let timer;
    const timeout = Number.isFinite(timeMs) ? new Promise((res) => { timer = setTimeout(() => res(null), timeMs + graceMs); }) : new Promise(() => {});
    let r;
    try { r = await Promise.race([call(msg), timeout]); } catch (e) {
      return { code: 137, stdout: new Uint8Array(), stderr: enc.encode(`the node's worker stopped (${e.message})\n`), trapped: true, disk: msg.disk };
    } finally { clearTimeout(timer); }
    if (r === null) {
      kill();
      return { code: 137, stdout: new Uint8Array(), stderr: enc.encode(`the task ran past its time limit (${timeMs} ms) and its node's worker was restarted\n`), trapped: true, disk: msg.disk, killed: true };
    }
    return r;
  }
  start();
  return {
    name,
    run(bundle, argv, { stdin = new Uint8Array(), disk = null, env = null, limits = LAMBDA } = {}) {
      return send(bundle, { op: "run", bundle, argv, stdin, disk, env, limits }, limits.service ? Infinity : limits.timeMs ?? LAMBDA.timeMs);
    },
    put(disk, path, data, append = false) {
      return send("rbox", { op: "put", bundle: "rbox", disk, path, data, append }, LAMBDA.timeMs);
    },
    terminate() { if (worker) { worker.terminate(); worker = null; for (const p of pending.values()) p.rej(new Error("node stopped")); pending.clear(); } },
  };
}
