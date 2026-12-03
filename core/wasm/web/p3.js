// WASI 0.3 (p3) containers: a component, run natively, one instance per
// command, with the core as its host.
//
// Browsers do not run components, so `p3/plan` (at build time) flattens one
// into a bundle: its core modules and the component's own wiring as JSON.
// Here the modules are instantiated in that order, and each `canon` function
// the wiring names becomes a call into the core (src/p3.rs): the async
// built-ins (stream.read, waitable-set.wait, ...) and the lowered WASI
// functions. The core checks every pointer with the verified sys.rs and keeps
// the handle table; JS only copies bytes when the core asks, and runs the
// container's `cabi_realloc` when the core needs memory in it.

import { makeShell } from "./rbox.js";

const enc = new TextEncoder(), dec = new TextDecoder();
class Exit { constructor(code) { this.code = code; } }
const WOULD_BLOCK = 0xffff_fffe;

// "P3B1" | json_len u32 | json | ([len u32][module])...
export async function compileP3(buf) {
  const b = new Uint8Array(buf), dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  if (dec.decode(b.subarray(0, 4)) !== "P3B1") throw new Error("not a p3 bundle (build it with p3/plan)");
  const n = dv.getUint32(4, true);
  const plan = JSON.parse(dec.decode(b.subarray(8, 8 + n)));
  const modules = [];
  for (let o = 8 + n; o < b.length;) {
    const len = dv.getUint32(o, true);
    modules.push(await WebAssembly.compile(b.subarray(o + 4, o + 4 + len)));
    o += 4 + len;
  }
  return { plan, modules };
}

// The core's export for a lowered WASI function, e.g. wasi:filesystem/types@0.3.0
// "[method]descriptor.open-at" -> p3_filesystem_types__descriptor_open_at. Any
// 0.3.x version matches (0.3.1 only added component-model features).
function exportName(iface, name) {
  const m = /^wasi:([a-z-]+)\/([a-z-]+)@0\.3\.\d+$/.exec(iface);
  if (!m) return null;
  const fn = name.replace(/^\[[a-z]+\]/, "").replace(/[.-]/g, "_");
  return `p3_${m[1]}_${m[2]}`.replace(/-/g, "_") + "__" + fn;
}
const ASYNC_LOWERED = new Set(["p3_clocks_monotonic_clock__wait_for", "p3_clocks_monotonic_clock__wait_until"]);

function elemCode(e) {
  if (e === "u8") return 0;
  if (/^wasi:filesystem\/types@0\.3\.\d+#directory-entry$/.test(e)) return 1;
  return -1;
}
function futCode(e) {
  if (/^result<_,wasi:cli\/[a-z-]+@0\.3\.\d+#error-code>$/.test(e)) return 0;
  if (/^result<_,wasi:filesystem\/types@0\.3\.\d+#error-code>$/.test(e)) return 1;
  return -1;
}

export function makeP3(core, comp, defaults = { timeMs: 10_000 }) {
  const k = core.exports, { plan, modules } = comp;

  function scratchPut(bytes) {
    const p = k.scratch(bytes.length);
    new Uint8Array(k.memory.buffer, p, bytes.length).set(bytes);
  }
  const scratchGet = (len) => new Uint8Array(k.memory.buffer, k.scratch_ptr(), len).slice();

  // The core reaches the container's memory through these (as for WASI 0.1).
  const mem = () => core.current.exports.memory;
  core.guestHost.guest_read_into = (src, len, dst) => {
    new Uint8Array(k.memory.buffer, dst, len).set(new Uint8Array(mem().buffer, src, len));
  };
  core.guestHost.guest_write_from = (dst, src, len) => {
    new Uint8Array(mem().buffer, dst, len).set(new Uint8Array(k.memory.buffer, src, len));
  };
  core.guestHost.guest_size = () => mem().buffer.byteLength;
  core.guestHost.guest_alloc = (align, size) => {
    const ra = core.current.realloc;
    return ra ? ra(0, 0, align, size) >>> 0 : 0;
  };

  // limits.timeMs: the task's wall-clock limit (checked at each call it makes
  // into the core; a pure compute loop needs a worker to be cut off).
  function begin(argv, stdin, limits = {}) {
    const parts = argv.map((a) => enc.encode(a));
    const head = new Uint8Array(4 + parts.reduce((n, p) => n + 4 + p.length, 0) + stdin.length);
    const dv = new DataView(head.buffer);
    dv.setUint32(0, parts.length, true);
    let o = 4;
    for (const p of parts) { dv.setUint32(o, p.length, true); head.set(p, o + 4); o += 4 + p.length; }
    head.set(stdin, o);
    scratchPut(head);
    // `exports.memory` is what the core's copies use; set once the
    // container's memory exists.
    const id = k.p3_begin();
    if (limits.timeMs) k.p3_set_time_limit_ms(limits.timeMs);
    return { id, exports: { memory: null }, realloc: null, ctx: [0, 0] };
  }

  // The imports, instances and functions of one container, from the plan.
  function link(c, suspendable) {
    const insts = [], funcs = [];
    const exportsOf = (i) => insts[i];
    const item = (list, i) => { const a = list[i].alias; return exportsOf(a[0])[a[1]]; };
    const enter = () => { core.current = c; k.p3_switch(c.id); };
    const check = () => {
      const t = k.p3_trap();
      if (t) throw new Error(dec.decode(scratchGet(t)));
    };
    // Every call into the core: select the container, its memory and
    // realloc for this function, call, then trap if the core said so.
    const wrap = (f, fn) => (...a) => {
      enter();
      if (f.memory !== undefined && !c.exports.memory) c.exports.memory = item(plan.coreMemories, f.memory);
      c.realloc = f.realloc !== undefined ? func(f.realloc) : null;
      const r = fn(...a);
      check();
      return r;
    };
    const bad = (what) => () => { throw new Error(`not supported by this host: ${what}`); };

    function canon(f) {
      const op = f.canon;
      switch (op) {
        case "lower": {
          const name = exportName(f.iface, f.name);
          const fn = name && k[name];
          if (!fn || (f.async && !ASYNC_LOWERED.has(name))) return bad(`${f.iface}#${f.name}${f.async ? " (async)" : ""}`);
          if (name === "p3_cli_exit__exit" || name === "p3_cli_exit__exit_with_code") {
            return wrap(f, (v) => { fn(v); throw new Exit(name.endsWith("code") ? v & 255 : v ? 1 : 0); });
          }
          return wrap(f, fn);
        }
        case "context.get": return () => c.ctx[f.slot];
        case "context.set": return (v) => { c.ctx[f.slot] = v; };
        case "resource.drop": return wrap(f, k.p3_resource_drop);
        case "stream.new": case "stream.read": case "stream.write": {
          const e = elemCode(f.elem);
          if (e < 0) return bad(`stream<${f.elem}>`);
          if (op === "stream.new") return wrap(f, () => k.p3_stream_new(e));
          const fn = op === "stream.read" ? k.p3_stream_read : k.p3_stream_write;
          return wrap(f, (h, p, n) => fn(e, h, p, n));
        }
        case "stream.cancel-read": case "stream.cancel-write": return wrap(f, k.p3_stream_cancel);
        case "stream.drop-readable": return wrap(f, k.p3_stream_drop_readable);
        case "stream.drop-writable": return wrap(f, k.p3_stream_drop_writable);
        case "future.read": {
          const e = futCode(f.elem);
          if (e < 0) return bad(`future<${f.elem}>`);
          return wrap(f, (h, p) => k.p3_future_read(e, h, p));
        }
        case "future.cancel-read": return wrap(f, k.p3_future_cancel_read);
        case "future.drop-readable": return wrap(f, k.p3_future_drop_readable);
        case "waitable-set.new": return wrap(f, k.p3_waitable_set_new);
        case "waitable.join": return wrap(f, k.p3_waitable_join);
        case "waitable-set.drop": return wrap(f, k.p3_waitable_set_drop);
        case "waitable-set.poll": return wrap(f, k.p3_waitable_set_poll);
        case "waitable-set.wait": {
          // The core never blocks: WOULD_BLOCK means "nothing yet, try again
          // at p3_wake_ms". The only thing that comes due is a clock.
          const once = wrap(f, k.p3_waitable_set_wait);
          if (suspendable) {
            return new WebAssembly.Suspending(async (s, p) => {
              for (;;) {
                const e = once(s, p) >>> 0;
                if (e !== WOULD_BLOCK) return e;
                await core.waitFor(k.p3_wake_ms() - core.nowMs());
              }
            });
          }
          return (s, p) => {
            for (;;) {
              const e = once(s, p) >>> 0;
              if (e !== WOULD_BLOCK) return e;
              const dt = k.p3_wake_ms() - core.nowMs();
              if (dt > 0) core.sleepSync(dt);
            }
          };
        }
        case "subtask.drop": return wrap(f, k.p3_subtask_drop);
        case "subtask.cancel": return wrap(f, k.p3_subtask_cancel);
        case "thread.yield": return () => 0; // nothing else to run in this container
        case "backpressure.inc": case "backpressure.dec": return () => {};
        default: return bad(op + (f.what ? ` (${f.what})` : ""));
      }
    }
    function func(i) {
      if (funcs[i]) return funcs[i];
      const f = plan.coreFuncs[i];
      // An alias may name an instance that does not exist yet (the shim
      // table entries are filled after the main module): resolve on call.
      if (f.alias) {
        if (insts[f.alias[0]]) return (funcs[i] = item(plan.coreFuncs, i));
        return (...a) => item(plan.coreFuncs, i)(...a);
      }
      return (funcs[i] = canon(f));
    }
    const space = { func, memory: (i) => item(plan.coreMemories, i), table: (i) => item(plan.coreTables, i), global: (i) => item(plan.coreGlobals, i) };
    return { insts, space, run: () => func(plan.run) };
  }

  async function instantiateAll(c, suspendable) {
    const { insts, space, run } = link(c, suspendable);
    for (const ci of plan.coreInstances) {
      if (ci.exports) {
        const o = {};
        for (const [name, kind, i] of ci.exports) o[name] = space[kind](i);
        insts.push(o);
      } else {
        const imports = {};
        for (const [name, i] of ci.args) imports[name] = insts[i];
        const m = modules[ci.module];
        const inst = await WebAssembly.instantiate(m, imports);
        insts.push(inst.exports);
        if (inst.exports.memory && !c.exports.memory) c.exports.memory = inst.exports.memory;
      }
    }
    return run();
  }

  function finish(c, trap, ok) {
    core.current = c;
    k.p3_switch(c.id);
    const n = k.p3_end();
    const r = scratchGet(n);
    const v = new DataView(r.buffer);
    let code = v.getInt32(0, true) || (ok === false ? 1 : 0);
    const ol = v.getUint32(4, true);
    let stderr = r.slice(8 + ol);
    if (trap) {
      code = 134;
      stderr = new Uint8Array([...stderr, ...enc.encode(`rbox: the container trapped (${trap.message}); the core is unharmed\n`)]);
    }
    core.current = null;
    return { code, stdout: r.slice(8, 8 + ol), stderr };
  }

  // Run one command to completion; nothing else runs meanwhile. A wait for a
  // clock sleeps the thread (fine in Node and in a worker).
  function exec(argv, stdin = new Uint8Array(), limits = defaults) {
    const c = begin(argv, stdin, limits);
    let trap = null, ok;
    try {
      const { run, err } = instantiateSync(c);
      if (err) throw err;
      ok = (run() >>> 0) === 0;
    } catch (e) {
      if (e instanceof Exit) ok = e.code === 0; else trap = e;
    }
    return finish(c, trap, ok);
  }

  // The same walk as instantiateAll, synchronously (new WebAssembly.Instance).
  function instantiateSync(c) {
    try {
      const { insts, space, run } = link(c, false);
      for (const ci of plan.coreInstances) {
        if (ci.exports) {
          const o = {};
          for (const [name, kind, i] of ci.exports) o[name] = space[kind](i);
          insts.push(o);
        } else {
          const imports = {};
          for (const [name, i] of ci.args) imports[name] = insts[i];
          const inst = new WebAssembly.Instance(modules[ci.module], imports);
          insts.push(inst.exports);
          if (inst.exports.memory && !c.exports.memory) c.exports.memory = inst.exports.memory;
        }
      }
      return { run: run() };
    } catch (err) {
      return { err };
    }
  }

  // The same, suspendable (JSPI): a container waiting for a clock lets the
  // page (and other containers) run. Returns a promise.
  async function spawn(argv, stdin = new Uint8Array(), limits = defaults) {
    if (typeof WebAssembly.Suspending !== "function") throw new Error("this browser has no WebAssembly JSPI");
    const c = begin(argv, stdin, limits);
    let trap = null, ok;
    try {
      const run = await instantiateAll(c, true);
      ok = ((await WebAssembly.promising(run)()) >>> 0) === 0;
    } catch (e) {
      if (e instanceof Exit) ok = e.code === 0; else trap = e;
    }
    return finish(c, trap, ok);
  }

  function put(path, data, append) {
    const p = enc.encode(path);
    const b = new Uint8Array(4 + p.length + data.length);
    new DataView(b.buffer).setUint32(0, p.length, true);
    b.set(p, 4); b.set(data, 4 + p.length);
    scratchPut(b);
    return k.fs_put(append ? 1 : 0);
  }

  const { run } = makeShell(exec, put);
  return { exec, spawn, run, put };
}
