// WASI 0.3 (p3) tasks: a component, run natively, one instance per
// command, with the core as its host.
//
// Browsers do not run components, so `p3/plan` (at build time) flattens one
// into a bundle: its core modules and the component's own wiring as JSON.
// Here the modules are instantiated in that order, and each `canon` function
// the wiring names becomes a call into the core (src/p3.rs): the async
// built-ins (stream.read, waitable-set.wait, ...) and the lowered WASI
// functions. The core checks every pointer with the verified sys.rs and keeps
// the handle table; JS only copies bytes when the core asks, and runs the
// task's `cabi_realloc` when the core needs memory in it.

import { makeShell } from "./core.js";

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
// WASI 0.2 functions go to p2_* (src/p2.rs), any 0.2.x.
function exportName(iface, name) {
  const m = /^wasi:([a-z-]+)\/([a-z-]+)@0\.([23])\.\d+$/.exec(iface);
  if (!m) return null;
  const fn = name.replace(/^\[[a-z-]+\]/, "").replace(/[.-]/g, "_");
  return `p${m[3]}_${m[1]}_${m[2]}`.replace(/-/g, "_") + "__" + fn;
}
// 0.2 calls that wait for a clock: the core returns 1 ("not yet") and
// sets p3_wake_ms; the page sleeps and calls again.
const P2_BLOCKING = new Set(["p2_io_poll__poll", "p2_io_poll__pollable_block"]);
// 0.2 resource types, as p2_resource_drop numbers them.
const P2_RESOURCES = { "filesystem/types#descriptor": 0, "io/streams#input-stream": 1, "io/streams#output-stream": 2, "io/poll#pollable": 3, "io/error#error": 4, "filesystem/types#directory-entry-stream": 5 };
function p2Resource(r) {
  const m = /^wasi:([a-z-]+\/[a-z-]+)@0\.2\.\d+#([a-z-]+)$/.exec(r);
  return m ? P2_RESOURCES[`${m[1]}#${m[2]}`] ?? -1 : null;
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

// refuel() -> i64 that calls the import `e.s` (plain JS) while the global
// `e.g` is set, and `e.y` (suspending) otherwise:
//   (import "e" "s" (func $s (result i64))) (import "e" "y" (func $y (result i64)))
//   (import "e" "g" (global $g (mut i32)))
//   (func (export "refuel") (result i64) (if (result i64) (global.get $g) (then (call $s)) (else (call $y))))
const REFUEL = new WebAssembly.Module(new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7e,
  0x02, 0x14, 0x03, 0x01, 0x65, 0x01, 0x73, 0x00, 0x00, 0x01, 0x65, 0x01, 0x79, 0x00, 0x00, 0x01, 0x65, 0x01, 0x67, 0x03, 0x7f, 0x01,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x0a, 0x01, 0x06, 0x72, 0x65, 0x66, 0x75, 0x65, 0x6c, 0x00, 0x02,
  0x0a, 0x0e, 0x01, 0x0c, 0x00, 0x23, 0x00, 0x04, 0x7e, 0x10, 0x00, 0x05, 0x10, 0x01, 0x0b, 0x0b,
]));

export function makeP3(core, comp, defaults = { timeMs: 10_000 }) {
  const k = core.exports, { plan, modules } = comp;

  function scratchPut(bytes) {
    const p = k.scratch(bytes.length);
    new Uint8Array(k.memory.buffer, p, bytes.length).set(bytes);
  }
  const scratchGet = (len) => new Uint8Array(k.memory.buffer, k.scratch_ptr(), len).slice();

  // The core reaches the task's memory through these (checked by the core first).
  const mem = () => core.current.exports.memory;
  // (A zero-length copy may name any address, even past the end, which
  // a typed array refuses: copy nothing.)
  core.guestHost.guest_read_into = (src, len, dst) => {
    if (len === 0) return;
    new Uint8Array(k.memory.buffer, dst, len).set(new Uint8Array(mem().buffer, src, len));
  };
  core.guestHost.guest_write_from = (dst, src, len) => {
    if (len === 0) return;
    new Uint8Array(mem().buffer, dst, len).set(new Uint8Array(k.memory.buffer, src, len));
  };
  core.guestHost.guest_size = () => mem().buffer.byteLength;
  // While the task's realloc runs, a call from it into the core is refused
  // (the component model's may_leave rule); the core checks this too.
  core.guestHost.guest_alloc = (align, size) => {
    const c = core.current, ra = c.realloc;
    if (!ra) return 0;
    c.inAlloc = true;
    const ns = c.noSuspend, was = ns?.value;
    if (ns) ns.value = 1;
    try { return ra(0, 0, align, size) >>> 0; } finally { c.inAlloc = false; if (ns) ns.value = was; }
  };

  // limits.timeMs: a lambda task's wall-clock limit (checked at each call it
  // makes into the core and at each refuel). limits.service: a long-running
  // service task instead, with no time limit: fuel only makes it yield (run
  // it with `spawn`, so the others get their turn).
  // Start a task in the core: its run and its files (the disk image
  // `disk`, if any), under the id (slot, generation) the core hands out.
  // `env` (an object, replacing the default environment) and `cwd` (the
  // task's initial-cwd) are optional.
  function begin(argv, stdin, limits = {}, disk = null, { env = null, cwd = null } = {}) {
    const parts = argv.map((a) => enc.encode(a));
    const head = new Uint8Array(4 + parts.reduce((n, p) => n + 4 + p.length, 0) + stdin.length);
    const dv = new DataView(head.buffer);
    dv.setUint32(0, parts.length, true);
    let o = 4;
    for (const p of parts) { dv.setUint32(o, p.length, true); head.set(p, o + 4); o += 4 + p.length; }
    head.set(stdin, o);
    scratchPut(head);
    // `exports.memory` is what the core's copies use; set once the
    // task's memory exists.
    const id = k.p3_begin();
    if (id === 0xffffffff) throw new Error("the core is hosting as many tasks as it can");
    const gen = k.p3_begin_gen();
    if (limits.timeMs && !limits.service) k.p3_set_time_limit_ms(limits.timeMs);
    if (env || cwd) {
      const kv = Object.entries(env ?? {}).flat().map((x) => enc.encode(String(x)));
      const tail = cwd ? [enc.encode(cwd)] : [];
      const parts = [...kv, ...tail];
      const b = new Uint8Array(4 + parts.reduce((n, p) => n + 4 + p.length, 0));
      const dv = new DataView(b.buffer);
      dv.setUint32(0, kv.length / 2, true);
      let o = 4;
      for (const p of parts) { dv.setUint32(o, p.length, true); b.set(p, o + 4); o += 4 + p.length; }
      scratchPut(b);
      k.p3_set_env();
    }
    if (disk && disk.length) { scratchPut(disk); k.restore(); }
    // Thread 1 is the task's main thread; `storage` is its two context slots
    // (wasi-libc keeps the stack pointer and TLS base there).
    const main = { idx: 1, storage: [0, 0], state: "running", started: true, resume: null };
    return { id, gen, disk, exports: { memory: null }, realloc: null, threads: new Map([[1, main]]), cur: 1, fail: null, noSuspend: null };
  }

  // The cooperative scheduler of one task. One thread runs at a time; a
  // thread that blocks parks its JSPI-suspended call (`park`) and the next
  // one runs: a thread made ready by yield or resume-later, else a thread
  // whose waitable-set.wait now has an event, else (if a clock will bring
  // one) after a sleep. No thread runnable and no clock is a deadlock.
  function makeScheduler(c) {
    const T = c.threads, ready = [];
    const enter = () => { core.current = c; k.p3_switch(c.id, c.gen); };
    const fail = (e) => { if (c.fail) c.fail(e); };
    const live = (i) => {
      enter();
      const t = T.get(i);
      if (!t || !k.p3_thread_live(i)) { k.p3_trap(); throw new Error(`thread ${i} does not exist`); }
      return t;
    };
    function run(t, value = 0) {
      c.cur = t.idx;
      t.state = "running";
      if (!t.started) {
        t.started = true;
        WebAssembly.promising(t.fn)(t.arg).then(() => {
          try {
            enter();
            k.p3_thread_exit(t.idx);
            T.delete(t.idx);
            next();
          } catch (e) { fail(e); }
        }, fail);
      } else {
        const r = t.resume;
        t.resume = null;
        r(value);
      }
    }
    function next() {
      for (let i; (i = ready.shift()) !== undefined;) {
        const t = T.get(i);
        if (t && t.state === "ready") return run(t);
      }
      let wake = Infinity, parked = false;
      for (const t of T.values()) {
        if (t.state === "waiting") {
          const e = t.poll();
          if (e !== WOULD_BLOCK) return run(t, e);
          const w = k.p3_wake_ms();
          if (w >= 0) wake = Math.min(wake, w);
        }
        if (t.state === "waiting" || t.state === "suspended") parked = true;
      }
      if (wake !== Infinity) return void core.waitFor(wake - core.nowMs()).then(() => { try { next(); } catch (e) { fail(e); } });
      if (parked) fail(new Error("deadlock: every thread is waiting and nothing can wake one"));
    }
    // Park the current thread in `state`; switch (after its stack is
    // suspended) to `to`, or to whatever is runnable.
    function block(state, poll, to) {
      const t = T.get(c.cur);
      t.state = state;
      if (poll) t.poll = poll;
      if (state === "ready") ready.push(t.idx);
      return new Promise((res) => {
        t.resume = res;
        Promise.resolve().then(() => { try { to ? run(to) : next(); } catch (e) { fail(e); } });
      });
    }
    return {
      block,
      yield_() {
        const others = ready.length > 0 || [...T.values()].some((t) => t.state === "waiting");
        return others ? block("ready") : 0;
      },
      resumeLater(i) {
        const t = live(i);
        if (t.state !== "suspended") throw new Error("thread.resume-later: the thread is not suspended");
        t.state = "ready";
        ready.push(i);
      },
      switchTo(i, yielding, promote) {
        const t = live(i);
        if (promote) {
          if (t.state !== "ready") return yielding ? this.yield_() : block("suspended");
          ready.splice(ready.indexOf(i), 1);
        } else if (t.state !== "suspended") throw new Error("thread switch: the thread is not suspended");
        return block(yielding ? "ready" : "suspended", null, t);
      },
    };
  }

  // The imports, instances and functions of one task, from the plan.
  function link(c, suspendable) {
    const insts = [], funcs = [];
    const sched = makeScheduler(c);
    const exportsOf = (i) => insts[i];
    const item = (list, i) => { const a = list[i].alias; return exportsOf(a[0])[a[1]]; };
    const enter = () => { core.current = c; k.p3_switch(c.id, c.gen); };
    const check = () => {
      const t = k.p3_trap();
      if (t) throw new Error(dec.decode(scratchGet(t)));
    };
    // Every call into the core: select the task, its memory and
    // realloc for this function, call, then trap if the core said so.
    const wrap = (f, fn) => (...a) => {
      if (c.inAlloc) throw new Error("the task called the core from inside cabi_realloc");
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
          if (P2_BLOCKING.has(name)) {
            const once = wrap(f, fn);
            if (suspendable) {
              // The thread waits; the scheduler retries the call (which
              // writes its result once it succeeds).
              return new WebAssembly.Suspending(async (...a) => {
                if (once(...a) !== 1) return;
                await sched.block("waiting", () => (once(...a) === 1 ? WOULD_BLOCK : 0));
              });
            }
            return (...a) => {
              while (once(...a) === 1) {
                const dt = k.p3_wake_ms() - core.nowMs();
                if (dt > 0) core.sleepSync(dt);
              }
            };
          }
          if (/^p[23]_cli_exit__exit(_with_code)?$/.test(name)) {
            return wrap(f, (v) => { fn(v); throw new Exit(name.endsWith("code") ? v & 255 : v ? 1 : 0); });
          }
          return wrap(f, fn);
        }
        case "context.get": return () => c.threads.get(c.cur).storage[f.slot];
        case "context.set": return (v) => { c.threads.get(c.cur).storage[f.slot] = v; };
        case "resource.drop": {
          const r2 = p2Resource(f.resource);
          if (r2 === null) return wrap(f, k.p3_resource_drop);
          if (r2 < 0) return bad(`resource.drop of ${f.resource}`);
          return wrap(f, (h) => k.p2_resource_drop(r2, h));
        }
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
            // The thread waits; others run; the scheduler polls it again.
            return new WebAssembly.Suspending(async (s, p) => {
              const e = once(s, p) >>> 0;
              if (e !== WOULD_BLOCK) return e;
              return sched.block("waiting", () => once(s, p) >>> 0);
            });
          }
          return (s, p) => {
            for (;;) {
              const e = once(s, p) >>> 0;
              if (e !== WOULD_BLOCK) return e;
              const w = k.p3_wake_ms();
              // One thread and no clock to wait for: nothing can ever happen.
              if (w < 0) throw new Error("deadlock: waiting with nothing that can wake the task");
              const dt = w - core.nowMs();
              if (dt > 0) core.sleepSync(dt);
            }
          };
        }
        case "subtask.drop": return wrap(f, k.p3_subtask_drop);
        case "subtask.cancel": return wrap(f, k.p3_subtask_cancel);
        // Cooperative threads (🧵). Each thread is a JSPI-suspended call; the
        // core keeps the thread table's indices and its limit. Without JSPI
        // (exec), a task has only its main thread: new threads are refused
        // (-1, which pthread_create reports as EAGAIN) and yield is a no-op.
        case "thread.index": return () => c.cur;
        case "thread.new-indirect": {
          if (!suspendable) return () => -1;
          return wrap(f, (fi, arg) => {
            const i = k.p3_thread_new();
            if (i < 0) return -1;
            const fn = item(plan.coreTables, f.table).get(fi);
            if (!fn) throw new Error("thread.new-indirect: no function at that table index");
            c.threads.set(i, { idx: i, storage: [0, 0], state: "suspended", started: false, resume: null, fn, arg });
            return i;
          });
        }
        case "thread.resume-later": return (i) => sched.resumeLater(i);
        case "thread.yield":
          return suspendable ? new WebAssembly.Suspending(() => sched.yield_()) : () => 0;
        case "thread.suspend":
          return suspendable ? new WebAssembly.Suspending(() => sched.block("suspended")) : bad("thread.suspend without JSPI");
        case "thread.yield-then-resume": case "thread.suspend-then-resume":
        case "thread.yield-then-promote": case "thread.suspend-then-promote": {
          if (!suspendable) return bad(op + " without JSPI");
          const yielding = op.startsWith("thread.yield"), promote = op.endsWith("promote");
          return new WebAssembly.Suspending((i) => sched.switchTo(i, yielding, promote));
        }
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
        // A JS frame on the stack: JSPI cannot suspend through it, so the
        // fuel counter does not yield while one is (see `refuel`).
        return (...a) => {
          const ns = c.noSuspend, was = ns?.value;
          if (ns) ns.value = 1;
          try { return item(plan.coreFuncs, i)(...a); } finally { if (ns) ns.value = was; }
        };
      }
      return (funcs[i] = canon(f));
    }
    const space = { func, memory: (i) => item(plan.coreMemories, i), table: (i) => item(plan.coreTables, i), global: (i) => item(plan.coreGlobals, i) };
    // `p3plan --fuel` adds a counter to the task's code that calls this
    // when it runs out: the core checks the time limit (and stops the task
    // past it), and in spawn a long-running task lets the page and other
    // tasks run every few milliseconds.
    const FUEL = BigInt(plan.fuel ?? 0);
    let lastYield = core.nowMs();
    // (Not through `wrap`: the counter can run out inside the task's own
    // realloc, which is not a call into the core; that waits for the next.)
    const refuelSync = () => {
      if (c.inAlloc) return FUEL;
      enter();
      k.p3_fuel();
      check();
      return FUEL;
    };
    // JSPI refuses to suspend through a JS frame, even when the import
    // returns at once: so while the task runs below one (its realloc, which
    // the core calls from JS; a late-bound alias) the counter calls a plain
    // JS refuel instead. The choice is made in wasm (REFUEL), by a flag.
    const refuel = suspendable
      ? new WebAssembly.Instance(REFUEL, { e: {
        g: (c.noSuspend = new WebAssembly.Global({ value: "i32", mutable: true }, 0)),
        s: refuelSync,
        y: new WebAssembly.Suspending(() => {
          refuelSync();
          if (core.nowMs() - lastYield < 10) return FUEL;
          return new Promise((res) => setTimeout(res, 0)).then(() => { lastYield = core.nowMs(); return refuelSync(); });
        }),
      } }).exports.refuel
      : refuelSync;
    const fuel = { refuel };
    return { insts, space, fuel, run: () => func(plan.run) };
  }

  async function instantiateAll(c, suspendable) {
    const { insts, space, fuel, run } = link(c, suspendable);
    for (const ci of plan.coreInstances) {
      if (ci.exports) {
        const o = {};
        for (const [name, kind, i] of ci.exports) o[name] = space[kind](i);
        insts.push(o);
      } else {
        const imports = { "p3-fuel": fuel };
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
    k.p3_switch(c.id, c.gen);
    // The task's files, taken back before it ends; a task that trapped
    // keeps none of its changes.
    let disk = c.disk;
    if (!trap && k.dirty()) { const len = k.snapshot(); disk = scratchGet(len); }
    const n = k.p3_end();
    const r = scratchGet(n);
    const v = new DataView(r.buffer);
    let code = v.getInt32(0, true) || (ok === false ? 1 : 0);
    const ol = v.getUint32(4, true);
    let stderr = r.slice(8 + ol);
    if (trap) {
      code = 134;
      stderr = new Uint8Array([...stderr, ...enc.encode(`the task trapped (${trap.message})\n`)]);
    }
    core.current = null;
    return { code, stdout: r.slice(8, 8 + ol), stderr, trapped: !!trap, disk };
  }

  // Run one command to completion; nothing else runs meanwhile. A wait for a
  // clock sleeps the thread (fine in Node and in a worker).
  function exec(argv, stdin = new Uint8Array(), limits = defaults, disk = null, opts = {}) {
    const c = begin(argv, stdin, limits, disk, opts);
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
      const { insts, space, fuel, run } = link(c, false);
      for (const ci of plan.coreInstances) {
        if (ci.exports) {
          const o = {};
          for (const [name, kind, i] of ci.exports) o[name] = space[kind](i);
          insts.push(o);
        } else {
          const imports = { "p3-fuel": fuel };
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

  // The same, suspendable (JSPI): a task waiting for a clock lets the
  // page (and other tasks) run. Returns a promise.
  async function spawn(argv, stdin = new Uint8Array(), limits = defaults, disk = null, opts = {}) {
    if (typeof WebAssembly.Suspending !== "function") throw new Error("this browser has no WebAssembly JSPI");
    const c = begin(argv, stdin, limits, disk, opts);
    let trap = null, ok;
    try {
      const run = await instantiateAll(c, true);
      // A trap or exit in any thread ends the task.
      const failed = new Promise((_, rej) => { c.fail = rej; });
      ok = ((await Promise.race([WebAssembly.promising(run)(), failed])) >>> 0) === 0;
    } catch (e) {
      if (e instanceof Exit) ok = e.code === 0; else trap = e;
    }
    return finish(c, trap, ok);
  }

  // Write a file into a disk image (the shell's `>` and `>>`), as a task of
  // its own with no program: { err, disk }.
  function putFile(disk, path, data, append) {
    const c = begin([], new Uint8Array(), {}, disk);
    const p = enc.encode(path);
    const b = new Uint8Array(4 + p.length + data.length);
    new DataView(b.buffer).setUint32(0, p.length, true);
    b.set(p, 4); b.set(data, 4 + p.length);
    scratchPut(b);
    const err = k.fs_put(append ? 1 : 0);
    const r = finish(c, null, true);
    return { err, disk: err ? disk : r.disk };
  }

  // A shell over one disk image, carried from task to task.
  const sh = { disk: null };
  sh.exec = (argv, stdin, limits) => { const r = exec(argv, stdin, limits, sh.disk); sh.disk = r.disk; return r; };
  sh.put = (path, data, append) => { const r = putFile(sh.disk, path, data, append); sh.disk = r.disk; return r.err; };
  const { run } = makeShell(sh.exec, sh.put);
  return { exec, spawn, putFile, run, shell: sh };
}
