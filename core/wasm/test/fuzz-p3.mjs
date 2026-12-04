// Fuzz the WASI 0.3 host as compiled: random sequences of calls into every
// `p3_*` export a task can reach, with random arguments (handles near the
// live range, pointers anywhere in a 1-page task memory and past it, huge
// lengths), on one core. Checks after every call:
//   * the core never traps itself (a panic or `unreachable` in the core is a
//     WebAssembly.RuntimeError out of the export): the task may be stopped,
//     the core may not;
//   * the core's memory stays under its maximum;
//   * after the task ends, the next one starts on a working core.
// Deterministic: a seeded PRNG, so a failure is reproducible.
// Usage: node test/fuzz-p3.mjs web/core.wasm [iterations] [seed]
import { readFileSync } from "node:fs";
import { loadCore } from "../web/core.js";

const bytes = readFileSync(process.argv[2] ?? "web/core.wasm");
const iters = +(process.argv[3] ?? 20000);
let seed = BigInt(process.argv[4] ?? 0x5eed) || 1n;
const rnd = () => { seed ^= seed << 13n; seed &= (1n << 64n) - 1n; seed ^= seed >> 7n; seed ^= seed << 17n; seed &= (1n << 64n) - 1n; return Number(seed & 0xffffffffn); };
const pick = (a) => a[rnd() % a.length];

const core = await loadCore(bytes);
const k = core.exports;
k.boot();
// The task's memory: one page, so most pointers are out of range.
const mem = new WebAssembly.Memory({ initial: 1, maximum: 4 });
core.current = { exports: { memory: mem } };
core.guestHost.guest_size = () => mem.buffer.byteLength;
core.guestHost.guest_read_into = (s, l, d) => l && new Uint8Array(k.memory.buffer, d, l).set(new Uint8Array(mem.buffer, s, l));
core.guestHost.guest_write_from = (d, s, l) => l && new Uint8Array(mem.buffer, d, l).set(new Uint8Array(k.memory.buffer, s, l));
let bump = 1024;
core.guestHost.guest_alloc = (align, size) => { const p = (bump + align - 1) & ~(align - 1); if (p + size > 65536) return 0; bump = p + size; return p; };

// Every export a task's imports can map to (p3.js: canon built-ins and
// lowered WASI functions), not the page's own (begin, end, switch, trap).
const PAGE_ONLY = new Set(["p3_begin", "p3_end", "p3_switch", "p3_trap", "p3_wake_ms", "p3_set_time_limit_ms"]);
const fns = Object.keys(k).filter((n) => (n.startsWith("p3_") || n.startsWith("p2_")) && !PAGE_ONLY.has(n) && typeof k[n] === "function");
const arg = () => {
  switch (rnd() % 8) {
    case 0: return 0;
    case 1: return rnd() % 16;                 // a live-ish handle
    case 2: return rnd() % 65536;              // inside the task's memory
    case 3: return 65536 - (rnd() % 64);       // at its end
    case 4: return 0xffffffff - (rnd() % 64);  // wraps
    case 5: return rnd() % 4;                  // small codes and flags
    case 6: return 1 << (rnd() % 32);
    default: return rnd();
  }
};

// Several tasks live on the core at once; calls go to a random one, or to
// the id of one that has ended (which must name nothing).
let live = [], dead = [], cur = null;
function begin() {
  k.scratch(4);
  const i = k.p3_begin();
  if (i === 0xffffffff) { console.log("FAIL: the core refused a task with", live.length, "live"); process.exit(1); }
  cur = [i, k.p3_begin_gen()];
  live.push(cur);
  k.p3_set_time_limit_ms(60_000);
  bump = 1024;
  new Uint8Array(mem.buffer).fill(0);
}

let calls = 0, stopped = 0, tasks = 0;
const maxPages = 268435456 / 65536;
begin();
for (let i = 0; i < iters; i++) {
  if (rnd() % 8 === 0) {
    cur = dead.length && rnd() % 4 === 0 ? pick(dead) : pick(live);
    k.p3_switch(cur[0], cur[1]);
  }
  const name = pick(fns);
  const f = k[name];
  // (i64 parameters need a BigInt: a TypeError below says which.)
  const args = Array.from({ length: f.length }, arg);
  try {
    f(...args);
  } catch (e) {
    if (e instanceof TypeError && /BigInt/.test(e.message)) {
      try { f(...args.map((v) => BigInt(v >>> 0))); } catch (e2) {
        if (e2 instanceof WebAssembly.RuntimeError) { console.log(`FAIL: the core trapped in ${name}(${args.join(", ")}): ${e2.message}`); process.exit(1); }
        if (!(e2 instanceof TypeError)) throw e2;
      }
    } else if (e instanceof WebAssembly.RuntimeError) {
      console.log(`FAIL: the core trapped in ${name}(${args.join(", ")}): ${e.message}`);
      process.exit(1);
    } else throw e;
  }
  calls++;
  if (k.memory.buffer.byteLength / 65536 > maxPages) { console.log("FAIL: core memory past its maximum"); process.exit(1); }
  // A stopped task ends; the next starts on the same core, which must work.
  if (k.p3_trap() > 0 || rnd() % 500 === 0) {
    stopped++;
    k.p3_end();
    if (live.includes(cur)) { live = live.filter((x) => x !== cur); dead.push(cur); if (dead.length > 64) dead.shift(); tasks++; }
    if (!live.length || rnd() % 2) begin();
    if (live.length < 8 && rnd() % 4 === 0) begin();
    cur = pick(live);
    k.p3_switch(cur[0], cur[1]);
  }
}
for (const [a, g] of live) { k.p3_switch(a, g); k.p3_end(); }
// The core still serves a task normally afterwards.
begin();
k.p3_clocks_system_clock__now(16);
const ok = k.p3_trap() === 0;
k.p3_end();
console.log(`${calls} calls into ${fns.length} exports, ${tasks} tasks (${stopped} ended), core still works: ${ok}`);
console.log(ok ? "PASS" : "FAIL");
process.exit(ok ? 0 : 1);
