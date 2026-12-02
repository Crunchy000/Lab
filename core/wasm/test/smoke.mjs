// Headless check of the browser core under Node: boot, run wsh, type
// commands, and require the expected output (and the isolation responses).
// Usage: node test/smoke.mjs path/to/core.wasm
import { readFileSync } from "node:fs";

const wasm = readFileSync(process.argv[2] ?? "web/core.wasm");
const t0 = performance.now();
const { instance } = await WebAssembly.instantiate(wasm, { host: { now_ms: () => performance.now() - t0 } });
const k = instance.exports;
const dec = new TextDecoder();
let all = "";
function drain() {
  const n = k.out_len();
  if (n) {
    all += dec.decode(new Uint8Array(k.memory.buffer, k.out_ptr(), n));
    k.out_clear();
  }
}
function runUntilIdle() {
  for (let i = 0; i < 200; i++) {
    const s = k.run(1_000_000);
    drain();
    if (s === 1) return;
  }
  throw new Error("app never waited for input:\n" + all);
}
function type(line) {
  for (const c of new TextEncoder().encode(line + "\r")) k.key(c);
  runUntilIdle();
}

k.boot();
k.start();
runUntilIdle();
type("help");
type("echo hello from aarch64");
type("write note.txt verified disk");
type("append note.txt second line");
type("ls");
type("cat note.txt");
type("uname");
type("uptime");
type("selftest");
type("badptr");
type("poke");
type("cat note.txt");
type("rm note.txt");
type("ls");
type("exit");
type("nosuch");
console.log(all);

const want = [
  "wsh: aarch64 EL0 shell",
  "hello from aarch64",
  "note.txt\r\n",
  "verified disk\r\nsecond line",
  "Linux 0.1-verified-core aarch64-on-wasm32",
  "up 0.",
  "selftest: 5/5 match the compiler",
  "write(1, 0x40000000, 16) = -14",
  "the app faulted: store to 0x40000000",
  "the app exited with status 0",
  "nosuch: not found",
];
let bad = 0;
for (const w of want) {
  if (!all.includes(w)) {
    console.error("MISSING:", JSON.stringify(w));
    bad++;
  }
}
if (all.includes("still running?!")) { console.error("poke was not stopped"); bad++; }
if (all.includes("is not supported")) { console.error("an instruction or syscall is not supported"); bad++; }
// The file survives the poke restart (it is the container's disk).
const afterPoke = all.slice(all.indexOf("restart 1"));
if (!afterPoke.includes("verified disk")) { console.error("file lost across restart"); bad++; }
console.log(bad ? `FAIL (${bad})` : "PASS");
process.exit(bad ? 1 : 0);
