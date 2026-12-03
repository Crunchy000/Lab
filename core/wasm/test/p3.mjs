// Headless check of WASI 0.3 (p3) tasks under Node: rbox built for
// wasm32-wasip3 (a component), bundled by p3/plan, with the core as its host.
// Usage: node test/p3.mjs web/core.wasm web/rbox-p3.p3b
import { readFileSync } from "node:fs";
import { loadCore } from "../web/core.js";
import { compileP3, makeP3 } from "../web/p3.js";

const core = await loadCore(readFileSync(process.argv[2] ?? "web/core.wasm"));
const comp = await compileP3(readFileSync(process.argv[3] ?? "web/rbox-p3.p3b"));
core.exports.boot();
const sh = makeP3(core, comp);
let bad = 0;
function report(ok, what, detail = "") {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}\n${detail.replace(/^/gm, "     ")}`);
  if (!ok) bad++;
}
function check(line, want, field = "out") {
  const r = sh.run(line);
  const got = r[field];
  report(typeof want === "string" ? got.includes(want) : want.test(got), `$ ${line}`, r.out + r.err);
}
check("echo hello from wasi 0.3", "hello from wasi 0.3");
check("mkdir notes", "");
check("echo 'first line' > notes/a.txt", "");
check("echo second >> notes/a.txt", "");
check("cat notes/a.txt", "first line\nsecond");
check("ls notes", "a.txt");
check("seq 1 10 | sort -rn | head -n 3", "10\n9\n8");
check("printf 'b\\na\\nb\\nc\\n' | sort | uniq -c", /2 b/);
check("wc -l notes/a.txt", /2 notes\/a.txt/);
check("cp notes/a.txt b.txt", "");
check("mv b.txt c.txt", "");
check("ls", /c\.txt/);
check("base64 c.txt | base64 -d", "first line");
check("factor 1001", "1001: 7 11 13");
check("expr 6 '*' 7", "42");
check("tr a-z A-Z < c.txt", "FIRST LINE");
check("date -u +%Y", /20\d\d/);
check("tail -c 7 notes/a.txt", "second");
check("od -c c.txt | head -n 1", /f\s+i\s+r\s+s\s+t/);
check("rm c.txt", "");
check("cat c.txt", /No such file/, "err");
check("rmdir notes", /rmdir/, "err");
check("ls -l notes", /a\.txt/);
check("uname -a", /./);

// Per-task limits.
{
  // The time limit: `sleep`-like waits go through wait-for and waitable-set.wait.
  const r = sh.exec(["yes"], new Uint8Array(), { timeMs: 200 });
  report(r.code !== 0 && /time limit|output limit/.test(new TextDecoder().decode(r.stderr)), "yes (endless output) is stopped by a limit", new TextDecoder().decode(r.stderr));
  const after = sh.run("echo still fine");
  report(after.out === "still fine\n", "the core is fine afterwards", after.out);
}

// The verified checks on p3 calls: a return area or buffer outside the
// task's memory is refused before the core copies (the task traps).
{
  const k = core.exports;
  const mem = new WebAssembly.Memory({ initial: 1 });
  const saved = { ...core.guestHost }, cur = core.current;
  core.current = { exports: { memory: mem } };
  core.guestHost.guest_size = () => mem.buffer.byteLength;
  core.guestHost.guest_read_into = (s, l, d) => new Uint8Array(k.memory.buffer, d, l).set(new Uint8Array(mem.buffer, s, l));
  core.guestHost.guest_write_from = (d, s, l) => new Uint8Array(mem.buffer, d, l).set(new Uint8Array(k.memory.buffer, s, l));
  const trapped = () => k.p3_trap() > 0;
  k.scratch(4); k.p3_begin();
  const cases = [
    ["system-clock now, return area past the end", () => k.p3_clocks_system_clock__now(65536 - 8)],
    ["preopens, return area that wraps", () => k.p3_filesystem_preopens__get_directories(0xfffffffc)],
    ["stream.write, buffer past the end", () => { const w = Number(k.p3_stream_new(0) >> 32n); k.p3_stream_write(0, w, 65000, 1000); }],
    ["waitable-set.wait on a non-set handle", () => k.p3_waitable_set_wait(12345, 0)],
  ];
  for (const [what, f] of cases) { f(); report(trapped(), what); }
  // wasi:random/random comes from the platform's cryptographic generator,
  // not the insecure stream.
  {
    const real = crypto.getRandomValues;
    crypto.getRandomValues = (a) => a.fill(0xab);
    const x = BigInt.asUintN(64, k.p3_random_random__get_random_u64());
    crypto.getRandomValues = real;
    report(x === 0xababababababababn, "get-random-u64 comes from crypto.getRandomValues", x.toString(16));
  }
  // A task whose cabi_realloc calls back into the core is stopped, and the
  // re-entered call gets nothing of the task's state.
  {
    let inner = null;
    core.guestHost.guest_alloc = () => { inner = k.p3_cli_environment__get_arguments(32); return 64; };
    k.p3_cli_environment__get_arguments(0);
    const t = k.p3_trap();
    const msg = t ? new TextDecoder().decode(new Uint8Array(k.memory.buffer, k.scratch_ptr(), t)) : "";
    report(/inside cabi_realloc/.test(msg), "a call into the core from inside cabi_realloc stops the task", msg);
    core.guestHost.guest_alloc = saved.guest_alloc;
  }
  k.p3_end();
  Object.assign(core.guestHost, saved);
  core.current = cur;
}
console.log(bad ? `FAIL (${bad})` : "PASS");
process.exit(bad ? 1 : 0);
