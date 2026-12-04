// Headless check of WASI 0.3 (p3) tasks under Node: rbox built for
// wasm32-wasip3 (a component), bundled by p3/plan, with the core as its host.
// Command lines run as tasks, each on a fresh core (web/task.js); the
// low-level cases at the end call one core's exports directly.
// Usage: node test/p3.mjs web/core.wasm web/rbox-p3.p3b
import { readFileSync } from "node:fs";
import { loadCore } from "../web/core.js";
import { compileP3, makeP3 } from "../web/p3.js";
import { makeTasks } from "../web/task.js";

const coreBytes = readFileSync(process.argv[2] ?? "web/core.wasm");
const core = await loadCore(coreBytes);
const comp = await compileP3(readFileSync(process.argv[3] ?? "web/rbox-p3.p3b"));
core.exports.boot();
const sh = makeP3(core, comp);
const tasks = await makeTasks(coreBytes, comp);
let bad = 0;
function report(ok, what, detail = "") {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}\n${detail.replace(/^/gm, "     ")}`);
  if (!ok) bad++;
}
async function check(line, want, field = "out") {
  const r = await tasks.run(line);
  const got = r[field];
  report(typeof want === "string" ? got.includes(want) : want.test(got), `$ ${line}`, r.out + r.err);
}
await check("echo hello from wasi 0.3", "hello from wasi 0.3");
await check("mkdir notes", "");
await check("echo 'first line' > notes/a.txt", "");
await check("echo second >> notes/a.txt", "");
await check("cat notes/a.txt", "first line\nsecond");
await check("ls notes", "a.txt");
await check("seq 1 10 | sort -rn | head -n 3", "10\n9\n8");
await check("printf 'b\\na\\nb\\nc\\n' | sort | uniq -c", /2 b/);
await check("wc -l notes/a.txt", /2 notes\/a.txt/);
await check("cp notes/a.txt b.txt", "");
await check("mv b.txt c.txt", "");
await check("ls", /c\.txt/);
await check("base64 c.txt | base64 -d", "first line");
await check("factor 1001", "1001: 7 11 13");
await check("expr 6 '*' 7", "42");
await check("tr a-z A-Z < c.txt", "FIRST LINE");
await check("date -u +%Y", /20\d\d/);
await check("tail -c 7 notes/a.txt", "second");
await check("od -c c.txt | head -n 1", /f\s+i\s+r\s+s\s+t/);
await check("rm c.txt", "");
await check("cat c.txt", /No such file/, "err");
await check("rmdir notes", /rmdir/, "err");
await check("ls -l notes", /a\.txt/);
await check("uname -a", /./);
// ripgrep (rg), vendored in box/rg: a directory walk, flags, stdin.
await check("rg --version", "ripgrep 16.0.0");
await check("mkdir -p src/sub", "");
await check("echo 'def hello(): pass' > src/a.py", "");
await check("echo 'puts :hello' > src/sub/b.rb", "");
await check("rg -n hello src", /src\/a\.py:1:def hello/);
await check("rg -l hello src", /src\/sub\/b\.rb/);
await check("rg -c hello -t py src", "src/a.py:1");
await check("rg --files src", /src\/sub\/b\.rb/);
await check("cat src/a.py | rg -o 'h\\w+'", "hello");
await check("rg -i HELLO src/a.py", "def hello");
// Paths go through the verified policy::normalize: `..` at the root stays
// at the root, so no name reaches outside the task's files.
await check("echo top > ../../../top.txt", "");
await check("ls /", /top\.txt/);
await check("cat ../../notes/a.txt", "first line");

// Per-task limits.
{
  // The time limit: `sleep`-like waits go through wait-for and waitable-set.wait.
  const r = await tasks.exec(["yes"], new Uint8Array(), { timeMs: 200 });
  report(r.code !== 0 && /time limit|output limit/.test(new TextDecoder().decode(r.stderr)), "yes (endless output) is stopped by a limit", new TextDecoder().decode(r.stderr));
  const after = await tasks.run("echo still fine");
  report(after.out === "still fine\n", "the core is fine afterwards", after.out);
}

// Fuel: a task in a loop that makes no calls into the core still reaches
// it every so often (p3plan's counter), so the time limit stops it in
// exec, without a worker to kill, and the next task runs.
{
  const threads = await compileP3(readFileSync("web/threads-p3.p3b"));
  const spinner = await makeTasks(coreBytes, threads);
  const t0 = Date.now();
  const r = await spinner.exec(["threads", "spin"], new Uint8Array(), { timeMs: 300 });
  const ms = Date.now() - t0;
  report(r.trapped && /time limit/.test(new TextDecoder().decode(r.stderr)) && ms < 3000, `a loop with no host calls is stopped at its time limit by fuel (${ms} ms)`, new TextDecoder().decode(r.stderr));
  const after = await spinner.exec(["threads", "limit", "3"]);
  report(after.code === 0, "the next task runs", new TextDecoder().decode(after.stderr));
}

// Tasks do not share a core or files: another runner (another caller's
// tasks) sees none of the files above, and a task's core has a memory
// maximum, so it cannot grow without bound.
{
  const other = await makeTasks(coreBytes, comp);
  const r = await other.run("cat notes/a.txt");
  report(/No such file/.test(r.err), "another caller's tasks do not see these files", r.err);
  const fresh = await loadCore(coreBytes);
  let refused = false;
  try { fresh.exports.memory.grow(65536 - fresh.exports.memory.buffer.byteLength / 65536); } catch { refused = true; }
  report(refused, "the core's memory cannot grow to 4 GiB (it has a maximum)");
}

// Tasks on the same core: each has its own slot in the verified task
// table. Two tasks run at once on one core; neither sees the other's files,
// and once a task has ended its id names nothing (its slot is reused under
// a new generation).
{
  const host = tasks.host;
  const fresh = await loadCore(coreBytes);
  const k = fresh.exports;
  k.boot();
  const put = (bytes) => { const p = k.scratch(bytes.length); new Uint8Array(k.memory.buffer, p, bytes.length).set(bytes); };
  const file = (name, data) => { const n = new TextEncoder().encode(name), d = new TextEncoder().encode(data); const b = new Uint8Array(4 + n.length + d.length); new DataView(b.buffer).setUint32(0, n.length, true); b.set(n, 4); b.set(d, 4 + n.length); return b; };
  put(new Uint8Array(4)); const a = k.p3_begin(), ag = k.p3_begin_gen();
  put(file("secret.txt", "only A")); k.fs_put(0);
  put(new Uint8Array(4)); const b = k.p3_begin(), bg = k.p3_begin_gen();
  const bLen = k.snapshot();
  report(a !== b && bLen === 0, "a second task on the same core sees none of the first task's files", `A=${a}/${ag} B=${b}/${bg} B's disk ${bLen} bytes`);
  k.p3_switch(a, ag);
  const aLen = k.snapshot();
  report(aLen > 0, "the first task still has its own file", `${aLen} bytes`);
  k.p3_end();
  put(new Uint8Array(4)); const c = k.p3_begin(), cg = k.p3_begin_gen();
  k.p3_switch(a, ag);
  k.p3_clocks_system_clock__now(0);
  const t = k.p3_trap();
  const msg = t ? new TextDecoder().decode(new Uint8Array(k.memory.buffer, k.scratch_ptr(), t)) : "";
  report(c === a && cg === ag + 1 && /no task is running/.test(msg), "an ended task's id names nothing (and touches no memory), though a new task took its slot", `new task ${c}/${cg}: ${msg}`);
  k.p3_switch(b, bg); k.p3_end(); k.p3_switch(c, cg); k.p3_end();
  void host;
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
  // The handle table is the verified Slots, capped at 4096: the next
  // handle is refused and stops the task. Handles start at 1.
  {
    k.p3_trap();
    const first = k.p3_waitable_set_new();
    let n = 1;
    while (!trapped() && n < 5000) { k.p3_waitable_set_new(); n++; }
    report(first >= 1 && (first - 1) + (n - 1) === 4096, `handle table holds exactly 4096, then refuses (first handle ${first}, refused at call ${n})`);
  }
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
// A descriptor or stream on a deleted file reaches no other file, though
// the store hands the deleted file's number to the next file created.
{
  const k = core.exports;
  const mem = new WebAssembly.Memory({ initial: 1 });
  const saved = { ...core.guestHost }, cur = core.current;
  core.current = { exports: { memory: mem } };
  core.guestHost.guest_size = () => mem.buffer.byteLength;
  core.guestHost.guest_read_into = (s, l, d) => new Uint8Array(k.memory.buffer, d, l).set(new Uint8Array(mem.buffer, s, l));
  core.guestHost.guest_write_from = (d, s, l) => new Uint8Array(mem.buffer, d, l).set(new Uint8Array(k.memory.buffer, s, l));
  let top = 8192;
  core.guestHost.guest_alloc = (align, size) => { top = Math.ceil(top / align) * align; const p = top; top += size; return p; };
  const te = new TextEncoder(), dv = new DataView(mem.buffer), u8 = new Uint8Array(mem.buffer);
  const put = (bytes) => { const p = k.scratch(bytes.length); new Uint8Array(k.memory.buffer, p, bytes.length).set(bytes); };
  const file = (name, data) => { const n = te.encode(name), d = te.encode(data); const b = new Uint8Array(4 + n.length + d.length); new DataView(b.buffer).setUint32(0, n.length, true); b.set(n, 4); b.set(d, 4 + n.length); return b; };
  put(new Uint8Array(4)); k.p3_begin();
  put(file("a.txt", "AAAA")); k.fs_put(0);
  k.p3_filesystem_preopens__get_directories(0);
  const dir = dv.getUint32(dv.getUint32(0, true), true);
  u8.set(te.encode("a.txt"), 2000);
  k.p3_filesystem_types__descriptor_open_at(dir, 0, 2000, 5, 0, 0, 100);
  const fd = dv.getUint32(104, true);
  k.p3_filesystem_types__descriptor_unlink_file_at(dir, 2000, 5, 200);
  put(file("b.txt", "BBBB")); k.fs_put(0);
  k.p3_filesystem_types__descriptor_read_via_stream(fd, 0n, 300);
  k.p3_stream_read(0, dv.getUint32(300, true), 400, 16);
  const got = new TextDecoder().decode(u8.slice(400, 404));
  report(u8[100] === 0 && fd > 0 && got !== "BBBB" && k.p3_trap() === 0, "a descriptor on a deleted file cannot read the file created after it", `open tag ${u8[100]}, fd ${fd}, read ${JSON.stringify(got)}`);
  k.p3_end();
  Object.assign(core.guestHost, saved);
  core.current = cur;
}
console.log(bad ? `FAIL (${bad})` : "PASS");
process.exit(bad ? 1 : 0);
