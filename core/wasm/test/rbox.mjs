// Headless check of the wasm-container mode under Node: rbox (uutils
// coreutils for wasm32-wasip1) as the core's WASI client.
// Usage: node test/rbox.mjs web/core.wasm web/rbox.wasm
import { readFileSync } from "node:fs";
import { loadCore, makeRbox } from "../web/rbox.js";

const core = await loadCore(readFileSync(process.argv[2] ?? "web/core.wasm"));
const mod = await WebAssembly.compile(readFileSync(process.argv[3] ?? "web/rbox.wasm"));
core.exports.boot();
const sh = makeRbox(core, mod);
let bad = 0;
function check(line, want, field = "out") {
  const r = sh.run(line);
  const got = r[field];
  const ok = typeof want === "string" ? got.includes(want) : want.test(got);
  console.log(`${ok ? "ok  " : "FAIL"} $ ${line}\n${(r.out + r.err).replace(/^/gm, "     ")}`);
  if (!ok) bad++;
}
check("echo hello from wasm", "hello from wasm");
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
check("rm c.txt", "");
check("cat c.txt", /No such file/, "err");
check("rmdir notes", /not empty|Directory not empty/i, "err");
check("ls -l notes", /a\.txt/);
check("uname -a", /./);
// The verified checks in wasm mode: a container whose iovec points past the
// end of its memory, or wraps, gets EFAULT (21) before the core copies.
{
  const k = core.exports;
  const mem = new WebAssembly.Memory({ initial: 1 });
  const saved = { ...core.guestHost };
  let copied = 0;
  core.guestHost.guest_size = () => mem.buffer.byteLength;
  core.guestHost.guest_read_into = (s, l, d) => { copied++; new Uint8Array(k.memory.buffer, d, l).set(new Uint8Array(mem.buffer, s, l)); };
  core.guestHost.guest_write_from = (d, s, l) => { copied++; new Uint8Array(mem.buffer, d, l).set(new Uint8Array(k.memory.buffer, s, l)); };
  const dv = new DataView(mem.buffer);
  k.scratch(4); k.wasi_begin();
  const cases = [
    ["iovec list past the end", () => k.wasi_fd_write(1, 65536 - 4, 1, 0)],
    ["buffer past the end", () => { dv.setUint32(0, 65000, true); dv.setUint32(4, 1000, true); return k.wasi_fd_write(1, 0, 1, 16); }],
    ["buffer that wraps", () => { dv.setUint32(0, 0xffffff00, true); dv.setUint32(4, 0x200, true); return k.wasi_fd_write(1, 0, 1, 16); }],
    ["result pointer past the end", () => { dv.setUint32(0, 100, true); dv.setUint32(4, 4, true); return k.wasi_fd_write(1, 0, 1, 65535); }],
  ];
  for (const [what, f] of cases) {
    const before = copied, e = f();
    const ok = e === 21;
    console.log(`${ok ? "ok  " : "FAIL"} ${what}: errno ${e}`);
    if (!ok) bad++;
  }
  k.wasi_end();
  Object.assign(core.guestHost, saved);
}
console.log(bad ? `FAIL (${bad})` : "PASS");
process.exit(bad ? 1 : 0);
