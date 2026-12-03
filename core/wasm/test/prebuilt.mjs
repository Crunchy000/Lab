// Prebuilt interpreters (p3/prebuilt.sh): unmodified WASI 0.1 builds of
// CPython and CRuby, wrapped with the 0.1 adapter, as tasks on the core.
// They share one disk image: a script written by the shell, files a task
// writes and the next task reads.
// Usage: node test/prebuilt.mjs web/core.wasm web/python.p3b web/ruby.p3b
import { readFileSync } from "node:fs";
import { compileP3 } from "../web/p3.js";
import { makeTasks } from "../web/task.js";

const coreBytes = readFileSync(process.argv[2] ?? "web/core.wasm");
const dec = new TextDecoder(), enc = new TextEncoder();
let bad = 0;
function report(ok, what, detail = "") {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}\n${detail.replace(/^/gm, "     ")}`);
  if (!ok) bad++;
}
const py = await makeTasks(coreBytes, await compileP3(readFileSync(process.argv[3] ?? "web/python.p3b")));
const rb = await makeTasks(coreBytes, await compileP3(readFileSync(process.argv[4] ?? "web/ruby.p3b")));
const run = async (t, argv) => { const r = await t.exec(argv); return { ...r, out: dec.decode(r.stdout), err: dec.decode(r.stderr) }; };

let r = await run(py, ["python", "-c", "import sys, json; print(sys.version_info[:2], json.dumps({'a': [1, 2]}))"]);
report(r.out === '(3, 12) {"a": [1, 2]}\n', "python -c with the stdlib (json)", r.out + r.err);
await py.put("hello.py", enc.encode("import os\nprint(sorted(os.listdir('/')))\nopen('/out.txt', 'w').write('from python')\nprint(sum(i * i for i in range(10)))\n"));
r = await run(py, ["python", "/hello.py"]);
report(r.out === "['hello.py']\n285\n", "python runs a script from the disk and writes a file", r.out + r.err);
r = await run(py, ["python", "-c", "print(open('/out.txt').read())"]);
report(r.out === "from python\n", "the next task reads it", r.out + r.err);
r = await run(py, ["python", "-c", "raise SystemExit(3)"]);
report(r.code !== 0, "a failing script exits nonzero", String(r.code));
r = await run(py, ["python", "-c", "x = bytearray(200 << 20)"]);
report(r.code !== 0 && /MemoryError/.test(r.err), "past the 128 MiB budget: MemoryError", r.err.slice(-300));

r = await run(rb, ["ruby", "--disable-gems", "-e", "puts RUBY_VERSION; p [1, 2, 3].map { _1 * 2 }"]);
report(/^3\.4\.\d+\n\[2, 4, 6\]\n$/.test(r.out), "ruby -e", r.out + r.err);
await rb.put("hello.rb", enc.encode("puts Dir.children('/').sort.inspect\nFile.write('/out.txt', 'from ruby')\nputs (1..10).sum\n"));
r = await run(rb, ["ruby", "--disable-gems", "/hello.rb"]);
report(r.out === '["hello.rb"]\n55\n', "ruby runs a script from the disk and writes a file", r.out + r.err);
r = await run(rb, ["ruby", "--disable-gems", "-e", "puts File.read('/out.txt')"]);
report(r.out === "from ruby\n", "the next task reads it", r.out + r.err);
r = await rb.exec(["ruby", "--disable-gems", "-e", "loop {}"], new Uint8Array(), { timeMs: 500 });
report(r.trapped && /time limit/.test(dec.decode(r.stderr)), "an endless ruby loop is stopped at its time limit", dec.decode(r.stderr));
console.log(bad ? `${bad} FAILED` : "all passed");
process.exit(bad ? 1 : 0);
