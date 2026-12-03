// Headless check of WASI 0.2 and 0.1 tasks under Node: rbox built for
// wasm32-wasip2 (a component) and for wasm32-wasip1 (a core module that
// p3plan wraps with the wasi_snapshot_preview1 adapter), on the same core
// and the same command lines as the 0.3 build (test/p3.mjs).
// p3/compat (`compat MODE`) checks what rbox does not use: clock waits
// (poll), stdin, the environment, randomness, directories, exit codes and
// the limits.
// Usage: node test/compat.mjs web/core.wasm web/{rbox,compat}-p{1,2}.p3b
import { readFileSync } from "node:fs";
import { compileP3 } from "../web/p3.js";
import { makeTasks } from "../web/task.js";

const coreBytes = readFileSync(process.argv[2] ?? "web/core.wasm");
let bad = 0;
function report(ok, what, detail = "") {
  console.log(`${ok ? "ok  " : "FAIL"} ${what}\n${detail.replace(/^/gm, "     ")}`);
  if (!ok) bad++;
}
const dec = new TextDecoder(), enc = new TextEncoder();
async function compat(file) {
  const comp = await compileP3(readFileSync(file));
  const tasks = await makeTasks(coreBytes, comp);
  const run = async (args, opts = {}) => {
    const r = await tasks.exec(["compat", ...args], opts.stdin ?? new Uint8Array(), opts.limits);
    return { ...r, out: dec.decode(r.stdout), err: dec.decode(r.stderr) };
  };
  let r = await run(["sleep", "120"]);
  const ms = Number(/slept (\d+) ms/.exec(r.out)?.[1]);
  report(ms >= 120 && ms < 1000, "a clock wait (poll) sleeps as long as asked", r.out + r.err);
  r = await run(["stdin"], { stdin: enc.encode("piped in\n") });
  report(r.out === "PIPED IN\n", "stdin", r.out + r.err);
  r = await run(["env"]);
  report(/HOME=\//.test(r.out) && /cwd=\//.test(r.out), "the environment and the cwd", r.out + r.err);
  r = await run(["random"]);
  report(/^[0-9a-f]+\n$/.test(r.out), "random seed (hash keys)", r.out + r.err);
  r = await run(["tree"]);
  report(r.out === "deep file 9 true\nb\n0\nNotFound\n", "directories, append, stat, readdir, unlink, rmdir, a missing file", r.out + r.err);
  // 0.2's exit takes only ok or err (exit-with-code is unstable), and the
  // 0.1 adapter uses that: a 0.1 program's nonzero code arrives as 1.
  r = await run(["exit", "42"]);
  if (/-p1\./.test(file)) report(r.code === 1, "exit code 42 (as 1 through the 0.1 adapter)", String(r.code) + r.err);
  else report(r.code === 42, "exit code 42", String(r.code) + r.err);
  r = await run(["big", String(9 << 20)]);
  report(/error/.test(r.out), "a 9 MiB file is over the per-file disk limit (8 MiB)", r.out + r.err);
  r = await run(["big", String(7 << 20)]);
  report(r.out === `wrote ${7 << 20}\n`, "a 7 MiB file fits", r.out + r.err);
  const t0 = Date.now();
  r = await run(["spin"], { limits: { timeMs: 300 } });
  report(r.trapped && /time limit/.test(r.err) && Date.now() - t0 < 3000, "a loop with no host calls is stopped by fuel", r.err);
  r = await run(["stdin"], { stdin: enc.encode("still fine") });
  report(r.out === "STILL FINE", "the next task runs", r.out + r.err);
}
for (const file of process.argv.slice(3)) {
  console.log(`== ${file}`);
  if (/compat-/.test(file)) { await compat(file); continue; }
  const tasks = await makeTasks(coreBytes, await compileP3(readFileSync(file)));
  const check = async (line, want, field = "out") => {
    const r = await tasks.run(line);
    const got = r[field];
    report(typeof want === "string" ? got.includes(want) : want.test(got), `$ ${line}`, r.out + r.err);
  };
  await check("echo hello from an older wasi", "hello from an older wasi");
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
  await check("tee d.txt < c.txt", "first line");
  await check("cat d.txt", "first line");
  await check("touch e.txt", "");
  await check("ls -l", /e\.txt/);
  await check("factor 1001", "1001: 7 11 13");
  await check("tr a-z A-Z < c.txt", "FIRST LINE");
  await check("date -u +%Y", /20\d\d/);
  await check("tail -c 7 notes/a.txt", "second");
  await check("rm c.txt", "");
  await check("cat c.txt", /No such file/, "err");
  await check("rmdir notes", /rmdir/, "err");
  await check("ls -l notes", /a\.txt/);
  await check("echo top > ../../../top.txt", "");
  await check("ls /", /top\.txt/);
  await check("false", "");
  const r = await tasks.exec(["false"]);
  report(r.code === 1, "exit status 1 from false", String(r.code));
  const y = await tasks.exec(["yes"], new Uint8Array(), { timeMs: 200 });
  report(y.code !== 0 && /time limit|output limit/.test(new TextDecoder().decode(y.stderr)), "yes (endless output) is stopped by a limit", new TextDecoder().decode(y.stderr));
}
console.log(bad ? `${bad} FAILED` : "all passed");
process.exit(bad ? 1 : 0);
