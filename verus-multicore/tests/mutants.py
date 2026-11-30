#!/usr/bin/env python3
"""Proof sanity check: each mutant injects a real concurrency or logic bug.
Verus must REJECT every one of them with a verification error (not a compile
error). If a mutant verifies, the proofs are not saying what we claim.

usage: python3 tests/mutants.py /path/to/verus
"""
import json, shutil, subprocess, sys, tempfile, pathlib

MUTANTS = [
    ("spsc.rs", "producer skips the 'ring full' check (overwrites unread data)",
     "            require(Self::inc(w, pre.cells.len()) != pre.producer.seen_head);\n", ""),
    ("spsc.rs", "consumer skips the 'ring empty' check (reads unwritten slot)",
     "            require(r != pre.consumer.seen_tail);\n", ""),
    ("spsc.rs", "publish forgets the pending batch (message loss)",
     "                sent: pre.producer.sent + pre.producer.pending,\n",
     "                sent: pre.producer.sent,\n"),
    ("spsc.rs", "exec producer ignores a full ring",
     "            if next == self.cached_head {\n                return Err(v);",
     "            if false {\n                return Err(v);"),
    ("spsc.rs", "exec producer writes the wrong slot",
     "queue.buffer[self.wtail].put(", "queue.buffer[next].put("),
    ("spsc.rs", "exec consumer releases slots it has not read yet",
     "atomic_with_ghost!(&queue.head => store(r as u64);",
     "atomic_with_ghost!(&queue.head => store(self.cached_tail as u64);"),
    ("ro_table.rs", "shared table built with a wrong entry",
     "let v = half + (i % 2) as u8;", "let v = half + 1;"),
    ("main.rs", "worker miscounts into its private histogram",
     "hist.set(slot, cur + 1);", "hist.set(slot, if v == 7 { cur } else { cur + 1 });"),
    ("workq.rs", "queue: a worker may start a new chunk before finishing its last (abandons items)",
     "            require(c.cur == c.hi);\n", ""),
    ("workq.rs", "queue: finish before every item was handed out",
     "            require(pre.next == pre.cells.len());\n",
     "            require(pre.next <= pre.cells.len());\n"),
    ("workq.rs", "worker computes the wrong item's result",
     "let r = work(pool.inputs[i as usize]);", "let r = work(pool.inputs[cur as usize]);"),
    ("workq.rs", "worker writes outside its claimed chunk",
     "pool.out[i as usize].put(Tracked(&mut p), r);", "pool.out[(i / 2) as usize].put(Tracked(&mut p), r);"),
    ("workq.rs", "worker drops the last item of each chunk",
     "            while i < new_next\n", "            while i + 1 < new_next\n"),
]

def run(verus, src):
    p = subprocess.run([verus, str(src / "main.rs"), "--output-json"],
                       capture_output=True, text=True)
    try:
        return json.loads(p.stdout)["verification-results"]
    except Exception:
        return {"success": False, "errors": 0, "compile_error": p.stderr[-2000:]}

def main():
    verus = sys.argv[1]
    root = pathlib.Path(__file__).resolve().parent.parent / "src"
    base = run(verus, root)
    assert base["success"], f"unmutated code must verify: {base}"
    failed = False
    for fname, what, old, new in MUTANTS:
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d) / "src"
            shutil.copytree(root, d)
            f = d / fname
            text = f.read_text()
            assert text.count(old) == 1, f"mutant anchor not found exactly once: {what}"
            f.write_text(text.replace(old, new))
            r = run(verus, d)
            if r.get("success"):
                print(f"FAIL  mutant VERIFIED (proofs too weak): {what}"); failed = True
            elif r.get("errors", 0) > 0:
                print(f"ok    rejected ({r['errors']} verification errors): {what}")
            else:
                print(f"FAIL  mutant did not compile, so it tests nothing: {what}\n{r.get('compile_error','')}")
                failed = True
    sys.exit(1 if failed else 0)

main()
