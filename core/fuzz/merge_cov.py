#!/usr/bin/env python3
"""Merge the per-target coverage of `coverage.sh` into one llvm-cov JSON.

Each target binary has its own copy of the core's code, and llvm-cov given
all of them at once (`-object a -object b ...`) drops the counts of every
function whose copies differ between binaries ("N functions have mismatched
data"): a line reached by one target then reads as never reached. So each
binary is exported on its own, and here a line counts as reached when any
target reached it.

  merge_cov.py out.json target/cov/json/*.lcov       (with a .json beside each .lcov)
  merge_cov.py --missed mmu.rs,pages.rs out.json ... also list every line missed
  merge_cov.py --missed all out.json ...            ... in every file any input reached

Lines listed in `unreachable.txt` (beside this file), with the reason no
input can reach them, are left out of the count of "reachable" lines; the
table shows both. Any other line no input reached is listed as unexplained.

Writes `out.json` in the shape `llvm-cov export` gives (per-file summaries,
every function record), which `tools/fuzz_coverage.py --host` reads, and
prints lines reached per file of `src/`.
"""
import json
import os
import re
import sys
from collections import defaultdict


def ledger():
    """unreachable.txt: {(file, line): (text, why)}."""
    out = {}
    path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "unreachable.txt")
    for raw in open(path):
        raw = raw.strip()
        if not raw or raw.startswith("#"):
            continue
        where, text, why = (x.strip() for x in raw.split("|", 2))
        f, n = where.split(":")
        out[(f, int(n))] = (text, why)
    return out


def main():
    args = sys.argv[1:]
    missed = set()
    if args and args[0] == "--missed":
        missed = set(args[1].split(","))
        args = args[2:]
    out, lcovs = args[0], args[1:]
    inst, hit = defaultdict(set), defaultdict(set)
    funcs = []
    for lc in lcovs:
        cur = None
        for line in open(lc):
            if line.startswith("SF:"):
                cur = os.path.normpath(line[3:].strip())
            elif line.startswith("DA:") and cur:
                n, c = line[3:].split(",")[:2]
                inst[cur].add(int(n))
                if int(c) > 0:
                    hit[cur].add(int(n))
        j = lc[: -len(".lcov")] + ".json"
        if os.path.exists(j):
            funcs += json.load(open(j))["data"][0]["functions"]
    # Functions per file, by where they start: reached if any copy ran.
    fstart = defaultdict(dict)
    for f in funcs:
        if not f["filenames"] or not f["regions"]:
            continue
        name = os.path.normpath(f["filenames"][0])
        key = f["regions"][0][0]
        fstart[name][key] = fstart[name].get(key, False) or f["count"] > 0
    files = []
    for name in sorted(inst):
        n, h = len(inst[name]), len(hit[name])
        fs = fstart.get(name, {})
        fh = sum(1 for v in fs.values() if v)
        files.append({
            "filename": name,
            "summary": {
                "lines": {"count": n, "covered": h, "percent": 100.0 * h / n if n else 100.0},
                "functions": {"count": len(fs), "covered": fh, "percent": 100.0 * fh / len(fs) if fs else 100.0},
            },
        })
    json.dump({"type": "llvm.coverage.json.export", "version": "2.0.1", "data": [{"files": files, "functions": funcs}]},
              open(out, "w"))
    known = ledger()
    tl = th = tr = 0
    problems = []
    print(f"{'file':16} {'lines':>13} {'':>8} {'reachable':>15} {'':>8}  functions")
    for f in files:
        s = f["summary"]
        name = f["filename"]
        base = os.path.basename(name)
        src = open(name).read().splitlines() if os.path.exists(name) else []
        miss = sorted(inst[name] - hit[name])
        dead = {n for (b, n) in known if b == base}
        for n in sorted(dead):
            text, _ = known[(base, n)]
            if n > len(src) or src[n - 1].strip() != text:
                problems.append(f"unreachable.txt: {base}:{n} reads {src[n - 1].strip() if n <= len(src) else '(past the end)'!r}, not {text!r}")
            elif n in hit[name]:
                problems.append(f"unreachable.txt: {base}:{n} was reached")
        dead &= set(miss)
        reach = s["lines"]["count"] - len(dead)
        rpct = 100.0 * s["lines"]["covered"] / reach if reach else 100.0
        print(f"{base:16} {s['lines']['covered']:6}/{s['lines']['count']:<6} {s['lines']['percent']:7.2f}% "
              f"{s['lines']['covered']:6}/{reach:<6} {rpct:7.2f}%  {s['functions']['covered']}/{s['functions']['count']}")
        tl += s["lines"]["count"]
        th += s["lines"]["covered"]
        tr += reach
        if base in missed or ("all" in missed and s["lines"]["covered"]):
            for k in miss:
                if k not in dead:
                    print(f"    {k}: {src[k - 1].strip()[:110]}")
    if tl:
        print(f"{'TOTAL':16} {th:6}/{tl:<6} {100.0 * th / tl:7.2f}% {th:6}/{tr:<6} {100.0 * th / tr:7.2f}%")
    for p in problems:
        print(p)


if __name__ == "__main__":
    main()
