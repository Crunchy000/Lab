"""Read "RUN bench NAME MS RESULT" lines (interp-bench.sh, linux.sh) and
print a Markdown table: each workload's milliseconds native and in Wasm,
and the ratio. Fails if a workload's result differs between native and
Wasm, or a run is missing.

usage: table.py TITLE < lines
"""
import sys

title = sys.argv[1]
ms, res, translate = {}, {}, {}
for line in sys.stdin:
    w = line.split()
    if len(w) >= 4 and w[1] == "bench":
        run, name = w[0], w[2]
        ms[run, name] = float(w[3])
        if name != "total":
            res[run, name] = w[4]
    elif len(w) >= 5 and w[1] == "wasm:" and w[2] == "translate":
        translate[w[0]] = float(w[3])

names = ["fib", "float", "sort", "dict", "json", "total"]
out = [f"### {title}", "",
       "| workload | Python native | Python in Wasm | ratio | JS native | JS in Wasm | ratio |",
       "|---|--:|--:|--:|--:|--:|--:|"]
bad = []
for n in names:
    row = [n]
    for lang in ("py", "js"):
        a, b = ms.get((f"{lang}-native", n)), ms.get((f"{lang}-wasm", n))
        if a is None or b is None:
            bad.append(f"{lang} {n}: missing")
            row += ["-", "-", "-"]
            continue
        if n != "total" and res.get((f"{lang}-native", n)) != res.get((f"{lang}-wasm", n)):
            bad.append(f"{lang} {n}: native gave {res.get((f'{lang}-native', n))}, Wasm {res.get((f'{lang}-wasm', n))}")
        row += [f"{a:.1f}", f"{b:.1f}", f"{b / a:.1f}x" if a > 0 else "-"]
    out.append("| " + " | ".join(row) + " |")
out.append("")
out.append("Milliseconds per workload (lower is better); ratio = Wasm / native. "
           f"Wasmi's translation of the module before it runs, not in the table: "
           f"python.wasm {translate.get('py-wasm', 0):.0f} ms, jsrun.wasm {translate.get('js-wasm', 0):.0f} ms.")
print("\n".join(out))
if bad:
    print("FAIL  " + "; ".join(bad))
    sys.exit(1)
