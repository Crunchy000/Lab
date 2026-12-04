#!/usr/bin/env python3
"""Where the fuzzers reach, and how that changes from night to night.

Inputs (each optional):
  --host host.json      llvm-cov JSON from fuzz/coverage.sh: source lines and
                        functions of the verified modules (src/) that the
                        saved host fuzz inputs reach.
  --guest edges.txt     from guest/fuzz.sh with FUZZ_EDGES: every coverage
                        counter of the fuzz build of the core ("<pc hex> <0|1>"),
                        mapped to source with llvm-symbolizer on edges.txt.elf.
  --state dir           summary.json and history.json from the last run: the
                        report shows what changed, and the new ones are written
                        back here.
  --out report.md       the report (also appended to $GITHUB_STEP_SUMMARY).

  tools/fuzz_coverage.py --host fuzz/target/cov/host.json \\
      --guest /tmp/edges.txt --state /tmp/fuzz-state --out /tmp/report.md
"""
import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict

HISTORY = 60  # nights kept


def tool(*names):
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    return None


def demangle(names):
    names = list(names)
    cxxfilt = tool("llvm-cxxfilt", "llvm-cxxfilt-18", "rustfilt")
    if not cxxfilt or not names:
        return {n: n for n in names}
    out = subprocess.run([cxxfilt], input="\n".join(names), capture_output=True, text=True).stdout.splitlines()
    return {n: tidy(d) for n, d in zip(names, out)} if len(out) == len(names) else {n: n for n in names}


def tidy(name):
    name = re.sub(r"::h[0-9a-f]{16}$", "", name)
    name = re.sub(r"\[[0-9a-f]{16}\]", "", name)  # v0 crate disambiguators
    return name.replace("core_fuzz::", "")


CORE = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))


def short(path):
    """A path in this core as the repository names it (src/mmu.rs,
    guest/core.rs); None for anything else (std, dependencies)."""
    path = os.path.normpath(path)
    if not path.startswith(CORE + "/"):
        return None
    rel = path[len(CORE) + 1:]
    return rel if rel.startswith(("src/", "guest/")) else None


# ------------------------------------------------------------------ host --

def host_summary(path):
    d = json.load(open(path))["data"][0]
    files = {}
    for f in d["files"]:
        name = short(f["filename"])
        if not name:
            continue
        s = f["summary"]
        files[name] = {"lines": s["lines"]["count"], "hit": s["lines"]["covered"],
                       "funcs": s["functions"]["count"], "funcs_hit": s["functions"]["covered"]}
    # A function is reached if any target's copy of it ran; the copies of a
    # generic function (and llvm-cov's record of its uninstantiated form) are
    # one function, keyed by where it starts.
    count = defaultdict(int)
    mangled = {}
    for fn in d["functions"]:
        name = short(fn["filenames"][0]) if fn["filenames"] else None
        if not name or not fn["regions"]:
            continue
        key = (name, fn["regions"][0][0])
        count[key] += fn["count"]
        mangled.setdefault(key, fn["name"])
    names = demangle(mangled.values())
    funcs, lines = {}, {}
    for key, n in count.items():
        k = f"{key[0]}: {generic(names[mangled[key]])}"
        funcs[k] = funcs.get(k, False) or n > 0
        lines[k] = key[1]
    return {"files": files, "funcs": funcs, "lines": lines}


def generic(name):
    """<slots::Slots<u32>>::get -> <slots::Slots<_>>::get"""
    out, i = [], 0
    while i < len(name):
        c = name[i]
        if c == "<" and i > 0 and (name[i - 1].isalnum() or name[i - 1] == "_"):
            depth = 0
            while i < len(name):
                depth += {"<": 1, ">": -1}.get(name[i], 0)
                i += 1
                if depth == 0:
                    break
            out.append("<_>")
            continue
        out.append(c)
        i += 1
    return "".join(out)


# ----------------------------------------------------------------- guest --

def area_of(fn, path):
    s = short(path) if path else None
    if s:
        return s
    m = re.match(r"^<?(?:&(?:mut )?)?([A-Za-z_][A-Za-z0-9_]*)::", fn)
    return f"dependency: {m.group(1)}" if m else "other"


def guest_summary(path):
    rows = []
    for line in open(path):
        parts = line.split()
        if len(parts) == 2:
            rows.append((int(parts[0], 16), parts[1] == "1"))
    elf = path + ".elf"
    sym = tool("llvm-symbolizer", "llvm-symbolizer-18")
    if not sym or not os.path.exists(elf):
        sys.exit("fuzz_coverage: need llvm-symbolizer and " + elf)
    pcs = sorted({pc for pc, _ in rows})
    out = subprocess.run([sym, f"--obj={elf}", "--demangle", "--functions=linkage"],
                         input="\n".join(hex(p) for p in pcs), capture_output=True, text=True).stdout
    # One block per address, blank-line separated; the first frame is the
    # innermost (where inlined verified code really comes from).
    where = {}
    for pc, block in zip(pcs, out.strip("\n").split("\n\n")):
        lines = block.splitlines()
        fn = tidy(lines[0]) if lines else "??"
        loc = lines[1] if len(lines) > 1 else "??:0:0"
        file = loc.rsplit(":", 2)[0]
        where[pc] = (area_of(fn, None if file.startswith("??") else file), fn)
    areas = defaultdict(lambda: [0, 0])
    funcs = defaultdict(lambda: [0, 0])
    for pc, hit in rows:
        area, fn = where[pc]
        areas[area][1] += 1
        funcs[f"{area}: {fn}"][1] += 1
        if hit:
            areas[area][0] += 1
            funcs[f"{area}: {fn}"][0] += 1
    return {"areas": dict(areas), "funcs": dict(funcs),
            "hit": sum(h for _, h in rows), "all": len(rows)}


# ---------------------------------------------------------------- report --

def pct(a, b):
    return 100.0 * a / b if b else 0.0


def delta(now, before):
    if before is None:
        return "new"
    d = now - before
    return "=" if abs(d) < 0.05 else f"{d:+.1f}"


def ours(area):
    return area.startswith("src/") or area.startswith("guest/")


def report(host, guest, prev, history, date):
    out = [f"# Fuzz coverage, {date}", ""]
    out.append("How far the saved fuzz corpora reach into the core. Each night starts from the "
               "last night's corpus, so these numbers should only rise; a fall means code the "
               "fuzzers used to reach no longer is (or the code changed).")
    out.append("")
    if host:
        ph = (prev or {}).get("host", {}).get("files", {})
        out += ["## Host fuzz targets: the verified modules (source lines)", "",
                "| File | Lines reached | % | Change | Functions never run |", "|---|---|---|---|---|"]
        tl = th = 0
        for f, s in sorted(host["files"].items()):
            p = pct(s["hit"], s["lines"])
            b = ph.get(f)
            out.append(f"| `{f}` | {s['hit']} of {s['lines']} | {p:.1f} | "
                       f"{delta(p, pct(b['hit'], b['lines']) if b else None)} | {s['funcs'] - s['funcs_hit']} |")
            tl += s["lines"]; th += s["hit"]
        out += [f"| **all** | {th} of {tl} | **{pct(th, tl):.1f}** | | |", ""]
        never = sorted((k for k, v in host["funcs"].items() if not v), key=lambda k: (k.split(":")[0], host["lines"][k]))
        if never:
            out += [f"<details><summary>{len(never)} functions in src/ no host input runs</summary>", ""]
            out += [f"- `{k}` (line {host['lines'][k]})" for k in never] + ["", "</details>", ""]
    if guest:
        pa = (prev or {}).get("guest", {}).get("areas", {})
        out += ["## System-call fuzzer: the fuzz build of the core (edges)", "",
                f"{guest['hit']} of {guest['all']} edges reached ({pct(guest['hit'], guest['all']):.1f}%), "
                "counting every crate built into the core. Edges are counted only while the core "
                "handles the fuzzer's own system calls, so boot, the scheduler's idle loop and "
                "interrupt glue show as unreached here.", "",
                "| Area | Edges reached | % | Change |", "|---|---|---|---|"]
        deps = [0, 0]
        for a, (h, n) in sorted(guest["areas"].items()):
            if not ours(a):
                deps[0] += h; deps[1] += n
                continue
            b = pa.get(a)
            out.append(f"| `{a}` | {h} of {n} | {pct(h, n):.1f} | {delta(pct(h, n), pct(*b) if b else None)} |")
        out += [f"| dependencies and the Rust library | {deps[0]} of {deps[1]} | {pct(*deps):.1f} | |", ""]
        never = sorted(((k, n) for k, (h, n) in guest["funcs"].items() if h == 0 and ours(k.split(":")[0])),
                       key=lambda x: -x[1])
        if never:
            out += [f"<details><summary>{len(never)} functions of the core no system call reaches "
                    "(largest first)</summary>", ""]
            out += [f"- `{k}` ({n} edges)" for k, n in never[:150]]
            if len(never) > 150:
                out.append(f"- ... and {len(never) - 150} more")
            out += ["", "</details>", ""]
    if prev:
        gained, lost = [], []
        for kind, now in (("host", host and host["funcs"]),
                          ("guest", guest and {k: v[0] > 0 for k, v in guest["funcs"].items() if ours(k.split(":")[0])})):
            if not now:
                continue
            before = set(prev.get(kind, {}).get("reached", []))
            if not before:
                continue
            gained += [f"{kind} `{k}`" for k, v in sorted(now.items()) if v and k not in before]
            lost += [f"{kind} `{k}`" for k, v in sorted(now.items()) if not v and k in before]
        out += ["## Since the last run", ""]
        out.append(f"Newly reached: {len(gained)}. No longer reached: {len(lost)}.")
        out.append("")
        for title, items in (("Newly reached", gained), ("No longer reached (check these)", lost)):
            if items:
                out += [f"<details><summary>{title}</summary>", ""] + [f"- {i}" for i in items[:200]] + ["", "</details>", ""]
    if history:
        out += ["## Trend", "", "| Date | Host lines % | Core edges reached |", "|---|---|---|"]
        for h in history[-14:]:
            hl = f"{h['host']:.1f}" if h.get("host") is not None else "-"
            ge = f"{h['guest_hit']} of {h['guest_all']}" if h.get("guest_all") else "-"
            out.append(f"| {h['date']} | {hl} | {ge} |")
        out.append("")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host")
    ap.add_argument("--guest")
    ap.add_argument("--state")
    ap.add_argument("--out")
    ap.add_argument("--date", default=datetime.date.today().isoformat())
    a = ap.parse_args()
    host = host_summary(a.host) if a.host and os.path.exists(a.host) else None
    guest = guest_summary(a.guest) if a.guest and os.path.exists(a.guest) else None
    prev, history = None, []
    if a.state:
        os.makedirs(a.state, exist_ok=True)
        try:
            prev = json.load(open(os.path.join(a.state, "summary.json")))
        except (OSError, ValueError):
            pass
        try:
            history = json.load(open(os.path.join(a.state, "history.json")))
        except (OSError, ValueError):
            pass
    entry = {"date": a.date}
    if host:
        tl = sum(s["lines"] for s in host["files"].values())
        entry["host"] = pct(sum(s["hit"] for s in host["files"].values()), tl)
    if guest:
        entry["guest_hit"], entry["guest_all"] = guest["hit"], guest["all"]
    history = (history + [entry])[-HISTORY:]
    text = report(host, guest, prev, history, a.date)
    if a.out:
        open(a.out, "w").write(text + "\n")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        open(os.environ["GITHUB_STEP_SUMMARY"], "a").write(text + "\n")
    print(text)
    if a.state:
        # Keep what the previous run reached for a part not run this time.
        summary = dict(prev or {})
        if host:
            summary["host"] = {"files": host["files"], "reached": sorted(k for k, v in host["funcs"].items() if v)}
        if guest:
            summary["guest"] = {"areas": guest["areas"],
                                "reached": sorted(k for k, v in guest["funcs"].items() if v[0] > 0 and ours(k.split(":")[0]))}
        json.dump(summary, open(os.path.join(a.state, "summary.json"), "w"))
        json.dump(history, open(os.path.join(a.state, "history.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
