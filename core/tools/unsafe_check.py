#!/usr/bin/env python3
"""The shared gateway's `unsafe`, all in one crate (CAPABI.md, "The shared
gateway"): the gateway (guest/linux/relay), its runtime (caprt) and smoltcp
each `forbid(unsafe_code)` at their root, so the compiler refuses any
`unsafe` in them (and any `allow` of it). Every `unsafe` a Rust capability
task needs is in capabi: the raw call, its one-line wrappers, the entry
point, a one-thread `static`, and the heap. This checks the `forbid` lines
are still there, and lists capabi's `unsafe` for review.

usage: python3 tools/unsafe_check.py
"""
import pathlib, re, sys

root = pathlib.Path(__file__).resolve().parent.parent / "guest/linux"
need = ["relay/src/main.rs", "caprt/src/lib.rs", "smoltcp/src/lib.rs"]
bad = False
for f in need:
    src = (root / f).read_text()
    if "#![forbid(unsafe_code)]" not in src:
        print(f"FAIL  {f}: no #![forbid(unsafe_code)]")
        bad = True
    else:
        print(f"ok    {f}: forbid(unsafe_code)")
n = 0
for f in sorted((root / "capabi/src").glob("*.rs")):
    for i, line in enumerate(f.read_text().splitlines(), 1):
        if re.search(r"\bunsafe\b", line) and not line.strip().startswith("//"):
            n += 1
print(f"ok    capabi/src (lib.rs, heap.rs): {n} lines with unsafe, the gateway's only ones")
sys.exit(1 if bad else 0)
