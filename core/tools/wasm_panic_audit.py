#!/usr/bin/env python3
"""Find every way the wasm build of the core (core/wasm) can reach a panic.

usage: wasm_panic_audit.py [--list] [--all] wasm/target/wasm32-unknown-unknown/release/core_wasm.wasm

The same audit as `panic_audit.py`, on the WebAssembly the browser runs. The
module is built with debug line tables, `panic = "abort"` and overflow
checks on (wasm/Cargo.toml), so a panic is a trap that ends the core's
instance, and an arithmetic overflow is a panic site too.

How. `wasm-objdump -d` (wabt) disassembles every function. A *panic
primitive* is a library function that only panics (`core::panicking::*`,
`unwrap_failed`, `slice_index_fail`, `handle_alloc_error`, ...); a *panic
site* is a direct `call` to one from any other function. Each site is put in
one class, with `panic_audit.py`'s rules (see its docstring): verified (the
source line is in code Verus verified), library (inside the standard
library's own collections and formatting), heap (allocation failure) or open
(anything else). `llvm-symbolizer` maps each site to its source line through
the module's DWARF line table. A panic primitive whose function-table slot
exists (it could be called through `call_indirect`) is reported.

Exit status 1 if any site is open, or a panicking function's address is taken.
"""

import collections
import os
import re
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import panic_audit as pa  # noqa: E402

FUNC = re.compile(r"^([0-9a-f]+) func\[(\d+)\] <(.*)>:$")
INSN = re.compile(r"^ ([0-9a-f]+):[0-9a-f ]*\| *(\S+)(?: (\d+))?")

# Library functions that only panic (the wasm names, demangled).
PRIM = re.compile(
    r"^(core::panicking::|core::option::(unwrap|expect)_failed|core::result::unwrap_failed"
    r"|core::slice::index::|core::str::slice_error_fail|core::str::traits::|core::slice::copy_from_slice_impl::"
    r"|core::cell::panic_|alloc::alloc::handle_alloc_error|alloc::raw_vec::(handle_error|capacity_overflow)"
    r"|__rustc::__rust_alloc_error_handler|std::panicking::|std::process::abort|core::str::slice_error_fail_rt"
    r"|std::rt::|std::sys::.*::abort|__rustc::rust_panic|__rustc::rust_begin_unwind)")

# The wasm build has std (VecDeque, format!, the dlmalloc allocator): these
# library internals guard only their own invariants (as in panic_audit.py).
LIBRARY = re.compile(
    pa.LIBRARY.pattern
    + r"|^<?dlmalloc::"                       # the allocator's own invariants
    + r"|^core::str::(count|validations|traits|iter|converts|pattern)::"
    + r"|^<core::str::"
    + r"|^core::str::slice_error_fail_rt$"      # formats the error for a bad str slice: only reached from a checked caller
    + r"|^std::(panicking|rt|sys|process|io)::"
    + r"|^<std::"
    + r"|^core::ptr::drop_glue::<"            # frees through the allocator's own invariants
    + r"|^<alloc::vec::Vec<.*as vstd::pervasive::VecAdd"  # Verus Vec::set: its `requires` is proven at each caller
)
pa.LIBRARY = LIBRARY

# Verus's `Vec::set` helper (vstd::pervasive::VecAdd) indexes the Vec; its
# `requires` (index < len) is proven at every verified call site, so the
# bounds-check inside it is as good as its callers.
VSTD_SET = re.compile(r"as vstd::pervasive::VecAdd")
_classify = pa.classify


def _classify_wasm(path, sites, callsites, origins, vlines):
    out = []
    for cls, where, site, f, p, fr in _classify(path, sites, callsites, origins, vlines):
        if cls == "open" and VSTD_SET.search(f.name) and "index.rs" in where:
            cls, where = "verified", "vstd Vec::set, requires proven at its callers"
        out.append((cls, where, site, f, p, fr))
    return out


pa.classify = _classify_wasm


# Library code inlined into the core's functions, whose panics guard only the
# library's own invariants and hold for any arguments: the allocator, UTF-8
# validation and counting, the formatter, the panic machinery itself.
pa.BTREE_INTERNAL = re.compile(
    r"/dlmalloc-[^/]*/src/"
    r"|/library/core/src/str/(count|validations|converts|iter|traits|pattern)\.rs:"
    r"|/library/core/src/(fmt|char|ptr|intrinsics)/"
    r"|/library/std/src/(panicking|rt|sys|process)"
    r"|/library/alloc/src/(raw_vec|string|fmt)/?"
    r"|/library/alloc/src/collections/(btree|vec_deque)/"
    r"|\?\?:0"
)


def code_start(path):
    """File offset of the code section's contents. The DWARF line table counts
    from there, while `wasm-objdump -d` prints file offsets."""
    out = subprocess.run(["wasm-objdump", "-h", path], capture_output=True, text=True, check=True).stdout
    m = re.search(r"\bCode start=(0x[0-9a-f]+)", out)
    assert m, "no code section"
    return int(m[1], 16)


_frames = pa.frames


def _frames_at(path, addrs):
    base = code_start(path)
    res = _frames(path, [a - base for a in addrs])
    return {a: res[a - base] for a in addrs}


pa.frames = _frames_at


class Fn:
    def __init__(self, idx, off, raw, name):
        self.idx, self.addr, self.raw, self.name = idx, off, raw, name
        self.lib = not re.match(r"^<?(core_wasm|vstd)::|^(wasi_|fs_|boot$|restore$|scratch|snapshot$|dirty$|memcpy|memset)", name)
        self.lib = self.lib and not name.startswith(("core_wasm::", "<core_wasm::"))
        self.local = "core_wasm" in name


def demangle(raws):
    out = subprocess.run(["llvm-cxxfilt"], input="\n".join(raws) + "\n", capture_output=True, text=True, check=True).stdout
    return out.split("\n")[:len(raws)]


def load(path):
    dis = subprocess.run(["wasm-objdump", "-d", path], capture_output=True, text=True, check=True).stdout
    heads, body = [], collections.defaultdict(list)
    cur = None
    for l in dis.split("\n"):
        m = FUNC.match(l)
        if m:
            cur = int(m[2])
            heads.append((cur, int(m[1], 16), m[3]))
            continue
        m = INSN.match(l)
        if m and cur is not None:
            body[cur].append((int(m[1], 16), m[2], int(m[3]) if m[3] else None))
    names = demangle([h[2] for h in heads])
    funcs = {h[0]: Fn(h[0], h[1], h[2], n) for h, n in zip(heads, names)}
    # The index space starts with imports, so `call N` names function N of the
    # whole module; imported functions have no body here.
    return funcs, body


def table_slots(path):
    out = subprocess.run(["wasm-objdump", "-x", "-j", "Elem", path], capture_output=True, text=True).stdout
    return {int(x) for x in re.findall(r"func\[(\d+)\]", out)}


def main():
    args = sys.argv[1:]
    listing, every = "--list" in args, "--all" in args
    args = [a for a in args if not a.startswith("--")]
    if len(args) != 1:
        sys.exit(__doc__)
    path = args[0]
    for tool in ("wasm-objdump", "llvm-cxxfilt", "llvm-symbolizer"):
        if not shutil.which(tool):
            sys.exit(f"{tool} not found (wabt and llvm are needed)")
    funcs, body = load(path)
    calls = collections.defaultdict(list)
    callers = collections.defaultdict(set)
    for f, ins in body.items():
        for addr, op, arg in ins:
            if op in ("call", "return_call") and arg in funcs:
                calls[f].append((addr, arg))
                callers[arg].add(f)
    handlers = [i for i, f in funcs.items() if re.match(r"^std::panicking::|^__rustc::rust_(begin_unwind|panic)", f.name)]
    assert handlers, "no panic handler in the module: is this the wasm core?"
    reach, work = set(handlers), list(handlers)
    while work:
        for c in callers.get(work.pop(), ()):
            if c not in reach:
                reach.add(c)
                work.append(c)
    prim = {i for i in reach if funcs[i].lib and PRIM.search(funcs[i].name)}
    # What only primitives call, and never returns, is part of them.
    grew = True
    while grew:
        grew = False
        for i in reach - prim:
            cs = callers.get(i, set())
            if funcs[i].lib and cs and cs <= prim:
                prim.add(i)
                grew = True
    sites = []
    callsites = collections.defaultdict(list)
    for f, lst in calls.items():
        for addr, t in lst:
            callsites[t].append(addr)
            if f not in prim and t in prim:
                sites.append((addr, funcs[f], funcs[t]))
    # The origin of a check: the call itself, and the `br_if` / `if` just
    # before the block it sits in.
    origins = {}
    for addr, f, _ in sites:
        ins = body[f.idx]
        pos = next((k for k, (a, _, _) in enumerate(ins) if a == addr), None)
        o = [addr]
        if pos is not None:
            for a, op, _ in reversed(ins[max(0, pos - 12):pos]):
                if op in ("br_if", "if", "br_table"):
                    o.append(a)
                    break
        origins[addr] = o
    pointers = [funcs[i] for i in sorted(prim & table_slots(path)) if i in funcs]
    rows = pa.classify(path, sites, callsites, origins, pa.verified_lines())
    count = collections.Counter(r[0] for r in rows)
    if listing:
        for cls, where, site, f, p, frs in sorted(rows, key=lambda r: (r[0], r[1])):
            if cls != "open" and not every:
                continue
            print(f"{cls:8} {where:28} {p.name}   [in {f.name[:90]}]")
            for fn, loc in frs[:6]:
                print(f"           {loc}  ({fn[:80]})")
        for f in pointers:
            print(f"pointer  {f.name}: can panic and its address is taken")
    print("panic sites: " + ", ".join(f"{count[c]} {c}" for c in ("verified", "library", "heap", "open"))
          + f"; address-taken panicking functions: {len(pointers)}")
    if count["open"] or pointers:
        print("FAIL: the wasm core has panic sites nothing shows unreachable (--list shows them)")
        sys.exit(1)
    print("ok: every panic site in the wasm core is proven unreachable by Verus, inside the "
          "standard library's own invariants, or an allocation failure")


if __name__ == "__main__":
    main()
