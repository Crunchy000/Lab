#!/usr/bin/env python3
"""Find every way the linked isolation core can reach its panic handler.

usage: panic_audit.py [--list] [--all] guest/target/aarch64-unknown-none/release/core

Works on machine code, not source: the optimiser has already deleted every
bounds check, unwrap, assert and overflow check it could prove cannot fail,
so what is left in the binary is exactly the set of panics that can still
happen. The core is built with overflow checks on (guest/Cargo.toml), so an
arithmetic overflow is a panic site too, not a silent wrap.

How. Every panic ends in the `#[panic_handler]` (`rust_begin_unwind`). The
script disassembles the whole binary (Capstone), builds the direct call graph
(`bl`, `b`, `b.cond`, `cbz`, `tbz`, ...) and walks it backwards from the
handler. A panicking function whose address is taken (loaded by `adr`/`adrp`,
or stored in data, as in a vtable) could be called through a pointer from
anywhere, so each one is reported. Panic *primitives* are the runtime's
entry points (`core::panicking::*`, `unwrap_failed`, `slice_index_fail`,
`handle_alloc_error`, ...). A *panic site* is a branch from any other function
to a primitive. Each site is put in one class:

  verified  the branch is in code Verus verified (src/*.rs, inside `verus!`,
            not `external_body`): Verus proved, for every input that meets
            the function's `requires`, that the index is in bounds, the
            arithmetic does not overflow, the unwrap is of a `Some`, ... The
            compiler just could not see it. Calls from unverified code into
            verified code must meet those `requires`: ASSURANCE.md lists them.
  library   inside the standard library's own collections and formatting
            (BTreeMap, VecDeque, `format!`), guarding the library's internal
            invariants (LIBRARY below), never instantiated with the core's
            own closures.
  heap      allocation failure (HEAP below).
  boot      in code that only boot can run: no path reaches it from the
            scheduler (`run`, which every trap returns to), a secondary core,
            or any function whose address is taken (library ones included).
            Such a panic stops the machine in `guest_main`, before the first
            process has run (the panic handler powers off), like `fatal`: it
            fails closed. Signed-bundle admission (`bundle::admit` and the
            ML-DSA library under it) is boot-only, so its library's bounds
            checks land here; a check that ran after boot would not.
  open      anything else: an unwrap, index, slice, assert, division or
            overflow in the core's unverified code that nothing has shown
            cannot fail. The core passes when there are none.

To tell which source line a site came from, the script reads the binary's
line tables (the release profile keeps them: guest/Cargo.toml; they are not
loaded into memory and change no code) with `llvm-symbolizer`.

Exit status 1 if any site is open. --list prints the open sites (--all: every
site) with their source lines, innermost first.
"""

import bisect
import collections
import glob
import os
import re
import shutil
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)                         # core/

HANDLER = "__rustc::rust_begin_unwind"

# Panic primitives: library functions that do nothing but panic.
PRIM = re.compile(
    r"^(core::panicking::|core::option::(unwrap|expect)_failed|core::result::unwrap_failed"
    r"|core::slice::index::|core::str::slice_error_fail|core::slice::copy_from_slice_impl::"
    r"|core::cell::panic_|core::char::methods::encode_utf8_raw::do_panic"
    r"|alloc::alloc::handle_alloc_error|alloc::raw_vec::(handle_error|capacity_overflow)"
    r"|__rustc::(rust_begin_unwind|__rust_alloc_error_handler|__rdl_alloc_error_handler)$)"
    r"|::assert_failed$|::do_panic::runtime$")

# Allocation failure. Every allocation the core makes on an app's behalf is
# capped (ASSURANCE.md, "No panics"), and Rust gives a no_std program no
# stable way to handle an allocation failure except through the panic handler.
HEAP = re.compile(r"^(alloc::alloc::handle_alloc_error|alloc::raw_vec::(handle_error|capacity_overflow)"
                  r"|__rustc::__rust_alloc_error_handler|__rustc::__rdl_alloc_error_handler)$")

# Library functions whose own panics guard only the library's internal
# invariants (or allocation): they hold for any arguments. Matched against
# the demangled name of the function that contains the branch.
LIBRARY = re.compile(
    r"^<?alloc::collections::(btree|vec_deque)::"
    r"|^<alloc::collections::(btree|vec_deque)::"
    r"|^alloc::fmt::format::format_inner$"    # panics only if a Display impl fails; String never does
    r"|^core::slice::memchr::"
    r"|^core::fmt::"
    r"|^<core::fmt::"
    r"|^<&?(str|u8|u16|u32|u64|usize|i32|i64|core::fmt::Arguments) as core::fmt::"
)

# The B-tree's own navigation (inlined into the core when it iterates a
# BTreeMap): its unwraps hold for every tree the safe API can build. Not
# map.rs or set.rs, whose `Index` impls panic on a missing key.
BTREE_INTERNAL = re.compile(r"/alloc/src/collections/btree/(navigate|node|mem|fix|remove|append|split|search|borrow)\.rs:")

BRANCH = re.compile(r"^(bl?|b\.\w+|cbn?z|tbn?z)$")

LIB_NAMES = ("core", "alloc", "compiler_builtins")


def elf_sections(data):
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    secs = []
    for i in range(shnum):
        name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from(
            "<IIQQQQIIQQ", data, shoff + i * shentsize)
        secs.append(dict(name=name, typ=typ, flags=flags, addr=addr, off=off, size=size))
    stro = secs[shstrndx]["off"]
    for s in secs:
        end = data.index(b"\0", stro + s["name"])
        s["name"] = data[stro + s["name"]:end].decode()
    return secs


def crate_ids(raw):
    """Every crate (hash, name) a v0-mangled symbol's path mentions (not the
    crate that instantiated a generic, which v0 appends at the end)."""
    out = []
    base = re.sub(r"\.llvm\.\d+$", "", raw)
    for m in re.finditer(r"C(s[0-9A-Za-z]*_)(\d+)", base):
        n = int(m[2])
        if m.end() + n == len(base) and out:
            break
        out.append((m[1], base[m.end():m.end() + n]))
    return out


class Fn:
    __slots__ = ("addr", "size", "name", "raw", "lib", "local")

    def __init__(self, addr, size, name, raw):
        self.addr, self.size, self.name, self.raw = addr, size, name, raw
        self.lib = False      # rooted in a runtime library crate
        self.local = False    # mentions one of the core's own items (a type, a closure)


def functions(path):
    nm = shutil.which("nm") or shutil.which("llvm-nm")

    def run(*flags):
        out = subprocess.run([nm, *flags, "-S", "-n", "--defined-only", path],
                             capture_output=True, text=True, check=True).stdout
        return [re.match(r"([0-9a-f]+) ([0-9a-f]+) ([tTwW]) (.*)$", l) for l in out.splitlines()]
    raw, dem = run(), run("-C")
    assert len(raw) == len(dem)
    # The runtime libraries are the crates named core/alloc/compiler_builtins
    # whose hash is the one `core::panicking::panic` has. The core's binary is
    # itself called `core`, with a different hash.
    libs = set()
    for r in raw:
        if r and re.search(r"9panicking5panic$|18handle_alloc_error$", r[4]):
            libs.add(crate_ids(r[4])[0])
    for r in raw:
        if r:
            libs |= {c for c in crate_ids(r[4]) if c[1] == "compiler_builtins"}
    funcs = {}
    for r, d in zip(raw, dem):
        if not r:
            continue
        a, sz = int(r[1], 16), int(r[2], 16)
        if not sz or a in funcs:
            continue
        f = Fn(a, sz, d[4], r[4])
        ids = crate_ids(r[4])
        f.lib = (bool(ids) and ids[0] in libs) or d[4].startswith("__rustc::") \
            or d[4] in ("memcpy", "memset", "memmove", "memcmp", "bcmp")
        f.local = any(c[1] not in LIB_NAMES + ("vstd",) or (c[1] == "core" and c not in libs)
                      for c in ids)
        funcs[a] = f
    return [funcs[a] for a in sorted(funcs)]


def disassemble(path):
    data = open(path, "rb").read()
    secs = elf_sections(data)
    funcs = functions(path)
    starts = [f.addr for f in funcs]
    byaddr = {f.addr: f for f in funcs}

    def owner(a):
        i = bisect.bisect_right(starts, a) - 1
        return funcs[i] if i >= 0 and a < funcs[i].addr + funcs[i].size else None

    import capstone
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.skipdata = True
    calls = collections.defaultdict(list)     # caller -> [(site, callee)]
    code = collections.defaultdict(list)      # fn -> [(addr, mnemonic, branch target or None)]
    taken = collections.defaultdict(list)     # fn -> [where its address is loaded]
    for s in secs:
        if s["typ"] != 1 or not s["addr"] or not s["flags"] & 4:   # PROGBITS + exec
            continue
        adrp, cur = {}, None
        for ins in md.disasm(data[s["off"]:s["off"] + s["size"]], s["addr"]):
            f = owner(ins.address)
            if f is None:
                continue
            if f.addr != cur:
                cur, adrp = f.addr, {}
            m, ops = ins.mnemonic, ins.op_str
            tgt = None
            if BRANCH.match(m):
                t = re.search(r"#(0x[0-9a-f]+)$", ops)
                tgt = int(t[1], 16) if t else None
                if t and int(t[1], 16) in byaddr and int(t[1], 16) != f.addr:
                    calls[f.addr].append((ins.address, int(t[1], 16)))
            elif m == "adrp":
                r, imm = ops.split(", ")
                adrp[r] = int(imm.lstrip("#"), 16)
            elif m == "add" and ops.count(",") == 2:
                d, n, imm = [x.strip() for x in ops.split(",")]
                if n in adrp and imm.startswith("#"):
                    t = adrp[n] + int(imm.lstrip("#"), 0)
                    if t in byaddr:
                        taken[t].append(ins.address)
            elif m == "adr":
                r, imm = ops.split(", ")
                t = int(imm.lstrip("#"), 16)
                if t in byaddr:
                    taken[t].append(ins.address)
            code[f.addr].append((ins.address, m, tgt))
    for s in secs:                       # function pointers stored in data
        if s["typ"] != 1 or not s["addr"] or s["flags"] & 4:
            continue
        blob = data[s["off"]:s["off"] + s["size"]]
        for i in range(0, len(blob) - 7, 8):
            v, = struct.unpack_from("<Q", blob, i)
            if v in byaddr:
                taken[v].append(s["addr"] + i)
    return byaddr, calls, taken, code


def sites_of(path):
    """[(site addr, containing Fn, primitive Fn)], [address-taken primitives],
    {fn addr: [direct call sites]}."""
    byaddr, calls, taken, code = disassemble(path)
    callers = collections.defaultdict(set)
    for c, lst in calls.items():
        for _, t in lst:
            callers[t].add(c)
    handler = [f.addr for f in byaddr.values() if f.name == HANDLER]
    assert handler, f"{HANDLER} not found: is this the core?"
    reach, work = set(handler), list(handler)
    while work:
        for c in callers.get(work.pop(), ()):
            if c not in reach:
                reach.add(c)
                work.append(c)
    prim = {a for a in reach if byaddr[a].lib and PRIM.search(byaddr[a].name)}
    # Code the linker's outliner split off a primitive (`OUTLINED_FUNCTION_n`)
    # and that only primitives call is part of the primitive.
    grew = True
    while grew:
        grew = False
        for a in reach - prim:
            cs = callers.get(a, set())
            if cs and cs <= prim and byaddr[a].name.startswith("OUTLINED_FUNCTION_"):
                prim.add(a)
                grew = True
    sites = []
    for c, lst in calls.items():
        if c in prim:
            continue
        for site, t in lst:
            if t in prim:
                sites.append((site, byaddr[c], byaddr[t]))
    # A site is a direct branch to a primitive, so it is counted however its
    # own function is called; only a primitive called through a pointer
    # would escape the count.
    pointers = [byaddr[a] for a in sorted(prim) if a in taken]
    callsites = collections.defaultdict(list)          # callee -> [call site]
    for c, lst in calls.items():
        for site, t in lst:
            callsites[t].append(site)
    # The checks that lead to each site. The compiler puts a panic call in a
    # block of its own, often shared by several checks, and gives it no
    # useful source line: the line of a check is that of the branch into the
    # block (or of the conditional branch just before it, which falls into it).
    origins = {}
    for site, f, _ in sites:
        ins = code[f.addr]
        idx = {a: n for n, (a, _, _) in enumerate(ins)}
        n = idx.get(site)
        if n is None:
            origins[site] = [site]
            continue
        k = n
        while k > 0 and ins[k - 1][1] not in ("b", "br", "ret", "bl", "blr") and not BRANCH.match(ins[k - 1][1]):
            k -= 1
        start = ins[k][0]
        src = [a for a, m, t in ins if t is not None and start <= t <= site and m != "bl"]
        if k > 0 and BRANCH.match(ins[k - 1][1]) and ins[k - 1][1] not in ("b", "bl"):
            src.append(ins[k - 1][0])       # falls through into the block
        origins[site] = src or [site]
    # After boot. The core's deliberate stop for what QEMU staged wrongly
    # (`fatal`) must be reachable only from `guest_main`, before the first
    # process runs: never from the scheduler (`run`, which every trap returns
    # to), from a secondary core, or from code reached through a pointer.
    calls_out = collections.defaultdict(set)
    for c, lst in calls.items():
        for _, t in lst:
            calls_out[c].add(t)
    after = {a for a, f in byaddr.items() if re.fullmatch(r"core::(run|secondary)", f.name)}
    after |= {a for a in taken if not byaddr[a].lib and byaddr[a].name not in ("core::secondary",)
              and not byaddr[a].name.startswith(("guest_main", "_start"))}
    seen, work = set(after), list(after)
    while work:
        for t in calls_out.get(work.pop(), ()):
            if t not in seen:
                seen.add(t)
                work.append(t)
    fatal = [byaddr[a].name for a in seen if byaddr[a].name == "core::fatal"]
    run_found = any(byaddr[a].name == "core::run" for a in after)
    # Boot-only code, for the `boot` class: not reachable after boot even
    # counting every address-taken function, the library's too.
    anytime = after | {a for a in taken if not byaddr[a].name.startswith(("guest_main", "_start"))}
    seen_all, work = set(anytime), list(anytime)
    while work:
        for t in calls_out.get(work.pop(), ()):
            if t not in seen_all:
                seen_all.add(t)
                work.append(t)
    boot_only = {a for a in byaddr if a not in seen_all}
    return sites, pointers, callsites, origins, (run_found, fatal, boot_only)


# ---------------------------------------------------- verified source lines --

def verified_lines():
    """{file under core/: set of line numbers inside verified exec code}."""
    res = {}
    src = os.path.join(ROOT, "src")
    for fn in sorted(os.listdir(src)):
        if fn.endswith(".rs"):
            res["src/" + fn] = scan_verus(open(os.path.join(src, fn)).read())
    return res


def scan_verus(text):
    """Lines of `text` inside a `verus! { ... }` block and not inside an item
    marked `#[verifier::external_body]` or `#[verifier::external]`."""
    # Strip comments, strings and char literals, keeping line structure.
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i) + 2
            out.append(re.sub(r"[^\n]", " ", text[i:j]))
            i = j
        elif c == '"' or (c == "b" and text.startswith('b"', i)):
            j = i + (2 if c == "b" else 1)
            while text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(re.sub(r"[^\n]", " ", text[i:j + 1]))
            i = j + 1
        elif c == "'" and re.match(r"'(\\.|[^\\'])'|'\\x..'|'\\u\{[0-9a-fA-F]+\}'", text[i:i + 12]):
            m = re.match(r"'(\\.|[^\\'])'|'\\x..'|'\\u\{[0-9a-fA-F]+\}'", text[i:i + 12])
            out.append(" " * len(m[0]))
            i += len(m[0])
        else:
            out.append(c)
            i += 1
    s = "".join(out)
    line_of = [0] * (len(s) + 1)
    ln = 1
    for k, ch in enumerate(s):
        line_of[k] = ln
        ln += ch == "\n"
    # Match braces.
    close = {}
    stack = []
    for k, ch in enumerate(s):
        if ch == "{":
            stack.append(k)
        elif ch == "}" and stack:
            close[stack.pop()] = k
    verified = set()
    for m in re.finditer(r"\bverus!\s*\{", s):
        o = m.end() - 1
        verified |= set(range(line_of[o], line_of[close[o]] + 1))
    for m in re.finditer(r"#\[verifier::external(_body)?\]", s):
        o = s.find("{", m.end())
        # An item with no body (`;` first) has nothing to exclude.
        semi = s.find(";", m.end())
        if o < 0 or (0 <= semi < o and not re.search(r"\bfn\b[^;]*\{", s[m.end():o + 1])):
            continue
        verified -= set(range(line_of[m.start()], line_of[close[o]] + 1))
    return verified


# ------------------------------------------------------------ symbolizing --

def frames(debug, addrs):
    """{addr: [(function, 'file:line')]}, innermost first, paths relative to core/."""
    sym = shutil.which("llvm-symbolizer") or next(
        iter(sorted(glob.glob("/usr/lib/llvm-*/bin/llvm-symbolizer"), reverse=True)), None)
    if not sym:
        sys.exit("llvm-symbolizer not found (needed to classify sites)")
    out = subprocess.run([sym, "--obj", debug, "--inlining", "-C"],
                         input="".join(f"{a:#x}\n" for a in addrs),
                         capture_output=True, text=True, check=True).stdout
    res = {}
    for a, block in zip(addrs, out.strip("\n").split("\n\n")):
        ls = block.splitlines()
        fr = []
        for k in range(0, len(ls) - 1, 2):
            loc = ls[k + 1].rsplit(":", 1)[0]           # drop the column
            loc = os.path.normpath(loc)
            if loc.startswith(ROOT + "/"):
                loc = os.path.relpath(loc, ROOT)
            fr.append((ls[k], loc))
        res[a] = fr
    return res


def is_lib_path(loc):
    return "/rustc/" in loc or "/library/" in loc or "/vstd-" in loc or loc.startswith("??")


def fn_def_line(file, name):
    """Line of `fn <last component of name>` in file (for line-0 locations)."""
    short = re.sub(r"<.*?>|\(.*\)|::\{.*", "", name).split("::")[-1].strip()
    try:
        text = open(os.path.join(ROOT, file)).read().split("\n")
    except OSError:
        return None
    for k, l in enumerate(text, 1):
        if re.search(r"\bfn\s+" + re.escape(short) + r"\b", l):
            return k
    return None


def in_verified(loc, fn, vlines):
    file, _, line = loc.rpartition(":")
    if not line.isdigit():
        return False
    line = int(line)
    if line == 0:                     # merged location: go by the function
        line = fn_def_line(file, fn) or 0
    return line in vlines.get(file, ())


def classify(path, sites, callsites, origins, vlines, boot_only=frozenset()):
    """[(class, where, site, Fn, primitive, frames of each check)]."""
    need = sorted({o for site, _, _ in sites for o in origins[site]})
    fr = frames(path, need)
    # A site inside a vstd helper that was not inlined (`Vec::set`): its
    # `requires` is the caller's to meet, so it is as good as its callers.
    calls_of = sorted({c for _, f, _ in sites for c in callsites.get(f.addr, [])})
    cfr = frames(path, calls_of) if calls_of else {}

    def judge(frs):
        """('verified' | 'open' | 'library', where), or None if no frame is the core's."""
        crate = [(fn, loc) for fn, loc in frs if not is_lib_path(loc)]
        if not crate:
            # Nothing of ours in the chain: library code inlined whole.
            if frs and all(BTREE_INTERNAL.search(loc) for _, loc in frs):
                return "library", frs[0][1]
            return None
        inner = [loc for _, loc in frs[:frs.index(crate[0])]]
        if any(BTREE_INTERNAL.search(l) for l in inner):
            return "library", crate[0][1]
        return ("verified" if in_verified(crate[0][1], crate[0][0], vlines) else "open"), crate[0][1]

    out = []
    for site, f, p in sites:
        checks = [fr.get(o, []) for o in origins[site]]
        where = next((frs[0][1] for frs in checks if frs), "?")
        if HEAP.search(p.name):
            cls = "heap"
        elif f.lib and not f.local and LIBRARY.search(f.name):
            cls = "library"
        else:
            js = [judge(frs) for frs in checks]
            bad = [j for j in js if j and j[0] == "open"]
            if bad:
                cls, where = bad[0]
            elif all(js):
                cls, where = ("verified" if all(j[0] == "verified" for j in js) else "library"), js[0][1]
            elif any("/vstd-" in loc for frs in checks for _, loc in frs) and callsites.get(f.addr):
                ok = all(judge(cfr.get(c, [])) is not None and judge(cfr.get(c, []))[0] == "verified"
                         for c in callsites[f.addr])
                cls = "verified" if ok else "open"
                where = "vstd helper, called from " + ("verified code" if ok else "unverified code")
            else:
                cls = "open"
        if cls == "open" and f.addr in boot_only:
            cls = "boot"        # only what nothing else shows safe
        out.append((cls, where, site, f, p, [l for frs in checks for l in frs[:6]]))
    return out


def main():
    args = sys.argv[1:]
    listing, every = "--list" in args, "--all" in args
    args = [a for a in args if not a.startswith("--")]
    if len(args) != 1:
        sys.exit(__doc__)
    path = args[0]
    sites, pointers, callsites, origins, (run_found, fatal, boot_only) = sites_of(path)
    rows = classify(path, sites, callsites, origins, verified_lines(), boot_only)
    count = collections.Counter(r[0] for r in rows)
    if listing:
        for cls, where, site, f, p, frs in sorted(rows, key=lambda r: (r[0], r[1])):
            if cls != "open" and not every:
                continue
            print(f"{cls:8} {where:28} {p.name}   [in {f.name[:90]}]")
            if every or cls == "open":
                for fn, loc in frs[:6]:
                    print(f"           {loc}  ({fn[:80]})")
        for f in pointers:
            print(f"pointer  {f.name}: can panic and its address is taken")
    print("panic sites: " + ", ".join(f"{count[c]} {c}" for c in ("verified", "library", "heap", "boot", "open"))
          + f"; address-taken panicking functions: {len(pointers)}")
    if not run_found:
        print("FAIL: no `core::run` in the binary: is this the core?")
        sys.exit(1)
    if fatal:
        print("FAIL: `core::fatal` (stop the machine) is reachable after boot")
        sys.exit(1)
    print("after boot: `core::fatal` is reachable only from guest_main")
    if count["open"] or pointers:
        print("FAIL: the core has panic sites nothing shows unreachable (--list shows them)")
        sys.exit(1)
    print("ok: every panic site in the core is proven unreachable by Verus, inside the "
          "standard library's own invariants, an allocation failure, or boot-only (fails closed "
          "before any process runs)")


if __name__ == "__main__":
    main()
