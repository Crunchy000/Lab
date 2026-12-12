#!/usr/bin/env python3
"""Make a wasi-libc source tree build as a native libc for the capability
ABI (../../../CAPABI.md). Edits the tree in place; build.sh runs it on a
fresh copy.

usage: patch.py SRC_DIR NR_RS NATIVE_DIR

The only system calls left are the `__wasi_*` functions, which gen.py
turns from WebAssembly imports into `svc #2`. Everything else here is what
assumes WebAssembly itself:
* <wasi/api.h> refuses any target but wasm32, and asserts the wasm32
  layout of its structs (on a 64-bit target pointers and size_t are 8
  bytes: the core reads the LP64 layout, CAPABI.md);
* sbrk grows linear memory: native/sbrk.c maps memory instead;
* fmin/fmax use Wasm's min/max instructions: plain C instead;
* crt1-command.c is driven by the Wasm linker: native/crt1.c instead.
"""
import pathlib, re, shutil, subprocess, sys

src, nr, native = map(pathlib.Path, sys.argv[1:4])
here = pathlib.Path(__file__).resolve().parent

def edit(rel, fn):
    p = src / rel
    old = p.read_text()
    new = fn(old)
    assert new != old, f"{rel}: patch did not apply"
    p.write_text(new)

api = "libc-bottom-half/headers/public/wasi/api.h"
edit(api, lambda s: re.sub(r"#ifndef __wasm32__\n#error [^\n]*\n#endif\n", "", s))
edit(api, lambda s: re.sub(r"_Static_assert\([^;]*?\);\n", "", s, flags=re.S))

real = src / "libc-bottom-half/sources/__wasilibc_real.c"
out = subprocess.run([sys.executable, "-I", str(here / "gen.py"), str(real), str(nr)],
                     check=True, capture_output=True, text=True).stdout
real.write_text(out)
shutil.copy(native / "cap.h", real.parent / "cap.h")

shutil.copy(native / "sbrk.c", src / "libc-bottom-half/sources/sbrk.c")

edit("libc-bottom-half/sources/math/fmin-fmax.c",
     lambda s: re.sub(r"__builtin_wasm_(min|max)_f(32|64)\(x, y\)",
                      lambda m: f"(x {'<' if m.group(1) == 'min' else '>'} y ? x : y)", s))

edit("libc-top-half/musl/src/misc/uname.c",
     lambda s: s.replace("#if defined(__wasm32__)", "#if defined(__aarch64__)\n\tstrcpy(uts->machine, \"aarch64\");\n"
                         "#elif defined(__x86_64__)\n\tstrcpy(uts->machine, \"x86_64\");\n#elif defined(__wasm32__)", 1))

crt = src / "libc-bottom-half/crt"
for f in crt.glob("*.c"):
    f.unlink()
shutil.copy(native / "crt1.c", crt / "crt1.c")
shutil.copy(native / "cap.h", crt / "cap.h")

# `-mthread-model` is WebAssembly's; a native single-threaded build needs
# nothing in its place.
edit("Makefile", lambda s: s.replace("CFLAGS += -mthread-model single\n", "", 1))

# musl's generic atomics derive the pointer-sized compare-and-swap from the
# int one, which only works where a pointer is 32 bits: give it its own.
edit("libc-top-half/musl/arch/wasm32/atomic_arch.h",
     lambda s: s + "#define a_cas_p(p, t, s) ((void *)__sync_val_compare_and_swap((void *volatile *)(p), (t), (s)))\n")

# dlmalloc first claims the memory wasm-ld leaves between the data and the
# end of the initial linear memory (`__heap_base`); natively there is none,
# and the heap is all sbrk's.
edit("dlmalloc/src/malloc.c",
     lambda s: s.replace("#if __wasilibc_unmodified_upstream // Try to initialize the allocator.",
                         "#if 1 // native: no initial heap (patch.py)", 1))

# The arch headers are wasm32's (ILP32), but `long`, pointers and size_t
# are 64 bits here (alltypes.h's `_Addr long`): give the limits and the
# POSIX environment names their LP64 values, as musl's 64-bit arches do.
# (Found by quickjs-ng, which reads `INTPTR_MAX < INT64_MAX` as a 32-bit
# target and picks NaN-boxing.)
edit("libc-top-half/musl/arch/wasm32/bits/stdint.h",
     lambda s: re.sub(r"(#define (?:INTPTR|PTRDIFF)_(?:MIN|MAX)\s+)INT32_", r"\1INT64_",
                      re.sub(r"(#define (?:UINTPTR|SIZE)_MAX\s+)UINT32_MAX", r"\1UINT64_MAX", s)))
edit("libc-top-half/musl/arch/wasm32/bits/posix.h",
     lambda s: s.replace("_POSIX_V6_ILP32_OFFBIG (1)", "_POSIX_V6_LP64_OFF64 (1)").replace("_POSIX_V7_ILP32_OFFBIG (1)", "_POSIX_V7_LP64_OFF64 (1)"))
