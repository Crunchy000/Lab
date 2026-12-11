#!/usr/bin/env python3
"""Machine-checked proof of the code that switches page tables and drops
translations on the x86-64 core, on the linked binary, and a count of every
instruction in the binary that could undo it. (tests/mmu_asm_proof.py, for
this processor.)

usage: mmu_asm_proof_x86.py [--mutants] path/to/core.elf

`src/mmu_x86.rs` proves what a process can reach through the tables the
processor walks. That holds only if the processor walks those tables, with
the control registers the model assumes, and keeps no stale translation.

1. The three routines in `guest/asm/x86_mmu.S`, decoded from the ELF
   (Capstone) and executed symbolically (Z3) as in asm_proof_x86.py, for
   every value of every register:

  cr3_switch(root)      writes CR3 once, with exactly `root`.
  tlb_inval_page(va)    runs `invlpg` once, on exactly `va`; CR3 is not
                        written.
  tlb_inval_all()       writes CR3 once, with the value it held (which
                        drops every translation: no global pages, no
                        PCIDs, `mmu_x86::CR4_CLR`).
  Each returns to its caller with the stack pointer where the caller's
  `call` left it, changes no register (but rax in tlb_inval_all), no MSR
  and no GS base, and writes no memory.

2. Every instruction of the binary, symbol by symbol (the first
   instructions of a core, which run in 32-bit mode, decoded as such):
   the ones that write a control register, run `invlpg`, `invpcid`,
   `lmsw`, `clts` or `xsetbv`, or write an MSR are counted by the
   function they are in, and the counts must be exactly the table
   `EXPECTED` below. So:
   * CR3 is written only by `cr3_switch` and `tlb_inval_all` once a core
     is past its first instructions (`_start32`, `ap_start32`: the boot
     map, and for the other cores the boot core's own CR3);
   * `invlpg` is run only by `tlb_inval_page`;
   * CR0 and CR4 are written only in those first instructions and in
     `user::cpu_setup`, which sets `mmu_x86::CR0_SET`, `CR4_SET`,
     `CR4_CLR` and `EFER_SET` and reads all three registers back from the
     processor, refusing to go on if they differ (in Rust: not proved
     here, but checked at run time on every core, every boot);
   * no instruction anywhere runs `invpcid`, `lmsw`, `clts` or `xsetbv`
     or writes CR8;
   * `wrmsr`, which could write EFER, appears only in the functions
     listed, each of which writes MSRs of its own (the FS and GS bases,
     the `syscall` MSRs, the local APIC's registers in x2APIC mode, the
     TSC deadline, IA32_TSC_AUX for the vDSO).
   A change that adds such an instruction anywhere, or moves one, fails
   this check until the table says where it is and why.

Not covered: the Rust that calls the routines (that the table stores come
before the call, that the right address is passed, that it is this core's
process: `inval_page`'s comment in arch/x86_64_user.rs); the boot map
`_start32` builds; which MSR each `wrmsr` outside `run_user` writes.

--mutants: replace each instruction of the three routines by nops, one at
a time; the proof must fail for every one. And each line of `EXPECTED`
changed by one must fail the count.
"""
import collections
import os
import re
import struct
import subprocess
import shutil
import sys

import capstone
import capstone.x86 as cx
import z3

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import asm_proof_x86 as A

ROUTINES = ("cr3_switch", "tlb_inval_page", "tlb_inval_all")

# Instruction -> {function (demangled, generic arguments and closure numbers
# as the compiler prints them): how many}. `mov crN` is a write to CRN.
EXPECTED = {
    "mov cr0": {"_start32": 1, "ap_tramp": 1, "ap_start32": 1, "core::user::cpu_setup": 1},
    "mov cr3": {"_start32": 1, "ap_start32": 1, "cr3_switch": 1, "tlb_inval_all": 1},
    "mov cr4": {"_start32": 1, "ap_start32": 1, "core::user::cpu_setup": 1},
    "invlpg": {"tlb_inval_page": 1},
    "wrmsr": {
        "_start32": 1,                          # EFER: long mode, before paging
        "ap_start32": 1,                        # EFER: the boot core's value
        "x86_entry": 1,                         # GS base: the boot core's record
        "ap_entry": 1,                          # GS base: this core's record
        "run_user": 1,                          # FS base (proved: asm_proof_x86.py E2)
        "core::user::cpu_setup": 1,             # EFER: `EFER_SET` and SCE, read back
        "core::user::init": 4,                  # STAR, LSTAR, FMASK, KERNEL_GS_BASE
        "core::arch::start_secondaries": 2,     # x2APIC: the interrupt command register
        "core::arch::timer_set": 3,             # the TSC deadline
        "core::arch::set_checkin": 1,           # IA32_TSC_AUX: when the vDSO's clock makes a system call
        "core::intc::cpu_init": 12,             # x2APIC: enable, the timer, the spurious vector
        "core::intc::ack": 1,                   # x2APIC
        "core::intc::eoi": 1,                   # x2APIC: end of interrupt
        "core::intc::sgi": 1,                   # x2APIC: the interrupt command register
    },
}
NEVER = ("mov cr8", "invpcid", "lmsw", "clts", "xsetbv")
# Code that runs before long mode: symbol -> Capstone mode.
EARLY = {"_start32": capstone.CS_MODE_32, "ap_start32": capstone.CS_MODE_32}
# Code kept among the constants: the real-mode instructions a started core
# begins with, copied below 1 MiB at boot (start, end, mode). They end in a
# far jump into the image; only padding may follow it.
ELSEWHERE = (("ap_tramp", "ap_tramp_gdt", capstone.CS_MODE_16),)


def routine(syms, fetch, name):
    """The obligations for one routine, as the list of those that fail."""
    A.BASES.clear()
    s = A.State("in", A.Mem())
    s.mmu = True
    R0, S, CR3, G, KG, DF = dict(s.r), s.r["rsp"], s.cr3, s.gs, s.kgs, s.df
    A.BASES.update(sp=S)
    P = A.Prover([])
    try:
        t = A.run(s, syms[name], fetch, lambda t: t[0] == "ret", [], limit=8)
    except A.Unsupported as x:
        return [f"{name}: {x}"]
    g = [(f"{name} returns to its caller", t[1] == s.mem.read(S, 8)),
         (f"{name} leaves the stack pointer after the return address", s.r["rsp"] == S + 8),
         (f"{name} writes no memory", not s.mem.w),
         (f"{name} writes no MSR", not s.msrs),
         (f"{name} leaves GS alone", z3.And(s.gs == G, s.kgs == KG, s.swaps == 0, not s.gs_used)),
         (f"{name} leaves the direction flag alone", s.df == DF)]
    keep = [r for r in A.REGS if r != "rsp" and not (name == "tlb_inval_all" and r == "rax")]
    g += [(f"{name} leaves {r} alone", s.r[r] == R0[r]) for r in keep]
    if name == "cr3_switch":
        g += [(f"{name} writes CR3 once", len(s.cr3_writes) == 1), (f"{name} CR3 is its argument", s.cr3 == R0["rdi"]),
              (f"{name} runs no invlpg", not s.invlpgs)]
    elif name == "tlb_inval_page":
        g += [(f"{name} runs invlpg once", len(s.invlpgs) == 1), (f"{name} does not write CR3", not s.cr3_writes)]
        g += [(f"{name} invlpg is of its argument", a == R0["rdi"]) for a in s.invlpgs]
    else:
        g += [(f"{name} writes CR3 once", len(s.cr3_writes) == 1), (f"{name} CR3 is what it was", s.cr3 == CR3),
              (f"{name} runs no invlpg", not s.invlpgs)]
    P.all(g)
    return P.failed


def census(path, syms, read):
    """{instruction: {function: count}} over every instruction of the
    executable sections (and `ELSEWHERE`), the symbols whose bytes did not
    decode to their end, and how many instructions were read."""
    data = open(path, "rb").read()
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum = struct.unpack_from("<HH", data, 0x3A)
    secs = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
    nm = shutil.which("nm") or shutil.which("llvm-nm")
    out = subprocess.run([nm, "-n", "-C", "--defined-only", path], capture_output=True, text=True, check=True).stdout
    named = [(int(m[1], 16), m[2]) for m in (re.match(r"([0-9a-f]+) \S (.*)$", l) for l in out.splitlines()) if m]
    regions = []                    # (start, end, name, mode)
    for _, typ, flags, addr, off, size, *_ in secs:
        if typ != 1 or not flags & 4 or not addr:           # PROGBITS, executable
            continue
        starts = sorted({a for a, _ in named if addr <= a < addr + size} | {addr})
        names = {a: n for a, n in reversed(named)}
        for a, end in zip(starts, starts[1:] + [addr + size]):
            name = names.get(a, "(no symbol)")
            regions.append((a, end, name, EARLY.get(name, capstone.CS_MODE_64)))
    regions += [(syms[a], syms[b], a, mode) for a, b, mode in ELSEWHERE]
    elsewhere = {a for a, _, _ in ELSEWHERE}
    found = collections.defaultdict(collections.Counter)
    tails, total = [], 0
    for a, end, name, mode in regions:
        md = capstone.Cs(capstone.CS_ARCH_X86, mode)
        md.detail = True
        pc = a
        for ins in md.disasm(read(a, end - a), a):
            pc, total = ins.address + ins.size, total + 1
            key, ops = ins.mnemonic, ins.operands
            if key == "mov" and len(ops) == 2 and ops[0].type == cx.X86_OP_REG \
                    and ins.reg_name(ops[0].reg) in ("cr0", "cr3", "cr4", "cr8"):
                key = "mov " + ins.reg_name(ops[0].reg)
            if key in EXPECTED or key in NEVER:
                found[key][re.sub(r"\.llvm\.\d+$", "", name)] += 1
            if name in elsewhere and key == "ljmp":
                break
        if name in elsewhere and not read(pc, end - pc).strip(b"\0\x90"):
            pc = end
        if pc != end:
            tails.append(name)
    return found, tails, total


def counted(found, tails, expected):
    bad = []
    for key in sorted(set(expected) | set(NEVER) | set(found)):
        want, have = expected.get(key, {}), dict(found.get(key, {}))
        for f in sorted(set(want) | set(have)):
            if want.get(f, 0) != have.get(f, 0):
                bad.append(f"`{key}` in {f}: {have.get(f, 0)} in the binary, {want.get(f, 0)} expected")
    bad += [f"{t}: bytes that do not decode as instructions" for t in tails]
    return bad


def main():
    args = sys.argv[1:]
    mutants = "--mutants" in args
    path = [a for a in args if not a.startswith("--")][0]
    syms, read = A.load_elf(path)
    cache = {}
    failed = [f for name in ROUTINES for f in routine(syms, A.Fetcher(read, cache), name)]
    found, tails, total = census(path, syms, read)
    failed += counted(found, tails, EXPECTED)
    if failed:
        print("x86 mmu asm proof FAILED:", *failed, sep="\n   ")
        sys.exit(1)
    code = []
    for name in ROUTINES:
        pc = syms[name]
        while True:
            i = A.Fetcher(read, cache).ins(pc)
            code.append((pc, name))
            if i.mnemonic == "ret":
                break
            pc += i.size
    sites = sum(sum(v.values()) for v in EXPECTED.values())
    print(f"x86 mmu asm proof: {', '.join(ROUTINES)} proved ({len(code)} instructions); "
          f"{total} instructions of the binary read, {sites} that write a control register, an MSR or "
          f"the TLB, each where it is expected")
    if not mutants:
        return
    survived = []
    for a, name in code:
        if not routine(syms, A.Fetcher(read, cache, a), name):
            survived.append(f"{a:#x} in {name} as a nop")
    n = 0
    for key, fs in EXPECTED.items():
        for f in fs:
            n += 1
            if not counted(found, tails, {**EXPECTED, key: {**fs, f: fs[f] - 1}}):
                survived.append(f"one `{key}` fewer expected in {f}")
    print(f"x86 mmu asm mutants: {len(code) + n - len(survived)} of {len(code) + n} rejected "
          f"({len(code)} instructions as nops, {n} counts changed by one)")
    if survived:
        print("not rejected:", *survived, sep="\n  ")
        sys.exit(1)


if __name__ == "__main__":
    main()
