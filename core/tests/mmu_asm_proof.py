#!/usr/bin/env python3
"""Machine-checked proof of the code that turns the MMU on, switches page
tables and invalidates the TLB, on the linked binary.

usage: mmu_asm_proof.py [--mutants] path/to/core.elf

`src/mmu.rs` proves what a process can reach through the tables the MMU
walks. That holds only if the hardware walks those tables with the settings
the model assumes, and does not keep stale translations. The code that does
this is five small assembly routines in `guest/asm/mmu.S`, used by core 0, by
every secondary core at start-up, by every address-space switch and after
every page-permission change. Their machine code is decoded from the ELF
(Capstone) and executed symbolically (Z3), as in asm_proof.py, for every value
of every register. Proved for each routine:

  mmu_enable(ttbr, mair, tcr)   writes exactly MAIR_EL1 = mair, TCR_EL1 = tcr,
      TTBR0_EL1 = ttbr; then the sequence dsb ish; tlbi vmalle1; dsb ish; isb
      follows the last of those three writes and precedes the one write to
      SCTLR_EL1, which sets exactly the bits `mmu::SCTLR_SET` and clears
      exactly `mmu::SCTLR_CLR` (constants read from src/mmu.rs, where Verus
      proves the TCR/MAIR/SCTLR values decode to what `walk` assumes:
      `lemma_sysregs`); an isb follows that write.
  ttbr_switch(ttbr)             TTBR0_EL1 = ttbr, then isb; tlbi vmalle1;
      dsb ish; isb (this core's TLB holds nothing of the old table).
  tlb_inval_page(page)          dsb ishst; tlbi vaae1is, page; dsb ish; isb:
      earlier table stores are visible before the invalidation, which reaches
      every core, and completes before the next instruction.
  tlb_inval_all()               dsb ishst; tlbi vmalle1is; dsb ish; isb.
Each routine returns to its caller, changes no register other than the
scratch x3, and writes no memory.

Not covered: the Rust that calls them (that the table stores come before the
call, that the right table address is passed); the memory-model argument for
why this sequence is enough on real hardware (Arm ARM D8.14, "TLB
maintenance requirements") rather than the model of QEMU.

--mutants: replace each instruction by a nop, one at a time; the proof must
fail for every one.
"""
import os
import re
import struct
import sys

import z3

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import asm_proof as A

NOP = A.NOP
A.SYSREGS.update({
    (3, 0, 10, 2, 0): "mair_el1", (3, 0, 2, 0, 2): "tcr_el1", (3, 0, 2, 0, 0): "ttbr0_el1",
    (3, 0, 1, 0, 0): "sctlr_el1",
})
ROUTINES = ["mmu_enable", "ttbr_switch", "tlb_inval_page", "tlb_inval_all"]


def mmu_consts():
    src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "mmu.rs")).read()
    def c(name):
        m = re.search(r"pub const %s: u64 = (0x[0-9a-fA-F_]+);" % name, src)
        return int(m.group(1).replace("_", ""), 16)
    return c("SCTLR_SET"), c("SCTLR_CLR"), c("MAIR_EL1"), c("TCR_EL1")


def secondary_consts_ok(mair, tcr):
    """guest/asm/secondary.S passes the constants as literals (it has no Rust);
    they must be the ones src/mmu.rs proves, and it must call mmu_enable."""
    src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "guest", "asm", "secondary.S")).read()
    m = re.search(r"mov\s+x1, #(0x[0-9a-fA-F]+)", src)
    t = re.search(r"ldr\s+x2, =(0x[0-9a-fA-F]+)", src)
    return (bool(m and t and int(m.group(1), 16) == mair and int(t.group(1), 16) == tcr)
            and re.search(r"mov\s+x0, x19", src) is not None and re.search(r"bl\s+mmu_enable", src) is not None
            and "msr     sctlr_el1" not in src)


def step(s, mn, ops, sysreg):
    """A.step plus the barrier, TLB and system-register instructions used here."""
    if mn in ("dsb", "isb"):
        s.events.append((mn, ops[0] if ops else ""))
        return None
    if mn == "tlbi":
        s.events.append(("tlbi", ops[0], A.reg_get(s, ops[1]) if len(ops) > 1 else None))
        return None
    if mn == "msr" and sysreg in ("mair_el1", "tcr_el1", "ttbr0_el1", "sctlr_el1"):
        s.events.append(("msr", sysreg, A.reg_get(s, ops[0])))
        s.sys[sysreg] = A.reg_get(s, ops[0])
        return None
    if mn == "orr":
        A.reg_set(s, ops[0], A.reg_get(s, ops[1]) | A.BV(A.imm(ops[2]) & (2**64 - 1)))
        return None
    return A.step(s, mn, ops, sysreg)


def run(s, pc, fetch, limit=64):
    for _ in range(limit):
        mn, ops, sysreg = fetch(pc)
        t = step(s, mn, ops, sysreg)
        if t is None:
            pc += 4
        elif t[0] == "ret":
            return t[1]
        else:
            raise A.Unsupported(f"{pc:#x}: unexpected {t[0]}")
    raise A.Unsupported("no return within the step limit")


class Obl:
    def __init__(self):
        self.failed = []

    def ok(self, what, goal, pre=()):
        sv = z3.Solver()
        sv.set("timeout", 60000)
        sv.add(*pre)
        sv.add(z3.Not(goal))
        r = sv.check()
        if r != z3.unsat:
            self.failed.append(what + ("" if r == z3.sat else " (unknown)"))

    def seq(self, what, got, want):
        """`got` (a list of events) equals `want` (event patterns; z3 terms compared by Z3)."""
        if len(got) != len(want):
            self.failed.append(f"{what}: {len(got)} events, expected {len(want)}")
            return
        for g, w in zip(got, want):
            if g[:2] != w[:2] and not (isinstance(w[1], str) and g[0] == w[0] and g[1] == w[1]):
                self.failed.append(f"{what}: got {g[:2]}, expected {w[:2]}")
                return
            if len(w) > 2 and w[2] is not None:
                self.ok(f"{what}: {w[0]} operand", g[2] == w[2])


def fresh_state():
    s = A.State()
    s.x = [z3.BitVec(f"x{i}", 64) for i in range(31)]
    s.q = [z3.BitVec(f"q{i}", 128) for i in range(32)]
    s.sp = z3.BitVec("sp", 64)
    s.sys = {"sctlr_el1": z3.BitVec("sctlr0", 64), "mair_el1": z3.BitVec("mair0", 64),
             "tcr_el1": z3.BitVec("tcr0", 64), "ttbr0_el1": z3.BitVec("ttbr00", 64)}
    s.mem = A.LogMem() if hasattr(A, "LogMem") else None
    s.events = []
    return s


class NoMem:
    """Memory that fails the proof if touched."""
    def read(self, *a):
        raise A.Unsupported("memory read")

    def write(self, *a):
        raise A.Unsupported("memory write")


def prove(syms, fetch):
    P = Obl()
    SET, CLR, MAIR, TCR = mmu_consts()
    if not secondary_consts_ok(MAIR, TCR):
        P.failed.append("secondary.S: does not call mmu_enable with mmu::MAIR_EL1 and mmu::TCR_EL1")
    for name in ROUTINES:
        if name not in syms:
            P.failed.append(f"{name}: not in the binary")
            continue
        s = fresh_state()
        s.mem = NoMem()
        init = ([*s.x], s.sp, dict(s.sys))
        try:
            ret = run(s, syms[name], fetch)
        except (A.Unsupported, KeyError) as e:
            P.failed.append(f"{name}: {e}")
            continue
        P.ok(f"{name}: returns to the caller", ret == init[0][30])
        for i in range(31):
            if i not in (3, 30) and not s.x[i].eq(init[0][i]):
                P.failed.append(f"{name}: changes x{i}")
        P.ok(f"{name}: sp unchanged", s.sp == init[1])
        ev = s.events
        x0, x1, x2 = init[0][0], init[0][1], init[0][2]
        if name == "mmu_enable":
            P.ok("mmu_enable: MAIR_EL1 = mair", s.sys["mair_el1"] == x1)
            P.ok("mmu_enable: TCR_EL1 = tcr", s.sys["tcr_el1"] == x2)
            P.ok("mmu_enable: TTBR0_EL1 = ttbr", s.sys["ttbr0_el1"] == x0)
            S0 = init[2]["sctlr_el1"]
            P.ok("mmu_enable: SCTLR_EL1 = (SCTLR | SET) & ~CLR",
                 s.sys["sctlr_el1"] == (S0 | A.BV(SET)) & ~A.BV(CLR))
            names = [e[1] for e in ev if e[0] == "msr"]
            if sorted(names[:3]) != ["mair_el1", "tcr_el1", "ttbr0_el1"] or names[3:] != ["sctlr_el1"]:
                P.failed.append(f"mmu_enable: system register writes are {names}")
            kinds = [e[0] if e[0] == "msr" else (e[0], e[1]) for e in ev]
            want = ["msr", "msr", "msr", ("dsb", "ish"), ("tlbi", "vmalle1"), ("dsb", "ish"), ("isb", ""), "msr", ("isb", "")]
            if kinds != want:
                P.failed.append(f"mmu_enable: event order is {kinds}")
        elif name == "ttbr_switch":
            P.ok("ttbr_switch: TTBR0_EL1 = ttbr", s.sys["ttbr0_el1"] == x0)
            kinds = [e[0] if e[0] == "msr" else (e[0], e[1]) for e in ev]
            want = ["msr", ("isb", ""), ("tlbi", "vmalle1"), ("dsb", "ish"), ("isb", "")]
            if kinds != want or ev[0][1] != "ttbr0_el1":
                P.failed.append(f"ttbr_switch: event order is {kinds}")
        elif name == "tlb_inval_page":
            kinds = [(e[0], e[1]) for e in ev]
            want = [("dsb", "ishst"), ("tlbi", "vaae1is"), ("dsb", "ish"), ("isb", "")]
            if kinds != want:
                P.failed.append(f"tlb_inval_page: event order is {kinds}")
            else:
                P.ok("tlb_inval_page: invalidates the page it is given", ev[1][2] == x0)
        elif name == "tlb_inval_all":
            kinds = [(e[0], e[1]) for e in ev]
            want = [("dsb", "ishst"), ("tlbi", "vmalle1is"), ("dsb", "ish"), ("isb", "")]
            if kinds != want:
                P.failed.append(f"tlb_inval_all: event order is {kinds}")
    return P.failed


def main():
    args = sys.argv[1:]
    mutants = "--mutants" in args
    path = [a for a in args if not a.startswith("--")][0]
    syms, read = A.load_elf(path)
    cache = {}

    def fetcher(patch=None):
        def fetch(pc):
            if patch and pc == patch:
                return A.decode(NOP, pc)
            if pc not in cache:
                cache[pc] = A.decode(struct.unpack("<I", read(pc, 4))[0], pc)
            return cache[pc]
        return fetch

    failed = prove(syms, fetcher())
    if failed:
        print("mmu asm proof FAILED:")
        for f in failed:
            print("  ", f)
        sys.exit(1)
    # the instructions of the routines: from each symbol to its `ret`
    addrs = []
    for name in ROUTINES:
        a = syms[name]
        while True:
            addrs.append(a)
            if A.decode(struct.unpack("<I", read(a, 4))[0], a)[0] == "ret":
                break
            a += 4
    print(f"mmu asm proof: {', '.join(ROUTINES)} proved ({len(addrs)} instructions)")
    if not mutants:
        return
    survived = []
    for a in addrs:
        word = struct.unpack("<I", read(a, 4))[0]
        if word == NOP:
            continue
        try:
            f = prove(syms, fetcher(a))
        except (A.Unsupported, KeyError):
            f = ["left the checked code"]
        if not f:
            survived.append(f"{a:#x}: {A.decode(word, a)[0]}")
    print(f"mmu asm mutants: {len(addrs) - len(survived)} of {len(addrs)} single-instruction nops rejected")
    if survived:
        print("not rejected:", *survived, sep="\n  ")
        sys.exit(1)


if __name__ == "__main__":
    main()
