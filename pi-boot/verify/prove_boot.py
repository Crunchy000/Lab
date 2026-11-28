#!/usr/bin/env python3
"""Machine-checked proof of the pi-boot loader, on the assembled binary.

usage: prove_boot.py boot.elf

The loader's machine code (not the source) is decoded with Capstone and
executed symbolically (sem.py) from `_start`, for every initial register,
memory, system-register and exception-level state, and for every load
address B that is 4 KiB aligned and below 2^40. Loops are cut at their
heads with the invariants below; Z3 proves every verification condition.

Theorem (core 0 reaching `br x9`, i.e. entering the kernel):
  1. it is at EL1, entered through valid erets (SPSR/ELR/RW checked);
  2. the header was valid: magic, version, entry < len and 4-aligned,
     len + bss <= 16 MiB, len < stack <= len + bss, stack 16-aligned,
     and the image lies below the page tables;
  3. KERNEL_BASE[0, len) == image payload, KERNEL_BASE[len, len+bss) == 0;
  4. the CRC-32 of KERNEL_BASE[0, len), computed by the loop, equals the
     header's crc, and those bytes are not changed after the check;
  5. the page tables give an identity map of [0, 2^39): RAM below the
     board's device boundary is Normal write-back, everything else is
     Device-nGnRnE and execute-never; the kernel region is Normal;
  6. SCTLR_EL1 = MMU + caches on, MAIR/TCR/TTBR0/CPACR hold the values
     the tables were built for; when started at EL2 or EL3, HCR_EL2.RW,
     CNTHCTL_EL2, CPTR_EL2, VPIDR/VMPIDR are set;
  7. the page-table stores are followed by dsb; tlbi; ic; dsb; isb before
     the MMU is enabled, and an isb follows the enable;
  8. pc = KERNEL_BASE + entry, sp = KERNEL_BASE + stack,
     x0 = firmware x0 (DTB), x1/x2 = the board's peripheral base/number
     from MIDR_EL1 (Pi 3/4/5), and an unknown CPU never gets here;
  9. no other memory was written: the loader, the image, and everything
     outside [PT_BASE, PT_BASE+20K) and the kernel region are unchanged;
 10. every load/store was aligned (the MMU is off: Device memory), every
     msr/mrs was legal at the current EL.
Every other path ends in `halt` (wfe; b halt). Every loop terminates
(a variant decreases on each back edge).
"""
import subprocess
import sys
import time
import zlib
import random

import capstone
import z3

import sem
from sem import V, load

LOADER_SIZE = 0x1000
HDR = 0x1000
PT_BASE = 0x00F0_0000
PT_END = PT_BASE + 0x5000
KBASE = 0x0100_0000
MAX_TOTAL = 0x0100_0000
POLY = 0xEDB8_8320
DEV = 0x0060_0000_0000_0405     # UXN | PXN | AF | AttrIndx=1 | block
NORM = 0x701                    # AF | inner shareable | AttrIndx=0 | block
SCTLR_OFF = 0x30D0_0800
SCTLR_ON = 0x30D0_1805
TCR = 0x2_8080_3519

BOARDS = {  # MIDR part -> (periph base, board number, device boundary)
    0xD0B: (0x10_7C00_0000, 5, 0x1_0000_0000),
    0xD08: (0xFE00_0000, 4, 0xFC00_0000),
    0xD03: (0x3F00_0000, 3, 0x3F00_0000),
}

# ---------------------------------------------------------------------------
# Loading the binary


def load_elf(path):
    syms = {}
    out = subprocess.run(["llvm-nm", path], check=True, capture_output=True, text=True).stdout
    for line in out.splitlines():
        a, t, name = line.split()
        if t in "tT":
            syms[name] = int(a, 16)
    binf = path + ".bin"
    subprocess.run(["llvm-objcopy", "-O", "binary", path, binf], check=True)
    code = open(binf, "rb").read()
    assert len(code) <= LOADER_SIZE, "loader exceeds 4 KiB"
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    insns = {}
    for i in md.disasm(code, 0):
        insns[i.address] = sem.Insn(i.address, i.mnemonic, i.op_str, bytes(i.bytes))
    assert sum(4 for _ in insns) == len(code), "undecodable bytes in loader"
    return syms, insns, code


# ---------------------------------------------------------------------------
# Ghost state: the initial machine state, symbolic

B = z3.BitVec("B", 64)
M0 = z3.Const("mem0", sem.MEM)
EL0 = z3.BitVec("el0", 2)
X0 = [z3.BitVec(f"x{i}_0", 64) for i in range(31)]
SYS0 = {n: z3.BitVec(f"{n}_0", 64) for n in sem.SYSREG_EL if n != "currentel"}
MIDR, MPIDR = SYS0["midr_el1"], SYS0["mpidr_el1"]
PART = z3.Extract(15, 4, MIDR)

PRE = [B & 0xFFF == 0, z3.ULT(B, V(1 << 40)),
       z3.UGE(EL0, 1)]   # the firmware enters at EL1, EL2 or EL3


def H(off):
    """Header field (u32) as found in the image at load time."""
    return z3.ZeroExt(32, load(M0, B + HDR + off, 4))


LEN, BSS, ENTRY, CRC, STACK = H(8), H(12), H(16), H(20), H(24)
TOTAL = LEN + BSS
SRC = B + HDR + 32


def initial_state():
    st = sem.State()
    st.x = list(X0)
    st.mem = M0
    st.el = EL0
    st.sys = dict(SYS0)
    st.pcond = list(PRE)
    return st


def board_of(part):
    """(periph, number, device boundary) as a Z3 term of the MIDR part."""
    p = n = d = V(0)
    for k, (pb, num, dev) in BOARDS.items():
        p = z3.If(part == k, V(pb), p)
        n = z3.If(part == k, V(num), n)
        d = z3.If(part == k, V(dev), d)
    return p, n, d


KNOWN_CPU = z3.Or(*[PART == k for k in BOARDS])
PERIPH, BOARDNO, DEVLO = board_of(PART)

# ---------------------------------------------------------------------------
# Specifications

A = z3.BitVec("a", 64)


def in_range(a, lo, n):
    return z3.And(z3.UGE(a, lo), z3.ULT(a, lo + n))


def crc_step(c, b):
    c = c ^ z3.ZeroExt(24, b)
    for _ in range(8):
        c = z3.If(c & 1 == 1, z3.LShR(c, 1) ^ POLY, z3.LShR(c, 1))
    return c


CRC_RAW = z3.RecFunction("crc_raw", sem.MEM, z3.BitVecSort(64), z3.BitVecSort(64),
                         z3.BitVecSort(32))
_m, _b, _n = z3.Const("m", sem.MEM), z3.BitVec("base", 64), z3.BitVec("n", 64)
z3.RecAddDefinition(CRC_RAW, [_m, _b, _n],
                    z3.If(_n == 0, V(0xFFFFFFFF, 32),
                          crc_step(CRC_RAW(_m, _b, _n - 1), z3.Select(_m, _b + _n - 1))))


def l1_spec(g):
    return z3.If(z3.ULT(g, 4), (V(PT_BASE) + ((g + 1) << 12)) | 3, (g << 30) | DEV)


def l2_spec(k, devlo):
    pa = k << 21
    return z3.If(z3.ULT(pa, devlo), pa | NORM, pa | DEV)


def pte(mem, base, i):
    return load(mem, V(base) + (i << 3), 8)


# Quantified facts are stated over addresses with the trigger
# Select(mem, A), so Z3 instantiates them by E-matching on the memory
# reads a VC mentions, which keeps every VC quick and decidable in practice.


def forall_mem(mem, cond, val, extra=()):
    """For every address A with cond(A): mem[A] == val(A)."""
    return z3.ForAll([A], z3.Implies(cond(A), z3.Select(mem, A) == val(A)),
                     patterns=[z3.Select(mem, A)] + [z3.Select(e, A) for e in extra])


def payload_copied(mem, n=None):
    n = LEN if n is None else n
    return forall_mem(mem, lambda a: in_range(a, V(KBASE), n),
                      lambda a: z3.Select(M0, a - KBASE + SRC))


def frame(mem, pre, lo, n):
    """mem equals pre outside [lo, lo+n)."""
    return forall_mem(mem, lambda a: z3.Not(in_range(a, lo, n)), lambda a: z3.Select(pre, a), extra=[pre])


def pt_bytes(mem, base, n, spec):
    """The first n descriptors of the table at base are spec(i), bytewise."""
    def val(a):
        off = a - base
        d = spec(z3.LShR(off, 3))
        j = off & 7
        r = z3.Extract(63, 56, d)
        for n in reversed(range(7)):
            r = z3.If(j == n, z3.Extract(8 * n + 7, 8 * n, d), r)
        return r
    return forall_mem(mem, lambda a: in_range(a, V(base), n << 3), val)


HEADER_OK = [
    load(M0, B + HDR, 4) == 0x4E4B5552,
    load(M0, B + HDR + 4, 4) == 1,
    z3.ULT(ENTRY, LEN), ENTRY & 3 == 0,
    z3.ULE(TOTAL, MAX_TOTAL),
    z3.ULT(LEN, STACK), z3.ULE(STACK, TOTAL), STACK & 15 == 0,
    z3.ULE(SRC + LEN, PT_BASE),
]

# Cut points. `havoc` lists what the code from here to the next arrival may
# change; everything else must be provably unchanged on each back edge.


def inv_in_el1(st, ctx):
    return z3.And(
        st.el == 1,
        MPIDR & 0xFFFF == 0, KNOWN_CPU,
        st.x[19] == X0[0], st.x[20] == PERIPH, st.x[21] == BOARDNO, st.x[22] == DEVLO,
        z3.Implies(z3.UGE(EL0, 2), z3.And(
            st.sys["hcr_el2"] == 0x8000_0000, st.sys["cnthctl_el2"] == 3,
            st.sys["cntvoff_el2"] == 0, st.sys["cptr_el2"] == 0x33FF,
            st.sys["hstr_el2"] == 0,
            st.sys["vpidr_el2"] == MIDR, st.sys["vmpidr_el2"] == MPIDR)),
        z3.Implies(EL0 == 1, z3.And(*[st.sys[n] == SYS0[n] for n in SYS0 if n.endswith("_el2")])),
    )


EL2_REGS = ["hcr_el2", "cnthctl_el2", "cntvoff_el2", "cptr_el2", "hstr_el2",
            "vpidr_el2", "vmpidr_el2", "spsr_el2", "elr_el2", "scr_el3", "spsr_el3", "elr_el3"]


def inv_copy(st, ctx):
    pre = ctx["pre"].mem
    i = st.x[11]
    return z3.And(
        pre == M0,
        z3.ULE(i, LEN),
        payload_copied(st.mem, i),
        frame(st.mem, pre, V(KBASE), i),
    )


def inv_zero(st, ctx):
    i = st.x[11]
    return z3.And(
        z3.ULE(LEN, i), z3.ULE(i, TOTAL),
        payload_copied(st.mem),
        forall_mem(st.mem, lambda a: in_range(a, KBASE + LEN, i - LEN), lambda a: V(0, 8)),
        frame(st.mem, M0, V(KBASE), i),
    )


def inv_crc(st, ctx):
    i = st.x[11]
    return z3.And(
        z3.ULE(i, LEN),
        st.x[13] == z3.ZeroExt(32, CRC_RAW(st.mem, V(KBASE), i)),
    )


def kernel_facts(st):
    """What the copy/zero/CRC phase established, restated on st.mem so the
    page-table loops carry it along (they only write the tables)."""
    crc_m = st.ctx["crc_loop"]["head"].mem
    m = st.mem
    return z3.And(
        payload_copied(m),
        forall_mem(m, lambda a: in_range(a, KBASE + LEN, BSS), lambda a: V(0, 8)),
        forall_mem(m, lambda a: in_range(a, V(KBASE), LEN), lambda a: z3.Select(crc_m, a), extra=[crc_m]),
        z3.ZeroExt(32, ~CRC_RAW(crc_m, V(KBASE), LEN)) == CRC,
        forall_mem(m, lambda a: z3.And(z3.Not(in_range(a, V(PT_BASE), V(PT_END - PT_BASE))),
                                       z3.Not(in_range(a, V(KBASE), TOTAL))),
                   lambda a: z3.Select(M0, a), extra=[M0]),
    )


def inv_l1(st, ctx):
    pre = ctx["pre"].mem
    g = st.x[11]
    return z3.And(
        z3.ULE(g, 512),
        pt_bytes(st.mem, PT_BASE, g, l1_spec),
        frame(st.mem, pre, V(PT_BASE), g << 3),
        kernel_facts(st),
    )


def inv_l2(st, ctx):
    pre = ctx["pre"].mem
    k = st.x[11]
    return z3.And(
        z3.ULE(k, 2048),
        pt_bytes(st.mem, PT_BASE + 0x1000, k, lambda i: l2_spec(i, DEVLO)),
        frame(st.mem, pre, V(PT_BASE + 0x1000), k << 3),
        pt_bytes(st.mem, PT_BASE, V(512), l1_spec),
        kernel_facts(st),
    )


# Lemmas: proven where the path condition is still small, then added to
# it, so later VCs can use them directly.
LEMMAS = {
    "header_ok": lambda st: HEADER_OK + [
        st.x[2] == LEN, st.x[3] == BSS, st.x[4] == ENTRY, st.x[5] == CRC,
        st.x[6] == STACK, st.x[7] == TOTAL, st.x[8] == SRC],
}

CUTS = {
    "in_el1": dict(kind="merge", inv=inv_in_el1,
                   havoc=["x9", "x10", "x19", "x20", "x21", "x22", "flags", "el"] + EL2_REGS),
    "copy_loop": dict(kind="loop", inv=inv_copy, havoc=["x11", "x12", "flags", "mem"],
                      variant=lambda st: LEN - st.x[11]),
    "zero_loop": dict(kind="loop", inv=inv_zero, havoc=["x11", "flags", "mem"],
                      variant=lambda st: TOTAL - st.x[11]),
    "crc_loop": dict(kind="loop", inv=inv_crc, havoc=["x11", "x12", "x13", "x15", "flags"],
                     variant=lambda st: LEN - st.x[11]),
    "l1_loop": dict(kind="loop", inv=inv_l1, havoc=["x11", "x12", "x13", "flags", "mem"],
                    variant=lambda st: V(512) - st.x[11]),
    "l2_loop": dict(kind="loop", inv=inv_l2, havoc=["x11", "x12", "x13", "flags", "mem"],
                    variant=lambda st: V(2048) - st.x[11]),
}

# Allowed store regions, given the state of the path (header fields are
# ghost terms, so the region is the same on every path).
STORE_REGIONS = [(V(PT_BASE), V(PT_END - PT_BASE)), (V(KBASE), TOTAL)]

# ---------------------------------------------------------------------------
# Page-table walk (4 KiB granule, T0SZ = 25, start at level 1)


def walk(mem, va):
    """Returns (valid, pa, attr_index, xn) for a translation of va."""
    d1 = pte(mem, PT_BASE, z3.LShR(va, 30) & 0x1FF)
    is_table = d1 & 3 == 3
    is_block1 = d1 & 3 == 1
    t = d1 & 0x0000_FFFF_FFFF_F000
    d2 = load(mem, t + ((z3.LShR(va, 21) & 0x1FF) << 3), 8)
    is_block2 = d2 & 3 == 1
    pa1 = (d1 & 0x0000_FFFF_C000_0000) | (va & 0x3FFF_FFFF)
    pa2 = (d2 & 0x0000_FFFF_FFE0_0000) | (va & 0x1F_FFFF)
    d = z3.If(is_table, d2, d1)
    valid = z3.Or(is_block1, z3.And(is_table, is_block2))
    pa = z3.If(is_table, pa2, pa1)
    attr = z3.Extract(4, 2, d)
    af = z3.Extract(10, 10, d) == 1
    xn = z3.Extract(54, 53, d) == 3
    return z3.And(valid, af), pa, attr, xn


# ---------------------------------------------------------------------------
# The engine


import os
DEBUG = os.environ.get("DEBUG")
def DEBUG_TERMS(p):
    """Terms printed with a counterexample when DEBUG is set."""
    return [LEN, BSS, ENTRY, STACK, B, PART]


def mentions_crc(e):
    seen, stack = set(), [e]
    while stack:
        x = stack.pop()
        if x.get_id() in seen:
            continue
        seen.add(x.get_id())
        if z3.is_app(x) and x.decl().eq(CRC_RAW):
            return True
        if z3.is_quantifier(x):
            stack.append(x.body())
        else:
            stack.extend(x.children())
    return False


class Failure(Exception):
    pass


class Prover:
    def __init__(self, syms, insns):
        self.syms = syms
        self.insns = insns
        self.labels = {v: k for k, v in syms.items()}
        self.cut_at = {syms[k]: k for k in CUTS}
        self.halt = syms["halt"]
        self.vcs = 0
        self.failures = []
        self.merge_arrivals = {}
        self.t0 = time.time()

    # -- solving --
    def prove(self, pcond, goal, what, timeout=120000, extra=()):
        if z3.is_and(goal) and goal.num_args() > 1:
            ok = True
            for i, g in enumerate(goal.children()):
                ok &= self.prove(pcond, g, f"{what} (part {i+1})", timeout, extra)
            return ok
        self.vcs += 1
        t = time.time()
        if self.prove_instantiated(pcond, goal, timeout):
            if time.time() - t > 5:
                print(f"   slow VC ({time.time()-t:.0f}s): {what}")
            return True
        # E-matching only first (fast, uses the triggers), then with
        # model-based quantifier instantiation as a fallback.
        for mbqi, tmo in ((False, 60000), (True, timeout)):
            s = z3.Solver()
            s.set("timeout", tmo)
            s.set("smt.mbqi", mbqi)
            s.add(*pcond)
            s.add(z3.Not(goal))
            r = s.check()
            if r == z3.unsat:
                break
        if time.time() - t > 5:
            print(f"   slow VC ({time.time()-t:.0f}s): {what}")
        if r != z3.unsat:
            self.failures.append((what, str(r)))
            print(f"  FAIL ({r}): {what}")
            if r == z3.sat and DEBUG:
                mdl = s.model()
                for t in list(DEBUG_TERMS(self)) + list(extra):
                    print("     ", t, "=", mdl.eval(t, model_completion=True))
            return False
        return True

    def prove_instantiated(self, pcond, goal, timeout):
        """Quantifier-free proof: skolemize the goal, then instantiate every
        universally quantified hypothesis at the memory addresses the goal
        reads (two rounds). Instances follow from the hypotheses, so an
        unsat answer is a proof. Returns False if this does not settle it."""
        sk = 0
        def skolem(g):
            nonlocal sk
            while z3.is_quantifier(g) and g.is_forall():
                vs = [z3.Const(f"sk{sk}_{i}", g.var_sort(i)) for i in range(g.num_vars())]
                sk += 1
                g = z3.substitute_vars(g.body(), *reversed(vs))
            return g
        goal = skolem(goal)
        quants, ground = [], []
        def flatten(f):
            if z3.is_and(f):
                for c in f.children():
                    flatten(c)
            elif z3.is_quantifier(f) and f.is_forall() and f.num_vars() == 1:
                quants.append(f)
            else:
                ground.append(f)
        for f in pcond:
            flatten(f)
        # Hypotheses about the CRC are expensive (the solver unfolds the
        # recursive definition); drop them when the goal does not use it.
        # Dropping hypotheses only weakens them, so this stays sound.
        if not mentions_crc(goal):
            ground = [g for g in ground if not mentions_crc(g)]
        def indices(e, out):
            seen = set()
            stack = [e]
            while stack:
                x = stack.pop()
                if x.get_id() in seen:
                    continue
                seen.add(x.get_id())
                if z3.is_select(x):
                    out.add(x.arg(1))
                stack.extend(x.children())
        # Goals about the CRC often follow by congruence alone. Try them with
        # crc_raw uninterpreted first: valid for every function means valid
        # for crc_raw, and it spares the solver unfolding the definition.
        if mentions_crc(goal):
            un = z3.Function("crc_any", sem.MEM, z3.BitVecSort(64), z3.BitVecSort(64), z3.BitVecSort(32))
            sv = z3.Solver()
            sv.set("timeout", 20000)
            sv.add(*[z3.substitute_funs(g, (CRC_RAW, un(z3.Var(0, sem.MEM), z3.Var(1, z3.BitVecSort(64)), z3.Var(2, z3.BitVecSort(64))))) for g in ground])
            sv.add(z3.Not(z3.substitute_funs(goal, (CRC_RAW, un(z3.Var(0, sem.MEM), z3.Var(1, z3.BitVecSort(64)), z3.Var(2, z3.BitVecSort(64)))))))
            if sv.check() == z3.unsat:
                return True
        # Many goals need no memory facts at all: try the ground part alone.
        sv = z3.Solver()
        sv.set("timeout", 20000)
        sv.add(*ground)
        sv.add(z3.Not(goal))
        if sv.check() == z3.unsat:
            return True
        terms = set()
        indices(goal, terms)
        done = set()
        inst = []
        for _ in range(2):
            new = set()
            for t in list(terms):
                key = t.get_id()
                if key in done:
                    continue
                done.add(key)
                for q in quants:
                    i = z3.substitute_vars(q.body(), t)
                    inst.append(i)
                    indices(i, new)
            terms |= new
        sv = z3.Solver()
        sv.set("timeout", timeout)
        sv.add(*ground)
        sv.add(*inst)
        sv.add(z3.Not(goal))
        return sv.check() == z3.unsat

    def feasible(self, pcond):
        s = z3.Solver()
        s.set("timeout", 5000)
        s.add(*pcond)
        r = s.check()
        if r == z3.unknown:
            return True   # keep the path: being conservative is sound
        return r == z3.sat

    # -- havoc --
    def havoc(self, st, names, tag):
        h = st.copy()
        for n in names:
            if n.startswith("x") and n[1:].isdigit():
                h.x[int(n[1:])] = z3.BitVec(f"{n}@{tag}", 64)
            elif n == "flags":
                h.n, h.z, h.c, h.v = (z3.Bool(f"{f}@{tag}") for f in "nzcv")
            elif n == "mem":
                h.mem = z3.Const(f"mem@{tag}", sem.MEM)
            elif n == "el":
                h.el = z3.BitVec(f"el@{tag}", 2)
            else:
                h.sys[n] = z3.BitVec(f"{n}@{tag}", 64)
        return h

    def same(self, a, b, names, what):
        """Prove that components outside `names` agree in a and b."""
        goals = []
        for i in range(31):
            if f"x{i}" not in names and a.x[i] is not None:
                goals.append(a.x[i] == b.x[i])
        if a.sp is not None and "sp" not in names:
            goals.append(a.sp == b.sp)
        if "flags" not in names and a.z is not None:
            goals += [a.n == b.n, a.z == b.z, a.c == b.c, a.v == b.v]
        if "mem" not in names:
            goals.append(a.mem == b.mem)
        if "el" not in names:
            goals.append(a.el == b.el)
        for k in a.sys:
            if k not in names:
                goals.append(a.sys[k] == b.sys[k])
        return self.prove(a.pcond, z3.And(*goals), what)

    # -- side conditions --
    def checker(self, st):
        prover = self

        class C:
            def __call__(self, c, what):
                prover.prove(st.pcond, c, f"{what} [path {'/'.join(st.path)}]")

            def store(self, addr, size, ins):
                ok = z3.Or(*[z3.And(z3.UGE(addr, lo), z3.ULE(addr + size, lo + n))
                             for lo, n in STORE_REGIONS])
                prover.prove(st.pcond, ok, f"store in allowed region at {ins} [path {'/'.join(st.path)}]")
        return C()

    # -- exploration --
    def run(self):
        assert self.insns[self.halt].mn == "wfe"
        b = self.insns[self.halt + 4]
        assert b.mn == "b" and sem.parse_imm(b.ops[0]) == self.halt, "halt is not wfe; b halt"
        st = initial_state()
        st.pc = self.syms["_start"]
        self.explore(st)
        # Continue from each merge point once all arrivals are checked.
        for name, arrivals in self.merge_arrivals.items():
            print(f"[{time.time()-self.t0:6.1f}s] merge {name}: {len(arrivals)} incoming paths proven")
            spec = CUTS[name]
            m = self.havoc(initial_state(), spec["havoc"], name)
            m.pc = self.syms[name]
            m.events = []
            m.pcond = list(PRE) + [spec["inv"](m, {})]
            m.skip_cut = True
            m.path = [name]
            self.explore(m)

    def explore(self, st):
        work = [st]
        while work:
            s = work.pop()
            while True:
                if s.pc == self.halt:
                    break                      # safe stop
                if s.pc in self.cut_at and not s.skip_cut:
                    work += self.at_cut(s, self.cut_at[s.pc])
                    break
                s.skip_cut = False
                lab = self.labels.get(s.pc)
                if lab in LEMMAS and lab not in s.ctx:
                    for i, f in enumerate(LEMMAS[lab](s)):
                        self.prove(s.pcond, f, f"lemma {lab} ({i+1}) [path {'/'.join(s.path)}]")
                        s.pcond.append(f)
                    s.ctx[lab] = True
                if s.pc in self.labels:
                    s.path.append(self.labels[s.pc])
                if s.pc not in self.insns:
                    raise Failure(f"pc {s.pc:#x} outside the loader")
                ins = self.insns[s.pc]
                res = sem.execute(s, ins, B, self.checker(s))
                kind = res[0]
                if kind == "next":
                    s.pc += 4
                elif kind == "jump":
                    s.pc = res[1]
                elif kind == "cond":
                    c, tgt = res[1], res[2]
                    t = s.copy()
                    t.pcond.append(c)
                    t.pc = tgt
                    s.pcond.append(z3.Not(c))
                    s.pc += 4
                    if self.feasible(t.pcond):
                        work.append(t)
                    if not self.feasible(s.pcond):
                        break
                elif kind == "eret":
                    self.do_eret(s, ins)
                elif kind == "br":
                    self.at_exit(s, res[1])
                    break

    def do_eret(self, s, ins):
        what = f"eret at {ins}"
        els = [e for e in (1, 2, 3) if self.feasible(s.pcond + [s.el == e])]
        if els == [1]:
            raise Failure(what + ": eret at EL1")
        if len(els) != 1:
            raise Failure(what + f": EL not fixed on this path ({els})")
        self.prove(s.pcond, s.el == els[0], what + ": EL known")
        e = V(els[0], 2)
        spsr = s.sys["spsr_el3" if els[0] == 3 else "spsr_el2"]
        elr = s.sys["elr_el3" if els[0] == 3 else "elr_el2"]
        tgt_el = z3.Extract(3, 2, spsr)
        self.prove(s.pcond, z3.ULT(tgt_el, e), what + ": to a lower EL")
        self.prove(s.pcond, z3.Extract(4, 4, spsr) == 0, what + ": to AArch64")
        self.prove(s.pcond, z3.Extract(0, 0, spsr) == 1, what + ": SP_ELx selected")
        self.prove(s.pcond, z3.Extract(9, 6, spsr) == 0xF, what + ": DAIF masked")
        self.prove(s.pcond, z3.Implies(z3.And(e == 3, tgt_el == 2), z3.Extract(10, 10, s.sys["scr_el3"]) == 1), what + ": SCR_EL3.RW")
        self.prove(s.pcond, z3.Implies(z3.And(e == 3, tgt_el == 2), z3.Extract(0, 0, s.sys["scr_el3"]) == 1), what + ": SCR_EL3.NS")
        self.prove(s.pcond, z3.Implies(tgt_el == 1, z3.Extract(31, 31, s.sys["hcr_el2"]) == 1), what + ": HCR_EL2.RW")
        off = z3.simplify(elr - B)
        if not z3.is_bv_value(off):
            raise Failure(f"{what}: ELR is not a fixed loader address: {off}")
        s.el = z3.simplify(tgt_el)
        s.pc = off.as_long()
        s.events.append(("eret",))

    def at_cut(self, s, name):
        spec = CUTS[name]
        where = f"{name} [path {'/'.join(s.path)}]"
        if spec["kind"] == "merge":
            self.prove(s.pcond, spec["inv"](s, {}), f"invariant on arrival at {where}")
            self.same(s, initial_state(), spec["havoc"], f"unchanged state on arrival at {where}")
            if any(e[0] == "store" for e in s.events):
                raise Failure("store before merge point")
            self.merge_arrivals.setdefault(name, []).append(s.path)
            return []
        if name in s.ctx:                       # back edge
            ctx = s.ctx[name]
            head = ctx["head"]
            self.prove(s.pcond, spec["inv"](s, ctx), f"invariant preserved at {where}")
            self.prove(s.pcond, z3.ULT(spec["variant"](s), spec["variant"](head)),
                       f"variant decreases at {where}", extra=[spec["variant"](s), spec["variant"](head), s.x[11], head.x[11]])
            self.same(s, head, spec["havoc"], f"frame (unlisted state unchanged) at {where}")
            return []
        # first arrival: establish, then continue from an arbitrary iteration
        print(f"[{time.time()-self.t0:6.1f}s] loop {name}")
        ctx = {"pre": s.copy()}
        self.prove(s.pcond, spec["inv"](s, ctx), f"invariant established at {where}")
        h = self.havoc(s, spec["havoc"], name)
        h.pcond.append(spec["inv"](h, ctx))
        ctx["head"] = h.copy()
        h.ctx[name] = ctx
        h.skip_cut = True
        if "mem" in spec["havoc"]:
            h.events.append(("store", name))
        return [h]

    def at_exit(self, s, target):
        print(f"[{time.time()-self.t0:6.1f}s] kernel entry reached via {'/'.join(s.path)}")
        P = s.pcond
        m = s.mem
        crc_m = s.ctx["crc_loop"]["head"].mem
        sy = s.sys
        goals = {
            "1 at EL1": s.el == 1,
            "2 header valid": z3.And(*HEADER_OK),
            "3a payload copied": payload_copied(m),
            "3b bss zeroed": forall_mem(m, lambda a: in_range(a, KBASE + LEN, BSS), lambda a: V(0, 8)),
            "4a crc matches": z3.ZeroExt(32, ~CRC_RAW(crc_m, V(KBASE), LEN)) == CRC,
            "4b checked bytes unchanged": forall_mem(m, lambda a: in_range(a, V(KBASE), LEN),
                                                    lambda a: z3.Select(crc_m, a), extra=[crc_m]),
            "6 sctlr_el1": sy["sctlr_el1"] == SCTLR_ON,
            "6 mair_el1": sy["mair_el1"] == 0xFF,
            "6 tcr_el1": sy["tcr_el1"] == TCR,
            "6 ttbr0_el1": sy["ttbr0_el1"] == PT_BASE,
            "6 cpacr_el1 FP on": sy["cpacr_el1"] == 0x30_0000,
            "6 el2 setup": z3.Implies(z3.UGE(EL0, 2), z3.And(
                sy["hcr_el2"] == 0x8000_0000, sy["cnthctl_el2"] == 3, sy["cptr_el2"] == 0x33FF,
                sy["vpidr_el2"] == MIDR, sy["vmpidr_el2"] == MPIDR)),
            "8 pc": target == KBASE + ENTRY,
            "8 sp": s.sp == KBASE + STACK,
            "8 x0 dtb": s.x[0] == X0[0],
            "8 x1 periph": s.x[1] == PERIPH,
            "8 x2 board": s.x[2] == BOARDNO,
            "8 core 0, known cpu": z3.And(MPIDR & 0xFFFF == 0, KNOWN_CPU),
            "9 nothing else written": forall_mem(
                m, lambda a: z3.And(z3.Not(in_range(a, V(PT_BASE), V(PT_END - PT_BASE))),
                                    z3.Not(in_range(a, V(KBASE), TOTAL))),
                lambda a: z3.Select(M0, a), extra=[M0]),
        }
        for k, g in goals.items():
            self.prove(P, g, f"postcondition {k}")
        # 5: page tables as a translation
        va = z3.BitVec("va", 64)
        valid, pa, attr, xn = walk(m, va)
        Pv = P + [z3.ULT(va, V(1 << 39))]
        self.prove(Pv, valid, "postcondition 5 every va < 2^39 translates")
        self.prove(Pv, pa == va, "postcondition 5 identity map")
        normal = z3.ULT(va, DEVLO)
        self.prove(Pv, attr == z3.If(normal, V(0, 3), V(1, 3)), "postcondition 5 normal below boundary, device above")
        self.prove(Pv, xn == z3.Not(normal), "postcondition 5 device memory is execute-never")
        self.prove(Pv, z3.Implies(in_range(va, V(KBASE), TOTAL), attr == 0), "postcondition 5 kernel region normal")
        self.prove(Pv, z3.Implies(in_range(va, PERIPH, V(0x0100_0000)), attr == 1), "postcondition 5 peripherals device")
        # 7: ordering
        ev = s.events
        def idx(pred, start=0):
            for i in range(start, len(ev)):
                if pred(ev[i]):
                    return i
            return None
        last_store = max(i for i, e in enumerate(ev) if e[0] == "store")
        mmu_on = idx(lambda e: e[0] == "msr" and e[1] == "sctlr_el1"
                     and z3.is_bv_value(e[2]) and e[2].as_long() & 1, 0)
        seq = [("dsb",), ("tlbi",), ("ic",), ("dsb",), ("isb",)]
        i = last_store
        ok = mmu_on is not None
        for want in seq:
            j = idx(lambda e, w=want: e == w, i + 1) if ok else None
            ok = ok and j is not None and j < mmu_on
            i = j if j is not None else i
        ok = ok and idx(lambda e: e == ("isb",), mmu_on + 1) is not None
        self.vcs += 1
        if not ok:
            self.failures.append(("postcondition 7 barrier order", str(ev)))
            print("  FAIL: postcondition 7 barrier order")


def check_crc_spec():
    """The Z3 CRC definition agrees with zlib on random inputs."""
    rnd = random.Random(1)
    for n in [0, 1, 2, 5, 9]:
        data = bytes(rnd.randrange(256) for _ in range(n))
        m = z3.K(z3.BitVecSort(64), V(0, 8))
        for i, b in enumerate(data):
            m = z3.Store(m, V(0x100 + i), V(b, 8))
        s = z3.Solver()
        s.add(z3.ZeroExt(32, ~CRC_RAW(m, V(0x100), V(n))) != zlib.crc32(data))
        assert s.check() == z3.unsat, f"crc spec disagrees with zlib for {data!r}"


def main():
    syms, insns, code = load_elf(sys.argv[1])
    print(f"loader: {len(insns)} instructions, {len(code)} bytes")
    check_crc_spec()
    print("crc32 specification agrees with zlib")
    p = Prover(syms, insns)
    try:
        p.run()
    except (Failure, sem.Unsupported) as e:
        print("ERROR:", e)
        sys.exit(2)
    print(f"{p.vcs} verification conditions, {len(p.failures)} failed, "
          f"{time.time()-p.t0:.1f}s")
    sys.exit(1 if p.failures else 0)


if __name__ == "__main__":
    main()
