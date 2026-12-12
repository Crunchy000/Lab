#!/usr/bin/env python3
"""Machine-checked proof of the EL0 entry and exit code, on the linked binary.

usage: asm_proof.py [--mutants] path/to/core.elf

The isolation proofs in `src/mmu.rs` say what a process can reach once it
runs at EL0 with its own registers. This checks the assembly that gets it
there and back: `run_user`, the trap save (`SAVE_APP`), `back_to_core` and
the vector table in `guest/asm/el0.S`. The machine code is decoded from the
ELF the core is built into (Capstone, independent of the LLVM assembler that
produced it) and executed on Z3 terms for every value of every register, of
memory and of the saved context. Z3 proves each obligation below.

Entry (run_user from its first instruction to `eret`), for every ctx:
  E1. SPSR_EL1 = ctx.spsr with only NZCV kept: the eret enters EL0t,
      AArch64, with IRQ, FIQ, SError and debug unmasked, whatever ctx holds.
  E2. x0..x30, SP_EL0, ELR_EL1 (the app pc), FPCR, FPSR, q0..q31 and
      TPIDR_EL0 hold exactly the values saved in ctx: every piece of
      register state an EL0 program can write comes from its own ctx.
  E3. Memory is written only inside run_user's own 176-byte frame.

Exit (from VBAR_EL1 + 0x400 for a syscall or fault, + 0x480 for an IRQ,
after the app ran with arbitrary registers and the hardware took the
exception), continuing the same symbolic run:
  X1. ctx now holds every app register: x0..x30, SP_EL0, ELR_EL1,
      SPSR_EL1, FPCR, FPSR, q0..q31 and TPIDR_EL0 as the app left them.
  X2. run_user returns to its caller (pc = the caller's x30) with
      x19..x29, sp, d8..d15 and FPCR as the caller had them (AAPCS64),
      and x0 = ESR_EL1 for a synchronous exception, u64::MAX for an IRQ.
  X3. Memory is written only inside ctx, the frame and the 16 bytes
      below it.
Every other vector (an exception taken from EL1, FIQ, SError, AArch32)
reaches `core_fault`, which stops the machine.

The core has seven vector tables, one per way of clearing the branch
history an app leaves behind (Spectre-BHB), and each core takes the one its
design needs (`user::init`, `nospec::bhb`): `vectors` (nothing to clear),
`vectors_clrbhb`, and `vectors_bhb<k>` for k = 8, 24, 32, 38, 132. X1-X3
and the other vectors are proved for every table, and for the two entries
from EL0 of each:
  B1. Before the entry reaches `trap_sync` or `trap_irq` (before any other
      branch the core takes), `vectors_bhb<k>` executes at least k taken
      branches to the next instruction, then `dsb nsh` and `isb` after the
      last of them (Arm's loop); `vectors_clrbhb` executes `clrbhb` then
      `isb`. (Their instructions are the vector entries themselves, and
      are covered by --mutants. Their semantics here are not yet checked
      against Sail by tests/isla_check.py, which covers run_user ..
      core_trap.)

All of this is proved for a stack pointer that is a multiple of 16 at
run_user's first instruction, as AArch64 code is compiled to keep it:
  S0. The stack pointer every core starts with is a multiple of 16: core 0
      takes `__stack_top` (`_start`, guest/asm/boot.S), core n takes
      `SEC_STACKS + ((n + 1) << 14)` (`_secondary`, guest/asm/secondary.S).
      Checked on the binary: both addresses are multiples of 16, and in
      each stub, up to its call into Rust, one instruction alone names the
      stack pointer and sets it from that address in exactly that way.
      From there compiled code keeps the alignment (AAPCS64, trusted with
      the compiler), and X2 gives the stack pointer back as it was. The
      other cores' stacks were once an array of bytes that the linker was
      free to put 8 bytes off, and for a while did.

Assumptions: the app cannot write the core's memory (that is what
`lemma_no_cross_process` proves for its tables) and cannot change SP_EL1;
VBAR_EL1 = `vectors` (set at boot, `user::init`); IRQs are masked while the
core runs; ctx and the frame do not overlap (ctx is a static, the frame
is on the core's stack); ctx is a multiple of 16 (its type is aligned to
16, `guest/arch/aarch64_user.rs`). The register state an EL0 program can change is
taken to be x0..x30, SP_EL0, PC, PSTATE (NZCV, DIT, SSBS, TCO), the
SIMD/FP registers, FPCR, FPSR and TPIDR_EL0 (the PMU, debug and SVE are
not enabled for EL0).

The instruction semantics used here (`step`) are checked against Arm's Sail
model by tests/isla_check.py (nightly).

--mutants: replace each instruction of the checked code by a nop, one at
a time, and require the proof to fail for every one (so no instruction is
there for nothing, and the obligations are strong enough to notice).
"""
import re
import struct
import sys

import capstone
import z3

CTX_SIZE = 816          # size_of::<Ctx>(), checked by a const assert in arch/aarch64_user.rs
OFF = {"sp": 248, "elr": 256, "spsr": 264, "fpcr": 272, "fpsr": 280, "q": 288, "tpidr": 800}
FRAME = 176             # run_user's frame
NOP = 0xD503201F
NZCV = 0xF000_0000

# ---------------------------------------------------------------- ELF ----


def load_elf(path):
    """Return (symbols, read(addr, n)) for a static aarch64 ELF."""
    data = open(path, "rb").read()
    assert data[:4] == b"\x7fELF" and data[4] == 2, "not an ELF64 file"
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum = struct.unpack_from("<HH", data, 0x3A)
    secs = []
    for i in range(shnum):
        name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from(
            "<IIQQQQIIQQ", data, shoff + i * shentsize)
        secs.append((typ, addr, off, size, link, entsize))
    syms = {}
    for typ, addr, off, size, link, entsize in secs:
        if typ != 2:                      # SHT_SYMTAB
            continue
        stroff = secs[link][2]
        for j in range(size // entsize):
            nm, info, other, shndx, value, sz = struct.unpack_from("<IBBHQQ", data, off + j * entsize)
            end = data.index(b"\0", stroff + nm)
            syms[data[stroff + nm:end].decode()] = value
    progbits = [(addr, off, size) for typ, addr, off, size, _, _ in secs if typ == 1 and addr]

    def read(a, n):
        for addr, off, size in progbits:
            if addr <= a and a + n <= addr + size:
                return data[off + a - addr: off + a - addr + n]
        raise KeyError(f"{a:#x} not in the image")
    return syms, read


# ------------------------------------------------------------- decoding --

MD = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

# MSR/MRS operands, decoded from the instruction bits (op0, op1, CRn, CRm, op2).
SYSREGS = {
    (3, 0, 4, 1, 0): "sp_el0", (3, 0, 4, 0, 1): "elr_el1", (3, 0, 4, 0, 0): "spsr_el1",
    (3, 3, 4, 4, 0): "fpcr", (3, 3, 4, 4, 1): "fpsr", (3, 3, 13, 0, 2): "tpidr_el0",
    (3, 0, 5, 2, 0): "esr_el1", (3, 0, 6, 0, 0): "far_el1",
}


class Unsupported(Exception):
    pass


def decode(word, addr):
    """(mnemonic, operand list, sysreg or None) for one instruction word."""
    ins = list(MD.disasm(struct.pack("<I", word), addr))
    if len(ins) != 1:
        raise Unsupported(f"{addr:#x}: undecodable {word:#010x}")
    i = ins[0]
    ops, depth, cur = [], 0, ""
    for ch in i.op_str:
        depth += ch == "["
        depth -= ch == "]"
        if ch == "," and depth == 0:
            ops.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        ops.append(cur.strip())
    sysreg = None
    if word & 0xFFD00000 == 0xD5100000:    # MSR/MRS (register)
        key = (2 + (word >> 19 & 1), word >> 16 & 7, word >> 12 & 15, word >> 8 & 15, word >> 5 & 7)
        if key not in SYSREGS:
            raise Unsupported(f"{addr:#x}: system register {key}")
        sysreg = SYSREGS[key]
        ops = [f"x{word & 31}" if word & 31 != 31 else "xzr"]
    return i.mnemonic, ops, sysreg


# ------------------------------------------------------------ semantics --

def BV(x, n=64):
    return z3.BitVecVal(x, n)


class State:
    def __init__(self):
        self.x = [None] * 31          # 64-bit
        self.q = [None] * 32          # 128-bit
        self.sp = None
        self.sys = {}
        self.mem = None
        self.spchecks = []            # sp values used as a base: must be 16-aligned
        self.z = None                 # PSTATE.Z after the last subs (a z3 Bool)
        self.events = []              # what B1 looks at: ("b4",), ("dsb", op), ("isb",), ("clrbhb",)


BASES = {}      # name -> z3 term of a base pointer (ctx, sp at entry)


def split(a):
    """a = base + constant, for one of the known bases: (name, constant)."""
    for name, b in BASES.items():
        d = z3.simplify(a - b)
        if z3.is_bv_value(d):
            v = d.as_long()
            return name, v - (1 << 64) if v >> 63 else v
    raise Unsupported(f"address not base+constant: {z3.simplify(a)}")


class Mem:
    """Memory as slots keyed by (base, offset). A slot never read before it
    was written holds a fresh symbol (its value on entry). Every access in the
    checked code is base + constant with one size per slot; anything else is
    refused rather than guessed."""

    def __init__(self):
        self.w = {}                # (base, off) -> (size, value)
        self.fresh = {}

    def read(self, a, n):
        k = split(a)
        if k in self.w:
            sz, v = self.w[k]
            if sz != n:
                raise Unsupported(f"mixed access sizes at {k}")
            return v
        if k not in self.fresh:
            self.fresh[k] = z3.BitVec(f"m_{k[0]}_{k[1]}", 8 * n)
        v = self.fresh[k]
        if v.size() != 8 * n:
            raise Unsupported(f"mixed access sizes at {k}")
        return v

    def write(self, a, v, n):
        k = split(a)
        for (b, o), (sz, _) in self.w.items():
            if b == k[0] and o != k[1] and o < k[1] + n and k[1] < o + sz:
                raise Unsupported(f"overlapping slots at {k}")
        self.w[k] = (n, v)

    def copy(self):
        m = Mem()
        m.w, m.fresh = dict(self.w), self.fresh
        return m


def ld(mem, a, n):
    return mem.read(a, n)


def imm(s):
    if not s.startswith("#"):
        raise Unsupported("immediate " + s)
    return int(s[1:], 0)


def reg_get(s, r):
    if r == "sp":
        return s.sp
    if r == "xzr":
        return BV(0)
    if r[0] == "x":
        return s.x[int(r[1:])]
    if r[0] == "q":
        return s.q[int(r[1:])]
    if r[0] == "d":
        return z3.Extract(63, 0, s.q[int(r[1:])])
    raise Unsupported("register " + r)


def reg_set(s, r, v):
    if r == "sp":
        s.sp = v
    elif r == "xzr":
        pass
    elif r[0] == "x":
        s.x[int(r[1:])] = z3.simplify(v)
    elif r[0] == "q":
        s.q[int(r[1:])] = z3.simplify(v)
    elif r[0] == "d":                 # writing d<n> zeroes the top of q<n>
        s.q[int(r[1:])] = z3.simplify(z3.ZeroExt(64, v))
    else:
        raise Unsupported("register " + r)


def width(r):
    return {"x": 8, "d": 8, "q": 16}[r[0]] if r not in ("xzr", "sp") else 8


def address(s, ops):
    """Resolve [base{, #imm}]{!} or [base], #imm: (access address, writeback)."""
    m = ops[0]
    pre = m.endswith("!")
    m = m.rstrip("!")
    if not (m.startswith("[") and m.endswith("]")):
        raise Unsupported("memory operand " + m)
    parts = [p.strip() for p in m[1:-1].split(",")]
    base = reg_get(s, parts[0])
    if parts[0] == "sp":
        s.spchecks.append(base)
    off = imm(parts[1]) if len(parts) > 1 else 0
    if len(ops) > 1:                      # post-index
        return base, (parts[0], base + imm(ops[1]))
    a = base + off
    return a, ((parts[0], a) if pre else None)


def step(s, mn, ops, sysreg):
    """Execute one instruction. Returns None to fall through, or a control
    transfer: ('b', target), ('bl', target), ('ret', value), ('eret',)."""
    if mn in ("stp", "ldp", "str", "ldr"):
        regs = ops[:2] if mn in ("stp", "ldp") else ops[:1]
        a, wb = address(s, ops[len(regs):])
        n = width(regs[0])
        for i, r in enumerate(regs):
            if mn[0] == "s":
                s.mem.write(a + i * n, reg_get(s, r), n)
            else:
                v = ld(s.mem, a + i * n, n)
                reg_set(s, r, v if r[0] != "d" else v)
        if wb:
            reg_set(s, wb[0], wb[1])
    elif mn in ("add", "sub"):
        a = reg_get(s, ops[1])
        b = BV(imm(ops[2]))
        reg_set(s, ops[0], a + b if mn == "add" else a - b)
    elif mn == "and":
        reg_set(s, ops[0], reg_get(s, ops[1]) & BV(imm(ops[2]) & (2**64 - 1)))
    elif mn == "mov":
        reg_set(s, ops[0], BV(imm(ops[1]) & (2**64 - 1)) if ops[1].startswith("#") else reg_get(s, ops[1]))
    elif mn == "msr":
        s.sys[sysreg] = reg_get(s, ops[0])
    elif mn == "mrs":
        reg_set(s, ops[0], s.sys[sysreg])
    elif mn == "subs":
        a = reg_get(s, ops[1])
        r = a - BV(imm(ops[2]))
        reg_set(s, ops[0], r)
        s.z = r == 0
    elif mn == "b.ne":
        if s.z is None:
            raise Unsupported("b.ne with no flags set")
        z = z3.simplify(s.z)
        if not z3.is_bool(z) or not (z3.is_true(z) or z3.is_false(z)):
            raise Unsupported("b.ne on a condition that is not a constant")
        return None if z3.is_true(z) else ("b", imm(ops[0]))
    elif mn == "dsb":
        s.events.append(("dsb", ops[0] if ops else ""))
    elif mn == "hint" and ops == ["#0x16"]:
        s.events.append(("clrbhb",))
    elif mn == "b":
        return ("b", imm(ops[0]))
    elif mn == "bl":
        return ("bl", imm(ops[0]))
    elif mn == "ret":
        return ("ret", reg_get(s, ops[0] if ops else "x30"))
    elif mn == "eret":
        return ("eret",)
    elif mn == "isb":
        s.events.append(("isb",))
    elif mn == "nop":
        pass
    else:
        raise Unsupported(f"instruction {mn} {', '.join(ops)}")
    return None


def run(s, pc, fetch, stop, limit=1000):
    """Execute from pc until a transfer `stop` accepts. Returns (kind, pc/value)."""
    for _ in range(limit):
        mn, ops, sysreg = fetch(pc)
        t = step(s, mn, ops, sysreg)
        if t is None:
            pc += 4
        elif t[0] == "b":
            s.events.append(("b4",) if t[1] == pc + 4 else ("b", t[1]))
            pc = t[1]
        elif stop(t):
            return t
        else:
            raise Unsupported(f"{pc:#x}: unexpected {t[0]}")
    raise Unsupported("no exit within the step limit")


# --------------------------------------------------------------- proof ----

class Prover:
    def __init__(self, pre):
        self.pre = pre
        self.failed = []

    def ok(self, what, goal):
        sv = z3.Solver()
        sv.set("timeout", 60_000)
        sv.add(*self.pre)
        sv.add(z3.Not(goal))
        r = sv.check()
        if r != z3.unsat:
            self.failed.append(what if r == z3.sat else what + " (unknown)")


def inside(a, n, lo, hi):
    return z3.And(z3.ULE(lo, a), z3.ULE(a + n, hi), z3.ULE(a, a + n))


# The vector tables (guest/asm/el0.S) and what each must do on entry from
# EL0 before anything else: None, "clrbhb", or the loop's k.
TABLES = {"vectors": None, "vectors_clrbhb": "clrbhb", "vectors_bhb8": 8, "vectors_bhb24": 24,
          "vectors_bhb32": 32, "vectors_bhb38": 38, "vectors_bhb132": 132}


def bhb_ok(events, need, trap, lo):
    """B1 on the events of one entry (the 0x80 bytes from `lo`), up to its
    branch to `trap`. The loop's own backward branch stays in the entry."""
    ev = []
    for e in events:
        if e == ("b", trap):
            break
        if e[0] == "b" and not lo <= e[1] < lo + 0x80:
            return f"a branch to {e[1]:#x} before the history is cleared"
        ev.append(e)
    else:
        return "never reaches the trap handler"
    if need is None:
        return None
    if need == "clrbhb":
        i = [j for j, e in enumerate(ev) if e == ("clrbhb",)]
        return None if i and ("isb",) in ev[i[-1]:] else "no clrbhb then isb"
    taken = [j for j, e in enumerate(ev) if e == ("b4",)]
    if len(taken) < need:
        return f"{len(taken)} taken branches, not {need}"
    rest = ev[taken[-1]:]
    if ("dsb", "nsh") not in rest or ("isb",) not in rest[rest.index(("dsb", "nsh")):]:
        return "no dsb nsh then isb after the loop"
    return None


def prove(syms, fetch, quiet=False, tables=None):
    """All obligations: E1-E3 from `run_user`, then X1-X3 and B1 for each
    vector table in `tables` (default: all). Returns the list of failed ones
    (empty: proved)."""
    s = State()
    X = [z3.BitVec(f"x{i}", 64) for i in range(31)]
    Q = [z3.BitVec(f"q{i}", 128) for i in range(32)]
    S = z3.BitVec("sp", 64)
    M0 = Mem()
    s.x, s.q, s.sp, s.mem = list(X), list(Q), S, M0
    FC0 = z3.BitVec("fpcr0", 64)
    s.sys = {"fpcr": FC0, "fpsr": z3.BitVec("fpsr0", 64), "tpidr_el0": z3.BitVec("tp0", 64),
             "sp_el0": z3.BitVec("spel0", 64), "elr_el1": z3.BitVec("elr0", 64),
             "spsr_el1": z3.BitVec("spsr0", 64)}
    ctx = X[0]
    BASES.clear()
    BASES.update({"ctx": ctx, "sp": S})
    lo = S - FRAME - 16
    pre = [S & 15 == 0, ctx & 15 == 0, z3.UGE(S, 4096), z3.ULE(ctx, BV(2**64 - 4096)),
           z3.Or(z3.ULE(ctx + CTX_SIZE, lo), z3.ULE(S, ctx))]
    P = Prover(pre)
    c = lambda off, n=8: ld(M0, ctx + off, n)

    # ---- entry -------------------------------------------------------
    t = run(s, syms["run_user"], fetch, lambda t: t[0] == "eret")
    P.ok("E1 SPSR = ctx.spsr & NZCV", s.sys["spsr_el1"] == c(OFF["spsr"]) & NZCV)
    for i in range(31):
        P.ok(f"E2 x{i}", s.x[i] == c(8 * i))
    for k, r in (("sp", "sp_el0"), ("elr", "elr_el1"), ("fpcr", "fpcr"), ("fpsr", "fpsr"),
                 ("tpidr", "tpidr_el0")):
        P.ok(f"E2 {r}", s.sys[r] == c(OFF[k]))
    for i in range(32):
        P.ok(f"E2 q{i}", s.q[i] == c(OFF["q"] + 16 * i, 16))
    for (b, o), (n, _) in s.mem.w.items():
        P.ok(f"E3 store to {b}{o:+} inside the frame", z3.BoolVal(b == "sp" and -FRAME <= o and o + n <= 0))
    for b in s.spchecks:
        P.ok("sp aligned", b & 15 == 0)
    entry = s

    for name in (tables or TABLES):
        if name not in syms:
            P.failed.append(f"the binary has no vector table {name}")
            continue
        exits(P, syms, fetch, name, entry, X, Q, S, FC0, ctx)
    return P.failed, entry


def exits(P, syms, fetch, name, entry, X, Q, S, FC0, ctx):
    """X1-X3 and B1 through vector table `name`, and its other vectors."""
    # ---- exit, through each vector -------------------------------------
    vec = syms[name]
    if vec & 0x7FF:
        P.failed.append(f"{name} is not 2 KiB aligned")
    for kind, voff in (("sync", 0x400), ("irq", 0x480)):
        s = State()
        s.mem, s.sp, s.spchecks = entry.mem.copy(), entry.sp, []     # sp and frame as run_user left them
        A = [z3.BitVec(f"a{kind}{i}", 64) for i in range(31)]
        AQ = [z3.BitVec(f"aq{kind}{i}", 128) for i in range(32)]
        s.x, s.q = list(A), list(AQ)
        app = {r: z3.BitVec(f"{kind}_{r}", 64) for r in
               ("sp_el0", "elr_el1", "spsr_el1", "fpcr", "fpsr", "tpidr_el0", "esr_el1")}
        s.sys = dict(app)
        t = run(s, vec + voff, fetch, lambda t: t[0] == "ret")
        why = bhb_ok(s.events, TABLES[name], syms["trap_sync" if kind == "sync" else "trap_irq"], vec + voff)
        if why:
            P.failed.append(f"B1 {name} {kind}: {why}")
        lab = f"{name} {kind}"
        m = s.mem
        cc = lambda off, n=8: ld(m, ctx + off, n)
        for i in range(31):
            P.ok(f"X1 {lab} saves x{i}", cc(8 * i) == A[i])
        for k, r in (("sp", "sp_el0"), ("elr", "elr_el1"), ("spsr", "spsr_el1"),
                     ("fpcr", "fpcr"), ("fpsr", "fpsr"), ("tpidr", "tpidr_el0")):
            P.ok(f"X1 {lab} saves {r}", cc(OFF[k]) == app[r])
        for i in range(32):
            P.ok(f"X1 {lab} saves q{i}", cc(OFF["q"] + 16 * i, 16) == AQ[i])
        P.ok(f"X2 {lab} returns to the caller", t[1] == X[30])
        P.ok(f"X2 {lab} restores sp", s.sp == S)
        for i in range(19, 30):
            P.ok(f"X2 {lab} restores x{i}", s.x[i] == X[i])
        for i in range(8, 16):
            P.ok(f"X2 {lab} restores d{i}", z3.Extract(63, 0, s.q[i]) == z3.Extract(63, 0, Q[i]))
        P.ok(f"X2 {lab} restores fpcr", s.sys["fpcr"] == FC0)
        want = app["esr_el1"] if kind == "sync" else BV(2**64 - 1)
        P.ok(f"X2 {lab} x0", s.x[0] == want)
        for (b, o), (n, _) in s.mem.w.items():
            okk = (b == "ctx" and 0 <= o and o + n <= CTX_SIZE) or (b == "sp" and -FRAME - 16 <= o and o + n <= 0)
            P.ok(f"X3 {lab} store to {b}{o:+} inside ctx or the frame", z3.BoolVal(okk))
        for b in s.spchecks:
            P.ok(f"{lab} sp aligned", b & 15 == 0)

    # ---- every other vector stops the machine ---------------------------
    for voff in range(0, 0x800, 0x80):
        if voff in (0x400, 0x480):
            continue
        s = State()
        s.sys = {"esr_el1": BV(0), "elr_el1": BV(0), "far_el1": BV(0)}
        s.x = [BV(0)] * 31
        try:
            t = run(s, vec + voff, fetch, lambda t: t[0] == "bl", limit=16)
            if t[1] != syms["core_fault"]:
                P.failed.append(f"{name} vector {voff:#x} does not reach core_fault")
        except Unsupported as e:
            P.failed.append(f"{name} vector {voff:#x}: {e}")


# S0: (stub, the Rust function it calls, the one instruction that may name sp,
# the address it starts from, the instructions between the load of that
# address and it), as Capstone prints them.
STUBS = (
    ("_start", "guest_main", "mov sp, x1", "__stack_top", []),
    ("_secondary", "secondary_main", "add sp, x1, x2", "SEC_STACKS", ["add x2, x20, #1", "lsl x2, x2, #0xe"]),
)


def stacks(syms, read, patch=None):
    """S0: what is wrong with the stack pointers the cores start with (a
    list, empty if nothing is). Returns that and the addresses of the
    instructions it rests on. `patch`: an address to read as a nop."""
    bad, used = [], []
    for name in ("__stack_top", "SEC_STACKS"):
        if name not in syms:
            bad.append(f"S0 the binary has no symbol {name}")
        elif syms[name] & 15:
            bad.append(f"S0 {name} = {syms[name]:#x} is not a multiple of 16")
    for stub, call, sets, base, between in STUBS:
        if stub not in syms or call not in syms or base not in syms:
            bad.append(f"S0 {stub}: a symbol is missing")
            continue
        # The stub, from its first instruction to its call into Rust.
        code, a = [], syms[stub]
        while len(code) < 64:
            word = NOP if a == patch else struct.unpack("<I", read(a, 4))[0]
            ins = list(MD.disasm(struct.pack("<I", word), a))
            if len(ins) != 1:
                break
            text = f"{ins[0].mnemonic} {ins[0].op_str}".strip()
            code.append((a, text))
            if text == f"bl #{syms[call]:#x}":
                break
            a += 4
        if not code or code[-1][1] != f"bl #{syms[call]:#x}":
            bad.append(f"S0 {stub}: no call to {call} within 64 instructions")
            continue
        text = [t for _, t in code]
        sp = [i for i, t in enumerate(text) if re.search(r"\bsp\b", t)]
        if [text[i] for i in sp] != [sets]:
            bad.append(f"S0 {stub}: the stack pointer is named by {[text[i] for i in sp]}, not by `{sets}` alone")
            continue
        # Just before it: the address loaded into x1 from the literal pool, then `between`.
        first = sp[0] - len(between) - 1
        m = re.fullmatch(r"ldr x1, #(0x[0-9a-f]+)", text[first]) if first >= 0 else None
        if not m or text[first + 1:sp[0]] != between:
            bad.append(f"S0 {stub}: `{sets}` does not follow a literal load into x1 and {between}")
            continue
        lit, = struct.unpack("<Q", read(int(m.group(1), 16), 8))
        if lit != syms[base]:
            bad.append(f"S0 {stub}: x1 is loaded with {lit:#x}, not {base} = {syms[base]:#x}")
        # Nothing jumps into the middle of those instructions.
        lo, hi = code[first][0], code[sp[0]][0]
        for at, t in code:
            m = re.search(r"#(0x[0-9a-f]+)$", t) if t.split()[0] in ("b", "cbz", "cbnz", "tbz", "tbnz") or t.startswith("b.") else None
            if m and lo < int(m.group(1), 16) <= hi:
                bad.append(f"S0 {stub}: {at:#x} `{t}` jumps past the load of {base}")
        used += [at for at, _ in code[first:sp[0] + 1]]
    return bad, used


def checked_range(syms, read):
    """The instructions the proof covers: run_user .. back_to_core's ret."""
    lo, hi = syms["run_user"], syms["core_trap"]
    return [a for a in range(lo, hi, 4)]


def entry_range(syms, read):
    """The instructions of each table's two entries from EL0, up to and
    including the branch to trap_sync or trap_irq: (address, table)."""
    out = []
    for name in TABLES:
        for voff, trap in ((0x400, "trap_sync"), (0x480, "trap_irq")):
            a = syms[name] + voff
            while True:
                out.append((a, name))
                mn, ops, _ = decode(struct.unpack("<I", read(a, 4))[0], a)
                if mn == "b" and imm(ops[0]) == syms[trap]:
                    break
                a += 4
    return out


def main():
    args = sys.argv[1:]
    mutants = "--mutants" in args
    path = [a for a in args if not a.startswith("--")][0]
    syms, read = load_elf(path)
    cache = {}

    def fetcher(patch=None):
        def fetch(pc):
            if patch and pc == patch:
                return decode(NOP, pc)
            if pc not in cache:
                cache[pc] = decode(struct.unpack("<I", read(pc, 4))[0], pc)
            return cache[pc]
        return fetch

    failed, _ = prove(syms, fetcher())
    bad, s0 = stacks(syms, read)
    failed += bad
    if failed:
        print("asm proof FAILED:")
        for f in failed:
            print("  ", f)
        sys.exit(1)
    n = checked_range(syms, read)
    ent = entry_range(syms, read)
    print(f"asm proof: run_user, trap save, back_to_core and the 16 vectors of each of {len(TABLES)} "
          f"vector tables proved ({len(n)} + {len(ent)} instructions, E1-E3, X1-X3, B1)")
    print(f"asm proof: every core starts on a stack pointer that is a multiple of 16 "
          f"(S0: __stack_top = {syms['__stack_top']:#x}, SEC_STACKS = {syms['SEC_STACKS']:#x})")
    if not mutants:
        return
    survived = []
    for a in n:
        word = struct.unpack("<I", read(a, 4))[0]
        if word == NOP:
            continue
        try:
            f, _ = prove(syms, fetcher(a))
        except (Unsupported, KeyError):
            f = ["control flow left the checked code"]
        if not f:
            survived.append(f"{a:#x}: {decode(word, a)[0]}")
    print(f"asm mutants: {len(n) - len(survived)} of {len(n)} single-instruction nops rejected")
    # The entries from EL0 of each table: each nop checked against that table.
    before = len(survived)
    for a, name in ent:
        word = struct.unpack("<I", read(a, 4))[0]
        try:
            f, _ = prove(syms, fetcher(a), tables=[name])
        except (Unsupported, KeyError):
            f = ["control flow left the checked code"]
        if not f:
            survived.append(f"{a:#x} ({name}): {decode(word, a)[0]}")
    print(f"asm mutants: {len(ent) - (len(survived) - before)} of {len(ent)} nops in the vector "
          f"tables' entries from EL0 rejected")
    # S0: each of the two addresses moved 8 bytes, and each instruction it
    # rests on replaced by a nop, must be noticed.
    for name in ("__stack_top", "SEC_STACKS"):
        if not stacks({**syms, name: syms[name] + 8}, read)[0]:
            survived.append(f"S0: {name} moved 8 bytes")
    for a in s0:
        if not stacks(syms, read, a)[0]:
            survived.append(f"S0: {a:#x} as a nop")
    print(f"asm mutants: S0, 2 addresses moved and {len(s0)} instructions as nops, "
          f"{'all rejected' if not any(x.startswith('S0') for x in survived) else 'NOT all rejected'}")
    if survived:
        print("not rejected:", *survived, sep="\n  ")
        sys.exit(1)


if __name__ == "__main__":
    main()
