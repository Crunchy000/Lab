#!/usr/bin/env python3
"""Check asm_proof.py's instruction semantics against Arm's Sail model.

usage: isla_check.py [--cache DIR] core.elf

asm_proof.py proves facts about the core's entry/exit assembly using
instruction semantics written by hand (`step`). This script removes that
trust. For every distinct instruction word in the checked code it

  1. runs Isla (`isla-footprint`, Arm's Armv8.5-A Sail model, generated from
     Arm's own ASL) on the exact opcode word, symbolically: every register,
     every memory value, every path through the model;
  2. runs the hand-written `step` on the same word with fresh symbols;
  3. asks Z3, for every path of the model that completes without taking an
     exception, with the core's assumptions (running at EL1, SP = SP_EL1,
     registers 16-aligned where the core relies on it) and with both sides
     given the same inputs, whether any register the model writes, or any
     memory it writes, can differ from the hand-written version, or whether
     either side writes something the other does not.

`eret` is checked directly against the model: for every SPSR value whose only
set bits are NZCV (what run_user leaves after masking), it lands at EL0t,
AArch64, at the PC held in ELR_EL1, with the interrupt masks clear and NZCV
copied from SPSR.

Needs ISLA (path of isla-footprint), ISLA_ARCH (armv8p5.ir) and ISLA_CONFIG
(configs/armv8p5.toml of the Isla tree), and the aarch64 assembler is not
needed because the opcode is given as `.inst`.
"""
import multiprocessing
import os
import re
import struct
import subprocess
import sys

import z3

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import asm_proof as A

# ------------------------------------------------------------------ sexp --

TOK = re.compile(r"\s*(?:;[^\n]*\n|(\()|(\))|(\|[^|]*\|)|([^\s()|;]+))")


def parse_all(text):
    out, stack, cur = [], [], []
    pos = 0
    n = len(text)
    while pos < n:
        m = TOK.match(text, pos)
        if not m:
            break
        pos = m.end()
        if m.group(1):
            stack.append(cur)
            cur = []
        elif m.group(2):
            done = cur
            cur = stack.pop()
            cur.append(done)
        elif m.group(3):
            cur.append(m.group(3))
        elif m.group(4):
            cur.append(m.group(4))
        if not stack and cur:
            out.extend(cur)
            cur = []
    return out


# ------------------------------------------------------------- evaluation --

class Struct(dict):
    pass


ENUMS = {}          # enum name -> (sort, {const name: value})
ENUM_CONST = {}     # const name -> value

BV2 = {
    "bvadd": lambda a, b: a + b, "bvsub": lambda a, b: a - b, "bvmul": lambda a, b: a * b,
    "bvand": lambda a, b: a & b, "bvor": lambda a, b: a | b, "bvxor": lambda a, b: a ^ b,
    "bvshl": lambda a, b: a << b, "bvlshr": z3.LShR, "bvashr": lambda a, b: a >> b,
    "bvudiv": z3.UDiv, "bvurem": z3.URem,
    "bvult": z3.ULT, "bvule": z3.ULE, "bvugt": z3.UGT, "bvuge": z3.UGE,
    "bvslt": lambda a, b: a < b, "bvsle": lambda a, b: a <= b,
    "bvsgt": lambda a, b: a > b, "bvsge": lambda a, b: a >= b,
}


def ev(e, env):
    if isinstance(e, str):
        if e in env:
            if env[e] is None:
                raise A.Unsupported("unsupported value " + e)
            return env[e]
        if e in ENUM_CONST:
            return ENUM_CONST[e]
        if e == "true":
            return z3.BoolVal(True)
        if e == "false":
            return z3.BoolVal(False)
        if e.startswith("#x"):
            return z3.BitVecVal(int(e[2:], 16), 4 * (len(e) - 2))
        if e.startswith("#b"):
            return z3.BitVecVal(int(e[2:], 2), len(e) - 2)
        raise A.Unsupported("symbol " + e)
    h = e[0]
    if h == "_":
        if e[1].startswith("bv") and e[1][2:].lstrip("-").isdigit():
            w = int(e[2])
            return z3.BitVecVal(int(e[1][2:]) % (1 << w), w)
        if e[1] == "struct":
            raise A.Unsupported("bare struct")
        if e[1] == "unit":
            return ()
        if e[1] == "vec":
            return [ev(a, env) for a in e[2:]]
        raise A.Unsupported("indexed " + " ".join(map(str, e[:3])))
    if isinstance(h, list):
        if h[0] == "_" and h[1] == "struct":
            return Struct({f[0].strip("|"): ev(f[1], env) for f in h[2:]}) if False else None
        args = [ev(a, env) for a in e[1:]]
        if h[1] == "extract":
            return z3.Extract(int(h[2]), int(h[3]), args[0])
        if h[1] == "zero_extend":
            return z3.ZeroExt(int(h[2]), args[0]) if int(h[2]) else args[0]
        if h[1] == "sign_extend":
            return z3.SignExt(int(h[2]), args[0]) if int(h[2]) else args[0]
        raise A.Unsupported("op " + str(h))
    if h == "_" or h == "_struct":
        raise A.Unsupported("struct")
    if h.startswith("|") and h[1:-1] in ("Some", "None"):
        return (h[1:-1], *[ev(a, env) for a in e[1:]])
    args = [ev(a, env) for a in e[1:]]
    if h == "=":
        return args[0] == args[1]
    if h == "distinct":
        return args[0] != args[1]
    if h == "not":
        return z3.Not(args[0])
    if h == "and":
        return z3.And(*args)
    if h == "or":
        return z3.Or(*args)
    if h == "=>":
        return z3.Implies(*args)
    if h == "ite":
        return z3.If(*args)
    if h == "bvnot":
        return ~args[0]
    if h == "bvneg":
        return -args[0]
    if h == "concat":
        return z3.Concat(*args)
    if h == "bvcomp":
        return z3.If(args[0] == args[1], z3.BitVecVal(1, 1), z3.BitVecVal(0, 1))
    if h in BV2:
        r = args[0]
        for a in args[1:]:
            r = BV2[h](r, a)
        return r
    raise A.Unsupported("function " + h)


def ev_struct(e, env):
    """A `(_ struct (|f| v) ...)` value, or an ordinary expression."""
    if isinstance(e, list) and len(e) >= 2 and e[0] == "_" and e[1] == "struct":
        return Struct({f[0].strip("|"): ev_struct(f[1], env) for f in e[2:]})
    try:
        return ev(e, env)
    except (A.Unsupported, TypeError, z3.Z3Exception):
        return None


def sort_of(s):
    if s == "Bool":
        return z3.BoolSort()
    if isinstance(s, list) and s[0] == "_" and s[1] == "BitVec":
        return z3.BitVecSort(int(s[2]))
    raise A.Unsupported("sort " + str(s))


# ---------------------------------------------------------------- running --

def footprint(word, cache):
    key = f"{word:08x}"
    path = os.path.join(cache, key + ".txt")
    if not os.path.exists(path):
        r = subprocess.run([os.environ["ISLA"], "-A", os.environ["ISLA_ARCH"], "-C", os.environ["ISLA_CONFIG"],
                            # The core runs at EL1 on SP_EL1 with FP/SIMD enabled (CPACR_EL1.FPEN = 3).
                            # The MMU stays off: the instruction's own effect is checked here, address
                            # translation is what the Verus proofs in src/mmu.rs are about.
                            "-R", "PSTATE.EL=0b01", "-R", "PSTATE.SP=0b1", "-R", "CPACR_EL1=0x0000000000300000",
                            "-i", f".inst 0x{word:08x}"], capture_output=True, text=True)
        if r.returncode != 0 or "(trace" not in r.stdout:
            raise A.Unsupported(f"isla failed on {word:08x}: {r.stderr[-300:]}")
        open(path, "w").write(r.stdout)
    return [t for t in parse_all(open(path).read()) if isinstance(t, list) and t and t[0] == "trace"]


class Path:
    """One path of the model through one instruction."""

    def __init__(self, trace):
        self.env = {}
        self.cons = []
        self.reads = {}         # register -> value (first read after the cycle)
        self.writes = {}        # register -> last value written
        self.mem = []           # ("r"|"w", pa, size_bytes, value)
        self.pstate = []
        self.branch = None
        self.cycle = False
        self.fault = False
        for ev_ in trace[1:]:
            self.event(ev_)

    def event(self, e):
        k = e[0]
        if k == "declare-const":
            self.env[e[1]] = z3.Const(e[1], sort_of(e[2])) if not (isinstance(e[2], list) and e[2][1] not in ("BitVec",)) else None
        elif k == "define-const":
            try:
                self.env[e[1]] = ev(e[2], self.env)
            except (A.Unsupported, TypeError, z3.Z3Exception):
                self.env[e[1]] = None
        elif k == "define-enum":
            name = e[1]
            if name not in ENUMS:
                sort, consts = z3.EnumSort(name.strip("|"), [c.strip("|") for c in e[3]])
                ENUMS[name] = sort
                for n_, c in zip(e[3], consts):
                    ENUM_CONST[n_] = c
        elif k == "assert":
            try:
                self.cons.append(ev(e[1], self.env))
            except (A.Unsupported, TypeError, z3.Z3Exception):
                pass
        elif k == "cycle":
            self.cycle = True
        elif k == "read-reg" and self.cycle:
            reg = e[1].strip("|")
            if reg == "PSTATE":
                if not self.pstate and reg not in self.writes:
                    self.pstate.append(ev_struct(e[3], self.env))
                return
            if e[2] != "nil" or reg in self.reads or reg in self.writes:
                return
            if reg.startswith(("CFG_", "__")) or reg in ("SEE",):
                return
            try:
                self.reads[reg] = ev(e[3], self.env)
            except (A.Unsupported, TypeError, z3.Z3Exception):
                pass
        elif k == "write-reg" and self.cycle:
            reg = e[1].strip("|")
            if reg == "PSTATE":
                self.writes.setdefault("PSTATE", {})
                try:
                    self.writes["PSTATE"] = ev_struct(e[3], self.env)
                except A.Unsupported:
                    pass
                return
            if e[2] != "nil":
                return
            try:
                val = ev(e[3], self.env)
            except (A.Unsupported, TypeError, z3.Z3Exception):
                val = None
            if reg == "_V" and isinstance(val, list):      # the SIMD register file, as one array
                base = self.reads.get("_V")
                for i, el in enumerate(val):
                    if base is None or not el.eq(base[i]):
                        self.writes[f"V{i}"] = el
                return
            self.writes[reg] = val
            if reg in ("ESR_EL1", "ESR_EL2", "ESR_EL3"):
                self.fault = True
        elif k in ("read-mem", "write-mem") and self.cycle:
            st = ev_struct(e[2], self.env) if isinstance(e[2], list) and e[2][:2] == ["_", "struct"] else None
            if st is None:
                return
            size = st["size"].as_long() if z3.is_bv_value(st["size"]) else None
            val = st.get("value")
            self.mem.append(("r" if k == "read-mem" else "w", st["pa"], size, e[1], val))
        elif k == "branch-address" and self.cycle:
            self.branch = ev_struct(e[1], self.env)


# ----------------------------------------------------------------- check --

SAIL_X = re.compile(r"R(\d+)$")
SAIL_V = re.compile(r"V(\d+)$")
SYS = {"sp_el0": "SP_EL0", "elr_el1": "ELR_EL1", "spsr_el1": "SPSR_EL1", "fpcr": "FPCR", "fpsr": "FPSR",
       "tpidr_el0": "TPIDR_EL0", "esr_el1": "ESR_EL1", "far_el1": "FAR_EL1"}


class LogMem:
    def __init__(self):
        self.log = []
        self.n = 0

    def read(self, a, n):
        v = z3.BitVec(f"mr{self.n}", 8 * n)
        self.n += 1
        self.log.append(("r", a, n, v))
        return v

    def write(self, a, v, n):
        self.log.append(("w", a, n, v))


def check_word(word, addr, cache, report):
    """Compare one instruction. Returns a list of problems (empty: agrees)."""
    mn, ops, sysreg = A.decode(word, addr)
    paths = [Path(t) for t in footprint(word, cache)]
    problems = []

    # My side, from fresh symbols.
    s = A.State()
    s.x = [z3.BitVec(f"x{i}", 64) for i in range(31)]
    s.q = [z3.BitVec(f"q{i}", 128) for i in range(32)]
    s.sp = z3.BitVec("sp", 64)
    sysnames = {v: z3.BitVec("sys_" + k, 64) for k, v in SYS.items()}
    s.sys = {k: z3.BitVec("sys_" + k, 64) for k in SYS}
    s.mem = LogMem()
    init_x, init_q, init_sp, init_sys = list(s.x), list(s.q), s.sp, dict(s.sys)
    pre = [init_sp & 15 == 0]
    for k in ("fpcr", "fpsr", "spsr_el1", "esr_el1"):          # architecturally 32-bit
        pre.append(z3.Extract(63, 32, init_sys[k]) == 0)
    try:
        t = A.step(s, mn, ops, sysreg)
    except A.Unsupported as e:
        return [f"hand-written semantics: {e}"]
    if t and t[0] == "eret":
        return check_eret(paths)
    if t and t[0] in ("b", "bl", "ret"):
        return check_branch(t, paths, addr)

    log = []
    for kind, a, n, v in s.mem.log:
        if n == 16:                    # the model performs a 128-bit access as two 64-bit ones
            log += [(kind, a, 8, z3.Extract(63, 0, v)), (kind, a + 8, 8, z3.Extract(127, 64, v))]
        else:
            log.append((kind, a, n, v))
    s.mem.log = log
    ok_paths = [p for p in paths if not p.fault]
    if not ok_paths:
        return ["model: no path completes without an exception"]
    sat_any = False
    for p in ok_paths:
        sv = z3.Solver()
        sv.set("timeout", 60000)
        sv.add(*p.cons, *pre)
        # Core assumptions: running at EL1 on SP_EL1.
        # Same inputs on both sides.
        for reg, val in p.reads.items():
            if reg == "_V" and isinstance(val, list):
                for i, el in enumerate(val):
                    if z3.is_bv(el):
                        sv.add(el == init_q[i])
                continue
            if val is None or not z3.is_bv(val):
                continue
            m = SAIL_X.match(reg)
            if m and int(m.group(1)) < 31:
                sv.add(val == init_x[int(m.group(1))])
            elif SAIL_V.match(reg):
                sv.add(val == init_q[int(SAIL_V.match(reg).group(1))])
            elif reg == "SP_EL1":
                sv.add(val == init_sp)
            elif reg in sysnames and reg != "SP_EL1":
                k = [a for a, b in SYS.items() if b == reg][0]
                sv.add(val == z3.ZeroExt(val.size() - 64, init_sys[k]) if val.size() > 64 else
                       z3.Extract(val.size() - 1, 0, init_sys[k]) == val)
        # Memory reads bind to the same value on both sides.
        sail_r = [m_ for m_ in p.mem if m_[0] == "r"]
        mine_r = [m_ for m_ in s.mem.log if m_[0] == "r"]
        if len(sail_r) != len(mine_r):
            problems.append(f"{len(sail_r)} memory reads in the model, {len(mine_r)} in the hand-written version")
            continue
        for (_, pa, size, rv, val), (_, a, n, v) in zip(sail_r, mine_r):
            sv.add(pa == z3.Extract(55, 0, a))
            if size is not None and size != n:
                problems.append(f"read size {size} in the model, {n} in the hand-written version")
            sv.add(ev_bind(p, rv) == v) if ev_bind(p, rv) is not None else None
        if sv.check() == z3.unsat:
            continue                      # this path cannot happen under the core's assumptions
        sat_any = True
        diffs = []

        def differ(what, sail, mine):
            if sail is None or mine is None:
                problems.append(f"{what}: cannot compare")
                return
            if sail.size() != mine.size():
                mine = z3.Extract(sail.size() - 1, 0, mine) if sail.size() < mine.size() else z3.ZeroExt(sail.size() - mine.size(), mine)
            sv.push()
            sv.add(sail != mine)
            r = sv.check()
            sv.pop()
            if r != z3.unsat:
                problems.append(f"{what} differs ({'counterexample' if r == z3.sat else 'unknown'})")

        mine_w = {}
        for i in range(31):
            if not s.x[i].eq(init_x[i]):
                mine_w[f"R{i}"] = s.x[i]
        for i in range(32):
            if not s.q[i].eq(init_q[i]):
                mine_w[f"V{i}"] = s.q[i]
        if not s.sp.eq(init_sp):
            mine_w["SP_EL1"] = s.sp
        for k, reg in SYS.items():
            if not s.sys[k].eq(init_sys[k]):
                mine_w[reg] = s.sys[k]
        sail_w = {r: v for r, v in p.writes.items()
                  if r not in ("_PC", "__PC_changed", "SEE", "__unconditional", "PSTATE", "__currentInstrLength")}
        sail_w = {r: v for r, v in sail_w.items() if not r.startswith(("__", "CFG_", "_"))}
        for r in sorted(set(sail_w) | set(mine_w)):
            if r not in mine_w:
                problems.append(f"the model writes {r}, the hand-written version does not")
            elif r not in sail_w:
                problems.append(f"the hand-written version writes {r}, the model does not")
            else:
                differ(r, sail_w[r], mine_w[r])
        sail_wm = [m_ for m_ in p.mem if m_[0] == "w"]
        mine_wm = [m_ for m_ in s.mem.log if m_[0] == "w"]
        if len(sail_wm) != len(mine_wm):
            problems.append(f"{len(sail_wm)} memory writes in the model, {len(mine_wm)} in the hand-written version")
        else:
            for (_, pa, size, _, val), (_, a, n, v) in zip(sail_wm, mine_wm):
                differ("write address", pa, z3.Extract(55, 0, a))
                if size is not None and size != n:
                    problems.append(f"write size {size} in the model, {n} in the hand-written version")
                if isinstance(val, tuple) and val and val[0] == "Some":
                    differ("write value", val[1], v)
        if len(problems) > 12:
            break
    if not sat_any and not problems:
        problems.append("every model path is excluded by the assumptions (check would be vacuous)")
    return problems


def ev_bind(p, name):
    return p.env.get(name)


def check_branch(t, paths, addr):
    """b: the model's target is the instruction's address plus the same offset."""
    problems = []
    for p in [p for p in paths if not p.fault]:
        if p.branch is None:
            continue
        pc = p.reads.get("_PC")
        sv = z3.Solver()
        sv.add(*p.cons)
        want = t[1]
        if t[0] == "ret":
            reg = p.reads.get("R30")
            if reg is not None:
                sv.add(reg == z3.BitVec("x30", 64))
            want = z3.BitVec("x30", 64)
        else:
            want = pc + z3.BitVecVal((want - addr) % (1 << 64), 64)
        sv.add(p.branch != want)
        if sv.check() != z3.unsat:
            problems.append("branch target differs")
    return problems


def check_eret(paths):
    """eret with SPSR holding only NZCV lands at EL0t, AArch64, at ELR_EL1."""
    problems, checked = [], 0
    for p in paths:
        if p.fault:
            continue
        sv = z3.Solver()
        sv.set("timeout", 60000)
        sv.add(*p.cons)
        spsr, elr = p.reads.get("SPSR_EL1"), p.reads.get("ELR_EL1")
        if spsr is None or elr is None or "PSTATE" not in p.writes or p.branch is None:
            continue
        sv.add(z3.Extract(27, 0, spsr) == 0)          # only NZCV (bits 31:28) may be set
        st = p.writes["PSTATE"]
        want = [("PC", p.branch == elr)]
        for field, val in (("EL", z3.BitVecVal(0, 2)), ("nRW", z3.BitVecVal(0, 1)), ("SP", z3.BitVecVal(0, 1)),
                           ("D", z3.BitVecVal(0, 1)), ("A", z3.BitVecVal(0, 1)), ("I", z3.BitVecVal(0, 1)),
                           ("F", z3.BitVecVal(0, 1))):
            if field in st:
                want.append((field, st[field] == val))
        for field, bit in (("N", 31), ("Z", 30), ("C", 29), ("V", 28)):
            if field in st:
                want.append((field, st[field] == z3.Extract(bit, bit, spsr)))
        if sv.check() != z3.sat:
            continue
        checked += 1
        for what, c in want:
            sv.push()
            sv.add(z3.Not(c))
            if sv.check() != z3.unsat:
                problems.append(f"eret: {what} is not as the proof assumes")
            sv.pop()
    if not checked:
        problems.append("eret: no model path was checked")
    return problems


def work(args):
    w, a, cache = args
    mn, ops, _ = A.decode(w, a)
    try:
        pr = check_word(w, a, cache, None)
    except (A.Unsupported, z3.Z3Exception) as e:
        pr = [str(e)]
    return w, a, f"{mn} {', '.join(ops)}", pr


def selftest(syms, read, cache):
    """The check must notice wrong hand-written semantics: perturb `step` and require a disagreement."""
    real = A.step

    def patched(f, pred, change):
        def g(st, mn, ops, sysreg):
            if pred(mn, ops, sysreg):
                mn, ops, sysreg = change(mn, ops, sysreg)
            return f(st, mn, ops, sysreg)
        return g
    cases = [
        ("and with the wrong mask", lambda m, o, r: m == "and",
         lambda m, o, r: (m, [o[0], o[1], "#" + str(A.imm(o[2]) ^ 0x10000000)], r)),
        ("msr spsr_el1 writes elr_el1", lambda m, o, r: m == "msr" and r == "spsr_el1",
         lambda m, o, r: (m, o, "elr_el1")),
        ("mrs fpcr reads fpsr", lambda m, o, r: m == "mrs" and r == "fpcr", lambda m, o, r: (m, o, "fpsr")),
        ("ldp reads the wrong offset", lambda m, o, r: m == "ldp" and o[0] == "x2" and o[2] == "[x0, #0x10]",
         lambda m, o, r: (m, o[:2] + ["[x0, #0x18]"], r)),
        ("stp stores the registers swapped", lambda m, o, r: m == "stp" and o[0] == "x19",
         lambda m, o, r: (m, [o[1], o[0]] + o[2:], r)),
        ("ldp q loads the halves swapped", lambda m, o, r: m == "ldp" and o[0] == "q0",
         lambda m, o, r: (m, [o[1], o[0]] + o[2:], r)),
        ("add with the wrong immediate", lambda m, o, r: m == "add" and o[0] == "x1",
         lambda m, o, r: (m, o[:2] + ["#0x121"], r)),
        ("sub sp adjusts the wrong way", lambda m, o, r: m == "sub" and o[0] == "sp",
         lambda m, o, r: ("add", o, r)),
    ]
    words = {}
    for a in range(syms["run_user"], syms["core_trap"], 4):
        w = struct.unpack("<I", read(a, 4))[0]
        words.setdefault(w, a)
    missed = 0
    for name, pred, change in cases:
        caught = False
        for w, a in words.items():
            m, o, r = A.decode(w, a)
            if not pred(m, o, r):
                continue
            A.step = patched(real, pred, change)
            try:
                caught = bool(check_word(w, a, cache, None))
            except (A.Unsupported, z3.Z3Exception):
                caught = True
            finally:
                A.step = real
            break
        print(("caught " if caught else "MISSED ") + name)
        missed += not caught
    return missed


def main():
    args = sys.argv[1:]
    selftest_only = "--selftest" in args
    args = [a for a in args if a != "--selftest"]
    cache = "isla-cache"
    if "--cache" in args:
        i = args.index("--cache")
        cache = args[i + 1]
        del args[i:i + 2]
    path = args[0]
    os.makedirs(cache, exist_ok=True)
    syms, read = A.load_elf(path)
    if selftest_only:
        sys.exit(1 if selftest(syms, read, cache) else 0)
    lo, hi = syms["run_user"], syms["core_trap"]
    words = {}
    for a in range(lo, hi, 4):
        w = struct.unpack("<I", read(a, 4))[0]
        words.setdefault(w, a)
    items = [(w, a) for w, a in sorted(words.items(), key=lambda kv: kv[1]) if w != A.NOP]
    bad = 0
    with multiprocessing.Pool() as pool:
        for w, a, text, pr in pool.imap(work, [(w, a, cache) for w, a in items]):
            print(("ok   " if not pr else "FAIL ") + f"{w:08x}  {text}")
            for x in pr[:4]:
                print("       ", x)
            bad += bool(pr)
    print(f"isla check: {len(items) - bad} of {len(items)} distinct instructions agree with the Sail model")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
