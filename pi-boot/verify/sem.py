"""Symbolic semantics for the AArch64 subset the loader uses.

Instructions are decoded from the assembled loader with Capstone and
executed on Z3 terms. The same code runs on concrete values in
difftest.py, which compares it with Unicorn (QEMU's CPU core) on every
instruction word in the binary.

Anything outside the subset raises Unsupported, so the verifier cannot
silently skip an instruction.
"""
import re
import z3

BV64 = z3.BitVecSort(64)
BV8 = z3.BitVecSort(8)
MEM = z3.ArraySort(BV64, BV8)


class Unsupported(Exception):
    pass


def V(x, bits=64):
    return z3.BitVecVal(x, bits)


class State:
    """Machine state: x0..x30, sp, NZCV, memory, current EL, system
    registers, pc (offset from the loader base B), path condition, and a
    trace of ordering-relevant events (stores, barriers, msr)."""

    def __init__(self):
        self.x = [None] * 31
        self.sp = None
        self.n = self.z = self.c = self.v = None
        self.mem = None
        self.el = None          # BitVec(2)
        self.sys = {}
        self.pc = 0
        self.pcond = []
        self.events = []
        self.ctx = {}           # loop contexts (verifier bookkeeping)
        self.skip_cut = False
        self.path = []          # labels visited, for error messages

    def copy(self):
        s = State()
        s.x = list(self.x)
        s.sp = self.sp
        s.n, s.z, s.c, s.v = self.n, self.z, self.c, self.v
        s.mem = self.mem
        s.el = self.el
        s.sys = dict(self.sys)
        s.pc = self.pc
        s.pcond = list(self.pcond)
        s.events = list(self.events)
        s.ctx = dict(self.ctx)
        s.skip_cut = self.skip_cut
        s.path = list(self.path)
        return s


def load(mem, addr, nbytes):
    parts = [z3.Select(mem, addr + i) for i in reversed(range(nbytes))]
    return parts[0] if nbytes == 1 else z3.Concat(*parts)


def store(mem, addr, val, nbytes):
    for i in range(nbytes):
        mem = z3.Store(mem, addr + i, z3.Extract(8 * i + 7, 8 * i, val))
    return mem


# ---- operand parsing -------------------------------------------------------

REG = re.compile(r"^(x|w)(\d+)$")


def parse_imm(s):
    s = s.strip()
    if not s.startswith("#"):
        raise Unsupported("immediate expected: " + s)
    return int(s[1:], 0)


def split_ops(op_str):
    """Split on commas outside brackets."""
    out, depth, cur = [], 0, ""
    for ch in op_str:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def is_reg(s):
    return bool(REG.match(s)) or s in ("xzr", "wzr", "sp")


def reg_width(s):
    return 32 if s.startswith("w") else 64


def read_reg(st, s):
    if s in ("xzr",):
        return V(0)
    if s == "wzr":
        return V(0, 32)
    if s == "sp":
        if st.sp is None:
            raise Unsupported("sp read before write")
        return st.sp
    m = REG.match(s)
    if not m:
        raise Unsupported("register expected: " + s)
    v = st.x[int(m.group(2))]
    return z3.Extract(31, 0, v) if m.group(1) == "w" else v


def write_reg(st, s, val):
    if s in ("xzr", "wzr"):
        return
    if s == "sp":
        st.sp = val
        return
    m = REG.match(s)
    if not m:
        raise Unsupported("register expected: " + s)
    if m.group(1) == "w":
        val = z3.ZeroExt(32, val)
    st.x[int(m.group(2))] = z3.simplify(val)


def shifted(val, sh):
    kind, amt = sh.split()
    amt = parse_imm(amt)
    if kind == "lsl":
        return val << amt
    if kind == "lsr":
        return z3.LShR(val, amt)
    raise Unsupported("shift " + sh)


def operand2(st, ops, width):
    """Third operand: #imm [, lsl #n] or reg [, shift]."""
    a = ops[0]
    if a.startswith("#"):
        imm = parse_imm(a)
        if len(ops) > 1:
            kind, amt = ops[1].split()
            if kind != "lsl":
                raise Unsupported(ops[1])
            imm <<= parse_imm(amt)
        return V(imm & ((1 << width) - 1), width)
    val = read_reg(st, a)
    if val.size() != width:
        raise Unsupported("width mismatch")
    if len(ops) > 1:
        val = shifted(val, ops[1])
    return val


def set_sub_flags(st, a, b):
    r = a - b
    w = a.size()
    st.n = z3.Extract(w - 1, w - 1, r) == 1
    st.z = r == 0
    st.c = z3.UGE(a, b)
    st.v = z3.Extract(w - 1, w - 1, (a ^ b) & (a ^ r)) == 1


def set_logic_flags(st, r):
    w = r.size()
    st.n = z3.Extract(w - 1, w - 1, r) == 1
    st.z = r == 0
    st.c = z3.BoolVal(False)
    st.v = z3.BoolVal(False)


def cond(st, cc):
    table = {
        "eq": lambda: st.z,
        "ne": lambda: z3.Not(st.z),
        "hs": lambda: st.c,
        "lo": lambda: z3.Not(st.c),
        "hi": lambda: z3.And(st.c, z3.Not(st.z)),
        "ls": lambda: z3.Not(z3.And(st.c, z3.Not(st.z))),
    }
    if cc not in table:
        raise Unsupported("condition " + cc)
    if st.z is None:
        raise Unsupported("flags read before write")
    return table[cc]()


def mem_operand(st, s):
    """[base], [base, #imm], [base, xidx], [base, xidx, lsl #n]"""
    if not (s.startswith("[") and s.endswith("]")):
        raise Unsupported("memory operand " + s)
    parts = [p.strip() for p in s[1:-1].split(",")]
    base = read_reg(st, parts[0])
    if len(parts) == 1:
        return base
    if parts[1].startswith("#"):
        if len(parts) != 2:
            raise Unsupported(s)
        return base + parse_imm(parts[1])
    idx = read_reg(st, parts[1])
    if idx.size() != 64:
        raise Unsupported("extended index " + s)
    if len(parts) == 3:
        idx = shifted(idx, parts[2])
    return base + idx


# System registers: the minimum EL that may access each one.
SYSREG_EL = {
    "mpidr_el1": 1, "midr_el1": 1, "currentel": 1,
    "sctlr_el1": 1, "cpacr_el1": 1, "mair_el1": 1, "tcr_el1": 1, "ttbr0_el1": 1,
    "hcr_el2": 2, "cnthctl_el2": 2, "cntvoff_el2": 2, "cptr_el2": 2, "hstr_el2": 2,
    "vpidr_el2": 2, "vmpidr_el2": 2, "spsr_el2": 2, "elr_el2": 2,
    "scr_el3": 3, "spsr_el3": 3, "elr_el3": 3,
}
READ_ONLY = {"mpidr_el1", "midr_el1", "currentel"}


class Insn:
    def __init__(self, addr, mnemonic, op_str, raw):
        self.addr = addr
        self.mn = mnemonic
        self.ops = split_ops(op_str)
        self.op_str = op_str
        self.raw = raw

    def __repr__(self):
        return f"{self.addr:#x}: {self.mn} {self.op_str}"


def execute(st, ins, B, check):
    """Execute one instruction on `st` (modified in place).

    Returns one of
      ("next",)                 fall through to pc+4
      ("jump", target_off)      direct branch
      ("cond", boolref, target) conditional branch
      ("eret", spsr, elr)       exception return
      ("br", target_value)      indirect branch (leaves the loader)
    `check(cond, what)` is called for each side condition (alignment,
    access permissions) that must hold for the instruction to execute.
    """
    mn, ops = ins.mn, ins.ops

    if mn == "mov":
        d, s = ops
        if d == "sp":
            write_reg(st, d, read_reg(st, s))
        elif s.startswith("#"):
            w = reg_width(d)
            write_reg(st, d, V(parse_imm(s) & ((1 << w) - 1), w))
        else:
            write_reg(st, d, read_reg(st, s))
    elif mn == "movk":
        d = ops[0]
        w = reg_width(d)
        imm = parse_imm(ops[1])
        sh = parse_imm(ops[2].split()[1]) if len(ops) > 2 else 0
        old = read_reg(st, d)
        mask = V(((1 << w) - 1) ^ (0xFFFF << sh), w)
        write_reg(st, d, (old & mask) | V(imm << sh, w))
    elif mn in ("add", "and", "orr", "eor"):
        d, a = ops[0], ops[1]
        w = reg_width(d) if d != "sp" else 64
        x = read_reg(st, a)
        y = operand2(st, ops[2:], w)
        r = {"add": lambda: x + y, "and": lambda: x & y,
             "orr": lambda: x | y, "eor": lambda: x ^ y}[mn]()
        write_reg(st, d, r)
    elif mn == "cmp":
        a = read_reg(st, ops[0])
        set_sub_flags(st, a, operand2(st, ops[1:], a.size()))
    elif mn == "tst":
        a = read_reg(st, ops[0])
        set_logic_flags(st, a & operand2(st, ops[1:], a.size()))
    elif mn == "lsl":
        write_reg(st, ops[0], read_reg(st, ops[1]) << parse_imm(ops[2]))
    elif mn == "ubfx":
        s = read_reg(st, ops[1])
        lsb, width = parse_imm(ops[2]), parse_imm(ops[3])
        write_reg(st, ops[0], z3.ZeroExt(s.size() - width, z3.Extract(lsb + width - 1, lsb, s)))
    elif mn == "neg":
        write_reg(st, ops[0], -read_reg(st, ops[1]))
    elif mn == "mvn":
        write_reg(st, ops[0], ~read_reg(st, ops[1]))
    elif mn in ("ldr", "ldrb", "str", "strb"):
        rt = ops[0]
        if len(ops) != 2:
            raise Unsupported("writeback addressing")
        addr = z3.simplify(mem_operand(st, ops[1]))
        size = 1 if mn.endswith("b") else reg_width(rt) // 8
        if size > 1:
            check(addr & (size - 1) == 0, f"aligned {size}-byte access at {ins}")
        if mn.startswith("ldr"):
            val = load(st.mem, addr, size)
            if mn == "ldrb":
                val = z3.ZeroExt(32 if rt.startswith("w") else 56, val)
            write_reg(st, rt, val)
        else:
            val = read_reg(st, rt)
            if mn == "strb":
                val = z3.Extract(7, 0, val)
            check.store(addr, size, ins)
            st.mem = store(st.mem, addr, val, size)
            st.events.append(("store", ins.addr))
    elif mn == "adr":
        write_reg(st, ops[0], B + parse_imm(ops[1]))
    elif mn == "b":
        return ("jump", parse_imm(ops[0]))
    elif mn.startswith("b."):
        return ("cond", cond(st, mn[2:]), parse_imm(ops[0]))
    elif mn in ("cbz", "cbnz"):
        r = read_reg(st, ops[0])
        c = r == 0 if mn == "cbz" else r != 0
        return ("cond", c, parse_imm(ops[1]))
    elif mn == "br":
        return ("br", read_reg(st, ops[0]))
    elif mn == "mrs":
        name = ops[1]
        if name not in SYSREG_EL:
            raise Unsupported("sysreg " + name)
        check(z3.UGE(st.el, SYSREG_EL[name]), f"{name} readable at current EL ({ins})")
        if name == "currentel":
            write_reg(st, ops[0], z3.ZeroExt(60, st.el) << 2)
        else:
            write_reg(st, ops[0], st.sys[name])
    elif mn == "msr":
        name = ops[0]
        if name not in SYSREG_EL or name in READ_ONLY:
            raise Unsupported("sysreg write " + name)
        check(z3.UGE(st.el, SYSREG_EL[name]), f"{name} writable at current EL ({ins})")
        st.sys[name] = z3.simplify(read_reg(st, ops[1]))
        st.events.append(("msr", name, st.sys[name]))
    elif mn == "eret":
        return ("eret",)
    elif mn in ("isb", "wfe") or (mn == "dsb" and ops == ["sy"]) \
            or (mn == "ic" and ops == ["iallu"]) or (mn == "tlbi" and ops == ["vmalle1"]):
        st.events.append((mn,))
    else:
        raise Unsupported(f"instruction {ins}")
    return ("next",)


class NoCheck:
    """Side-condition sink for concrete runs."""

    def __call__(self, c, what):
        pass

    def store(self, addr, size, ins):
        pass
