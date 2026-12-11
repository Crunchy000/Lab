#!/usr/bin/env python3
"""Machine-checked proof of the ring 3 entry and exit code of the x86-64 core,
on the linked binary. (tests/asm_proof.py, for this processor.)

usage: asm_proof_x86.py [--mutants] path/to/core.elf

The isolation proofs in `src/mmu_x86.rs` say what a process can reach once
it runs in ring 3 with its own registers. This checks the assembly that
gets it there and back: `run_user`, `syscall_entry`, `trap_common` and the
256 stubs the IDT points at, all in `guest/asm/x86_user.S`. The machine
code is decoded from the ELF the core is built into (Capstone, independent
of the LLVM assembler that produced it) and executed on Z3 terms for every
value of every register, of memory and of the saved context. Z3 proves
each obligation below.

Entry (run_user from its first instruction to `iretq`), for every ctx:
  E1. The frame `iretq` takes holds: the user code segment (0x23) and the
      user stack segment (0x1b), both ring 3; flags that are ctx's
      arithmetic flags and direction flag and nothing else of ctx's, with
      interrupts on, I/O privilege 0 and no trap, nested-task, resume,
      virtual-8086 or alignment-check flag; ctx's stack pointer; and
      ctx's instruction pointer made canonical (bits 63..47 alike), so
      the `iretq` cannot fault in ring 0 whatever ctx holds.
  E2. rax, rbx, rcx, rdx, rsi, rdi, rbp and r8..r15 hold exactly the
      values saved in ctx; the x87 and SSE state is loaded from ctx's
      FXSAVE area; the one MSR written is the FS base (0xc000_0100), with
      ctx's value made canonical (so the `wrmsr` cannot fault); and the
      active GS base at the `iretq` is the program's, the core's own
      waiting in IA32_KERNEL_GS_BASE.
  E3. Memory is written only inside run_user's own 88 bytes of stack and
      in the first two fields of this core's record: its stack pointer
      (gs:[0], the value the exits load) and ctx's address (gs:[8]).

Exit by `syscall` (from `syscall_entry`, after the program ran with
arbitrary registers), continuing the same symbolic run:
  X1. ctx holds every register of the program: rax, rbx, rdx, rsi, rdi,
      rbp, rsp, r8..r15, its instruction pointer and flags (which the
      processor left in rcx and r11, taking those two registers' own
      values: that is `syscall`), and the x87 and SSE state.
  X2. run_user returns to its caller, at the address the caller's `call`
      pushed, with rbx, rbp, r12..r15 and the stack pointer as the caller
      had them (the System V ABI), rax = 256, the core's GS base active
      and the direction flag clear.
  X3. Memory is written only inside ctx, the frame, and the scratch field
      of this core's record (gs:[16]). Nothing is written through the
      program's stack pointer.

Exit by an interrupt or exception in ring 3, through each of the 256 stubs
(`trap_stubs + 16 * n`), with the frame the processor pushes for vector n
on the stack the TSS names (ss, rsp, rflags, cs, rip, and an error code
for the vectors that have one):
  T1. ctx holds every register of the program (all sixteen, the
      instruction pointer and the flags from the processor's frame), the
      x87 and SSE state, the vector n, the error code (0 where the
      processor pushes none) and CR2.
  T2. run_user returns to its caller as in X2, with rax = n, and with the
      direction flag clear WHATEVER THE PROGRAM LEFT IN IT: an interrupt
      does not clear it, and the core's compiled code would run its
      copies backwards (the hole this proof was written to close, found
      while writing it). For n >= 32 (an interrupt), n is left in
      gs:[24] for the core to take.
  T3. Memory is written only inside ctx, the 64 bytes of the entry stack
      under the processor's frame, and gs:[24] (interrupts only).

The same stubs when the core itself was interrupted (cs is ring 0):
  K1. n >= 32: the vector is left in gs:[24], every register and the GS
      base are as they were, and the `iretq` returns to the interrupted
      instruction with the same stack and segments and with the same
      flags but interrupts off. Nothing else is written above the
      processor's frame.
  K2. n < 32, an exception of the core's own: `core_fault(n, error code,
      rip, CR2, rsp)` is called on an aligned stack, and what follows the
      call is `hlt` in a loop.
  K3. n = 2 (NMI), wherever it came from: no register changes, GS is
      neither swapped nor used, and the `iretq` takes the processor's
      frame unchanged.

`trap_stubs_end - trap_stubs` is 256 * 16.

Assumptions: the processor (that an interrupt or exception pushes that
frame, with an error code for vectors 8, 10..14, 17, 21, 29 and 30 only,
and clears IF; that `syscall` leaves the return address in rcx and the
flags in r11); what `user::init` sets up in Rust (the IDT's 256 interrupt
gates at the stubs, the TSS stacks, IA32_LSTAR = `syscall_entry`,
IA32_FMASK clearing IF, DF, TF, NT, AC and IOPL, the program's GS base in
IA32_KERNEL_GS_BASE); that a program cannot write the core's memory (the
tables' proof), cannot write the GS bases or run `swapgs` (CR4.FSGSBASE is
off, `cpu_setup`) and cannot write debug registers; that the core runs
with interrupts off except where it lets one in with its own GS base
active (`irq_window`, `wait_for_interrupt`); that ctx, the frame, the
core's record and the entry stacks do not overlap (statics and stacks);
and that ctx's FXSAVE area holds what `fxsave64` put there or the image a
thread starts with, so that `fxrstor64` does not fault.

The instruction semantics (`step`) are written by hand for the 25 or so
instructions this code uses; anything else is refused, not guessed. They
are not yet checked against a vendor model (the Arm proof's are, against
Sail).

--mutants: replace each instruction of the checked code by nops, one at a
time, and require the proof to fail for every one.
"""
import struct
import sys

import capstone
import capstone.x86 as cx
import z3

CTX_SIZE = 688          # size_of::<Ctx>(), a const assert in arch/x86_64_user.rs
REGS = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"] + [f"r{i}" for i in range(8, 16)]
OFF = {r: 8 * i for i, r in enumerate(REGS)}
OFF.update(rip=128, rflags=136, fs=144, vector=152, error=160, cr2=168, fx=176)
R32 = {"eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx", "esi": "rsi", "edi": "rdi", "ebp": "rbp",
       **{f"r{i}d": f"r{i}" for i in range(8, 16)}}
SAVED = ["rbx", "rbp", "r12", "r13", "r14", "r15"]       # callee-saved, System V
ERROR_CODE = {8, 10, 11, 12, 13, 14, 17, 21, 29, 30}     # vectors whose frame has one (the processor)
FRAME = 88              # run_user: six registers and the five words `iretq` takes
ENTRY_STACK = 64        # under the processor's frame: error code or 0, the vector, rax
USER_FLAGS = 0xcd5      # CF PF AF ZF SF DF OF
M64 = (1 << 64) - 1


class Unsupported(Exception):
    pass


def BV(x, n=64):
    return z3.BitVecVal(x & ((1 << n) - 1), n)


def load_elf(path):
    """(symbols, read(addr, n)) for a static x86-64 ELF."""
    data = open(path, "rb").read()
    assert data[:4] == b"\x7fELF" and data[4] == 2, "not an ELF64 file"
    assert struct.unpack_from("<H", data, 0x12)[0] == 62, "not an x86-64 binary"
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
            if addr <= a < addr + size:
                return data[off + a - addr: off + min(a + n, addr + size) - addr]
        raise KeyError(f"{a:#x} not in the image")
    return syms, read


MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def decode(read, pc):
    ins = next(MD.disasm(read(pc, 15), pc, 1), None)
    if ins is None:
        raise Unsupported(f"{pc:#x}: not an instruction")
    return ins


# ------------------------------------------------------------ the state --

BASES = {}      # name -> z3 term of a base pointer


def split(a):
    """a = base + constant, for one of the known bases: (name, constant)."""
    for name, b in BASES.items():
        d = z3.simplify(a - b)
        if z3.is_bv_value(d):
            v = d.as_long()
            return name, v - (1 << 64) if v >> 63 else v
    raise Unsupported(f"address not base+constant: {z3.simplify(a)}")


class Mem:
    """Memory as slots keyed by (base, offset). A slot never written holds a
    fresh symbol (its value on entry). Every access in the checked code is
    base + constant; a read may take the low bytes of a slot (the machine
    is little-endian), and anything else that overlaps is refused."""

    def __init__(self):
        self.w = {}                # (base, off) -> (size, value)
        self.fresh = {}

    def clash(self, k, n):
        return any(b == k[0] and o != k[1] and o < k[1] + n and k[1] < o + sz for (b, o), (sz, _) in self.w.items())

    def read(self, a, n):
        k = split(a)
        if k in self.w:
            sz, v = self.w[k]
            if n > sz:
                raise Unsupported(f"read past the slot at {k}")
            return v if n == sz else z3.Extract(8 * n - 1, 0, v)
        if self.clash(k, n):
            raise Unsupported(f"read across slots at {k}")
        if k not in self.fresh:
            self.fresh[k] = z3.BitVec(f"m_{k[0]}_{k[1]}", 8 * n)
        v = self.fresh[k]
        if v.size() != 8 * n:
            raise Unsupported(f"mixed access sizes at {k}")
        return v

    def write(self, a, v, n):
        k = split(a)
        if self.clash(k, n) or (k in self.w and self.w[k][0] != n):
            raise Unsupported(f"overlapping slots at {k}")
        self.w[k] = (n, v)

    def copy(self):
        m = Mem()
        m.w, m.fresh = dict(self.w), self.fresh
        return m


class State:
    def __init__(self, tag, mem):
        self.r = {r: z3.BitVec(f"{tag}_{r}", 64) for r in REGS}
        self.zf = self.cf = None                # None: not known (an instruction left them undefined here)
        self.df = z3.Bool(f"{tag}_df")
        self.gs = z3.BitVec(f"{tag}_gs", 64)    # the active GS base
        self.kgs = z3.BitVec(f"{tag}_kgs", 64)  # IA32_KERNEL_GS_BASE
        self.cr2 = z3.BitVec(f"{tag}_cr2", 64)
        self.fx = z3.BitVec(f"{tag}_fx", 4096)
        self.msrs = []
        self.swaps = 0
        self.gs_used = False
        self.mem = mem
        # CR3 and `invlpg`: refused in the entry code, which has no
        # business with them; tests/mmu_asm_proof_x86.py turns this on.
        self.mmu = False
        self.cr3 = z3.BitVec(f"{tag}_cr3", 64)
        self.cr3_writes = []
        self.invlpgs = []


# -------------------------------------------------------- one instruction --

def address(s, ins, o):
    m = o.mem
    if m.index:
        raise Unsupported(f"{ins.address:#x}: indexed address")
    a = BV(m.disp)
    if m.base:
        b = ins.reg_name(m.base)
        if b not in s.r:
            raise Unsupported(f"{ins.address:#x}: base {b}")
        a = s.r[b] + a
    if m.segment:
        if ins.reg_name(m.segment) != "gs":
            raise Unsupported(f"{ins.address:#x}: segment")
        s.gs_used = True
        a = s.gs + a
    return a


def get(s, ins, o, n=None):
    """The operand's value, `n` bytes wide for an immediate."""
    if o.type == cx.X86_OP_REG:
        r = ins.reg_name(o.reg)
        if r in s.r:
            return s.r[r]
        if r in R32:
            return z3.Extract(31, 0, s.r[R32[r]])
        if r == "cr2":
            return s.cr2
        if r == "cr3" and s.mmu:
            return s.cr3
        raise Unsupported(f"{ins.address:#x}: register {r}")
    if o.type == cx.X86_OP_IMM:
        return BV(o.imm, 8 * (n or o.size))
    if o.type == cx.X86_OP_MEM:
        return s.mem.read(address(s, ins, o), o.size)
    raise Unsupported(f"{ins.address:#x}: operand")


def put(s, ins, o, v):
    if o.type == cx.X86_OP_REG:
        r = ins.reg_name(o.reg)
        if r in s.r and v.size() == 64:
            s.r[r] = v
        elif r in R32 and v.size() == 32:
            s.r[R32[r]] = z3.ZeroExt(32, v)     # a 32-bit result clears the upper half
        elif r == "cr3" and s.mmu and v.size() == 64:
            s.cr3 = v
            s.cr3_writes.append(v)
        else:
            raise Unsupported(f"{ins.address:#x}: write to {r}")
    elif o.type == cx.X86_OP_MEM and v.size() == 8 * o.size:
        s.mem.write(address(s, ins, o), v, o.size)
    else:
        raise Unsupported(f"{ins.address:#x}: destination")


def push(s, v):
    s.r["rsp"] = s.r["rsp"] - 8
    s.mem.write(s.r["rsp"], v, 8)


def pop(s):
    v = s.mem.read(s.r["rsp"], 8)
    s.r["rsp"] = s.r["rsp"] + 8
    return v


def decide(pre, cond, at):
    """Is the branch taken? It must be the same for every state `pre` allows."""
    if cond is None:
        raise Unsupported(f"{at:#x}: branch on flags no instruction defined")
    c = z3.simplify(cond)
    if z3.is_true(c) or z3.is_false(c):
        return z3.is_true(c)
    for want, goal in ((True, z3.Not(c)), (False, c)):
        sv = z3.Solver()
        sv.add(*pre, goal)
        if sv.check() == z3.unsat:
            return want
    raise Unsupported(f"{at:#x}: branch not decided by the case")


def step(s, ins, pre):
    """Execute one instruction. None: go on to the next; else a transfer."""
    mn, ops = ins.mnemonic, list(ins.operands)
    if mn == "nop":
        return None
    if mn == "mov" and len(ops) == 2:
        put(s, ins, ops[0], get(s, ins, ops[1], ops[0].size))
    elif mn == "push" and len(ops) == 1:
        v = get(s, ins, ops[0], 8)              # an immediate is sign-extended to 64 bits (Capstone's value is)
        if v.size() != 64:
            raise Unsupported(f"{ins.address:#x}: push of {v.size()} bits")
        push(s, v)
    elif mn == "pop" and len(ops) == 1:
        put(s, ins, ops[0], pop(s))
    elif mn in ("and", "or", "add") and len(ops) == 2:
        a, b = get(s, ins, ops[0]), get(s, ins, ops[1], ops[0].size)
        put(s, ins, ops[0], {"and": a & b, "or": a | b, "add": a + b}[mn])
        s.zf = s.cf = None
    elif mn in ("shl", "shr", "sar") and len(ops) == 2 and ops[1].type == cx.X86_OP_IMM:
        a = get(s, ins, ops[0])
        k = BV(ops[1].imm & (a.size() - 1), a.size())
        put(s, ins, ops[0], {"shl": a << k, "shr": z3.LShR(a, k), "sar": a >> k}[mn])
        s.zf = s.cf = None
    elif mn == "cmp" and len(ops) == 2:
        a, b = get(s, ins, ops[0]), get(s, ins, ops[1], ops[0].size)
        s.zf, s.cf = a == b, z3.ULT(a, b)
    elif mn == "test" and len(ops) == 2:
        a, b = get(s, ins, ops[0]), get(s, ins, ops[1], ops[0].size)
        s.zf, s.cf = (a & b) == 0, z3.BoolVal(False)
    elif mn in ("je", "jb") and len(ops) == 1 and ops[0].type == cx.X86_OP_IMM:
        if decide(pre, s.zf if mn == "je" else s.cf, ins.address):
            return ("jmp", ops[0].imm & M64)
    elif mn == "jmp" and len(ops) == 1 and ops[0].type == cx.X86_OP_IMM:
        return ("jmp", ops[0].imm & M64)
    elif mn == "call" and len(ops) == 1 and ops[0].type == cx.X86_OP_IMM:
        return ("call", ops[0].imm & M64, ins.address + ins.size)
    elif mn == "ret" and not ops:
        return ("ret", pop(s))
    elif mn == "iretq":
        f = {k: s.mem.read(s.r["rsp"] + 8 * i, 8) for i, k in enumerate(("rip", "cs", "rflags", "rsp", "ss"))}
        return ("iretq", f)
    elif mn == "hlt":
        return ("hlt", ins.address, ins.address + ins.size)
    elif mn == "swapgs":
        s.gs, s.kgs = s.kgs, s.gs
        s.swaps += 1
    elif mn == "cld":
        s.df = z3.BoolVal(False)
    elif mn == "wrmsr":
        lo = lambda r: z3.Extract(31, 0, s.r[r])
        s.msrs.append((lo("rcx"), z3.Concat(lo("rdx"), lo("rax"))))
    elif mn == "invlpg" and len(ops) == 1 and s.mmu:
        s.invlpgs.append(address(s, ins, ops[0]))
    elif mn == "fxrstor64" and len(ops) == 1:
        s.fx = s.mem.read(address(s, ins, ops[0]), 512)
    elif mn == "fxsave64" and len(ops) == 1:
        s.mem.write(address(s, ins, ops[0]), s.fx, 512)
    else:
        raise Unsupported(f"{ins.address:#x}: {mn} {ins.op_str}")
    return None


def run(s, pc, fetch, stop, pre, limit=200):
    """Execute from pc until a transfer `stop` accepts; returns it."""
    for _ in range(limit):
        ins = fetch(pc)
        t = step(s, ins, pre) if ins is not None else None
        if t is None:
            pc += fetch.size(pc)
        elif t[0] == "jmp":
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

    def holds(self, goal, pre=()):
        g = z3.simplify(goal) if not isinstance(goal, bool) else z3.BoolVal(goal)
        if z3.is_true(g):
            return z3.unsat
        sv = z3.Solver()
        sv.set("timeout", 60_000)
        sv.add(*self.pre, *pre, z3.Not(g))
        return sv.check()

    def ok(self, what, goal, pre=()):
        r = self.holds(goal, pre)
        if r != z3.unsat:
            self.failed.append(what if r == z3.sat else what + " (unknown)")

    def all(self, goals, pre=()):
        """Many obligations at once; one by one only to name those that fail."""
        both = lambda g: z3.BoolVal(g) if isinstance(g, bool) else g
        if self.holds(z3.And(*[both(g) for _, g in goals]), pre) != z3.unsat:
            for what, g in goals:
                self.ok(what, both(g), pre)


def canonical(v):
    return z3.SignExt(16, z3.Extract(47, 0, v))


def returns(s, t, S, R0, CPU, what):
    """X2/T2 without rax: back in the caller, as the System V ABI has it."""
    g = [(f"{what} returns to the caller", t[1] == s.mem.read(S, 8)),
         (f"{what} restores rsp", s.r["rsp"] == S + 8),
         (f"{what} leaves the core's GS base active", s.gs == CPU),
         (f"{what} returns with the direction flag clear", z3.Not(s.df))]
    return g + [(f"{what} restores {r}", s.r[r] == R0[r]) for r in SAVED]


def stores(s, what, allowed):
    """Every slot written lies where `allowed` says: {base: [(lo, hi), ...]}."""
    return [(f"{what} store to {b}{o:+} is inside what it may write",
             any(lo <= o and o + n <= hi for lo, hi in allowed.get(b, ())))
            for (b, o), (n, _) in s.mem.w.items()]


def prove(syms, fetch, cases=None):
    """The obligations, as a list of the ones that failed (empty: proved).
    `cases`: None for all of them, or a set of ("entry"|"syscall"), ("user", n),
    ("core", n) to prove only those (the entry run is always made: the
    exits continue it)."""
    want = lambda c: cases is None or c in cases
    BASES.clear()
    M0 = Mem()
    e = State("in", M0)
    R0 = dict(e.r)
    S, ctx, CPU, UG = R0["rsp"], R0["rdi"], e.gs, e.kgs
    T, KS, NS = z3.BitVec("entry_stack", 64), z3.BitVec("core_stack", 64), z3.BitVec("nmi_stack", 64)
    BASES.update(ctx=ctx, sp=S, cpu=CPU, ts=T, ks=KS, ns=NS)
    P = Prover([])
    c = lambda off, n=8: M0.read(ctx + off, n)

    # ---- entry ---------------------------------------------------------
    t = run(e, syms["run_user"], fetch, lambda t: t[0] == "iretq", P.pre)
    f = t[1]
    if want("entry"):
        g = [("E1 cs is the user code segment", f["cs"] == 0x23),
             ("E1 ss is the user stack segment", f["ss"] == 0x1b),
             ("E1 flags are ctx's arithmetic and direction flags, interrupts on",
              f["rflags"] == (c(OFF["rflags"]) & USER_FLAGS) | 0x202),
             ("E1 interrupts on", f["rflags"] & 0x200 == 0x200),
             ("E1 I/O privilege 0, no TF, NT, RF, VM, AC, VIF, VIP", f["rflags"] & ~BV(USER_FLAGS | 0x202) == 0),
             ("E1 rsp is ctx's", f["rsp"] == c(OFF["rsp"])),
             ("E1 rip is ctx's, made canonical", f["rip"] == canonical(c(OFF["rip"]))),
             ("E1 rip is canonical", z3.Or(z3.Extract(63, 47, f["rip"]) == 0, z3.Extract(63, 47, f["rip"]) == 0x1ffff)),
             ("E1 the frame is the last thing pushed", e.r["rsp"] == S - FRAME)]
        g += [(f"E2 {r}", e.r[r] == c(OFF[r])) for r in REGS if r != "rsp"]
        g += [("E2 the x87 and SSE state is ctx's", e.fx == c(OFF["fx"], 512)),
              ("E2 one MSR is written", len(e.msrs) == 1),
              ("E2 the program's GS base is active", z3.And(e.gs == UG, e.kgs == CPU)),
              ("E2 one swapgs", e.swaps == 1),
              ("E3 gs:[0] is the stack pointer the exits load", e.mem.read(CPU, 8) == S - 48),
              ("E3 gs:[8] is ctx", e.mem.read(CPU + 8, 8) == ctx)]
        for n, v in e.msrs:
            g += [("E2 the MSR is the FS base", n == 0xc0000100),
                  ("E2 the FS base is ctx's, made canonical", v == canonical(c(OFF["fs"])))]
        g += stores(e, "E3", {"sp": [(-FRAME, 0)], "cpu": [(0, 16)]})
        P.all(g)
    if ("cpu", 0) not in e.mem.w or ("cpu", 8) not in e.mem.w:
        return P.failed + ["E3 gs:[0] and gs:[8] are not both written"]

    def app(tag):
        """A state after the program ran: every register its own, the
        program's GS base active, memory as run_user left it."""
        s = State(tag, e.mem.copy())
        s.kgs = CPU
        return s, dict(s.r), s.fx

    def saved(s, A, AFX, what, special):
        m = lambda off, n=8: s.mem.read(ctx + off, n)
        g = [(f"{what} saves {r}", m(OFF[r]) == A[r]) for r in REGS if r not in special]
        g += [(f"{what} saves {k}", m(OFF[k]) == v) for k, v in special.items()]
        return g + [(f"{what} saves the x87 and SSE state", m(OFF["fx"], 512) == AFX)]

    # ---- exit by syscall -----------------------------------------------
    if want("syscall"):
        s, A, AFX = app("sys")
        s.df = z3.BoolVal(False)                # IA32_FMASK
        t = run(s, syms["syscall_entry"], fetch, lambda t: t[0] == "ret", P.pre)
        g = saved(s, A, AFX, "X1", {"rip": A["rcx"], "rflags": A["r11"]})
        g += returns(s, t, S, R0, CPU, "X2") + [("X2 rax is 256", s.r["rax"] == 256)]
        g += stores(s, "X3", {"ctx": [(0, CTX_SIZE)], "sp": [(-FRAME, 0)], "cpu": [(0, 24)]})
        P.all(g)

    # ---- the stubs -----------------------------------------------------
    stubs = syms["trap_stubs"]
    if syms["trap_stubs_end"] - stubs != 256 * 16:
        P.failed.append("trap_stubs is not 256 stubs of 16 bytes")

    def trap(s, n, base):
        """What the processor does for vector n: its frame on the stack at
        `base`, and the stub's first instruction next."""
        F = {k: z3.BitVec(f"{k}_at_trap", 64) for k in ("ss", "rsp", "rflags", "cs", "rip", "error")}
        s.r["rsp"] = base
        for k in ("ss", "rsp", "rflags", "cs", "rip") + (("error",) if n in ERROR_CODE else ()):
            push(s, F[k])
        return F, stubs + 16 * n

    for n in range(256):
        if n == 2:
            continue
        # From ring 3.
        if want(("user", n)):
            try:
                s, A, AFX = app("app")
                F, pc = trap(s, n, T)
                pre = [F["cs"] & 3 != 0]
                t = run(s, pc, fetch, lambda t: t[0] == "ret", pre)
                what = f"vector {n} from ring 3:"
                g = saved(s, A, AFX, f"T1 {what}",
                          {"rsp": F["rsp"], "rip": F["rip"], "rflags": F["rflags"], "vector": BV(n),
                           "error": F["error"] if n in ERROR_CODE else BV(0), "cr2": s.cr2})
                g += returns(s, t, S, R0, CPU, f"T2 {what}") + [(f"T2 {what} rax is the vector", s.r["rax"] == n)]
                if n >= 32:
                    g.append((f"T2 {what} gs:[24] is the vector",
                              z3.BoolVal(("cpu", 24) in s.mem.w) if ("cpu", 24) not in s.mem.w
                              else s.mem.read(CPU + 24, 8) == n))
                g += stores(s, f"T3 {what}", {"ctx": [(0, CTX_SIZE)], "sp": [(-FRAME, 0)], "ts": [(-40 - ENTRY_STACK, 0)],
                                              "cpu": [(0, 16)] + ([(24, 32)] if n >= 32 else [])})
                P.all(g, pre)
            except Unsupported as x:
                P.failed.append(f"vector {n} from ring 3: {x}")
        # While the core itself ran.
        if want(("core", n)):
            try:
                s = State("core", Mem())
                K, s.gs = dict(s.r), CPU
                F, pc = trap(s, n, KS)
                pre = [F["cs"] & 3 == 0]
                what = f"vector {n} in the core:"
                if n >= 32:
                    t = run(s, pc, fetch, lambda t: t[0] == "iretq", pre)
                    g = [(f"K1 {what} {r} unchanged", s.r[r] == K[r]) for r in REGS if r != "rsp"]
                    g += [(f"K1 {what} iretq takes the processor's frame", s.r["rsp"] == KS - 40),
                          (f"K1 {what} flags as they were, interrupts off", t[1]["rflags"] == F["rflags"] & ~BV(0x200)),
                          (f"K1 {what} GS as it was", z3.And(s.gs == CPU, s.swaps == 0)),
                          (f"K1 {what} gs:[24] is the vector",
                           z3.BoolVal(False) if ("cpu", 24) not in s.mem.w else s.mem.read(CPU + 24, 8) == n)]
                    g += [(f"K1 {what} {k} as it was", t[1][k] == F[k]) for k in ("rip", "cs", "rsp", "ss")]
                    g += stores(s, f"K1 {what}", {"ks": [(-40 - ENTRY_STACK, 0)], "cpu": [(24, 32)]})
                else:
                    t = run(s, pc, fetch, lambda t: t[0] == "call", pre)
                    g = [(f"K2 {what} calls core_fault", t[1] == syms["core_fault"]),
                         (f"K2 {what} on an aligned stack", s.r["rsp"] & 15 == 0),
                         (f"K2 {what} the vector", s.r["rdi"] == n),
                         (f"K2 {what} the error code", s.r["rsi"] == (F["error"] if n in ERROR_CODE else BV(0))),
                         (f"K2 {what} rip", s.r["rdx"] == F["rip"]),
                         (f"K2 {what} CR2", s.r["rcx"] == s.cr2),
                         (f"K2 {what} rsp", s.r["r8"] == F["rsp"])]
                    h = run(s, t[2], fetch, lambda t: t[0] == "hlt", pre, limit=1)
                    back = step(s, fetch(h[2]), pre) if fetch(h[2]) is not None else None
                    g.append((f"K2 {what} then hlt in a loop", back == ("jmp", h[1])))
                    g += stores(s, f"K2 {what}", {"ks": [(-40 - ENTRY_STACK, 0)]})
                P.all(g, pre)
            except Unsupported as x:
                P.failed.append(f"vector {n} in the core: {x}")

    # ---- the NMI, from anywhere ------------------------------------------
    if want(("user", 2)) or want(("core", 2)):
        try:
            s = State("nmi", Mem())
            K, G0, KG0, DF0 = dict(s.r), s.gs, s.kgs, s.df
            F, pc = trap(s, 2, NS)
            t = run(s, pc, fetch, lambda t: t[0] == "iretq", [])
            g = [(f"K3 NMI: {r} unchanged", s.r[r] == K[r]) for r in REGS if r != "rsp"]
            g += [(f"K3 NMI: {k} as it was", t[1][k] == F[k]) for k in ("rip", "cs", "rflags", "rsp", "ss")]
            g += [("K3 NMI: iretq takes the processor's frame", s.r["rsp"] == NS - 40),
                  ("K3 NMI: GS neither swapped nor used", z3.And(s.gs == G0, s.kgs == KG0, s.swaps == 0, not s.gs_used)),
                  ("K3 NMI: the direction flag as it was", s.df == DF0)]
            g += stores(s, "K3 NMI:", {"ns": [(-40 - ENTRY_STACK, 0)]})
            P.all(g)
        except Unsupported as x:
            P.failed.append(f"NMI: {x}")
    return P.failed


# ---------------------------------------------------------------- main ----

class Fetcher:
    """Decoded instructions by address; `patch`: one address whose
    instruction is replaced by nops of the same length."""

    def __init__(self, read, cache, patch=None):
        self.read, self.cache, self.patch = read, cache, patch

    def ins(self, pc):
        if pc not in self.cache:
            self.cache[pc] = decode(self.read, pc)
        return self.cache[pc]

    def __call__(self, pc):
        return None if pc == self.patch else self.ins(pc)

    def size(self, pc):
        return self.ins(pc).size


def checked_code(syms, read):
    """[(address, stub number or None)] of every instruction the proof
    covers: `run_user` up to the stubs, and each stub's own."""
    out, cache = [], {}
    f = Fetcher(read, cache)
    pc, end = syms["run_user"], syms["trap_stubs"]
    while pc < end:
        i = f.ins(pc)
        if i.mnemonic not in ("nop", "int3") and not i.mnemonic.startswith("nop"):
            out.append((pc, None))
        pc += i.size
    for n in range(256):
        pc = syms["trap_stubs"] + 16 * n
        while True:
            i = f.ins(pc)
            out.append((pc, n))
            if i.mnemonic == "jmp":
                break
            pc += i.size
    return out


# A change to the shared code is looked for in these cases first (all of
# them only if these still pass): an exception without and with an error
# code and an interrupt, from ring 3 and in the core, and the NMI.
QUICK = {"entry", "syscall", ("user", 0), ("user", 14), ("user", 32), ("core", 0), ("core", 14), ("core", 32),
         ("user", 2), ("core", 2)}


def main():
    args = sys.argv[1:]
    mutants = "--mutants" in args
    path = [a for a in args if not a.startswith("--")][0]
    syms, read = load_elf(path)
    cache = {}
    failed = prove(syms, Fetcher(read, cache))
    if failed:
        print("x86 asm proof FAILED:")
        for f in failed[:40]:
            print("  ", f)
        if len(failed) > 40:
            print(f"   ... and {len(failed) - 40} more")
        sys.exit(1)
    code = checked_code(syms, read)
    common = [a for a, n in code if n is None]
    print(f"x86 asm proof: run_user, syscall_entry, trap_common and 256 stubs proved "
          f"({len(common)} instructions and the stubs' {len(code) - len(common)}; E1-E3, X1-X3, T1-T3, K1-K3)")
    if not mutants:
        return
    survived = []
    for a, n in code:
        f = Fetcher(read, cache, a)
        try:
            if n is None:
                bad = prove(syms, f, QUICK) or prove(syms, f)
            else:
                bad = prove(syms, f, {("user", n), ("core", n)})
        except (Unsupported, KeyError) as x:
            bad = [str(x)]
        if not bad:
            i = f.ins(a)
            survived.append(f"{a:#x}: {i.mnemonic} {i.op_str}" + ("" if n is None else f" (stub {n})"))
    print(f"x86 asm mutants: {len(code) - len(survived)} of {len(code)} single instructions as nops rejected")
    if survived:
        print("not rejected:", *survived, sep="\n  ")
        sys.exit(1)


if __name__ == "__main__":
    main()
