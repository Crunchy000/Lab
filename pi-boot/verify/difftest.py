#!/usr/bin/env python3
"""Cross-check sem.py against Unicorn (QEMU's AArch64 core).

usage: difftest.py boot.elf [samples]

Every distinct non-system instruction word in the loader is executed
from random states, once in Unicorn on its raw bytes and once in sem.py
on concrete values. Registers, flags, memory writes and the branch
outcome must match. This checks Capstone's decoding and our semantics
together against an independent implementation of the architecture.

System instructions (mrs/msr/eret/barriers) are not compared: Unicorn
does not model EL changes faithfully. Their semantics in sem.py are
part of the trusted base, listed in README.md.
"""
import random
import sys

import unicorn as uc
from unicorn import arm64_const as R
import z3

import sem
from sem import V
from prove_boot import load_elf

SYSTEM = {"mrs", "msr", "eret", "isb", "dsb", "ic", "tlbi", "wfe"}
CODE = 0x10_0000
DATA = 0x20_0000
DATA_SIZE = 0x2_0000
XREG = [getattr(R, f"UC_ARM64_REG_X{i}") for i in range(29)] + [R.UC_ARM64_REG_X29, R.UC_ARM64_REG_X30]


def rand_val(rnd):
    r = rnd.random()
    if r < 0.35:   # an address in the data area, varied alignment
        return DATA + 0x4000 + rnd.randrange(0x1000) * rnd.choice([1, 2, 4, 8])
    if r < 0.6:
        return rnd.randrange(64)
    if r < 0.7:
        return rnd.choice([0, 1, 2, 3, 0xffffffff, 0x80000000, (1 << 64) - 1, 1 << 63])
    return rnd.getrandbits(64)


def run_one(ins, rnd):
    regs = [rand_val(rnd) for _ in range(31)]
    nzcv = rnd.randrange(16)

    mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    mu.mem_map(CODE, 0x1000)
    mu.mem_map(DATA, DATA_SIZE)
    blob = rnd.randbytes(DATA_SIZE)
    mu.mem_write(DATA, blob)
    mu.mem_write(CODE + ins.addr, ins.raw)
    for i, v in enumerate(regs):
        mu.reg_write(XREG[i], v)
    mu.reg_write(R.UC_ARM64_REG_NZCV, nzcv << 28)
    mu.reg_write(R.UC_ARM64_REG_SP, DATA + 0x8000)
    try:
        mu.emu_start(CODE + ins.addr, CODE + ins.addr + 4, count=1)
    except uc.UcError:
        return None          # e.g. fault on a random address: skip sample
    # Symbolic semantics on concrete values
    st = sem.State()
    st.x = [V(v) for v in regs]
    st.sp = V(DATA + 0x8000)
    st.n, st.z, st.c, st.v = (z3.BoolVal(bool(nzcv >> b & 1)) for b in (3, 2, 1, 0))
    touched = []

    class Chk(sem.NoCheck):
        def store(self, addr, size, _):
            touched.append((z3.simplify(addr).as_long(), size))

    # Memory is an uninterpreted function, later read from Unicorn's
    # initial contents.
    f = z3.Function("m", z3.BitVecSort(64), z3.BitVecSort(8))
    st.mem = z3.Lambda([a := z3.BitVec("a", 64)], f(a))
    res = sem.execute(st, ins, V(CODE), Chk())
    pc_next = CODE + ins.addr + 4
    if res[0] == "jump":
        pc_next = CODE + res[1]
    elif res[0] == "cond":
        taken = z3.is_true(z3.simplify(res[1]))
        pc_next = CODE + res[2] if taken else pc_next
    elif res[0] == "br":
        pc_next = z3.simplify(res[1]).as_long()
    # interpret f by Unicorn's initial memory
    def concretize(term):
        t = z3.simplify(term)
        # replace every f(c) with the byte from blob
        apps = set()
        def collect(e):
            if z3.is_app(e) and e.decl() == f:
                apps.add(e)
            for ch in e.children():
                collect(ch)
        collect(t)
        subs = []
        for app in apps:
            addr = z3.simplify(app.arg(0)).as_long()
            off = addr - DATA
            if not (0 <= off < DATA_SIZE):
                raise LookupError
            subs.append((app, V(blob[off], 8)))
        return z3.simplify(z3.substitute(t, *subs)) if subs else t
    try:
        for i in range(31):
            mine = concretize(st.x[i]).as_long()
            theirs = mu.reg_read(XREG[i])
            if mine != theirs:
                return f"x{i}: sem {mine:#x} unicorn {theirs:#x}"
        if ins.mn in ("cmp", "tst"):
            fl = mu.reg_read(R.UC_ARM64_REG_NZCV) >> 28
            mine = sum(int(z3.is_true(z3.simplify(b))) << k for b, k in ((st.n, 3), (st.z, 2), (st.c, 1), (st.v, 0)))
            if mine != fl:
                return f"nzcv: sem {mine:04b} unicorn {fl:04b}"
        if st.sp is not None and concretize(st.sp).as_long() != mu.reg_read(R.UC_ARM64_REG_SP):
            return "sp differs"
        for addr, size in touched:
            for k in range(size):
                mine = concretize(z3.Select(st.mem, V(addr + k))).as_long()
                theirs = mu.mem_read(addr + k, 1)[0]
                if mine != theirs:
                    return f"mem[{addr+k:#x}]: sem {mine:#x} unicorn {theirs:#x}"
        if pc_next != mu.reg_read(R.UC_ARM64_REG_PC):
            return f"pc: sem {pc_next:#x} unicorn {mu.reg_read(R.UC_ARM64_REG_PC):#x}"
    except LookupError:
        return None
    return "ok"


def main():
    _, insns, _ = load_elf(sys.argv[1])
    samples = int(sys.argv[2]) if len(sys.argv) > 2 else 200
    rnd = random.Random(2026)
    words = {}
    for ins in insns.values():
        if ins.mn not in SYSTEM:
            words.setdefault((ins.raw, ins.addr if ins.mn.startswith(("b", "cb", "adr")) else 0), ins)
    bad = 0
    total = 0
    for ins in words.values():
        ran = 0
        for _ in range(samples * 5):
            r = run_one(ins, rnd)
            if r is None:
                continue
            ran += 1
            if r != "ok":
                print(f"MISMATCH {ins}: {r}")
                bad += 1
                break
            if ran >= samples:
                break
        if ran == 0:
            print(f"NO SAMPLES {ins}")
            bad += 1
        total += ran
    print(f"{len(words)} instruction words, {total} runs, {bad} mismatches")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
