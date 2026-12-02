#!/usr/bin/env python3
"""Check the cross-core TLB shootdown against Arm's relaxed virtual-memory
model (herd7, `-variant vmsa`).

usage: tlb_litmus.py [--mutants] [--keep DIR]

When the core changes a container's page map it stores the new descriptor
and calls `tlb_inval_page` (or `tlb_inval_all`) from `guest/asm/mmu.S`. The
routines are proven on the linked binary to be exactly

    tlb_inval_page:  dsb ishst; tlbi vaae1is, x0; dsb ish; isb
    tlb_inval_all:   dsb ishst; tlbi vmalle1is;   dsb ish; isb

(`tests/mmu_asm_proof.py`). What that sequence does to a thread of the same
container that is running on *another* core was only tested
(`QEMU_SMP=4 guest/threads.sh`). This script takes the instructions from
`guest/asm/mmu.S`, checks they are the ones the binary proof pins, puts them
into litmus tests in which P0 is the core changing the map (EL1) and P1 is a
thread on another core (EL0), and asks herd7 with Arm's VMSA model
(`aarch64.cat` with `Variant=vmsa`: translation-table walks, TLB fills and
TLBI as memory events, Simner et al., ESOP 2022) to enumerate every
execution. For each, the bad outcome must have no execution:

  stop   P0 unmaps x, invalidates, then sets a flag. P1 reads the flag with
         an acquire load (what a Rust SeqCst load is) and then reads x. Bad:
         P1 saw the flag and its read of x did not fault. A thread that has
         heard about the unmap can no longer use the page.
  reuse  P0 unmaps x, invalidates, then writes new data to the same
         physical page through another mapping (a wipe, or the page given to
         someone else). P1 reads x with no synchronisation at all. Bad: P1
         read the new data. A stale translation never shows a thread what is
         put in the frame after the unmap.
  write  P0 unmaps x, invalidates, then wipes the frame through another
         mapping and reads it back. P1 writes x with no synchronisation. Bad:
         P0 read P1's value after its own wipe. A thread's late store never
         lands in a frame after the core has taken it back. (A store that
         lands before the unmap is allowed: the wipe overwrites it.)

each with `tlb_inval_page` and with `tlb_inval_all`. Before trusting the
"never", every test is also run with no maintenance between the descriptor
store and the rest of P0: the bad outcome must then be possible (the test can
see the bug it is meant to rule out).

--mutants also drops each instruction of the routine in turn and reports
whether the model still forbids the bad outcome. Dropping `dsb ishst`, the
`tlbi` or `dsb ish` must make it possible (otherwise the test is weaker than
ASSURANCE.md says). The final `isb` is not needed for these properties: it
orders this core's own later instruction fetch and accesses, which these
tests do not look at.

Not covered: the Rust that calls the routines (that the descriptor store
comes before the call, that the right page is passed: `install` in
`guest/core.rs`), and that the hardware is faithful to Arm's model (the
model is Arm's, validated by Arm architects; QEMU is not checked against it).

Needs HERD (path of herd7) and HERD_LIBDIR (herd/libdir of the herdtools7
tree), or herd7 on PATH with its library installed.
"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
MMU_S = os.path.join(HERE, "..", "guest", "asm", "mmu.S")

# What tests/mmu_asm_proof.py proves the linked binary does (its `want` lists).
PINNED = {
    "tlb_inval_page": ["dsb ishst", "tlbi vaae1is, x0", "dsb ish", "isb"],
    "tlb_inval_all": ["dsb ishst", "tlbi vmalle1is", "dsb ish", "isb"],
}


def routine(name):
    """The instructions of `name` in mmu.S, up to its `ret`."""
    lines = open(MMU_S).read().split("\n")
    i = lines.index(name + ":")
    body = []
    for ln in lines[i + 1:]:
        ln = ln.split("//")[0].strip()
        if not ln:
            continue
        if ln == "ret":
            return body
        body.append(re.sub(r"\s+", " ", ln))
    raise SystemExit(f"{name}: no ret")


def herd_insn(ins):
    """mmu.S spelling to herd's (upper case; the page operand is X0)."""
    return ins.upper().replace(", X0", ",X0")


def litmus(name, test, seq):
    """One litmus test: `seq` is the maintenance P0 runs after its store."""
    p0 = ["STR X5,[X1]", "LSR X0,X2,#12"] + [herd_insn(i) for i in seq]
    init = ["pteval_t 0:X5=(oa:PA(x), valid:0)", "0:X1=PTE(x)", "0:X2=x", "1:X2=x"]
    if test == "stop":
        p0 += ["MOV W3,#1", "STR W3,[X4]"]
        p1 = ["LDAR W0,[X4]", "L0:", "LDR W3,[X2]"]
        init += ["0:X4=y", "1:X4=y"]
        cond = "exists (1:X0=1 /\\ ~fault(P1:L0,x))"
    elif test == "reuse":
        p0 += ["MOV W3,#2", "STR W3,[X6]"]
        p1 = ["L0:", "LDR W0,[X2]"]
        init += ["[PTE(z)]=(oa:PA(x))", "0:X6=z", "[x]=1"]
        cond = "exists (1:X0=2)"
    elif test == "write":
        p0 += ["MOV W7,#2", "STR W7,[X6]", "LDR W3,[X6]"]
        p1 = ["MOV W0,#3", "L0:", "STR W0,[X2]"]
        init += ["[PTE(z)]=(oa:PA(x))", "0:X6=z", "[x]=1"]
        cond = "exists (0:X3=3)"
    else:
        raise ValueError(test)
    n = max(len(p0), len(p1))
    p0 += [""] * (n - len(p0))
    p1 += [""] * (n - len(p1))
    w = max(len(s) for s in p0 + ["P0"])
    rows = [f" {'P0'.ljust(w)} | P1 ;"] + [f" {a.ljust(w)} | {b} ;" for a, b in zip(p0, p1)]
    return "\n".join([
        f"AArch64 {name}",
        "Variant=vmsa",
        "EL0=P1",
        "{",
        " " + "; ".join(init) + ";",
        "}",
        *rows,
        cond,
        "",
    ])


def herd(path):
    exe = os.environ.get("HERD", "herd7")
    cmd = [exe]
    if os.environ.get("HERD_LIBDIR"):
        cmd += ["-set-libdir", os.environ["HERD_LIBDIR"]]
    cmd += [path]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
    m = re.search(r"^Observation \S+ (Never|Sometimes|Always) (\d+) (\d+)", out.stdout, re.M)
    if out.returncode != 0 or not m:
        raise SystemExit(f"herd7 failed on {path}:\n{out.stdout}\n{out.stderr}")
    return m.group(1), out.stdout


def main():
    mutants = "--mutants" in sys.argv
    keep = sys.argv[sys.argv.index("--keep") + 1] if "--keep" in sys.argv else None
    d = keep or tempfile.mkdtemp()
    os.makedirs(d, exist_ok=True)
    bad = []

    def run(name, test, seq):
        p = os.path.join(d, name + ".litmus")
        with open(p, "w") as f:
            f.write(litmus(name, test, seq))
        return herd(p)

    for r, want in PINNED.items():
        got = routine(r)
        if got != want:
            raise SystemExit(f"{r} in mmu.S is {got}, the binary proof pins {want}")

    for test in ("stop", "reuse", "write"):
        verdict, _ = run(f"{test}-none", test, [])
        ok = verdict != "Never"
        print(f"{'ok ' if ok else 'BAD'} {test:5} no maintenance: bad outcome {verdict.lower()} (must be possible)")
        if not ok:
            bad.append(f"{test}: the test cannot see a missing invalidation")
        for r, seq in PINNED.items():
            verdict, out = run(f"{test}-{r}", test, seq)
            ok = verdict == "Never"
            print(f"{'ok ' if ok else 'BAD'} {test:5} {r}: bad outcome {verdict.lower()}")
            if not ok:
                bad.append(f"{test} with {r}: {verdict}\n{out}")
            if mutants:
                for i, ins in enumerate(seq):
                    m = seq[:i] + seq[i + 1:]
                    v, _ = run(f"{test}-{r}-no{i}", test, m)
                    need = "needed" if v != "Never" else "not needed by this test"
                    print(f"      without `{ins}`: bad outcome {v.lower()} ({need})")
                    if v == "Never" and ins != "isb":
                        bad.append(f"{test} with {r}: still forbidden without `{ins}` (ASSURANCE.md says it is needed)")

    if bad:
        print("\nFAILED:\n" + "\n".join(bad))
        sys.exit(1)
    print("\nproved (in Arm's VMSA model): an unmap stops other cores' threads, "
          "and they can neither read nor write the frame after it")


if __name__ == "__main__":
    main()
