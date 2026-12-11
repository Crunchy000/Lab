#!/usr/bin/env python3
"""Does the panic audit see a panic? Plant one at a time and require it to fail.

usage: python3 tests/panic_mutants.py [aarch64|x86_64]

Each mutant puts back a kind of panic site this project removed from the core
(an unwrap, an index, an overflowing add, a stop reachable after boot, ...),
builds the core, and runs tools/panic_audit.py on it, which must fail. The
source is restored after each one, whatever happens. The core is built for
aarch64 unless x86_64 is named; each has the planted panics of its own
processor's code as well as the shared ones.
"""

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUEST = os.path.join(ROOT, "guest")
TARGET = os.path.join(GUEST, "target-mutants")
ARCH = sys.argv[1] if len(sys.argv) > 1 else "aarch64"
if ARCH not in ("aarch64", "x86_64"):
    sys.exit(__doc__)
BIN = os.path.join(TARGET, f"{ARCH}-unknown-none", "release", "core")

ONLY_ARCH = {
    "aarch64": [
        ("guest/arch/aarch64_user.rs", "the return address stepped back without wrapping",
         "*e = e.wrapping_sub(4);", "*e -= 4;"),
    ],
    "x86_64": [
        ("guest/arch/x86_64_user.rs", "the address of a trap's entry computed with an overflowing add",
         "let at = stubs.wrapping_add(16 * n as u64);", "let at = stubs + 16 * n as u64;"),
        ("guest/arch/x86_64.rs", "the firmware's tables copied past a sum that can overflow",
         "if b.len() > Self::CAP.saturating_sub(self.at) {", "if b.len() > Self::CAP - self.at {"),
        ("guest/arch/x86_64.rs", "the count of the other cores' APIC ids can overflow",
         "found = found.saturating_add(1);", "found += 1;"),
    ],
}

MUTANTS = ONLY_ARCH[ARCH] + [
    ("guest/core.rs", "an unchecked index into the per-thread bookkeeping",
     "        let checkin = s.tinfo.get_mut(i).map_or(0, |t| {",
     "        let checkin = Some(&mut s.tinfo[i]).map_or(0, |t| {"),
    ("guest/core.rs", "the machine stopped from the scheduler (a stop reachable after boot)",
     "                let Some(k) = s.owner(i) else { continue };",
     "                let Some(k) = s.owner(i) else { fatal(\"no owner\") };"),
    ("guest/core.rs", "a watchdog sum that can overflow",
     "t.cpu_us = t.cpu_us.saturating_add(ran);",
     "t.cpu_us += ran;"),
    ("guest/sock.rs", "an errno negated without wrapping (i64::MIN)",
     ".map_err(|e| e.wrapping_neg())", ".map_err(|e| -e)"),
    ("guest/sock.rs", "a received datagram sliced without a check",
     "                let part = data.get(..k).unwrap_or(&data);",
     "                let part = &data[..len as usize];"),
    ("guest/linux.rs", "a frame of an app's batch sliced by the length the app wrote",
     "let Some(m) = b.get(from..from.saturating_add(k)) else { break };",
     "let m = &b[from..from + k];"),
    ("guest/rt.rs", "the heap's bump pointer can wrap",
     "        match start.checked_add(size) {",
     "        match Some(start + size) {"),
    ("src/hw.rs", "a used-ring address computed with an overflowing add",
     "bus.read(self.used.wrapping_add(4 + 8 * slot as u64), 8)",
     "bus.read(self.used + 4 + 8 * slot as u64, 8)"),
    ("src/hw.rs", "an assert in a trusted device step",
     "        self.regs.setup_queue(bus, q, mem.size, mem.desc, mem.avail, mem.used);",
     "        assert!(q < 2);\n        self.regs.setup_queue(bus, q, mem.size, mem.desc, mem.avail, mem.used);"),
]


def build():
    env = dict(os.environ, CARGO_TARGET_DIR=TARGET)
    r = subprocess.run(["cargo", "build", "--release", "--features", "isolation", "--bin", "core", "-q",
                        "--target", f"{ARCH}-unknown-none"],
                       cwd=GUEST, env=env, capture_output=True, text=True)
    return r.returncode == 0, r.stderr


def audit():
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "panic_audit.py"), BIN],
                       capture_output=True, text=True)
    return r.returncode, r.stdout


def main():
    only = os.environ.get("ONLY")
    ok, err = build()
    if not ok:
        sys.exit(f"the unmodified core does not build:\n{err}")
    code, out = audit()
    if code != 0:
        sys.exit(f"the unmodified core fails the audit:\n{out}")
    print(f"baseline: {out.splitlines()[0]}")
    missed, ran = [], 0
    for rel, what, old, new in MUTANTS:
        if only and only not in what:
            continue
        path = os.path.join(ROOT, rel)
        src = open(path).read()
        if src.count(old) != 1:
            sys.exit(f"{rel}: the text for '{what}' is not there exactly once; update the mutant")
        try:
            open(path, "w").write(src.replace(old, new))
            ok, err = build()
            if not ok:
                sys.exit(f"{rel}: '{what}' does not compile:\n{err}")
            code, out = audit()
        finally:
            open(path, "w").write(src)
        ran += 1
        caught = code != 0
        print(f"{'caught' if caught else 'MISSED'}  {rel}: {what}")
        if not caught:
            missed.append(what)
    if missed:
        sys.exit(f"{len(missed)} of {ran} planted panics were not caught")
    print(f"all {ran} planted panics caught")


if __name__ == "__main__":
    main()
