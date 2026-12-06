#!/usr/bin/env python3
"""Do the unit tests catch real bugs?

../tests/mutants.py lists realistic bugs, each a one-line change to the
core's sources, that the proofs must reject. This plants the same bugs, one
at a time, in a copy of the sources and runs the unit tests on it: some test
must fail. A bug the tests let through is a line the tests execute without
checking what it does, which coverage cannot show.

Code the proofs take at its word (`external_body`) has no bugs in that list,
because Verus could not reject them: its bugs are listed here, in TRUSTED,
and only these tests stand between them and the core. So are bugs in
verified code that break a promise no spec states (UNSTATED): the proofs
pass with them.

usage: unit/mutants.py [-j N] [--all] [--list] [FILE.rs ...]

  FILE.rs   only the bugs planted in these files (default: every module that
            has unit tests, unit/src/tests/<module>.rs)
  --all     also the modules that have no unit tests yet (their bugs survive)
  --list    show how many bugs each file has and whether it has unit tests
  -j N      plant N bugs at a time (default: half the processors)

A bug is `killed` when a test fails (or never ends), `SURVIVED` when every
test passes, and `expected` when it survives and is listed in EXPECTED below
with the reason no unit test can see it. The exit status is 1 when a bug
survives that is not expected. A survivor is first given to the slow tests
of its module (`#[ignore]`), which the default run leaves out.
"""
import argparse, os, pathlib, queue, shutil, signal, subprocess, sys, threading, time

UNIT = pathlib.Path(__file__).resolve().parent
CORE = UNIT.parent

# Bugs no unit test can catch, and why. Keyed by (file, description) as in
# ../tests/mutants.py; an entry that no longer matches a planted bug is
# reported, so this list cannot go stale unnoticed.
SPEC_ONLY = "changes only what the proof states (ghost code, erased before the code is compiled): the compiled core is the same"
EXPECTED = {
    ("envelope.rs", "the gate's spec forgets the tenant"): SPEC_ONLY,
    ("envelope.rs", "LOGS: the gate's spec forgets the tenant"): SPEC_ONLY,
    ("mmu.rs", "region base only 2 MiB aligned: a window can straddle another process's region"): SPEC_ONLY,
    ("virtq.rs", "descriptors recycled without unlocking (device may still be reading them)"):
        "removes a call to `VqMem::reclaim`, which has no code (it moves the proof's record of what the device may read): the compiled core is the same",
}


# Bugs in trusted code, in the form of ../tests/mutants.py: (file,
# description, old, new), `old` in the source exactly once. The proofs
# assume these lines do what their specs say, so a bug here verifies; some
# unit test must fail instead.
TRUSTED = [
    # ---- pages.rs: the copy inside one piece (read_piece, write_piece and
    # what they call), under the verified loops of `read` and `write`
    ("pages.rs", "trusted: a read starts at the start of its piece, not at its offset",
     "        let j = at % PIECE;\n        let len = out.len();", "        let j = at % PIECE - at % PIECE;\n        let len = out.len();"),
    ("pages.rs", "trusted: a read of a hole gives no bytes",
     "            None => out.resize(len.saturating_add(n), 0),\n        }\n    }", "            None => {}\n        }\n    }"),
    ("pages.rs", "trusted: a read looks in the piece after",
     "match piece_at(&self.p, at / PIECE) {\n            Some(Piece::Heap(v)) => match", "match piece_at(&self.p, at / PIECE + 1) {\n            Some(Piece::Heap(v)) => match"),
    ("pages.rs", "trusted: a read of a heap piece starts at its first byte",
     "match v.get(j..j.saturating_add(n)) {", "match v.get(0..n) {"),
    ("pages.rs", "trusted: a read of a block starts at its first byte",
     "copy_nonoverlapping(at.add(j) as *const u8, out.as_mut_ptr(), out.len())", "copy_nonoverlapping(at.add(0) as *const u8, out.as_mut_ptr(), out.len())"),
    ("pages.rs", "trusted: a block is read while another process runs",
     "                if end <= PIECE && backing().is_some_and(|b| (b.live)(*owner)) {\n                    // SAFETY: the block is", "                if end <= PIECE {\n                    // SAFETY: the block is"),
    ("pages.rs", "trusted: zeros written to a hole take a piece",
     "if piece_at(&self.p, i).is_none() && src.iter().all(|&b| b == 0) {", "if false {"),
    ("pages.rs", "trusted: bytes written to a hole are dropped",
     "if piece_at(&self.p, i).is_none() && src.iter().all(|&b| b == 0) {", "if piece_at(&self.p, i).is_none() {"),
    ("pages.rs", "trusted: a write lands at the start of its piece, not at its offset",
     "c.write_from(at % PIECE, src);", "c.write_from(0, src);"),
    ("pages.rs", "trusted: a write takes the start of the data, not the part for this piece",
     "data.get(from..from.saturating_add(n))", "data.get(0..n)"),
    ("pages.rs", "trusted: a write goes to the piece after",
     "        let i = at / PIECE;\n        // Zeros into a hole leave the hole.", "        let i = at / PIECE + 1;\n        // Zeros into a hole leave the hole."),
    ("pages.rs", "trusted: a write to a heap piece starts at its first byte",
     "if let Some(d) = v.get_mut(j..end) {", "if let Some(d) = v.get_mut(0..end - j) {"),
    ("pages.rs", "trusted: a write to a block starts at its first byte",
     "copy_nonoverlapping(data.as_ptr(), at.add(j), data.len())", "copy_nonoverlapping(data.as_ptr(), at.add(0), data.len())"),
    ("pages.rs", "trusted: a block is written while another process runs",
     "                if end <= PIECE && backing().is_some_and(|b| (b.live)(*owner)) {\n                    // SAFETY: as in `read_into`; `data`", "                if end <= PIECE {\n                    // SAFETY: as in `read_into`; `data`"),
    ("pages.rs", "trusted: a heap piece cut short keeps the bytes that were cut off",
     "                if let Some(d) = v.get_mut(from..) {\n                    d.fill(0);\n                }", "                let _ = (&v, from);"),
    ("pages.rs", "trusted: a block cut short keeps the bytes that were cut off",
     "unsafe { core::ptr::write_bytes(at.add(from), 0, PIECE - from) }", "{ let _ = at; }"),
    ("pages.rs", "trusted: a block is zeroed while another process runs",
     "if from < PIECE && backing().is_some_and(|b| (b.live)(*owner)) {", "if from < PIECE {"),
    ("pages.rs", "trusted: a file made from bytes holds them one byte late",
     "v.write_from(0, c);", "v.write_from(1, c);"),
    # ---- hw.rs: the DMA allocator, the queue's memory and the virtio-mmio
    # registers, which every proof of the drivers takes at its word
    ("hw.rs", "trusted: DMA rounding wraps past 2^64 (an absurd alignment gives address 0)",
     "let a = match self.next.checked_add(align - 1) {", "let a = match Some(self.next.wrapping_add(align - 1)) {"),
    ("hw.rs", "trusted: DMA rounding goes down, onto the last buffer",
     "Some(x) => x / align * align,", "Some(x) => (x - (align - 1)) / align * align,"),
    ("hw.rs", "trusted: a DMA buffer may end one byte past the window",
     "map_or(true, |e| e > self.end)", "map_or(true, |e| e > self.end + 1)"),
    ("hw.rs", "trusted: the next DMA buffer starts inside the last",
     "self.next = a + len as u64;", "self.next = a + len as u64 / 2;"),
    ("hw.rs", "trusted: write_le32 writes past the buffer's end",
     "if (off as u64).saturating_add(4) > self.len as u64 {", "if (off as u64).saturating_add(4) > self.len as u64 + 4 {"),
    ("hw.rs", "trusted: write_le64 writes past the buffer's end",
     "if (off as u64).saturating_add(8) > self.len as u64 {", "if off as u64 > self.len as u64 {"),
    ("hw.rs", "trusted: write_at writes past the buffer's end",
     "if (off as u64).saturating_add(src.len() as u64) > self.len as u64 {", "if off as u64 > self.len as u64 {"),
    ("hw.rs", "trusted: read_range reads past the buffer's end",
     "if (off as u64).saturating_add(n as u64) > self.len as u64 {", "if off as u64 > self.len as u64 {"),
    ("hw.rs", "trusted: fill writes a source of any length",
     "if src.len() != self.len as usize {", "if src.is_empty() {"),
    ("hw.rs", "trusted: a descriptor's NEXT and WRITE flags swapped",
     "let flags: u16 = (d.has_next as u16) | ((d.write as u16) << 1);", "let flags: u16 = (d.write as u16) | ((d.has_next as u16) << 1);"),
    ("hw.rs", "trusted: descriptor i written over descriptor i + 1",
     "bus.write(self.desc.wrapping_add(16 * i as u64), &b);", "bus.write(self.desc.wrapping_add(16 * (i as u64 + 1)), &b);"),
    ("hw.rs", "trusted: an available ring entry written one slot along",
     "bus.w16(self.avail.wrapping_add(4 + 2 * slot as u64), head);", "bus.w16(self.avail.wrapping_add(6 + 2 * slot as u64), head);"),
    ("hw.rs", "trusted: avail.idx stored with no write barrier before it",
     "        bus.wmb();\n        let idx = bus.r16(self.avail.wrapping_add(2));", "        let idx = bus.r16(self.avail.wrapping_add(2));"),
    ("hw.rs", "trusted: avail.idx moved on by two",
     "bus.w16(self.avail.wrapping_add(2), idx.wrapping_add(1));", "bus.w16(self.avail.wrapping_add(2), idx.wrapping_add(2));"),
    ("hw.rs", "trusted: used.idx read from the used ring's flags",
     "bus.r16(self.used.wrapping_add(2))", "bus.r16(self.used)"),
    ("hw.rs", "trusted: a used element read with no read barrier after used.idx",
     "        bus.rmb();\n        let b = bus.read(self.used.wrapping_add(4 + 8 * slot as u64), 8);", "        let b = bus.read(self.used.wrapping_add(4 + 8 * slot as u64), 8);"),
    ("hw.rs", "trusted: a used element read without skipping flags and idx",
     "let b = bus.read(self.used.wrapping_add(4 + 8 * slot as u64), 8);", "let b = bus.read(self.used.wrapping_add(8 * slot as u64), 8);"),
    ("hw.rs", "trusted: a queue's memory is not zeroed",
     "            bus.write(b.addr, &vec![0u8; b.len as usize]);", "            let _ = b;"),
    ("hw.rs", "trusted: the used ring aligned to 2, not 4",
     "let u = alloc.alloc(6 + 8 * n, 4)?;", "let u = alloc.alloc(6 + 8 * n, 2)?;"),
    ("hw.rs", "trusted: the descriptor table aligned to 8, not 16",
     "let d = alloc.alloc(16 * n, 16)?;", "let d = alloc.alloc(16 * n, 8)?;"),
    ("hw.rs", "trusted: the available ring asks for interrupts",
     "        bus.w16(a.addr, 1); // VIRTQ_AVAIL_F_NO_INTERRUPT", "        let _ = a.addr;"),
    ("hw.rs", "trusted: reset does not wait for the device",
     "while self.regs.status(bus) != 0 {", "while false && self.regs.status(bus) != 0 {"),
    ("hw.rs", "trusted: a status bit replaces the ones before it",
     "self.status |= bit;", "self.status = bit;"),
    ("hw.rs", "trusted: FEATURES_OK taken as kept without reading it back",
     "self.regs.status(bus) & FEATURES_OK != 0", "true"),
    ("hw.rs", "trusted: only the low half of the offered features is read",
     "let hi = self.regs.device_features(bus, 1) as u64;", "let hi = 0u64;"),
    ("hw.rs", "trusted: the high half of the accepted features written to word 0",
     "self.regs.driver_features(bus, 1, (f >> 32) as u32);", "self.regs.driver_features(bus, 0, (f >> 32) as u32);"),
    ("hw.rs", "trusted: the queue's size is not written",
     "        bus.w32(base.wrapping_add(0x38), size as u32);\n", ""),
    ("hw.rs", "trusted: a queue is never made live",
     "bus.w32(base.wrapping_add(0x44), 1);", "bus.w32(base.wrapping_add(0x44), 0);"),
    ("hw.rs", "trusted: notify names queue 0 whatever the queue",
     "bus.w32(self.base.wrapping_add(0x50), q as u32)", "bus.w32(self.base.wrapping_add(0x50), 0)"),
    ("hw.rs", "trusted: the MAC address read one byte along",
     "core::array::from_fn(|i| self.regs.config8(bus, i as u64))", "core::array::from_fn(|i| self.regs.config8(bus, i as u64 + 1))"),
    ("hw.rs", "trusted: the capacity's high half read from its low half",
     "((self.regs.config32(bus, 4) as u64) << 32)", "((self.regs.config32(bus, 0) as u64) << 32)"),
    ("hw.rs", "trusted: a device of any version is taken",
     "bus.r32(b + 4) == 2", "bus.r32(b + 4) != 0"),
    ("hw.rs", "trusted: a device with the wrong magic is taken",
     "bus.r32(b) == 0x7472_6976", "bus.r32(b) != 0"),
]


# Bugs in verified code that verify: what each breaks is a promise the
# documentation makes (README.md, "What nobody stated") and no `ensures`
# states, so the proofs pass with it. Same form as TRUSTED.
UNSTATED = [
    ("virtq.rs", "unstated: the length the device wrote is not passed on",
     "Poll::Done { head: h, token: slot.token, len }", "Poll::Done { head: h, token: slot.token, len: 0 }"),
    ("blk.rs", "unstated: IOERR is reported as UNSUPP",
     "} else if st[0] == 1 {\n                    Status::IoErr", "} else if st[0] == 1 {\n                    Status::Unsupported"),
    ("blk.rs", "unstated: a status byte the specification does not define is reported as OK",
     "} else if st[0] == 0 {", "} else if st[0] == 0 || st[0] > 2 {"),
    ("blk.rs", "unstated: the device is not told of a request",
     "                self.transport.notify(bus, 0);\n", ""),
    ("blk.rs", "unstated: the capacity is not read from the device",
     "let capacity = transport.blk_capacity(bus);", "let capacity = 0u64;"),
    ("net.rs", "unstated: the device is not told of a receive buffer",
     "                self.transport.notify(bus, RXQ);\n", ""),
    ("net.rs", "unstated: a frame to send is announced on the receive queue",
     "self.transport.notify(bus, TXQ);", "self.transport.notify(bus, RXQ);"),
    ("net.rs", "unstated: the MAC address is not read from the device",
     "let mac = transport.net_mac(bus);", "let mac = [0u8; 6];"),
    ("rng.rs", "unstated: the device is not told of a request",
     "                self.transport.notify(bus, REQUESTQ);\n", ""),
]

def planted():
    """The MUTANTS list of ../tests/mutants.py, then TRUSTED and UNSTATED
    above: (file, description, old, new). The first is read as text, because that script
    runs Verus when it is imported."""
    src = (CORE / "tests" / "mutants.py").read_text()
    start = src.index("MUTANTS = [")
    end = src.index("\n]\n", start) + 2
    scope = {}
    exec(src[start:end], scope)
    return scope["MUTANTS"] + TRUSTED + UNSTATED


def has_tests(fname):
    return (UNIT / "src" / "tests" / fname).exists()


class Worker:
    """A private copy of the sources and its own build directory."""

    def __init__(self, n, work, built=None):
        self.tree = work / f"tree{n}"
        self.target = work / f"target{n}"
        if self.tree.exists():
            shutil.rmtree(self.tree)
        (self.tree / "core").mkdir(parents=True)
        # Copies dated now, not as the originals: cargo decides what to rebuild
        # by date, and a build directory left by an earlier run holds the last
        # bug that run planted, built after the originals were last changed.
        shutil.copytree(CORE / "src", self.tree / "core" / "src", copy_function=shutil.copy)
        shutil.copytree(UNIT, self.tree / "core" / "unit", copy_function=shutil.copy, ignore=shutil.ignore_patterns("target"))
        if built and not self.target.exists():
            # Start from a finished build, so the dependencies are compiled once.
            shutil.copytree(built, self.target)
        self.env = dict(os.environ, CARGO_TARGET_DIR=str(self.target))
        self.limit = 1800
        t0 = time.time()
        code, out = self.test()
        if code != 0:
            raise RuntimeError(f"the unit tests must pass before any bug is planted:\n{out[-4000:]}")
        # A planted bug can make a loop endless: a test that runs far longer
        # than the whole suite does is a test that noticed.
        self.limit = max(120, 20 * (time.time() - t0))

    def test(self, *args):
        """Build and run the tests. Returns (exit code or None if it never ended, output)."""
        p = subprocess.Popen(["cargo", "test", "-q", "--lib", "--", *args], cwd=self.tree / "core" / "unit", env=self.env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
        try:
            out, _ = p.communicate(timeout=self.limit)
            return p.returncode, out
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            out, _ = p.communicate()
            return None, out

    def plant(self, fname, what, old, new):
        f = self.tree / "core" / "src" / fname
        text = f.read_text()
        if text.count(old) != 1:
            return "STALE", "its anchor is not in the source exactly once"
        f.write_text(text.replace(old, new))
        try:
            code, out = self.test()
            if code == 0:
                # The slow tests of this module, which the default run skips.
                code, out = self.test("--ignored", f"tests::{pathlib.Path(fname).stem}::")
                if code == 0:
                    return "SURVIVED", ""
            if code is None:
                return "killed", "a test never ended"
            if "error: could not compile" in out:
                return "NOBUILD", "does not compile without Verus, so it tests nothing here"
            failed = [l.split()[1] for l in out.splitlines() if l.startswith("test ") and l.rstrip().endswith("FAILED")]
            failed = failed or [l.strip() for l in out.splitlines() if l.strip().startswith("tests::")]
            names = sorted({t.split()[0].split("::")[-1] for t in failed})
            return "killed", f"{len(names)} tests, e.g. {names[0]}" if names else "the test program died"
        finally:
            f.write_text(text)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*")
    ap.add_argument("-j", type=int, default=max(1, (os.cpu_count() or 2) // 2))
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()

    mutants = planted()
    files = sorted({m[0] for m in mutants})
    if a.list:
        for f in files:
            print(f"{sum(m[0] == f for m in mutants):4}  {f:14} {'unit tests' if has_tests(f) else 'no unit tests yet'}")
        print(f"{len(mutants):4}  in all")
        return 0
    unknown = [f for f in a.files if f not in files]
    if unknown:
        sys.exit(f"no planted bugs in: {', '.join(unknown)}")
    chosen = [m for m in mutants if (m[0] in a.files if a.files else a.all or has_tests(m[0]))]
    left_out = sorted({m[0] for m in mutants} - {m[0] for m in chosen})
    for key in EXPECTED:
        if not any((m[0], m[1]) == key for m in mutants):
            print(f"note: EXPECTED lists a bug that ../tests/mutants.py no longer plants: {key[0]}: {key[1]}")

    work = pathlib.Path(os.environ.get("CARGO_TARGET_DIR", UNIT / "target")) / "mutants"
    work.mkdir(parents=True, exist_ok=True)
    todo = queue.Queue()
    for i, m in enumerate(chosen):
        todo.put((i, m))
    results = [None] * len(chosen)
    lock = threading.Lock()
    stopped = []

    def run(w, n):
        try:
            w = w or Worker(n, work, built=first.target)
            while True:
                try:
                    i, (fname, what, old, new) = todo.get_nowait()
                except queue.Empty:
                    return
                verdict, detail = w.plant(fname, what, old, new)
                if verdict == "SURVIVED" and (fname, what) in EXPECTED:
                    verdict, detail = "expected", EXPECTED[(fname, what)]
                results[i] = verdict
                with lock:
                    print(f"{verdict:9} {fname}: {what}" + (f"   [{detail}]" if detail else ""), flush=True)
        except Exception as e:  # shown below; the other workers finish the list
            stopped.append(e)

    try:
        first = Worker(0, work)
    except RuntimeError as e:
        sys.exit(str(e))
    workers = min(a.j, max(1, len(chosen)))
    threads = [threading.Thread(target=run, args=(first if n == 0 else None, n)) for n in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if any(r is None for r in results):
        sys.exit("stopped early: " + "; ".join(str(e) for e in stopped))

    count = {v: results.count(v) for v in ("killed", "expected", "SURVIVED", "NOBUILD", "STALE")}
    print(f"\n{len(chosen)} planted bugs: {count['killed']} killed, {count['SURVIVED']} survived, "
          f"{count['expected']} expected to survive, {count['NOBUILD']} did not build, {count['STALE']} stale")
    if left_out and not a.files:
        n = sum(m[0] in left_out for m in mutants)
        print(f"not run: {n} planted bugs in modules with no unit tests yet ({', '.join(f.removesuffix('.rs') for f in left_out)})")
    return 1 if count["SURVIVED"] or count["STALE"] else 0


if __name__ == "__main__":
    sys.exit(main())
