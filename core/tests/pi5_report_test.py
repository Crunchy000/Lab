#!/usr/bin/env python3
"""The Linux side of the Pi 5's RAM log (pi5/ramlog.py, pi5/report.sh), on
a saved copy of the MiB the core leaves its log in: the header layout the
core writes (unit/src/tests/ramlog.rs checks the core's side of it), and
what report.sh says for a run that passed, one that failed, one that left
no log, and one whose log is another run's. Posts nothing (--print).

  python3 tests/pi5_report_test.py
"""
import json
import os
import subprocess
import sys
import tempfile

here = os.path.dirname(os.path.abspath(__file__))
pi5 = os.path.join(here, "..", "pi5")
sys.path.insert(0, pi5)
import ramlog  # noqa: E402

fails = 0


def check(cond, what):
    global fails
    print(("ok    " if cond else "FAIL  ") + what)
    fails += not cond


# The layout, byte for byte as the core's ramlog::header (unit test
# the_header_layout_is_the_one_ramlog_py_reads builds the same bytes).
h = ramlog.header(0x1122334455667788, 0xDEADBEEF, 0x010203040506, 77)
want = bytearray(64)
want[:8] = b"LABRAMLG"
want[8:16] = (0x1122334455667788).to_bytes(8, "little")
want[16:24] = (0xDEADBEEF).to_bytes(8, "little")
want[24:32] = (0x010203040506).to_bytes(8, "little")
want[32] = 77
check(h == bytes(want), "ramlog.py's header is the core's layout")
check(ramlog.parse(h) == {"run": 0x1122334455667788, "code": 0xDEADBEEF, "kept": 0x010203040506, "total": 77}, "and reads back")
check(ramlog.parse(bytes(64)) is None and ramlog.parse(b"LABRAMLG") is None, "no header in zeroes or a short one")

HELLO_OK = """ok    machine: Raspberry Pi 5 Model B
ok    level: EL2 with VHE (the core can host VMs)
ok    clock: generic timer at 54 MHz
ok    MMU on
ok    interrupts: GICv2
ok    smp: 4 core(s)
hello from std: 1000 entries
heap ok: 100000 bytes
all pointer checks held
filesystem ok
app exited normally after 0 restarts

=== exit 0
"""


def report(ram, pending_run, test="hello"):
    with tempfile.TemporaryDirectory() as d:
        state = os.path.join(d, "state")
        os.makedirs(state)
        img = os.path.join(d, "ram.bin")
        if ram is not None:
            open(img, "wb").write(ram)
        json.dump({"run": pending_run, "test": test, "commit": "abc123", "installed": "2026-12-08T00:00:00Z"}, open(os.path.join(state, "pending.json"), "w"))
        env = dict(os.environ, LAB_PI5_STATE=state, LAB_PI5_CONF=os.path.join(d, "conf"), LAB_PI5_RAMLOG_FILE=img)
        p = subprocess.run([os.path.join(pi5, "report.sh"), "--print"], env=env, capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr, os.path.exists(os.path.join(state, "pending.json"))


def ram_image(run, text, code=0, dropped=0):
    body = text.encode()[-(ramlog.SIZE - ramlog.HDR):]
    data = ramlog.header(run, code, len(body), len(body) + dropped) + body
    return data + bytes(ramlog.SIZE - len(data))


rc, out, pending = report(ram_image(42, HELLO_OK), 42)
check(rc == 0 and out.startswith("Pi 5 bare metal: hello, pass (run 42)"), "a passing run: " + out.splitlines()[0])
check("ok    a std program ran" in out and "=== exit 0" in out, "its checks and its log are in the body")
check(pending, "--print leaves the run pending")

rc, out, _ = report(ram_image(42, HELLO_OK.replace("filesystem ok", "filesystem broken"), 1), 42)
check(out.startswith("Pi 5 bare metal: hello, FAIL (run 42)") and "FAIL  the container filesystem" in out, "a failing run: " + out.splitlines()[0])

rc, out, _ = report(bytes(ramlog.SIZE), 42)
check(out.startswith("Pi 5 bare metal: hello, no log (run 42)") and "no log of this run" in out, "nothing in RAM: " + out.splitlines()[0])

rc, out, _ = report(ram_image(41, HELLO_OK), 42)
check(out.startswith("Pi 5 bare metal: hello, no log (run 42)") and "expected run 42" in out, "an earlier run's log: " + out.splitlines()[0])

rc, out, _ = report(ram_image(0, HELLO_OK), 42)
check("no log" in out.splitlines()[0], "a log of run 0 (no ramlog= on the command line): " + out.splitlines()[0])

rc, out, _ = report(ram_image(43, HELLO_OK.replace("=== exit 0", "core: process 0 crashed; no restarts left (restarts=0, 0 made): ending the run with exit code 3\n=== exit 3"), 3), 43, "shootdown")
check("FAIL" in out.splitlines()[0], "a shootdown log without its checks fails: " + out.splitlines()[0])

SHOOTDOWN = HELLO_OK.split("hello from std")[0] + """shootdown: reader on core 1, unmapper on core 2
core: process 0 (pid 1) data abort at 0x10000 (a read of an unmapped page)
core: process 0 data abort; no restarts left (restarts=0, 0 made): ending the run with exit code 3

=== exit 3
"""
rc, out, _ = report(ram_image(44, SHOOTDOWN, 3), 44, "shootdown")
check(out.startswith("Pi 5 bare metal: shootdown, pass (run 44)"), "shootdown ending on its fault with exit 3 passes: " + out.splitlines()[0])

rc, out, _ = report(ram_image(45, SHOOTDOWN.replace("\n=== exit 3\n", ""), 3), 45, "shootdown")
check(out.startswith("Pi 5 bare metal: shootdown, pass (run 45)"), "a log without its exit line is checked with the header's exit code: " + out.splitlines()[0])
rc, out, _ = report(ram_image(46, HELLO_OK.replace("\n=== exit 0\n", ""), 1), 46)
check(out.startswith("Pi 5 bare metal: hello, FAIL (run 46)"), "and a nonzero one fails: " + out.splitlines()[0])

big = HELLO_OK.replace("hello from std", "x" * 200000 + "\nhello from std")
rc, out, _ = report(ram_image(43, big, dropped=5), 43)
check(len(out) < 65536 and "=== exit 0" in out and "lost its first 5 bytes" in out, f"a long log is cut to fit an issue ({len(out)} characters), keeping its end")

print("pi5 report test: " + ("all ok" if not fails else f"{fails} failed"))
sys.exit(1 if fails else 0)
