#!/usr/bin/env python3
"""The Linux side of the Pi 5's SD card log (pi5/sdlog.py, pi5/report.sh),
on a made-up boot partition: the header layout the core writes
(unit/src/tests/sd.rs checks the core's side of it), and what report.sh
says for a run that passed, one that failed, one that never wrote its log,
and one whose file is another run's. Posts nothing (--print).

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
import sdlog  # noqa: E402

fails = 0


def check(cond, what):
    global fails
    print(("ok    " if cond else "FAIL  ") + what)
    fails += not cond


# The layout, byte for byte as the core's sdlog::header (unit test
# the_header_layout_is_the_one_sdlog_py_reads builds the same bytes).
h = sdlog.header(0x1122334455667788, sdlog.DONE, 0xDEADBEEF, 0x010203040506, 77)
want = bytearray(512)
want[:16] = b"LAB-PI5-SDLOG-01"
want[16:24] = (0x1122334455667788).to_bytes(8, "little")
want[24] = 1
want[28:32] = (0xDEADBEEF).to_bytes(4, "little")
want[32:40] = (0x010203040506).to_bytes(8, "little")
want[40] = 77
check(h == bytes(want), "sdlog.py's header is the core's layout")
check(sdlog.parse(h) == {"run": 0x1122334455667788, "status": "done", "code": 0xDEADBEEF, "len": 0x010203040506, "dropped": 77}, "and reads back")
check(sdlog.parse(bytes(512)) is None and sdlog.parse(b"LAB-PI5-SDLOG-0") is None, "no header in zeroes or a short sector")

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


def report(log_bin, pending_run, test="hello"):
    with tempfile.TemporaryDirectory() as d:
        boot, state = os.path.join(d, "boot"), os.path.join(d, "state")
        os.makedirs(os.path.join(boot, "core"))
        os.makedirs(state)
        if log_bin is not None:
            open(os.path.join(boot, "core", "log.bin"), "wb").write(log_bin)
        json.dump({"run": pending_run, "test": test, "commit": "abc123", "installed": "2026-12-08T00:00:00Z"}, open(os.path.join(state, "pending.json"), "w"))
        env = dict(os.environ, LAB_PI5_BOOT=boot, LAB_PI5_STATE=state, LAB_PI5_CONF=os.path.join(d, "conf"))
        p = subprocess.run([os.path.join(pi5, "report.sh"), "--print"], env=env, capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr, os.path.exists(os.path.join(state, "pending.json"))


def log_file(run, status, text, code=0):
    body = text.encode()
    data = sdlog.header(run, status, code, len(body), 0) + body
    return data + bytes(sdlog.COUNT * 512 - len(data))


rc, out, pending = report(log_file(42, sdlog.DONE, HELLO_OK), 42)
check(rc == 0 and out.startswith("Pi 5 bare metal: hello, pass (run 42)"), "a passing run: " + out.splitlines()[0])
check("ok    a std program ran" in out and "=== exit 0" in out, "its checks and its log are in the body")
check(pending, "--print leaves the run pending")

rc, out, _ = report(log_file(42, sdlog.DONE, HELLO_OK.replace("filesystem ok", "filesystem broken"), 1), 42)
check(out.startswith("Pi 5 bare metal: hello, FAIL (run 42)") and "FAIL  the container filesystem" in out, "a failing run: " + out.splitlines()[0])

rc, out, _ = report(log_file(42, sdlog.ARMED, ""), 42)
check(out.startswith("Pi 5 bare metal: hello, no log (run 42)") and "did not write its log" in out, "a run that never wrote: " + out.splitlines()[0])

rc, out, _ = report(log_file(41, sdlog.DONE, HELLO_OK), 42)
check(out.startswith("Pi 5 bare metal: hello, no log (run 42)") and "not this run's" in out, "another run's file: " + out.splitlines()[0])

rc, out, _ = report(None, 42)
check("no log" in out.splitlines()[0], "no file at all: " + out.splitlines()[0])

big = HELLO_OK.replace("hello from std", "x" * 200000 + "\nhello from std")
rc, out, _ = report(log_file(43, sdlog.DONE, big), 43)
check(len(out) < 65536 and "=== exit 0" in out, f"a long log is cut to fit an issue ({len(out)} characters), keeping its end")

print("pi5 report test: " + ("all ok" if not fails else f"{fails} failed"))
sys.exit(1 if fails else 0)
