#!/usr/bin/env python3
"""QEMU's ACPI tables for `-M virt,highmem-ecam=off`, as its UEFI firmware
gets them: read over fw_cfg (`etc/acpi/tables`) through the qtest port,
checksums filled in as the table loader (`etc/table-loader`) would, and
written one after another (the FACS and XSDT left out: the core reads
neither). unit/src/acpi/virt-gicv{2,3}.acpi are its output:

  unit/acpi-tables.py gic-version=3 4 > src/acpi/virt-gicv3.acpi
  unit/acpi-tables.py gic-version=2 2 > src/acpi/virt-gicv2.acpi
"""
import os, socket, struct, subprocess, sys, tempfile, time

opt, cpus = sys.argv[1], sys.argv[2]
sock = os.path.join(tempfile.mkdtemp(), "qtest.sock")
q = subprocess.Popen(["qemu-system-aarch64", "-M", "virt,highmem-ecam=off," + opt, "-cpu", "cortex-a57",
                      "-smp", cpus, "-m", "256M", "-display", "none", "-nodefaults", "-accel", "tcg", "-S",
                      "-qtest-log", "/dev/null", "-qtest", "unix:" + sock + ",server=on,wait=off"])
for _ in range(100):
    try:
        s = socket.socket(socket.AF_UNIX)
        s.connect(sock)
        break
    except OSError:
        time.sleep(0.1)
f = s.makefile("rw")

def cmd(c):
    f.write(c + "\n")
    f.flush()
    while True:
        line = f.readline().strip()
        if line.startswith(("OK", "FAIL")):
            return line

FW_CFG = 0x0902_0000  # data at +0, the selector (big-endian) at +8

def select(key):
    cmd("writew 0x%x 0x%x" % (FW_CFG + 8, (key >> 8) | (key & 0xff) << 8))

def read(n):
    return bytes(int(cmd("readb 0x%x" % FW_CFG).split()[1], 16) for _ in range(n))

select(0x19)  # the file directory
files = {}
for _ in range(struct.unpack(">I", read(4))[0]):
    size, key, _, name = struct.unpack(">IHH56s", read(64))
    files[name.rstrip(b"\0")] = (key, size)
blobs = {}
for name in (b"etc/acpi/tables", b"etc/table-loader"):
    key, size = files[name]
    select(key)
    blobs[name] = read(size)
q.kill()

t, loader = bytearray(blobs[b"etc/acpi/tables"]), blobs[b"etc/table-loader"]
for i in range(0, len(loader), 128):
    c = loader[i:i + 128]
    if struct.unpack("<I", c[:4])[0] == 3 and c[4:60].rstrip(b"\0") == b"etc/acpi/tables":  # ADD_CHECKSUM
        at, start, length = struct.unpack("<III", c[60:72])
        t[at] = 0
        t[at] = -sum(t[start:start + length]) & 0xff
out, o = bytearray(), 0
while o + 36 <= len(t):
    sig, length = bytes(t[o:o + 4]), struct.unpack("<I", t[o + 4:o + 8])[0]
    if length < 36 or not sig.isalnum():
        break
    if sig not in (b"FACS", b"XSDT", b"RSDT"):
        out += t[o:o + length]
    o += length
sys.stdout.buffer.write(out)
