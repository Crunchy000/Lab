#!/usr/bin/env python3
"""Turn the ACPI tables a loader built with the feature `dump` printed
(`ACPI-HEX SIG OFFSET BYTES` lines, on an instance's serial console) back
into the tables, one after another, as unit/src/acpi/*.acpi hold QEMU's:
so that the unit tests can read a real machine's tables (AWS Graviton's).
Each table must be whole and its checksum right.

usage: tables-from-log.py LOG OUT.acpi
"""
import re, struct, sys

log, out = sys.argv[1], sys.argv[2]
tables, order = {}, []
pat = re.compile(r"ACPI-HEX (\S{4}) ([0-9a-f]{8}) ([0-9a-f]*)")
for line in open(log, errors="replace"):
    m = pat.search(line)
    if not m:
        continue
    sig, off, data = m.group(1), int(m.group(2), 16), bytes.fromhex(m.group(3))
    if off == 0:
        # A table that comes again (two SSDTs) is its own: keyed by order.
        key = (sig, sum(1 for k in order if k[0] == sig))
        order.append(key)
        tables[key] = bytearray()
    key = [k for k in order if k[0] == sig][-1]
    t = tables[key]
    if len(t) != off:
        sys.exit(f"{sig}: a line at {off:#x} after {len(t):#x} bytes (a line lost?)")
    t += data
blob = b""
for key in order:
    t = bytes(tables[key])
    if len(t) < 36 or struct.unpack_from("<I", t, 4)[0] != len(t):
        sys.exit(f"{key[0]}: {len(t)} bytes, not the length its header says")
    if sum(t) % 256:
        sys.exit(f"{key[0]}: the checksum is wrong (a byte garbled on the console?)")
    blob += t
open(out, "wb").write(blob)
print(f"{len(order)} tables, {len(blob)} bytes: " + " ".join(k[0] for k in order))
