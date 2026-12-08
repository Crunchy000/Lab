#!/usr/bin/env python3
"""Read the bare core's log from RAM, after it reset the board into Linux
(core/src/ramlog.rs, guest/ramlog.rs).

  sudo ramlog.py [LOG]            the header as JSON; the log into LOG
  ramlog.py --file IMAGE [LOG]    the same from a saved copy of the MiB

At exit the core copies its console log into 1 MiB at 0x47f0_0000, header
last, cleans it to DRAM and resets the board; DRAM survives the warm reset.
Linux reserves that MiB (the overlay lab-ramlog, no-map), so it is still
there. The header (little-endian): "LABRAMLG", then the run (the core's
`ramlog=RUN`), the exit code, the bytes of log kept and the bytes it
printed in all, at 8, 16, 24 and 32; the log starts at 64.

A no-map region is mapped by /dev/mem as Device memory: read() of it fails
(EFAULT) and memcpy from an mmap of it faults (SIGBUS), so this reads it
with aligned 32-bit loads from an mmap, one word at a time.
"""
import ctypes
import json
import os
import struct
import sys

AT, SIZE, HDR = 0x47F0_0000, 0x10_0000, 64
MAGIC = b"LABRAMLG"


def header(run, code, kept, total):
    return (MAGIC + struct.pack("<QQQQ", run, code, kept, total)).ljust(HDR, b"\0")


def parse(h):
    if len(h) < 40 or h[:8] != MAGIC:
        return None
    run, code, kept, total = struct.unpack_from("<QQQQ", h, 8)
    return {"run": run, "code": code, "kept": kept, "total": total}


def from_mem():
    """A reader of the MiB at AT through /dev/mem: (offset, bytes) -> bytes."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mmap.restype = ctypes.c_void_p
    libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
    fd = os.open("/dev/mem", os.O_RDONLY | os.O_SYNC)
    p = libc.mmap(None, SIZE, 1, 1, fd, AT)  # PROT_READ, MAP_SHARED
    if p in (None, ctypes.c_void_p(-1).value):
        sys.exit(f"ramlog: mmap of /dev/mem at {AT:#x} failed: {os.strerror(ctypes.get_errno())}")
    words = ctypes.cast(p, ctypes.POINTER(ctypes.c_uint32))

    def read(off, n):
        return b"".join(struct.pack("<I", words[(off >> 2) + i]) for i in range((n + 3) >> 2))[:n]
    return read


def from_file(path):
    data = open(path, "rb").read()
    return lambda off, n: data[off:off + n].ljust(n, b"\0")


def main(argv):
    if argv[:1] == ["--file"] and len(argv) >= 2:
        read, argv = from_file(argv[1]), argv[2:]
    elif argv[:1] in (["-h"], ["--help"]):
        print(__doc__)
        return 0
    else:
        read = from_mem()
    h = parse(read(0, HDR))
    if h is None:
        print(json.dumps({"run": None, "error": "no log header in RAM at %#x" % AT}))
        return 1
    kept = min(h["kept"], SIZE - HDR)
    if argv:
        with open(argv[0], "wb") as f:
            f.write(read(HDR, kept))
    print(json.dumps(h))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
