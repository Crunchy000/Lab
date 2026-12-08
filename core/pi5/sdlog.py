#!/usr/bin/env python3
"""The Linux side of the core's SD card log (core/src/sdlog.rs, guest/sd.rs).

  sdlog.py prepare FILE        as root: set FILE aside for the next run
  sdlog.py read FILE [LOG]     the header as JSON; the log into LOG

`prepare` makes FILE (on the boot partition) 1 MiB of contiguous sectors,
writes a header with a fresh run number into its first sector (status
ARMED), and checks, by reading the SD card itself, that the sectors it is
about to name are that file's. It prints the core's command line argument,
`sdlog=BASE,COUNT,RUN`: BASE is the file's first sector counted from the
start of the card, which is what the core addresses.

The core writes only there, and only after it has read BASE back and found
this header and run (`sdlog::Region`). At exit it writes the log after the
header, then the header again with status DONE.

The header (little-endian): MAGIC at 0, the run at 16, the status at 24
(0 ARMED, 1 DONE), the exit code at 28, the log's length in bytes at 32
and how many earlier bytes were lost at 40; the rest zero. The log starts
at the file's second sector.
"""
import fcntl
import json
import mmap
import os
import struct
import sys

MAGIC = b"LAB-PI5-SDLOG-01"
SECTOR = 512
COUNT = 2048  # sectors: 1 MiB, a header and 1023.5 KiB of log
ARMED, DONE = 0, 1
FIBMAP, FIGETBSZ = 1, 2
# The SD slot's controller (sdio1, mmc@1000fff000), the one guest/sd.rs drives.
SD_HOST = "1000fff000.mmc"
END_MARK = b"LAB-PI5-SDLOG-END"


def header(run, status=ARMED, code=0, length=0, dropped=0):
    h = MAGIC + struct.pack("<QIIQQ", run, status, code, length, dropped)
    return h + bytes(SECTOR - len(h))


def parse(h):
    if len(h) < 48 or h[:16] != MAGIC:
        return None
    run, status, code, length, dropped = struct.unpack_from("<QIIQQ", h, 16)
    return {"run": run, "status": {ARMED: "armed", DONE: "done"}.get(status, str(status)),
            "code": code, "len": length, "dropped": dropped}


def die(msg):
    print(f"sdlog: {msg}", file=sys.stderr)
    sys.exit(1)


def extent(path):
    """The file's sectors, relative to its partition, if they are one run."""
    with open(path, "rb") as f:
        bsz = struct.unpack("i", fcntl.ioctl(f, FIGETBSZ, struct.pack("i", 0)))[0]
        if bsz % SECTOR:
            die(f"block size {bsz} is not whole sectors")
        blocks = COUNT * SECTOR // bsz
        phys = [struct.unpack("i", fcntl.ioctl(f, FIBMAP, struct.pack("i", b)))[0] for b in range(blocks)]
    if phys[0] <= 0 or any(p != phys[0] + k for k, p in enumerate(phys)):
        return None
    return phys[0] * (bsz // SECTOR)


def disk_of(path):
    """(the whole disk's /dev node, the partition's first sector) for path's filesystem."""
    st = os.stat(path)
    sys_part = os.path.realpath(f"/sys/dev/block/{os.major(st.st_dev)}:{os.minor(st.st_dev)}")
    try:
        start = int(open(os.path.join(sys_part, "start")).read())
    except OSError:
        die(f"{path} is not on a partition ({sys_part})")
    disk = os.path.basename(os.path.dirname(sys_part))
    if SD_HOST not in sys_part or not disk.startswith("mmcblk"):
        die(f"{path} is on {disk} ({sys_part}), not the SD card in the Pi 5's slot: the core can only write the SD card")
    return f"/dev/{disk}", start


def raw_read(dev, lba):
    """Sector lba of dev, from the card (O_DIRECT: not Linux's cache)."""
    buf = mmap.mmap(-1, SECTOR)
    fd = os.open(dev, os.O_RDONLY | os.O_DIRECT)
    try:
        if os.preadv(fd, [buf], lba * SECTOR) != SECTOR:
            die(f"short read of {dev} sector {lba}")
    finally:
        os.close(fd)
    return bytes(buf)


def write_through(path, at, data):
    fd = os.open(path, os.O_WRONLY)
    try:
        os.pwrite(fd, data, at)
        os.fsync(fd)
    finally:
        os.close(fd)


def prepare(path):
    if os.geteuid() != 0:
        die("prepare needs root (sudo): it maps the file's sectors and reads the card")
    dev, start = disk_of(os.path.dirname(os.path.abspath(path)) or ".")
    base = None
    for _ in range(3):
        if not os.path.exists(path) or os.path.getsize(path) != COUNT * SECTOR:
            if os.path.exists(path):
                os.unlink(path)
            with open(path, "wb") as f:
                f.write(bytes(COUNT * SECTOR))
                f.flush()
                os.fsync(f.fileno())
        base = extent(path)
        if base is not None:
            break
        os.unlink(path)  # fragmented: try again
    if base is None:
        die(f"could not make {path} one contiguous run of sectors (is the boot partition nearly full?)")
    lba = start + base
    run = int.from_bytes(os.urandom(8), "little") | 1
    end = (END_MARK + struct.pack("<Q", run)).ljust(SECTOR, b"\0")
    write_through(path, (COUNT - 1) * SECTOR, end)
    h = header(run)
    write_through(path, 0, h)
    if raw_read(dev, lba) != h or raw_read(dev, lba + COUNT - 1) != end:
        die(f"sectors {lba} and {lba + COUNT - 1} of {dev} are not {path}'s first and last: not naming them")
    print(f"sdlog={lba},{COUNT},{run}")


def read(path, out=None):
    with open(path, "rb") as f:
        data = f.read()
    h = parse(data[:SECTOR])
    if h is None:
        die(f"{path} has no header")
    if out is not None:
        log = data[SECTOR:SECTOR + min(h["len"], len(data) - SECTOR)] if h["status"] == "done" else b""
        with open(out, "wb") as f:
            f.write(log)
    print(json.dumps(h))


def main(argv):
    if len(argv) >= 2 and argv[0] == "prepare":
        prepare(argv[1])
    elif len(argv) >= 2 and argv[0] == "read":
        read(argv[1], argv[2] if len(argv) > 2 else None)
    else:
        print(__doc__)
        sys.exit(2)


if __name__ == "__main__":
    main(sys.argv[1:])
