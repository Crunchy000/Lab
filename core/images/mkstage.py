#!/usr/bin/env python3
"""Build stage.img: the programs the core runs, in one file loaded at
0x4600_0000 (QEMU: `-device loader,file=stage.img,addr=0x46000000`; the
EFI loader copies it there). It holds the same bytes, at the same
addresses, as the separate QEMU loader devices the guest test scripts use:

  0x4600_0000  the container filesystem's base tar (vfs::BASE_ADDR), or
               zeros (an empty tar)
  0x46ff_0000  process k's command line at + k * 4 KiB, NUL-terminated
               (core.rs CMDLINE); zeros for the 16 - n unused
  0x4700_0000  process k's ELF image at + k * 4 MiB (APP_IMAGE, _STRIDE),
               or, if its command line says slot=OFF+SIZE, at + OFF MiB in
               SIZE MiB of its own (core.rs, slot=), as the guest scripts
               place their programs

The file ends with the last image.

usage: mkstage.py OUT [--tar base.tar] --proc "CMDLINE" ELF [--proc ...]

ELF "-" leaves the process's image slot empty: its command line then says
`image=N`, and it runs process N's program (so many processes of one
program fit, as the slots after the first few would not).
"""
import argparse
import re
import sys

STAGE_AT = 0x4600_0000
CMDLINE = 0x46FF_0000
CMDLINE_MAX = 0x1000
APP_IMAGE = 0x4700_0000
STRIDE = 0x40_0000
APP_END = 0x4800_0000
MAX_PROCS = 16


def build(procs, tar=b""):
    """The bytes of stage.img for `procs`, a list of (cmdline, elf bytes)."""
    if not 1 <= len(procs) <= MAX_PROCS:
        raise ValueError(f"1 to {MAX_PROCS} processes, not {len(procs)}")
    if len(tar) > CMDLINE - STAGE_AT:
        raise ValueError(f"the tar is {len(tar)} bytes, over the {CMDLINE - STAGE_AT} its slot holds")
    out = bytearray(tar) + bytes(CMDLINE - STAGE_AT - len(tar))
    for k in range(MAX_PROCS):
        cmd = procs[k][0].encode() if k < len(procs) else b""
        if len(cmd) >= CMDLINE_MAX:
            raise ValueError(f"process {k}: the command line is over {CMDLINE_MAX - 1} bytes")
        out += cmd + bytes(CMDLINE_MAX - len(cmd))
    assert len(out) == APP_IMAGE - STAGE_AT
    last = max((k for k, (_, elf) in enumerate(procs) if elf is not None), default=-1)
    if last < 0:
        raise ValueError("no process has an image")
    placed = []
    for k, (cmd, elf) in enumerate(procs):
        if elf is None:
            continue
        if not elf.startswith(b"\x7fELF\x02"):
            raise ValueError(f"process {k}: not a 64-bit ELF file")
        m = re.search(r"(?:^| )slot=(\d+)\+(\d+)(?: |$)", cmd)
        if m:
            at, room = APP_IMAGE + (int(m[1]) << 20), int(m[2]) << 20
            if at + room > APP_END:
                raise ValueError(f"process {k}: slot={m[1]}+{m[2]} runs past the {(APP_END - APP_IMAGE) >> 20} MiB image area")
        else:
            at = APP_IMAGE + k * STRIDE
            room = (STRIDE if k < last else APP_END - at)
        if len(elf) > room:
            raise ValueError(f"process {k}: {len(elf)} bytes, over the {room} its slot holds")
        placed.append((at, at + len(elf), k, elf))
    placed.sort()
    for (a0, a1, k0, _), (b0, _, k1, _) in zip(placed, placed[1:]):
        if b0 < a1:
            raise ValueError(f"processes {k0} and {k1}: their images overlap")
    for at, _, _, elf in placed:
        out += bytes(at - STAGE_AT - len(out)) + elf
    return bytes(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("out")
    ap.add_argument("--tar", help="the base tar for the container filesystem")
    ap.add_argument("--proc", nargs=2, action="append", metavar=("CMDLINE", "ELF"), required=True)
    a = ap.parse_args()
    tar = open(a.tar, "rb").read() if a.tar else b""
    try:
        img = build([(c, None if e == "-" else open(e, "rb").read()) for c, e in a.proc], tar)
    except ValueError as e:
        sys.exit(f"mkstage: {e}")
    open(a.out, "wb").write(img)
    print(f"{a.out}: {len(img)} bytes, {len(a.proc)} process(es), loads at {STAGE_AT:#x}")


if __name__ == "__main__":
    main()
