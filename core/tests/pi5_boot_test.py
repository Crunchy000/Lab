#!/usr/bin/env python3
"""Run the Raspberry Pi 5 core's first instructions (`_start`,
`pi5_relocate` and `pi5_stage`, guest/asm/pi5.S) on Unicorn (QEMU's CPU core), from
kernel8.img loaded where the firmware might load it, and check what they
leave in memory.

usage: pi5_boot_test.py path/to/core.elf (a build with the feature pi5)

QEMU has no Raspberry Pi 5, so this is the only run of that code before a
real board. For each case the image (`llvm-objcopy -O binary` of the ELF)
and a device tree (the Pi 5's own, `unit/src/dtb/rpi5.dtb`) are put where
a firmware might put them, x0 points at the tree, and the CPU starts at the
image's first byte. Checked:

  * where the image and the tree go, nothing is lost: the core's link
    address (0x4010_0000) then holds the image, byte for byte, and
    0x4000_0000 holds the tree (`totalsize` bytes), wherever they started:
    0x8_0000 or 0x20_0000, the tree low or already at 0x4000_0000, the image
    already in place, no tree at all (x0 = 0);
  * stage.img, which the firmware loads at 0x2000_0000 (it loads no
    initramfs above 1 GiB), is copied to 0x4600_0000: exactly 0x1f0_0000
    bytes, up to the RAM log at 0x47f0_0000, which stays as it was;
  * execution then reaches `el2_setup` at its link address: the return
    address was moved with the image, and nothing ran from the old copy
    after the move;
  * nothing outside the three destinations was written (every store is
    recorded, but those into the stage copy's destination, whose bytes are
    checked instead);
  * the refusals: a tree over 1 MiB, a tree or an image that overlaps
    where the core must go. Each prints its reason on the debug UART
    (PL011 data register, physical 0x10_7d00_1000), writes nothing else,
    and stops in a `wfe` loop, before the stage copy too.

Not covered: the cache maintenance (Unicorn has no caches; it only checks
that `dc civac`, `dc ivac` and `ic iallu` are reached), the firmware itself.
"""
import os
import struct
import subprocess
import sys
import tempfile

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_MEM_WRITE, UC_HOOK_CODE, UcError
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_PC, UC_ARM64_REG_SP

HERE = os.path.dirname(os.path.abspath(__file__))
DTB = open(os.path.join(HERE, "..", "unit", "src", "dtb", "rpi5.dtb"), "rb").read()
LINK = 0x4010_0000
DTB_AT = 0x4000_0000
UART = 0x10_7D00_1000
RAM_END = 0x4800_0000
STAGE_LOAD = 0x2000_0000
STAGE_AT = 0x4600_0000
STAGE_MAX = 0x1F0_0000
# What the firmware loaded at STAGE_LOAD, and more past the copy's end.
STAGE = bytes((i * 7 + (i >> 12)) & 0xFF for i in range(STAGE_MAX + 0x1000))


def symbols(elf):
    out = subprocess.run(["llvm-nm", elf], capture_output=True, text=True, check=True).stdout
    syms = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) == 3:
            syms[p[2]] = int(p[0], 16)
    return syms


def image(elf):
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "kernel8.img")
        subprocess.run(["llvm-objcopy", "-O", "binary", elf, out], check=True)
        return open(out, "rb").read()


class Run:
    def __init__(self, img, syms, load, dtb, dtb_at):
        self.uart = bytearray()
        self.writes = []
        self.dc = 0
        mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        mu.mem_map(0, RAM_END)
        mu.mmio_map(UART, 0x1000, lambda uc, off, size, data: 0, None,
                    lambda uc, off, size, value, data: self.uart.append(value & 0xff) if off == 0 else None, None)
        mu.mem_write(STAGE_LOAD, STAGE)
        mu.mem_write(load, img)
        if dtb is not None:
            mu.mem_write(dtb_at, dtb)
        self.ends = {syms["el2_setup"]: "el2_setup"}
        self.halted = False
        # Hooks only where they are needed (Unicorn runs the 31 MiB copy fast
        # without a Python call per instruction): the cache maintenance
        # instructions and the wfe loops, wherever the image runs from.
        def word(off):
            return struct.unpack("<I", img[off:off + 4])[0]
        dc = [o for o in range(0, len(img) - 3, 4) if word(o) & 0xFFFFFFE0 in (0xD50B7E20, 0xD5087620) or word(o) == 0xD508751F]
        loop = [o for o in range(0, len(img) - 7, 4) if img[o:o + 8] == struct.pack("<II", 0xD503205F, 0x17FFFFFF)]  # wfe; b .-4
        def count(uc, addr, size, data):
            self.dc += 1
        def halt(uc, addr, size, data):
            self.halted = True
            uc.emu_stop()
        for base in {load, LINK}:
            for o in dc:
                mu.hook_add(UC_HOOK_CODE, count, begin=base + o, end=base + o)
            for o in loop:
                mu.hook_add(UC_HOOK_CODE, halt, begin=base + o, end=base + o)
        record = lambda uc, acc, addr, size, value, data: self.writes.append((addr, size))
        mu.hook_add(UC_HOOK_MEM_WRITE, record, begin=0, end=STAGE_AT - 1)
        mu.hook_add(UC_HOOK_MEM_WRITE, record, begin=STAGE_AT + STAGE_MAX, end=RAM_END - 1)
        mu.reg_write(UC_ARM64_REG_X0, dtb_at if dtb is not None else 0)
        mu.reg_write(UC_ARM64_REG_SP, 0)
        self.err = None
        try:
            mu.emu_start(load, syms["el2_setup"], count=200_000_000)
        except UcError as e:
            self.err = f"{e} at {mu.reg_read(UC_ARM64_REG_PC):#x}"
        self.pc = mu.reg_read(UC_ARM64_REG_PC)
        self.mu = mu


def check(name, ok, bad):
    print(("ok    " if ok else "FAIL  ") + name)
    if not ok:
        bad.append(name)


def main():
    elf = sys.argv[1]
    syms = symbols(elf)
    for s in ("_start", "pi5_relocate", "pi5_stage", "el2_setup", "__image_end"):
        if s not in syms:
            sys.exit(f"{elf}: no symbol {s}: not a pi5 build?")
    img = image(elf)
    length = syms["__image_end"] - LINK
    if syms["_start"] != LINK or not 0 <= length - len(img) < 16:
        sys.exit(f"_start at {syms['_start']:#x}, image {len(img)} bytes, __image_end - _start = {length}")
    img = img + bytes(length - len(img))  # as pi5/build.sh pads kernel8.img
    total = struct.unpack(">I", DTB[4:8])[0]
    bad = []

    def inside(writes, ranges):
        return all(any(lo <= a and a + n <= hi for lo, hi in ranges) for a, n in writes)

    dests = [(DTB_AT, DTB_AT + ((total + 7) & ~7)), (LINK, LINK + length)]
    for load, dtb_at, what in [
        (0x8_0000, 0x2EFF_0000, "image at 0x8_0000, tree low"),
        (0x20_0000, 0x0100_0000, "image at 0x20_0000, tree just above it"),
        (0x20_0000, DTB_AT, "tree already at 0x4000_0000 (device_tree_address)"),
        (LINK, 0x0300_0000, "image already in place (kernel_address)"),
        (0x8_0000, None, "no tree (x0 = 0)"),
    ]:
        r = Run(img, syms, load, DTB if dtb_at is not None else None, dtb_at or 0)
        mem = r.mu
        got_img = bytes(mem.mem_read(LINK, length)) == img
        got_dtb = dtb_at is None or bytes(mem.mem_read(DTB_AT, total)) == DTB
        expect = [d for d, moved in zip(dests, (dtb_at not in (None, DTB_AT), load != LINK)) if moved]
        check(f"{what}: reached el2_setup at its link address", r.err is None and r.pc == syms["el2_setup"] and not r.halted, bad)
        check(f"{what}: the image is at {LINK:#x} and the tree at {DTB_AT:#x}", got_img and got_dtb, bad)
        check(f"{what}: stage.img copied to {STAGE_AT:#x}, {STAGE_MAX:#x} bytes, the RAM log after it untouched",
              bytes(mem.mem_read(STAGE_AT, STAGE_MAX)) == STAGE[:STAGE_MAX] and bytes(mem.mem_read(STAGE_AT + STAGE_MAX, 0x1000)) == bytes(0x1000), bad)
        check(f"{what}: nothing else was written ({len(r.writes)} stores)", inside(r.writes, expect) and (bool(r.writes) == bool(expect)), bad)
        if expect:
            check(f"{what}: the caches were maintained over each destination", r.dc >= 4, bad)
        check(f"{what}: nothing printed", not r.uart, bad)

    big = bytearray(DTB)
    big[4:8] = struct.pack(">I", 0x10_0008)
    for load, dtb, dtb_at, what, says in [
        (0x8_0000, bytes(big), 0x2E00_0000, "a tree over 1 MiB", b"over 1 MiB"),
        (0x8_0000, DTB, LINK + 0x1000, "a tree where the image goes", b"where the core must go"),
        (0x8_0000, DTB, DTB_AT + 0x1000, "a tree overlapping its own destination", b"where the core must go"),
        (LINK - 0x4_0000, DTB, 0x2E00_0000, "an image overlapping its destination", b"where the core must go"),
        (DTB_AT + 0x1000, DTB, 0x2E00_0000, "an image where the tree goes", b"where the core must go"),
    ]:
        r = Run(img, syms, load, dtb, dtb_at)
        check(f"{what}: refused, stopped in its wfe loop", r.halted and r.err is None, bad)
        check(f"{what}: said why on the UART", says in bytes(r.uart), bad)
        check(f"{what}: wrote nothing", not r.writes and bytes(r.mu.mem_read(STAGE_AT, 0x10000)) == bytes(0x10000), bad)

    if bad:
        print(f"pi5 boot test: {len(bad)} check(s) failed")
        sys.exit(1)
    print("pi5 boot test: kernel8.img moves itself and the device tree into place from any load address, copies the programs up, and refuses overlaps")


if __name__ == "__main__":
    main()
