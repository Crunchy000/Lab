#!/usr/bin/env python3
"""Build kernel8.img = loader (padded to 4 KiB) + 32-byte header + payload.

usage: mkimage.py LOADER.bin KERNEL.elf KERNEL.bin OUT.img
       mkimage.py --raw LOADER.bin PAYLOAD.bin ENTRY BSS STACK OUT.img

The kernel ELF must define the symbols __kernel_start, __bss_end and
__stack_top (see kernel/kernel8/link.ld) and a static named ENTRY holding
the address of the entry function.
"""
import struct, subprocess, sys, zlib

LOADER_SIZE = 0x1000
KERNEL_BASE = 0x0100_0000
MAGIC = b"RUKN"


def symbols(elf):
    out = subprocess.run(["llvm-nm", "-C", elf], check=True,
                         capture_output=True, text=True).stdout
    syms = {}
    for line in out.splitlines():
        parts = line.split(maxsplit=2)
        if len(parts) == 3:
            syms[parts[2]] = int(parts[0], 16)
    return syms


def header(payload, entry, bss, stack):
    return MAGIC + struct.pack("<7I", 1, len(payload), bss, entry,
                               zlib.crc32(payload) & 0xFFFFFFFF, stack, 0)


def build(loader, payload, entry, bss, stack, out):
    if len(loader) > LOADER_SIZE:
        sys.exit("loader larger than 4 KiB")
    assert 0 <= entry < len(payload) and entry % 4 == 0, "bad entry"
    assert len(payload) < stack <= len(payload) + bss and stack % 16 == 0, "bad stack"
    img = loader.ljust(LOADER_SIZE, b"\0") + header(payload, entry, bss, stack) + payload
    open(out, "wb").write(img)
    print(f"{out}: {len(img)} bytes, payload {len(payload)}, bss {bss}, "
          f"entry +{entry:#x}, stack +{stack:#x}, crc {zlib.crc32(payload):#010x}")


def main(argv):
    if argv[1] == "--raw":
        loader = open(argv[2], "rb").read()
        payload = open(argv[3], "rb").read()
        build(loader, payload, int(argv[4], 0), int(argv[5], 0), int(argv[6], 0), argv[7])
        return
    loader_bin, elf, kbin, out = argv[1:5]
    loader = open(loader_bin, "rb").read()
    payload = open(kbin, "rb").read()
    syms = symbols(elf)
    assert syms["__kernel_start"] == KERNEL_BASE, "kernel not linked at KERNEL_BASE"
    entry_sym = next(v for k, v in syms.items() if k.endswith("::ENTRY") or k == "ENTRY")
    # ENTRY is a static holding a function pointer: read its 8 bytes.
    off = entry_sym - KERNEL_BASE
    entry_addr = struct.unpack_from("<Q", payload, off)[0]
    total = syms["__bss_end"] - KERNEL_BASE
    stack = syms["__stack_top"] - KERNEL_BASE
    build(loader, payload, entry_addr - KERNEL_BASE, total - len(payload), stack, out)


if __name__ == "__main__":
    main(sys.argv)
