# pi-boot

A Raspberry Pi 5 boot loader written in AArch64 assembly, with a
machine-checked proof about its assembled binary, and a small unikernel in
safe Rust that it boots.

The loader also supports the Pi 3 (and Zero 2) and the Pi 4. It picks the
board from the CPU type. QEMU has no Pi 5 model, so the boot tests run on
QEMU's `raspi3b`. The Pi 5 code path is covered by the proof but has not
been run on real hardware or an emulator.

```
boot/boot.S            the loader (~200 instructions, position independent)
verify/prove_boot.py   Z3 proof of the loader, run on the assembled binary
verify/sem.py          symbolic AArch64 semantics for the loader's instructions
verify/difftest.py     checks sem.py against Unicorn (QEMU's CPU core)
kernel/hw              the only Rust crate with `unsafe`: 2 MMIO accesses, 3 mrs
kernel/unikernel       the kernel, #![forbid(unsafe_code)], with Kani proofs
kernel/kernel8         entry binary, #![forbid(unsafe_code)], no #[no_mangle]
tools/mkimage.py       builds kernel8.img = loader + header + kernel
tools/qemu-test.sh     boots the image in QEMU and drives the shell
```

## Building and checking

You need clang, ld.lld and llvm-objcopy (LLVM 18 works), Rust with the
`aarch64-unknown-none` target, `qemu-system-aarch64`, Python 3 with
`z3-solver capstone unicorn`, and [Kani](https://github.com/model-checking/kani)
for the Rust proofs.

```
make              # build/kernel8.img
make prove        # Z3 proof of the loader (about 2 minutes, 1024 VCs)
make difftest     # semantics vs Unicorn
make kani         # Kani proofs of the Rust crates
make test         # host unit tests
make qemu-test    # boot in QEMU raspi3b and check the shell output
make run          # interactive: QEMU with the serial console on stdio
```

## Running on a Pi 5

Copy `build/kernel8.img` to the boot partition of an SD card that has the
Raspberry Pi firmware, and add to `config.txt`:

```
arm_64bit=1
kernel=kernel8.img
enable_uart=1
```

The console is the 3-pin debug UART connector (UART10, 115200 8N1). On a
Pi 3/4 the console is UART0 on GPIO 14/15; add `dtoverlay=disable-bt` so
the firmware gives the PL011 to the header.

The shell has `help`, `info`, `uptime`, `echo`, `crc` and `reboot`.

## What the loader does

1. Parks every core except core 0 (MPIDR Aff0/Aff1, which covers the A76's
   multithreading layout).
2. Reads MIDR_EL1: Cortex-A76 is a Pi 5, A72 is a Pi 4, A53 is a Pi 3.
   Any other CPU halts.
3. Drops from EL3 or EL2 to EL1, setting the registers EL1 needs
   (HCR_EL2.RW, timer access, no FP trap, VPIDR/VMPIDR). FP/SIMD is
   enabled, because rustc emits NEON code.
4. Checks the 32-byte header after the loader (magic, version, sizes,
   entry and stack alignment, bounds), copies the kernel to 0x0100_0000,
   zeroes its bss, and computes the CRC-32 of the copied bytes. If it does
   not match the header, the loader halts.
5. Builds an identity map with 4 KiB granules (2 MiB blocks below 4 GiB,
   1 GiB blocks above): RAM is Normal write-back, peripherals are
   Device-nGnRnE and execute-never. Then it turns on the MMU and caches.
   Rust needs this, because with the MMU off every access is to Device
   memory, where unaligned accesses fault.
6. Jumps to the kernel at EL1 with x0 = DTB, x1 = peripheral base,
   x2 = board number, and sp at the top of the kernel's stack.

## What is proven

### The loader (`make prove`)

`verify/prove_boot.py` disassembles the linked loader with Capstone and
executes it symbolically with Z3. The proof covers every initial register,
memory, system register and exception level state (EL1, EL2 or EL3), and
every load address that is 4 KiB aligned and below 2^40. It covers the
binary rather than the source, so assembler or linker mistakes would be
caught. Loops are cut at their heads with invariants and checked for
termination with a decreasing variant. When it runs, it reports how many
verification conditions it proved, and it fails if any one of them fails.

The theorem: on every path, the loader either reaches `halt` (`wfe; b halt`)
or reaches the jump to the kernel. When it reaches the kernel:

1. it is at EL1, and every `eret` on the way went to a lower EL in AArch64
   with SP_ELx and DAIF masked, with SCR_EL3.RW/NS and HCR_EL2.RW set;
2. the header was valid: magic, version, `entry < len`, entry 4-aligned,
   `len + bss <= 16 MiB`, `len < stack <= len + bss`, stack 16-aligned,
   and the image lies below the page tables;
3. the kernel region holds exactly the payload, and the bss is zero;
4. the CRC-32 of the kernel region, as the loop computed it, equals the
   header CRC, and those bytes did not change after the check. The CRC
   specification is checked against zlib;
5. the page tables, read through a model of the 4 KiB, T0SZ=25 table
   walk, map every address below 2^39 to itself. Memory below the board's
   device boundary is Normal; everything else, including the whole
   peripheral window, is Device and execute-never. The kernel region is
   Normal;
6. SCTLR_EL1, MAIR_EL1, TCR_EL1, TTBR0_EL1 and CPACR_EL1 hold the expected
   values. When started at EL2 or EL3, the EL2 registers are set;
7. after the last page-table store come `dsb; tlbi; ic; dsb; isb`, then
   the MMU is enabled, then another `isb`;
8. pc is `KERNEL_BASE + entry`, sp is `KERNEL_BASE + stack`, x0 is the
   firmware's x0, and x1/x2 match the MIDR. Only core 0 of a known CPU
   gets here;
9. nothing else in memory was written: the loader, the image and
   everything outside the page tables and the kernel region are unchanged;
10. every load and store was aligned (with the MMU off, memory is Device
    memory), and every `mrs`/`msr` was legal at the current EL.

### The Rust side (`make kani`)

* `hw`: every register on every board resolves to a 4-aligned address
  inside that board's peripheral window. The window never overlaps the
  RAM the loader and kernel use. Board detection agrees with the loader's
  table. (4 harnesses)
* `unikernel`: the table-driven CRC-32 step equals the loader's bitwise
  step for every state and byte, so the two CRCs agree on inputs of any
  length (and the whole functions are also compared on inputs of up to 4
  bytes). The line editor never panics or overflows, and its events match
  its state. The command parser never panics and returns only trimmed
  sub-slices of its input. (4 harnesses)

### Checking that the checks can fail

* The loader proof was run on two broken loaders. One had the
  "image lies below the page tables" bounds check removed. It failed
  starting with the copy loop's frame invariant: the copy could
  overwrite its own source. The other mapped RAM as Device memory, and it
  failed the L2 page-table invariant.
* `difftest.py` reports mismatches when sem.py's carry flag (`>=` changed
  to `>`) or its load byte order is broken.

## What is trusted, and what is not proven

Be clear about the limits:

* **Instruction semantics.** `verify/sem.py` is my model of about 30
  AArch64 instructions. `make difftest` runs every non-system instruction
  word in the binary against Unicorn from random states and compares the
  results (registers, flags, memory, next pc). It catches deliberately
  broken semantics, but it is testing, not proof. The system instructions
  (`mrs`, `msr`, `eret`, barriers) are not cross-checked. Their model is
  simple: registers are storage, `eret` changes EL and pc, and barriers
  are events whose order is checked.
* **Capstone, Z3 and the verifier itself** are trusted. The verifier is
  about 1,100 lines of Python (`prove_boot.py` and `sem.py`). To keep the
  quantified memory facts tractable, it instantiates them at the addresses
  each goal reads and solves a quantifier-free problem, falling back to
  Z3's own quantifier handling. Instances follow from the facts, so this
  doesn't change what is proven. Likewise, goals about the CRC are first
  tried with `crc_raw` uninterpreted: a goal that holds for every function
  holds for `crc_raw`. To check that the proof can fail, I ran
  it on loaders with known bugs introduced, and it rejected them (see
  below).
* **Not modeled:** caches and TLBs, beyond the order of maintenance
  instructions; other cores (they are parked before anything is written);
  exceptions and interrupts during boot (all are masked); and firmware
  behaviour. We assume the firmware enters at EL1, EL2 or EL3, that
  VPIDR_EL2 equals MIDR_EL1 if it enters at EL1, and that A53/A72/A76
  caches come up clean after reset, as their manuals say.
* **The CRC is an integrity check, not authentication.** It catches a
  corrupted image, not a malicious one. Secure boot would need a signature
  check, such as Ed25519, with a key outside the image.
* **The proof covers the loader.** Whether the Rust kernel is correct is
  not proved. The Kani harnesses cover its logic modules for bounded
  inputs, and the whole Rust side has five `unsafe` blocks, all in `hw`.
  The volatile MMIO accesses can't be written without `unsafe`. Safe code
  can't use them to touch RAM: the board comes from MIDR, the register set
  is closed, and none of the registers can start DMA.
* **Hardware.** Tested on QEMU `raspi3b` only. The Pi 5 addresses (debug
  UART10 at 0x10_7D00_1000, PM watchdog at 0x10_7D20_0000) come from the
  BCM2712 device tree, and the Pi 5 UART relies on the firmware's setup
  (`enable_uart=1`). They have not been tested on a board. RAM above 4 GiB
  on a Pi 5 is mapped as Device; the kernel does not use it.
* There are no exception vectors. A fault in the kernel goes to an
  unmapped vector, and the core hangs.
