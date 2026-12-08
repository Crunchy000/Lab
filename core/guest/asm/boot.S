// Part of the aarch64 boot path; see arch/aarch64.rs.
//
// Its own section, which the linker script puts first: on a Pi 5 the first
// byte of kernel8.img is where the firmware jumps.
    .section .text.boot.start, "ax"
    .global _start
_start:
    // QEMU starts every vCPU here; park all but CPU 0. The core number is
    // MPIDR's Aff1 where MPIDR.MT says the cores are threads of one cluster
    // numbered by Aff1 (the Pi 5's Cortex-A76: 0x8100_0n00), else Aff1 * 16
    // + Aff0 (QEMU's GICv3 clusters of 16; Aff0 alone where Aff1 is 0).
    mrs     x1, mpidr_el1
    ubfx    x2, x1, #8, #8
    tst     x1, #(1 << 24)
    and     x1, x1, #0xff
    add     x3, x1, x2, lsl #4
    csel    x1, x2, x3, ne
    cbnz    x1, 2f
.if PI5
    // A Pi 5's firmware loads kernel8.img wherever it likes and leaves the
    // device tree where it likes: move both to where the core is linked
    // (asm/pi5.S). Returns into the moved copy, with nothing else written.
    bl      pi5_relocate
    // The firmware loads stage.img (the programs) below 1 GiB: copy it up
    // to where QEMU's loaders put the same bytes (asm/pi5.S).
    bl      pi5_stage
.endif
    bl      el2_setup            // EL2: stay there with VHE, or drop to EL1 (asm/el2.S)
    // This core's number for `arch::core_id`. QEMU's emulation resets
    // TPIDR_EL1 to 0, KVM to a poison value: set it before any Rust runs.
    msr     tpidr_el1, xzr
    // Allow FP/SIMD at EL1 (compiled code may use it for copies).
    mov     x1, #(3 << 20)
    msr     cpacr_el1, x1
    isb
    // MMU and caches on before the first store, with the boot map below and
    // the same MAIR/TCR as every other table the core installs (the values
    // are mmu::MAIR_EL1 and mmu::TCR_EL1, checked by tests/mmu_asm_proof.py).
    // Nothing has been written yet with the caches off, so no stale line can
    // hide a store. See BOOT_L1 for why this cannot wait.
    ldr     x0, =BOOT_L1
    mov     x1, #0xff00
    ldr     x2, =0x200803520
    bl      mmu_enable           // proved routine: guest/asm/mmu.S
    ldr     x1, =__stack_top
    mov     sp, x1
    ldr     x1, =__bss_start
    ldr     x2, =__bss_end
1:  cmp     x1, x2
    b.hs    3f
    str     xzr, [x1], #8
    b       1b
3:  bl      guest_main
2:  wfe
    b       2b

// The boot map: an identity map with which every guest (the isolation core,
// the blk test, the web server) runs from its first store. On real hardware
// with the MMU off, every data access is Device memory and bypasses the
// caches: a virtio device's host side (QEMU, under KVM) reads and writes
// guest RAM through the caches, so rings written uncached are not what it
// sees; exclusive loads and stores (every lock) on Device memory may never
// succeed; and data written uncached can be shadowed by stale lines once the
// caches are on. QEMU's own emulation (TCG) has no caches, so it never
// showed. The tables are constants in the image: QEMU loads them, nothing
// writes them.
//
//   level 1: [0] 0..1 GiB    Device-nGnRnE, EL1 only, never executable (mmu::DEV_BLOCK):
//                            physical 0..1 GiB on QEMU, 0x10_4000_0000.. on a Pi 5 (mmu::DEV_PA)
//            [1] 1..2 GiB    -> BOOT_L2
//            [2]             invalid
//            [3] 3..4 GiB    the second device gigabyte (mmu::DEV2_BLOCK), like [0]: physical
//                            3..4 GiB (the top of Graviton's PCI window), 0x10_0000_0000.. on a Pi 5
//   level 2: [j], j < 64     0x4000_0000 + j * 2 MiB, normal write-back, inner
//                            shareable, EL1 read/write and execute (mmu::CORE_FLAGS):
//                            the core region 0x4000_0000..0x4800_0000
//            the rest        invalid (the app window is the isolation core's to map)
//
// These are exactly the descriptors mmu::build gives the same addresses, so
// the isolation core moves to its own tables with ttbr_switch and no
// translation it is using changes (tests/mmu_asm_proof.py checks the bytes).
    .section .rodata.boot, "a"
    .balign 4096
    .global BOOT_L1
BOOT_L1:
    .quad   0x0060000000000401 + DEV_PA
    .quad   BOOT_L2 + 3
    .quad   0
    .quad   DEV2_BLOCK
    .fill   508, 8, 0
    .balign 4096
    .global BOOT_L2
BOOT_L2:
    .set    j, 0
    .rept   64
    .quad   0x0040000000000705 + 0x40000000 + (j << 21)
    .set    j, j + 1
    .endr
    .fill   448, 8, 0
