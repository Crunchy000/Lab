// pi-boot stage-0 loader: AArch64, pure assembly, position independent.
//
// Target: Raspberry Pi 5 (BCM2712, Cortex-A76). Pi 3 (Cortex-A53) and
// Pi 4 (Cortex-A72) are detected too; Pi 3 is what QEMU can emulate.
//
// kernel8.img layout (built by tools/mkimage.py):
//   [0x0000, 0x1000)  this loader, zero padded
//   [0x1000, 0x1020)  header (see below)
//   [0x1020, ...)     kernel payload (flat binary linked at KERNEL_BASE)
//
// Header, all fields little-endian u32:
//   +0  magic        "RUKN"
//   +4  version      1
//   +8  len          payload length in bytes
//   +12 bss          bytes to zero after the payload (includes the stack)
//   +16 entry        entry offset into the payload, < len, 4-aligned
//   +20 crc          CRC-32 (IEEE, zlib) of the payload
//   +24 stack        initial SP offset from KERNEL_BASE, 16-aligned,
//                    len < stack <= len + bss
//   +28 reserved
//
// What the loader does, in order (every step is checked by verify/):
//   1. parks every core except core 0
//   2. identifies the board from MIDR_EL1, halts on an unknown CPU
//   3. drops EL3 -> EL2 -> EL1 (whichever it starts in), FP/SIMD enabled
//   4. validates the header, copies the payload to KERNEL_BASE,
//      zeroes the bss, and checks the CRC of the copied bytes
//   5. builds an identity map (normal RAM / device MMIO) and turns on the
//      MMU and caches
//   6. jumps to the kernel at EL1:  x0 = DTB pointer from the firmware,
//      x1 = peripheral base, x2 = board (3, 4 or 5), sp = stack
// Any failed check ends in `halt`, which never returns.

        .equ LOADER_SIZE,  0x1000
        .equ HDR_SIZE,     32
        .equ PT_BASE,      0x00F00000   // L1 table, then four L2 tables
        .equ KERNEL_BASE,  0x01000000
        .equ MAX_TOTAL,    0x01000000   // len + bss limit (16 MiB)
        .equ L2_ENTRIES,   2048         // 4 GiB in 2 MiB blocks
        .equ L1_ENTRIES,   512          // 512 GiB in 1 GiB blocks

        .section .text.boot, "ax"
        .global _start
_start:
        // 1. Only core 0 continues. Aff0 and Aff1 cover the thread/core id
        //    on A53/A72 (Aff0 = core) and A76 (MT: Aff1 = core).
        mrs     x9, mpidr_el1
        and     x9, x9, #0xffff
        cbnz    x9, halt

        mov     x19, x0                 // DTB from the firmware

        // 2. Board from the MIDR part number.
        mrs     x9, midr_el1
        ubfx    x9, x9, #4, #12
        mov     x10, #0xd0b             // Cortex-A76: Pi 5
        cmp     x9, x10
        b.eq    board_pi5
        mov     x10, #0xd08             // Cortex-A72: Pi 4
        cmp     x9, x10
        b.eq    board_pi4
        mov     x10, #0xd03             // Cortex-A53: Pi 3 / Zero 2
        cmp     x9, x10
        b.eq    board_pi3
        b       halt
board_pi5:
        movz    x20, #0x7c00, lsl #16   // 0x10_7C00_0000
        movk    x20, #0x10, lsl #32
        mov     x21, #5
        mov     x22, #0x100000000       // all of the low 4 GiB is RAM
        b       board_done
board_pi4:
        mov     x20, #0xfe000000
        mov     x21, #4
        mov     x22, #0xfc000000
        b       board_done
board_pi3:
        mov     x20, #0x3f000000
        mov     x21, #3
        mov     x22, #0x3f000000
board_done:

        // 3. Exception level.
        mrs     x9, CurrentEL
        ubfx    x9, x9, #2, #2
        cmp     x9, #3
        b.eq    from_el3
        cmp     x9, #2
        b.eq    from_el2
        cmp     x9, #1
        b.eq    in_el1
        b       halt

from_el3:
        mov     x9, #0x531              // NS | RES1 | HCE | RW (EL2 is AArch64)
        msr     scr_el3, x9
        mov     x9, #0x3c9              // EL2h, DAIF masked
        msr     spsr_el3, x9
        adr     x9, from_el2
        msr     elr_el3, x9
        eret

from_el2:
        mov     x9, #0x80000000         // HCR_EL2.RW: EL1 is AArch64
        msr     hcr_el2, x9
        mov     x9, #3                  // EL1 may use the physical counter/timer
        msr     cnthctl_el2, x9
        msr     cntvoff_el2, xzr
        mov     x9, #0x33ff             // CPTR_EL2: no FP/SIMD trap
        msr     cptr_el2, x9
        msr     hstr_el2, xzr
        mrs     x9, midr_el1            // EL1 reads of MIDR/MPIDR see these
        msr     vpidr_el2, x9
        mrs     x9, mpidr_el1
        msr     vmpidr_el2, x9
        mov     x9, #0x3c5              // EL1h, DAIF masked
        msr     spsr_el2, x9
        adr     x9, in_el1
        msr     elr_el2, x9
        eret

in_el1:
        movz    x9, #0x0800             // SCTLR_EL1 RES1 bits, MMU/caches off
        movk    x9, #0x30d0, lsl #16
        msr     sctlr_el1, x9
        mov     x9, #0x300000           // CPACR_EL1.FPEN = 0b11
        msr     cpacr_el1, x9
        isb

        // 4. Header.
        adr     x0, _start
        add     x0, x0, #LOADER_SIZE    // x0 = header
        ldr     w1, [x0]                // magic
        ldr     w2, [x0, #8]            // len
        ldr     w3, [x0, #12]           // bss
        ldr     w4, [x0, #16]           // entry
        ldr     w5, [x0, #20]           // crc
        ldr     w6, [x0, #24]           // stack
        movz    w10, #0x5552            // "RUKN"
        movk    w10, #0x4e4b, lsl #16
        cmp     w1, w10
        b.ne    halt
        ldr     w10, [x0, #4]           // version
        cmp     w10, #1
        b.ne    halt
        cmp     x4, x2                  // entry < len
        b.hs    halt
        tst     x4, #3                  // entry 4-aligned
        b.ne    halt
        add     x7, x2, x3              // total = len + bss (no overflow: < 2^33)
        mov     x10, #MAX_TOTAL
        cmp     x7, x10
        b.hi    halt
        cmp     x6, x2                  // len < stack
        b.ls    halt
        cmp     x6, x7                  // stack <= total
        b.hi    halt
        tst     x6, #15                 // stack 16-aligned
        b.ne    halt
        add     x8, x0, #HDR_SIZE       // x8 = payload source
        add     x10, x8, x2             // source end
        mov     x11, #PT_BASE
        cmp     x10, x11                // the whole image lies below PT_BASE
        b.hi    halt

        // Copy len bytes to KERNEL_BASE.
header_ok:
        mov     x9, #KERNEL_BASE
        mov     x11, #0
copy_loop:
        cmp     x11, x2
        b.hs    copy_done
        ldrb    w12, [x8, x11]
        strb    w12, [x9, x11]
        add     x11, x11, #1
        b       copy_loop
copy_done:

        // Zero [len, total).
zero_loop:
        cmp     x11, x7
        b.hs    zero_done
        strb    wzr, [x9, x11]
        add     x11, x11, #1
        b       zero_loop
zero_done:

        // CRC-32 of the copied payload, bit by bit (reflected, 0xEDB88320).
        mov     w13, #0xffffffff
        movz    w14, #0x8320
        movk    w14, #0xedb8, lsl #16
        mov     x11, #0
crc_loop:
        cmp     x11, x2
        b.hs    crc_done
        ldrb    w12, [x9, x11]
        eor     w13, w13, w12
        .rept 8
        and     w15, w13, #1
        neg     w15, w15
        and     w15, w15, w14
        eor     w13, w15, w13, lsr #1
        .endr
        add     x11, x11, #1
        b       crc_loop
crc_done:
        mvn     w13, w13
        cmp     w13, w5
        b.ne    halt

        // 5. Identity map. L1 entry g < 4 points at L2 table g; g >= 4 is a
        //    1 GiB device block. L2 entry k maps [k*2M, (k+1)*2M) as normal
        //    memory below x22 and as device memory from x22 up.
        mov     x9, #PT_BASE
        mov     x11, #0
l1_loop:
        cmp     x11, #L1_ENTRIES
        b.hs    l1_done
        cmp     x11, #4
        b.hs    l1_block
        add     x12, x11, #1
        lsl     x12, x12, #12
        add     x12, x12, x9
        orr     x12, x12, #3            // table descriptor
        b       l1_store
l1_block:
        lsl     x12, x11, #30
        movz    x13, #0x0405            // AF | AttrIndx=1 (device) | block
        movk    x13, #0x0060, lsl #48   // UXN | PXN
        orr     x12, x12, x13
l1_store:
        str     x12, [x9, x11, lsl #3]
        add     x11, x11, #1
        b       l1_loop
l1_done:

        add     x10, x9, #0x1000        // first L2 table
        mov     x11, #0
l2_loop:
        cmp     x11, #L2_ENTRIES
        b.hs    l2_done
        lsl     x12, x11, #21
        cmp     x12, x22
        b.hs    l2_device
        mov     x13, #0x0701            // AF | inner shareable | AttrIndx=0 | block
        orr     x12, x12, x13
        b       l2_store
l2_device:
        movz    x13, #0x0405
        movk    x13, #0x0060, lsl #48
        orr     x12, x12, x13
l2_store:
        str     x12, [x10, x11, lsl #3]
        add     x11, x11, #1
        b       l2_loop
l2_done:

        mov     x9, #0xff               // MAIR: attr0 normal WB, attr1 device nGnRnE
        msr     mair_el1, x9
        movz    x9, #0x3519             // T0SZ=25, WB/WB, inner shareable, 4K
        movk    x9, #0x8080, lsl #16    // EPD1, TG1=4K
        movk    x9, #0x2, lsl #32       // IPS = 40-bit physical addresses
        msr     tcr_el1, x9
        mov     x9, #PT_BASE
        msr     ttbr0_el1, x9
        dsb     sy
        tlbi    vmalle1
        ic      iallu
        dsb     sy
        isb
        movz    x9, #0x1805             // M | C | I on top of the RES1 bits
        movk    x9, #0x30d0, lsl #16
        msr     sctlr_el1, x9
        isb

        // 6. Enter the kernel.
        mov     x9, #KERNEL_BASE
        add     x10, x9, x6
        mov     sp, x10
        add     x9, x9, x4
        mov     x0, x19
        mov     x1, x20
        mov     x2, x21
        br      x9

halt:
        wfe
        b       halt
