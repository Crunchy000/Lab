// EL2 entry, the hypervisor's own page tables, the exception vectors and
// the switch into the guest. See main.rs for what each register means.
    .section .text.boot, "ax"
    .global _start
_start:
    // QEMU starts every CPU here; park all but CPU 0 (one vCPU for now).
    mrs     x1, mpidr_el1
    and     x1, x1, #0xff
    cbnz    x1, 9f
    // Nothing below works below EL2: say so and stop (main.rs checks too).
    mrs     x1, CurrentEL
    lsr     x1, x1, #2
    cmp     x1, #2
    b.ne    9f
    // The hypervisor's own map (EL2 stage 1), an identity map of the low
    // 4 GiB: 0..1 GiB Device-nGnRnE never executable, 1..2 GiB normal
    // write-back. MAIR_EL2: attr 0 Device-nGnRnE, attr 1 normal WB.
    ldr     x0, =HYP_L1
    msr     ttbr0_el2, x0
    mov     x0, #0xff00
    msr     mair_el2, x0
    // TCR_EL2: T0SZ 32 (4 GiB), WB inner and outer, inner shareable, 4 KiB
    // granule, 32-bit PA, RES1 bits 23 and 31.
    ldr     x0, =0x80803520
    msr     tcr_el2, x0
    isb
    tlbi    alle2
    dsb     ish
    isb
    // SCTLR_EL2: MMU, D-cache, I-cache, SP alignment check, plus RES1.
    ldr     x0, =0x30c5183d
    msr     sctlr_el2, x0
    isb
    ldr     x1, =__stack_top
    mov     sp, x1
    ldr     x1, =__bss_start
    ldr     x2, =__bss_end
1:  cmp     x1, x2
    b.hs    2f
    str     xzr, [x1], #8
    b       1b
2:  ldr     x0, =hyp_vectors
    msr     vbar_el2, x0
    isb
    bl      hyp_main
9:  wfe
    b       9b

// Enter the guest for the first time: x0 = guest entry (IPA), x1 = DTB IPA.
// SP_EL2 goes back to the top: every trap starts on an empty stack.
    .global enter_guest
enter_guest:
    msr     elr_el2, x0
    mov     x2, #0x3c5            // EL1h, DAIF masked
    msr     spsr_el2, x2
    ldr     x2, =__stack_top
    mov     sp, x2
    mov     x0, x1                // Linux: x0 = DTB, x1..x3 = 0
    mov     x1, xzr
    mov     x2, xzr
    mov     x3, xzr
    mov     x4, xzr
    mov     x5, xzr
    mov     x6, xzr
    mov     x7, xzr
    mov     x8, xzr
    mov     x9, xzr
    mov     x10, xzr
    mov     x11, xzr
    mov     x12, xzr
    mov     x13, xzr
    mov     x14, xzr
    mov     x15, xzr
    mov     x16, xzr
    mov     x17, xzr
    mov     x18, xzr
    mov     x19, xzr
    mov     x20, xzr
    mov     x21, xzr
    mov     x22, xzr
    mov     x23, xzr
    mov     x24, xzr
    mov     x25, xzr
    mov     x26, xzr
    mov     x27, xzr
    mov     x28, xzr
    mov     x29, xzr
    mov     x30, xzr
    eret

// The vectors. A trap from the guest saves x0..x30 in a frame on SP_EL2,
// calls hyp_trap(frame, kind), restores the (possibly changed) registers
// and returns to the guest. Kind: 0 sync, 1 IRQ, 2 FIQ, 3 SError from the
// guest; 4..7 the same taken in the hypervisor itself (fatal).
.macro ventry kind
    .balign 0x80
    sub     sp, sp, #256
    stp     x0, x1, [sp, #0]
    mov     x0, #\kind
    b       vec_common
.endm

    .balign 0x800
    .global hyp_vectors
hyp_vectors:
    ventry 4    // current EL, SP_EL0
    ventry 5
    ventry 6
    ventry 7
    ventry 4    // current EL, SP_ELx
    ventry 5
    ventry 6
    ventry 7
    ventry 0    // lower EL, AArch64
    ventry 1
    ventry 2
    ventry 3
    ventry 8    // lower EL, AArch32 (never: HCR_EL2.RW = 1)
    ventry 8
    ventry 8
    ventry 8

vec_common:
    stp     x2, x3, [sp, #16]
    stp     x4, x5, [sp, #32]
    stp     x6, x7, [sp, #48]
    stp     x8, x9, [sp, #64]
    stp     x10, x11, [sp, #80]
    stp     x12, x13, [sp, #96]
    stp     x14, x15, [sp, #112]
    stp     x16, x17, [sp, #128]
    stp     x18, x19, [sp, #144]
    stp     x20, x21, [sp, #160]
    stp     x22, x23, [sp, #176]
    stp     x24, x25, [sp, #192]
    stp     x26, x27, [sp, #208]
    stp     x28, x29, [sp, #224]
    str     x30, [sp, #240]
    mov     x1, x0
    mov     x0, sp
    bl      hyp_trap
    ldp     x2, x3, [sp, #16]
    ldp     x4, x5, [sp, #32]
    ldp     x6, x7, [sp, #48]
    ldp     x8, x9, [sp, #64]
    ldp     x10, x11, [sp, #80]
    ldp     x12, x13, [sp, #96]
    ldp     x14, x15, [sp, #112]
    ldp     x16, x17, [sp, #128]
    ldp     x18, x19, [sp, #144]
    ldp     x20, x21, [sp, #160]
    ldp     x22, x23, [sp, #176]
    ldp     x24, x25, [sp, #192]
    ldp     x26, x27, [sp, #208]
    ldp     x28, x29, [sp, #224]
    ldr     x30, [sp, #240]
    ldp     x0, x1, [sp, #0]
    add     sp, sp, #256
    eret

// EL2 stage 1 level 1 table: [0] 0..1 GiB device block (AttrIndx 0, AP[1]
// RES1, AF, XN), [1] 1..2 GiB normal block (AttrIndx 1, inner shareable, AF).
    .section .rodata.boot, "a"
    .balign 4096
HYP_L1:
    .quad   0x0040000000000441
    .quad   0x40000000 + 0x745
    .fill   510, 8, 0
