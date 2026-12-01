// Part of the aarch64 boot path; see arch/aarch64.rs.
    .section .text.boot, "ax"
    .global _secondary
_secondary:
    // PSCI CPU_ON enters here with the MMU off and x0 = the context id we
    // passed: 0, or the page table (TTBR0) to turn the MMU on with before
    // touching any memory, with the same MAIR/TCR/SCTLR settings as core 0.
    mov     x19, x0
    mrs     x20, mpidr_el1
    and     x20, x20, #0xff
    msr     tpidr_el1, x20       // this core's number, for per-core state
    mov     x1, #(3 << 20)
    msr     cpacr_el1, x1
    isb
    cbz     x19, 2f
    mov     x1, #0xff00          // attr0 Device-nGnRnE, attr1 Normal write-back
    msr     mair_el1, x1
    ldr     x1, =0x803520        // 4 GiB VA, 4K granule, inner-shareable WB walks, EPD1
    msr     tcr_el1, x1
    msr     ttbr0_el1, x19
    dsb     ish
    tlbi    vmalle1
    dsb     ish
    isb
    mrs     x1, sctlr_el1
    orr     x1, x1, #1           // M
    orr     x1, x1, #(1 << 2)    // C
    orr     x1, x1, #(1 << 12)   // I
    bic     x1, x1, #(1 << 19)   // WXN off (policy set per page)
    bic     x1, x1, #(1 << 1)    // A off
    msr     sctlr_el1, x1
    isb
2:  ldr     x1, =SEC_STACKS
    add     x2, x20, #1
    lsl     x2, x2, #14          // (n + 1) * 16 KiB: the top of this core's stack
    add     sp, x1, x2
    mov     x0, x20
    bl      secondary_main
1:  wfe
    b       1b
