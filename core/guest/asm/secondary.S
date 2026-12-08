// Part of the aarch64 boot path; see arch/aarch64.rs.
    .section .text.boot, "ax"
    .global _secondary
_secondary:
    // PSCI CPU_ON enters here with the MMU off and x0 = the context id we
    // passed: 0, or the page table (TTBR0) to turn the MMU on with before
    // touching any memory, with the same MAIR/TCR/SCTLR settings as core 0.
    mov     x19, x0
    bl      el2_setup            // as core 0 (asm/el2.S); keeps x19
    mrs     x20, mpidr_el1       // the core number: Aff1 if MT, else Aff1 * 16 + Aff0
    ubfx    x21, x20, #8, #8     // (arch::core_of, arch::mpidr_of)
    tst     x20, #(1 << 24)
    and     x20, x20, #0xff
    add     x22, x20, x21, lsl #4
    csel    x20, x21, x22, ne
    msr     tpidr_el1, x20       // this core's number, for per-core state
    mov     x1, #(3 << 20)
    msr     cpacr_el1, x1
    isb
    cbz     x19, 2f
    mov     x0, x19              // TTBR0
    mov     x1, #0xff00          // MAIR_EL1 = mmu::MAIR_EL1 (checked by tests/mmu_asm_proof.py)
    ldr     x2, =0x200803520        // TCR_EL1 = mmu::TCR_EL1 (likewise)
    bl      mmu_enable           // proved routine: guest/asm/mmu.S
2:  ldr     x1, =SEC_STACKS      // aligned to 16 by its type (arch/aarch64.rs)
    add     x2, x20, #1
    lsl     x2, x2, #14          // (n + 1) * 16 KiB: the top of this core's stack
    add     sp, x1, x2
    mov     x0, x20
    bl      secondary_main
1:  wfe
    b       1b
