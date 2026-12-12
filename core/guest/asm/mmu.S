// Turning the MMU on, switching page tables, and invalidating the TLB.
// Straight-line leaf routines (no stack), proved on the linked binary by
// tests/mmu_asm_proof.py. The values they write come from src/mmu.rs, where
// Verus proves they decode to what the page-table model assumes.
    .section .text
    .balign 4

// mmu_enable(x0 = TTBR0, x1 = MAIR_EL1, x2 = TCR_EL1)
// Called with the MMU off. Programs the translation registers, drops any
// stale translations, then sets SCTLR_EL1.M, C and I and clears WXN, A and DSSBS
// (mmu::SCTLR_SET and mmu::SCTLR_CLR), leaving every other bit alone.
    .global mmu_enable
mmu_enable:
    msr     mair_el1, x1
    msr     tcr_el1, x2
    msr     ttbr0_el1, x0
    dsb     ish
    tlbi    vmalle1
    dsb     ish
    isb
    mrs     x3, sctlr_el1
    orr     x3, x3, #1           // M
    orr     x3, x3, #(1 << 2)    // C
    orr     x3, x3, #(1 << 12)   // I
    bic     x3, x3, #(1 << 19)   // WXN off (permissions come from the descriptors)
    bic     x3, x3, #(1 << 1)    // A off
    bic     x3, x3, #(1 << 44)   // DSSBS off: exceptions into the core clear PSTATE.SSBS
    msr     sctlr_el1, x3
    isb
    ret

// ttbr_switch(x0 = TTBR0): this core now walks another process's tables.
// Only this core's TLB can hold the old ones.
    .global ttbr_switch
ttbr_switch:
    msr     ttbr0_el1, x0
    isb
    tlbi    vmalle1
    dsb     ish
    isb
    ret

// tlb_inval_page(x0 = virtual address >> 12): after the caller has stored
// new descriptors. Makes those stores visible to the walkers, invalidates the
// page on every core, and waits for that to finish.
    .global tlb_inval_page
tlb_inval_page:
    dsb     ishst
    tlbi    vaae1is, x0
    dsb     ish
    isb
    ret

// tlb_inval_all(): the same for every page.
    .global tlb_inval_all
tlb_inval_all:
    dsb     ishst
    tlbi    vmalle1is
    dsb     ish
    isb
    ret
