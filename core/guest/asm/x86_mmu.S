// Switching page tables and dropping translations, on x86-64. The Arm
// core's asm/mmu.S, for this processor: three routines small enough to be
// proved on the linked binary (tests/mmu_asm_proof_x86.py), and the only
// places in the core, after its first instructions, that write CR3 or run
// `invlpg` (the same script checks that on every instruction of the
// binary).
//
// The control registers the tables' proof assumes (`mmu_x86::CR0_SET`,
// `CR4_SET`, `CR4_CLR`, `EFER_SET`) are set in Rust, once on each core,
// and read back from the processor before any process runs
// (`user::cpu_setup`).

    .section .text

// cr3_switch(rdi = the PML4): walk these tables from now on. Loading CR3
// drops every translation this core holds: there are no global pages and
// no PCIDs (`mmu_x86::CR4_CLR`).
    .global cr3_switch
cr3_switch:
    mov     cr3, rdi
    ret

// tlb_inval_page(rdi = an address): drop this core's translation of its
// page.
    .global tlb_inval_page
tlb_inval_page:
    invlpg  [rdi]
    ret

// tlb_inval_all(): drop every translation this core holds, by loading
// CR3 with what it has.
    .global tlb_inval_all
tlb_inval_all:
    mov     rax, cr3
    mov     cr3, rax
    ret
