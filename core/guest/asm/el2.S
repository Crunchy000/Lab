// Part of the aarch64 boot path; see arch/aarch64.rs.
//
// el2_setup: the first thing every core runs (boot and secondary), with the
// MMU off and before any store. Started at EL1 (QEMU without
// virtualization, KVM) it does nothing. Started at EL2 (QEMU with
// virtualization=on, bare metal) it either keeps the core at EL2 with VHE,
// or, on a CPU without VHE, drops it to EL1 as if started there.
//
// With VHE (HCR_EL2.E2H and TGE) the core's EL1 system register accesses
// (SCTLR, TTBR0, TCR, MAIR, VBAR, ELR, SPSR, ESR, FAR, CPACR, CNTKCTL) reach
// the EL2 registers, its tables are walked in the EL2&0 regime with the same
// descriptor format, its TLB invalidations by VA and VMALLE1 apply to that
// regime, and EL0 runs and traps as before: the same code runs at either
// level. What differs: the names of the EL1 timers (arch::vtimer_start) and
// the PSCI conduit (SMC, as there is no hypervisor above): arch::at_el2.
//
// Leaf routine: uses x1 only (and x30 to return), never memory.
    .section .text.boot, "ax"
    .global el2_setup
el2_setup:
    mrs     x1, CurrentEL
    cmp     x1, #(2 << 2)
    b.ne    9f
    msr     cntvoff_el2, xzr     // the virtual counter is the physical one
    mrs     x1, id_aa64pfr0_el1
    ubfx    x1, x1, #24, #4      // GIC: a GICv3 system register interface?
    cbz     x1, 2f               // (a GICv2 has none, and ICC_SRE_EL2 is undefined)
    mov     x1, #0xf             // ICC_SRE_EL2: SRE, DFB, DIB, Enable (EL1 may use them)
    msr     S3_4_C12_C9_5, x1
    isb
2:    mrs     x1, id_aa64mmfr1_el1
    ubfx    x1, x1, #8, #4       // VH: Armv8.1 VHE
    cbz     x1, 1f
    // Stay at EL2: HCR_EL2 = E2H | TGE | RW; no stage 2, no traps.
    mov     x1, #(1 << 31)
    orr     x1, x1, #(1 << 27)
    orr     x1, x1, #(1 << 34)
    msr     hcr_el2, x1
    isb
    ldr     x1, =0x30d00800      // SCTLR_EL2 (E2H layout): MMU and caches off until mmu_enable
    msr     sctlr_el1, x1
    isb
    ret
1:  // No VHE: run at EL1 under no hypervisor (HCR_EL2.RW only), with the
    // counters, the timers, FP/SIMD and the CPU's own MIDR/MPIDR as at EL1.
    mov     x1, #(1 << 31)
    msr     hcr_el2, x1
    mov     x1, #3               // CNTHCTL_EL2: EL1PCTEN, EL1PCEN
    msr     cnthctl_el2, x1
    mov     x1, #0x33ff          // CPTR_EL2: no traps (RES1 bits only)
    msr     cptr_el2, x1
    msr     hstr_el2, xzr
    mrs     x1, midr_el1
    msr     vpidr_el2, x1
    mrs     x1, mpidr_el1
    msr     vmpidr_el2, x1
    ldr     x1, =0x30d00800      // SCTLR_EL1: RES1 bits, MMU and caches off
    msr     sctlr_el1, x1
    mov     x1, #0x3c5           // EL1h, DAIF masked
    msr     spsr_el2, x1
    msr     elr_el2, x30
    eret
9:  ret
