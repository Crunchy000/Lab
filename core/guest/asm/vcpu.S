// Entering a guest's vCPU at EL1 (vm.rs). The same frame as run_user
// (asm/el0.S): a trap from the guest arrives at the same lower-EL vectors,
// trap_sync or trap_irq save the guest's registers into the Ctx found at
// [sp, #160] and return from here with the ESR or -1. Only the eret
// differs: the guest's SPSR is its own (its DAIF, EL1h, EL1t or EL0t, as
// vm.rs checked it), where run_user forces EL0t with IRQs unmasked; M[3]
// and M[4] are cleared here whatever ctx holds, so the eret can only land
// at EL1 or EL0, in AArch64 (an M[3:0] of 0b0010 or 0b0011 is an illegal
// return, which traps back to the core). Checked by tests/asm_proof.py
// (V1-V3, then the same exit as run_user).
    .section .text
    .global run_vcpu
run_vcpu:
    sub     sp, sp, #176
    stp     x19, x20, [sp, #0]
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    stp     x29, x30, [sp, #80]
    stp     d8, d9, [sp, #96]
    stp     d10, d11, [sp, #112]
    stp     d12, d13, [sp, #128]
    stp     d14, d15, [sp, #144]
    str     x0, [sp, #160]
    mrs     x1, fpcr
    str     x1, [sp, #168]
    ldr     x1, [x0, #248]
    msr     sp_el0, x1
    ldr     x1, [x0, #256]
    msr     elr_el1, x1          // ELR_EL2 (VHE)
    ldr     x1, [x0, #264]
    and     x1, x1, #0xffffffffffffffe7  // M[4:3] = 0: AArch64, EL1 or EL0, never EL2
    msr     spsr_el1, x1         // SPSR_EL2 (VHE)
    ldr     x1, [x0, #800]
    msr     tpidr_el0, x1
    ldr     x1, [x0, #272]
    msr     fpcr, x1
    ldr     x1, [x0, #280]
    msr     fpsr, x1
    add     x1, x0, #288
    ldp     q0, q1, [x1, #0]
    ldp     q2, q3, [x1, #32]
    ldp     q4, q5, [x1, #64]
    ldp     q6, q7, [x1, #96]
    ldp     q8, q9, [x1, #128]
    ldp     q10, q11, [x1, #160]
    ldp     q12, q13, [x1, #192]
    ldp     q14, q15, [x1, #224]
    ldp     q16, q17, [x1, #256]
    ldp     q18, q19, [x1, #288]
    ldp     q20, q21, [x1, #320]
    ldp     q22, q23, [x1, #352]
    ldp     q24, q25, [x1, #384]
    ldp     q26, q27, [x1, #416]
    ldp     q28, q29, [x1, #448]
    ldp     q30, q31, [x1, #480]
    ldp     x2, x3, [x0, #16]
    ldp     x4, x5, [x0, #32]
    ldp     x6, x7, [x0, #48]
    ldp     x8, x9, [x0, #64]
    ldp     x10, x11, [x0, #80]
    ldp     x12, x13, [x0, #96]
    ldp     x14, x15, [x0, #112]
    ldp     x16, x17, [x0, #128]
    ldp     x18, x19, [x0, #144]
    ldp     x20, x21, [x0, #160]
    ldp     x22, x23, [x0, #176]
    ldp     x24, x25, [x0, #192]
    ldp     x26, x27, [x0, #208]
    ldp     x28, x29, [x0, #224]
    ldr     x30, [x0, #240]
    ldp     x0, x1, [x0, #0]
    eret
