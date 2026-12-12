// EL0 entry and exit: run_user, the trap save and the vector table.
// Checked on the linked binary by tests/asm_proof.py.
    .section .text
    .global run_user
run_user:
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
    mrs     x1, fpcr             // the core's own FPCR, restored on the way back
    str     x1, [sp, #168]
    ldr     x1, [x0, #248]
    msr     sp_el0, x1
    ldr     x1, [x0, #256]
    msr     elr_el1, x1
    ldr     x1, [x0, #264]
    and     x1, x1, #0xf0000000  // only NZCV: the eret always lands in EL0t, AArch64, IRQs unmasked
    msr     spsr_el1, x1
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

    // Save the app's registers into the Ctx whose address run_user left at
    // [sp, #160] (SP_EL1 is still run_user's frame), then return from
    // run_user with x0 = ESR or IRQ.
    .macro SAVE_APP
    stp     x0, x1, [sp, #-16]!
    ldr     x0, [sp, #176]
    stp     x2, x3, [x0, #16]
    stp     x4, x5, [x0, #32]
    stp     x6, x7, [x0, #48]
    stp     x8, x9, [x0, #64]
    stp     x10, x11, [x0, #80]
    stp     x12, x13, [x0, #96]
    stp     x14, x15, [x0, #112]
    stp     x16, x17, [x0, #128]
    stp     x18, x19, [x0, #144]
    stp     x20, x21, [x0, #160]
    stp     x22, x23, [x0, #176]
    stp     x24, x25, [x0, #192]
    stp     x26, x27, [x0, #208]
    stp     x28, x29, [x0, #224]
    str     x30, [x0, #240]
    ldp     x2, x3, [sp], #16
    stp     x2, x3, [x0, #0]
    mrs     x1, sp_el0
    str     x1, [x0, #248]
    mrs     x1, elr_el1
    str     x1, [x0, #256]
    mrs     x1, spsr_el1
    str     x1, [x0, #264]
    mrs     x1, fpcr
    str     x1, [x0, #272]
    mrs     x1, fpsr
    str     x1, [x0, #280]
    mrs     x1, tpidr_el0
    str     x1, [x0, #800]
    add     x1, x0, #288
    stp     q0, q1, [x1, #0]
    stp     q2, q3, [x1, #32]
    stp     q4, q5, [x1, #64]
    stp     q6, q7, [x1, #96]
    stp     q8, q9, [x1, #128]
    stp     q10, q11, [x1, #160]
    stp     q12, q13, [x1, #192]
    stp     q14, q15, [x1, #224]
    stp     q16, q17, [x1, #256]
    stp     q18, q19, [x1, #288]
    stp     q20, q21, [x1, #320]
    stp     q22, q23, [x1, #352]
    stp     q24, q25, [x1, #384]
    stp     q26, q27, [x1, #416]
    stp     q28, q29, [x1, #448]
    stp     q30, q31, [x1, #480]
    .endm

trap_sync:
    SAVE_APP
    mrs     x0, esr_el1
    b       back_to_core
trap_irq:
    SAVE_APP
    mov     x0, #-1
back_to_core:
    ldp     d8, d9, [sp, #96]
    ldp     d10, d11, [sp, #112]
    ldp     d12, d13, [sp, #128]
    ldp     d14, d15, [sp, #144]
    ldp     x19, x20, [sp, #0]
    ldp     x21, x22, [sp, #16]
    ldp     x23, x24, [sp, #32]
    ldp     x25, x26, [sp, #48]
    ldp     x27, x28, [sp, #64]
    ldp     x29, x30, [sp, #80]
    ldr     x1, [sp, #168]
    msr     fpcr, x1
    add     sp, sp, #176
    ret

core_trap:
    mrs     x0, esr_el1
    mrs     x1, elr_el1
    mrs     x2, far_el1
    bl      core_fault

    // VBAR_EL1: 16 entries of 0x80 bytes. Every table is the same but for
    // the two that come from EL0 (a system call or fault, an IRQ), which
    // first clear the branch history the app left behind (Spectre-BHB,
    // CVE-2022-23960), so that the app cannot steer the core's own
    // indirect branches. Which table a core uses depends on its design
    // (`user::init`, from `nospec::bhb`): none where the processor says it
    // needs nothing (`vectors`), CLRBHB where it has that instruction, or
    // Arm's loop of k taken branches, with k from Arm's list for the core
    // (8, 24, 32, 38, 132). x0 is the loop's counter: it goes on the stack
    // below run_user's frame, where SAVE_APP puts it again.
    .macro BHB k
    .if \k == 1
    hint    #22         // clrbhb
    isb
    .elseif \k > 1
    str     x0, [sp, #-16]!
    mov     x0, #\k
1:  b       2f
2:  subs    x0, x0, #1
    b.ne    1b
    dsb     nsh
    isb
    ldr     x0, [sp], #16
    .endif
    .endm

    .macro VECTORS name, k
    .balign 2048
    .global \name
\name:
    .balign 0x80
    b       core_trap   // current EL, SP_EL0: sync
    .balign 0x80
    b       core_trap   //   irq
    .balign 0x80
    b       core_trap   //   fiq
    .balign 0x80
    b       core_trap   //   serror
    .balign 0x80
    b       core_trap   // current EL, SP_ELx: sync (a bug in the core)
    .balign 0x80
    b       core_trap   //   irq (masked in the core)
    .balign 0x80
    b       core_trap
    .balign 0x80
    b       core_trap
    .balign 0x80
    BHB     \k
    b       trap_sync   // lower EL, AArch64: sync (syscall or app fault)
    .balign 0x80
    BHB     \k
    b       trap_irq    //   irq (watchdog tick)
    .balign 0x80
    b       core_trap
    .balign 0x80
    b       core_trap
    .balign 0x80
    b       core_trap   // lower EL, AArch32
    .balign 0x80
    b       core_trap
    .balign 0x80
    b       core_trap
    .balign 0x80
    b       core_trap
    .endm

    VECTORS vectors, 0
    VECTORS vectors_clrbhb, 1
    VECTORS vectors_bhb8, 8
    VECTORS vectors_bhb24, 24
    VECTORS vectors_bhb32, 32
    VECTORS vectors_bhb38, 38
    VECTORS vectors_bhb132, 132
