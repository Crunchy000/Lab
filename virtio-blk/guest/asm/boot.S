// Part of the aarch64 boot path; see arch/aarch64.rs.
    .section .text.boot, "ax"
    .global _start
_start:
    // QEMU starts every vCPU here; park all but CPU 0.
    mrs     x1, mpidr_el1
    and     x1, x1, #0xff
    cbnz    x1, 2f
    // Allow FP/SIMD at EL1 (compiled code may use it for copies).
    mov     x1, #(3 << 20)
    msr     cpacr_el1, x1
    isb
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
