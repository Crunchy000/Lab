/* The capability ABI's system call (core/CAPABI.md): `svc #2` on aarch64,
 * `syscall` with bit 62 of rax on x86-64. Returns the WASI errno (0:
 * success) or, for a call that answers a value, that value. */
#ifndef CAP_H
#define CAP_H
#include <stdint.h>

static inline uint64_t __cap_svc(uint64_t n, uint64_t a0, uint64_t a1, uint64_t a2,
                                 uint64_t a3, uint64_t a4, uint64_t a5) {
#if defined(__aarch64__)
    register uint64_t x0 __asm__("x0") = a0;
    register uint64_t x1 __asm__("x1") = a1;
    register uint64_t x2 __asm__("x2") = a2;
    register uint64_t x3 __asm__("x3") = a3;
    register uint64_t x4 __asm__("x4") = a4;
    register uint64_t x5 __asm__("x5") = a5;
    register uint64_t x8 __asm__("x8") = n;
    __asm__ volatile("svc #2" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8) : "memory");
    return x0;
#elif defined(__x86_64__)
    register uint64_t r10 __asm__("r10") = a3;
    register uint64_t r8 __asm__("r8") = a4;
    register uint64_t r9 __asm__("r9") = a5;
    uint64_t r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n | (1ull << 62)), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return r;
#else
#error "the capability ABI is for aarch64 and x86-64"
#endif
}

/* task_freeze() (nr.rs TASK_FREEZE): a template's snapshot point. In the
 * template it does not return; in each clone it returns 0. */
static inline uint64_t cap_task_freeze(void) { return __cap_svc(72, 0, 0, 0, 0, 0, 0); }

#endif
