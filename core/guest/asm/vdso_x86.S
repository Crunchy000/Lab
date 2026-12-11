// The vDSO's one function on x86-64, `__vdso_clock_gettime(clockid_t clk,
// struct timespec *ts)`, which guest/vdso.rs copies into a page of every
// Linux-ABI process. asm/vdso.S is the same code for Arm: read it first.
//
// It answers REALTIME (0), MONOTONIC (1), MONOTONIC_RAW (4),
// REALTIME_COARSE (5), MONOTONIC_COARSE (6) and BOOTTIME (7), exactly as the
// core's clock_gettime system call does (arch::now_us and arch::wall_us):
// microseconds since boot are the high 64 bits of the TSC times US_MULT
// (arch/x86_64.rs); the wall clocks add the boot's microseconds since the
// epoch, saturating. US_MULT and the boot's time are the 16 bytes just
// before the code in the page (vdso.rs puts them there).
//
// `rdtscp` reads the TSC and IA32_TSC_AUX together. Before every turn the
// core puts in TSC_AUX the low 32 bits of the moment (microseconds since
// boot) the thread is due to make a system call (arch::set_checkin); no
// program can write it. From that moment on this function makes the system
// call instead (see asm/vdso.S for why): the signed difference of the two
// 32-bit values is positive within 35 minutes either side.
//
// Any other clock is the system call, as on Linux.
    .section .rodata.vdso, "a"
    .balign 16
    .global vdso_clock_gettime
    .global vdso_clock_gettime_end
vdso_clock_gettime:
    cmp     edi, 7
    ja      9f                      // not answered here (unsigned: negative ids too)
    mov     eax, 0xf3               // the clocks answered here: 0, 1, 4, 5, 6, 7
    bt      eax, edi
    jnc     9f
    lea     r8, [rip + vdso_clock_gettime - 16]
    mov     r9, [r8]                // US_MULT
    mov     r10, [r8 + 8]           // the boot's microseconds since the epoch
    rdtscp                          // edx:eax = TSC, ecx = when this thread is due to make a system call
    shl     rdx, 32
    or      rax, rdx
    mul     r9                      // rdx = microseconds since boot (arch::now_us)
    mov     eax, edx
    sub     eax, ecx
    jns     9f                      // due: make the system call
    mov     eax, 0x21               // the wall clocks: 0 and 5
    bt      eax, edi
    jnc     1f
    add     rdx, r10
    jnc     1f
    mov     rdx, -1                 // saturating, as arch::wall_us
1:  mov     rax, rdx
    mov     ecx, 1000000
    xor     edx, edx
    div     rcx                     // seconds, and microseconds into the second
    imul    rdx, rdx, 1000          // nanoseconds
    mov     [rsi], rax
    mov     [rsi + 8], rdx
    xor     eax, eax
    ret
9:  movsxd  rdi, edi                // the id as musl passes it to the system call
    mov     eax, 228                // clock_gettime
    syscall
    ret
vdso_clock_gettime_end:
