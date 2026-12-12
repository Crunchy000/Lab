// The vDSO's one function, `__kernel_clock_gettime(clockid_t clk,
// struct timespec *ts)`, which guest/vdso.rs copies into a page of every
// Linux-ABI process. It is assembled among the core's read-only data and
// never runs in the core: in a process it runs at EL0 as the process's own
// code, so it can do nothing the process could not do itself.
//
// It answers the clocks Linux's own vDSO answers: REALTIME (0), MONOTONIC
// (1), MONOTONIC_RAW (4), REALTIME_COARSE (5), MONOTONIC_COARSE (6) and
// BOOTTIME (7), exactly as the core's clock_gettime system call does
// (guest/linux.rs with arch::now_us and arch::wall_us), so a program that
// mixes the two never sees time go backwards: microseconds since boot are
// the high 64 bits of CNTVCT_EL0 * US_MULT; the wall clocks add the boot's
// microseconds since the epoch, saturating; the answer is in seconds and
// nanoseconds at microsecond resolution. US_MULT and the boot's time are
// the 16 bytes just before the code in the page (vdso.rs puts them there);
// the code reaches them pc-relative, so it runs wherever it is copied.
//
// Any other clock (the CPU-time clocks 2 and 3, and ids the core does not
// know) is the system call, as on Linux. So is any clock read once this
// thread has run at EL0 for vdso::CHECKIN_US since its last system call:
// before every turn the core puts that moment (in microseconds since boot)
// in TPIDRRO_EL0, which EL0 can read but not write. The watchdog restarts
// a thread that makes no system call for 3 s of CPU time; a program that
// reads the clock in a long computation still makes one now and then, as
// it did when every clock read was a system call, and is not taken for
// hung. A thread of a process with a coarse clock (`clock_us=`) has 0
// there: every read is the system call, which rounds it, and the counter,
// whose reads would trap, is not read here at all.
    .section .rodata.vdso, "a"
    .balign 16
    .global vdso_clock_gettime
    .global vdso_clock_gettime_end
vdso_clock_gettime:
    cmp     w0, #7
    b.hi    9f                      // not answered here (unsigned: negative ids too)
    mov     w2, #0xf3               // the clocks answered here: 0, 1, 4, 5, 6, 7
    lsr     w2, w2, w0
    tbz     w2, #0, 9f
    mrs     x7, tpidrro_el0         // when this thread is due to make a system call
    cbz     x7, 9f                  // 0: a coarse clock (clock_us=), always the system call
    adr     x4, vdso_clock_gettime - 16
    ldp     x5, x6, [x4]            // US_MULT, and the boot's microseconds since the epoch
    isb                             // read the counter here, not earlier
    mrs     x3, cntvct_el0
    umulh   x3, x3, x5              // microseconds since boot (arch::now_us)
    cmp     x3, x7
    b.hs    9f
    mov     w2, #0x21               // the wall clocks: 0 and 5
    lsr     w2, w2, w0
    tbz     w2, #0, 1f
    adds    x3, x3, x6
    csinv   x3, x3, xzr, cc         // saturating, as arch::wall_us
1:  mov     x5, #0x4240
    movk    x5, #0xf, lsl #16       // 1_000_000
    udiv    x6, x3, x5              // seconds
    msub    x7, x6, x5, x3          // microseconds into the second
    mov     x5, #1000
    mul     x7, x7, x5              // nanoseconds
    stp     x6, x7, [x1]
    mov     w0, #0
    ret
9:  sxtw    x0, w0                  // the id as musl passes it to the system call
    mov     x8, #113                // clock_gettime
    svc     #0
    ret
vdso_clock_gettime_end:
