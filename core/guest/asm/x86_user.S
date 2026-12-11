// Entering a program in ring 3 and coming back, on x86-64. The Arm core's
// asm/el0.S, for this processor.
//
// Offsets below are into `Ctx` (arch/x86_64_user.rs) and into this core's
// record, `PerCpu` (arch/x86_64.rs), which GS points at while the core
// runs: gs:[0] the core's stack pointer, gs:[8] the running thread's Ctx,
// gs:[16] scratch, gs:[24] the vector of an interrupt not yet taken.
//
// Ctx: 0 rax, 8 rbx, 16 rcx, 24 rdx, 32 rsi, 40 rdi, 48 rbp, 56 rsp,
// 64..120 r8..r15, 128 rip, 136 rflags, 144 fs base, 152 vector, 160 error
// code, 168 cr2, 176 the FXSAVE area (512 bytes).
//
// The core runs with interrupts off. A program runs with them on, and
// everything that ends its run comes through here: a system call
// (`syscall_entry`), or an interrupt or exception (`trap_common`, from one
// of the 256 stubs the IDT points at). Each saves every register of the
// program in its Ctx and returns from `run_user` to the Rust that called
// it. Nothing of the program's is trusted on the way back in: the code and
// stack segments are constants, the flags are masked, and the instruction
// pointer and FS base are made canonical, so the `iretq` and the `wrmsr`
// cannot fault in ring 0.

    .section .text

// run_user(rdi = *mut Ctx) -> rax: run the thread until it traps. Returns
// 256 for a system call, else the vector (below 32 an exception, from 32 an
// interrupt, which is also left in gs:[24] for the core to take).
    .global run_user
run_user:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    mov     gs:[0], rsp
    mov     gs:[8], rdi
    // The thread's FS base (its thread pointer), made canonical.
    mov     rax, [rdi + 144]
    shl     rax, 16
    sar     rax, 16
    mov     rdx, rax
    shr     rdx, 32
    mov     ecx, 0xc0000100
    wrmsr
    fxrstor64 [rdi + 176]
    // The frame `iretq` takes: ss, rsp, rflags, cs, rip.
    push    0x1b                    // the user data segment, ring 3
    push    qword ptr [rdi + 56]
    mov     rax, [rdi + 136]
    and     eax, 0xcd5              // the arithmetic flags and DF only
    or      eax, 0x202              // interrupts on; IOPL 0
    push    rax
    push    0x23                    // the user code segment, ring 3
    mov     rax, [rdi + 128]
    shl     rax, 16
    sar     rax, 16                 // canonical: `iretq` cannot fault on it
    push    rax
    mov     rax, [rdi + 0]
    mov     rbx, [rdi + 8]
    mov     rcx, [rdi + 16]
    mov     rdx, [rdi + 24]
    mov     rsi, [rdi + 32]
    mov     rbp, [rdi + 48]
    mov     r8, [rdi + 64]
    mov     r9, [rdi + 72]
    mov     r10, [rdi + 80]
    mov     r11, [rdi + 88]
    mov     r12, [rdi + 96]
    mov     r13, [rdi + 104]
    mov     r14, [rdi + 112]
    mov     r15, [rdi + 120]
    mov     rdi, [rdi + 40]
    swapgs
    iretq

// `syscall` from ring 3: rcx is the program's next instruction, r11 its
// flags, rsp still its own; interrupts are off (IA32_FMASK). The core's
// stack first, so that nothing is ever pushed on the program's.
    .global syscall_entry
syscall_entry:
    swapgs
    mov     gs:[16], rsp
    mov     rsp, gs:[0]
    push    rax
    mov     rax, gs:[8]
    mov     [rax + 8], rbx
    mov     [rax + 16], rcx
    mov     [rax + 24], rdx
    mov     [rax + 32], rsi
    mov     [rax + 40], rdi
    mov     [rax + 48], rbp
    mov     [rax + 64], r8
    mov     [rax + 72], r9
    mov     [rax + 80], r10
    mov     [rax + 88], r11
    mov     [rax + 96], r12
    mov     [rax + 104], r13
    mov     [rax + 112], r14
    mov     [rax + 120], r15
    mov     [rax + 128], rcx
    mov     [rax + 136], r11
    pop     rbx
    mov     [rax + 0], rbx
    mov     rbx, gs:[16]
    mov     [rax + 56], rbx
    fxsave64 [rax + 176]
    mov     eax, 256
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

// An interrupt or exception. On the stack: the vector, the error code (0
// where the processor pushes none), then what the processor pushed: rip,
// cs, rflags, rsp, ss.
trap_common:
    cmp     qword ptr [rsp], 2
    je      trap_nmi
    test    byte ptr [rsp + 24], 3
    jz      trap_core
trap_user:
    swapgs
    // The program's direction flag came with it (an interrupt clears IF,
    // TF and NT, not DF), and the core's compiled code takes it to be
    // clear: with it set, every `rep movs` and `rep stos` of the core
    // would run backwards over the core's own memory. (`syscall` clears
    // it by IA32_FMASK.) The program's own flags are already saved, in
    // the frame the processor pushed.
    cld
    push    rax
    mov     rax, gs:[8]
    mov     [rax + 8], rbx
    mov     [rax + 16], rcx
    mov     [rax + 24], rdx
    mov     [rax + 32], rsi
    mov     [rax + 40], rdi
    mov     [rax + 48], rbp
    mov     [rax + 64], r8
    mov     [rax + 72], r9
    mov     [rax + 80], r10
    mov     [rax + 88], r11
    mov     [rax + 96], r12
    mov     [rax + 104], r13
    mov     [rax + 112], r14
    mov     [rax + 120], r15
    pop     rbx
    mov     [rax + 0], rbx
    pop     rdi                     // the vector
    mov     [rax + 152], rdi
    pop     rbx
    mov     [rax + 160], rbx        // the error code
    pop     rbx
    mov     [rax + 128], rbx        // rip
    pop     rbx                     // cs
    pop     rbx
    mov     [rax + 136], rbx        // rflags
    pop     rbx
    mov     [rax + 56], rbx         // rsp
    mov     rbx, cr2
    mov     [rax + 168], rbx
    fxsave64 [rax + 176]
    cmp     rdi, 32
    jb      1f
    mov     gs:[24], rdi            // an interrupt: the core takes it next
1:  mov     rsp, gs:[0]
    mov     rax, rdi
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

// While the core itself ran. An interrupt can come only where the core
// lets it (`irq_window`, `wait_for_interrupt`): its vector is left for the
// core to take, and the core goes on with interrupts off again. An
// exception is a fault of the core's own: the machine stops.
trap_core:
    cmp     qword ptr [rsp], 32
    jb      1f
    push    rax
    mov     rax, [rsp + 8]
    mov     gs:[24], rax
    pop     rax
    add     rsp, 16
    and     qword ptr [rsp + 16], -513      // IF off in the flags `iretq` restores
    iretq
1:  mov     rdi, [rsp]
    mov     rsi, [rsp + 8]
    mov     rdx, [rsp + 16]
    mov     rcx, cr2
    mov     r8, [rsp + 40]
    and     rsp, -16
    call    core_fault
2:  hlt
    jmp     2b

// A non-maskable interrupt, wherever it came (on its own stack, IST 1):
// nothing sends one to this guest on purpose, and nothing here touches GS,
// which may be the program's (between a `swapgs` and the `iretq` or the
// load of the core's stack). Counted by nobody; the interrupted code goes on.
trap_nmi:
    add     rsp, 16
    iretq

// The 256 stubs the IDT points at, 16 bytes each from `trap_stubs`: push a
// 0 where the processor pushes no error code, push the vector, and go to
// `trap_common`.
    .altmacro
    .macro  TRAP_STUB n
    .balign 16
    .if (\n == 8) || (\n == 10) || (\n == 11) || (\n == 12) || (\n == 13) || (\n == 14) || (\n == 17) || (\n == 21) || (\n == 29) || (\n == 30)
    .else
    push    0
    .endif
    push    \n
    jmp     trap_common
    .endm

    .balign 16
    .global trap_stubs
trap_stubs:
    .set    trap_n, 0
    .rept   256
    TRAP_STUB %trap_n
    .set    trap_n, trap_n + 1
    .endr
    .balign 16
    .global trap_stubs_end
trap_stubs_end:
