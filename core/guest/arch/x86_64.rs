//! x86-64 glue for QEMU `-M q35`, as a guest under KVM or QEMU's emulation:
//! boot (PVH), console, exit and clock. First stage of the x86-64 port: the
//! driver tests (`main.rs`, `httpd.rs`) run on it; the isolation core
//! (`core.rs`) is still aarch64 only.
//!
//! QEMU loads the ELF and jumps to the PVH entry (`_start32`) in 32-bit
//! protected mode with paging off (the PVH boot protocol; the firmware has
//! run before it and is not used again). The entry identity-maps the first
//! 4 GiB with 2 MiB pages (RAM, and the PCI memory window and configuration
//! space from 0xc000_0000), enters long mode and calls
//! `guest_main`. Interrupts stay off: the drivers here poll.

core::arch::global_asm!(
    r#"
    .section .note.Xen, "a", @note
    .balign 4
    .long 4, 4, 18          /* namesz, descsz, XEN_ELFNOTE_PHYS32_ENTRY */
    .asciz "Xen"
    .balign 4
    .long _start32

    .section .text.boot, "ax"
    .code32
    .global _start32
_start32:
    cli
    cld
    /* PD[i] = i * 2 MiB | PS | RW | P, for 2048 entries (4 GiB). */
    mov     $pd, %edi
    xor     %ecx, %ecx
1:  mov     %ecx, %eax
    shl     $21, %eax
    or      $0x83, %eax
    mov     %eax, (%edi,%ecx,8)
    mov     %ecx, %eax
    shr     $11, %eax
    mov     %eax, 4(%edi,%ecx,8)
    inc     %ecx
    cmp     $2048, %ecx
    jne     1b
    /* PDPT[0..4] -> the four PD pages; PML4[0] -> PDPT. */
    mov     $pdpt, %edi
    xor     %ecx, %ecx
2:  mov     %ecx, %eax
    shl     $12, %eax
    add     $pd, %eax
    or      $0x3, %eax
    mov     %eax, (%edi,%ecx,8)
    movl    $0, 4(%edi,%ecx,8)
    inc     %ecx
    cmp     $4, %ecx
    jne     2b
    mov     $pdpt, %eax
    or      $0x3, %eax
    mov     %eax, pml4
    movl    $0, pml4+4
    /* PAE, CR3, EFER.LME, paging. */
    mov     %cr4, %eax
    or      $0x20, %eax
    mov     %eax, %cr4
    mov     $pml4, %eax
    mov     %eax, %cr3
    mov     $0xc0000080, %ecx
    rdmsr
    or      $0x100, %eax
    wrmsr
    mov     %cr0, %eax
    or      $0x80000001, %eax
    mov     %eax, %cr0
    lgdt    gdt_ptr
    ljmp    $0x08, $_start64

    .code64
_start64:
    mov     $0x10, %ax
    mov     %ax, %ds
    mov     %ax, %es
    mov     %ax, %ss
    xor     %eax, %eax
    mov     %ax, %fs
    mov     %ax, %gs
    mov     $__stack_top, %rsp
    mov     $__bss_start, %rdi
    mov     $__bss_end, %rcx
3:  cmp     %rcx, %rdi
    jae     4f
    movq    $0, (%rdi)
    add     $8, %rdi
    jmp     3b
4:  xor     %ebp, %ebp
    call    guest_main
5:  hlt
    jmp     5b

    .section .rodata.boot, "a"
    .balign 8
gdt:
    .quad 0
    .quad 0x00af9a000000ffff    /* 0x08: 64-bit code */
    .quad 0x00cf92000000ffff    /* 0x10: data */
gdt_ptr:
    .word gdt_ptr - gdt - 1
    .long gdt

    .section .pagetables, "aw", @nobits
    .balign 4096
pml4: .skip 4096
pdpt: .skip 4096
pd:   .skip 4096 * 4
"#,
    options(att_syntax)
);

pub const MACHINE: &str = "QEMU -M q35";

/// Who is running, for the panic message.
pub const WHO: &str = "guest";

/// As on aarch64 (one memory layout for both): the image is at 0x4010_0000
/// and the DMA buffers at 0x4100_0000 (`hw::platform::DMA`); the heap
/// follows them. The machine's first gigabyte of RAM is left alone.
pub const HEAP: (usize, usize) = (0x4200_0000, 0x4600_0000);

/// One core for now: the others are never started.
pub const MAX_CORES: usize = 64;

pub fn core_id() -> usize {
    0
}

unsafe fn outb(port: u16, v: u8) {
    core::arch::asm!("out dx, al", in("dx") port, in("al") v, options(nomem, nostack, preserves_flags));
}

unsafe fn inb(port: u16) -> u8 {
    let v: u8;
    core::arch::asm!("in al, dx", out("al") v, in("dx") port, options(nomem, nostack, preserves_flags));
    v
}

/// The console: COM1, a 16550 at port 0x3f8.
const COM1: u16 = 0x3f8;

/// How long `putc` waits for room in the UART before it drops the byte, in
/// polls of its status register.
const UART_POLLS: u32 = 1_000_000;

/// Send one byte: wait for the transmit holding register to empty (line
/// status, bit 5), then write it.
pub fn putc(b: u8) {
    unsafe {
        let mut polls = 0;
        while inb(COM1 + 5) & 0x20 == 0 && polls < UART_POLLS {
            polls += 1;
        }
        outb(COM1, b);
    }
}

/// Wait until the UART has sent everything (line status, bit 6).
pub fn flush() {
    unsafe {
        let mut polls = 0;
        while inb(COM1 + 5) & 0x40 == 0 && polls < UART_POLLS {
            polls += 1;
        }
    }
}

/// Stop the machine with `code` as the status. A write of `v` to `-device
/// isa-debug-exit,iobase=0xf4,iosize=4` ends QEMU with status
/// `(v << 1) | 1`, under KVM as under emulation. The guest writes
/// `code + 16`, so that the status (33 for success) is one that no failure
/// of QEMU's own gives; `qemu-x86_64.sh` turns it back into `code`.
pub fn exit(code: u64) -> ! {
    flush();
    unsafe {
        core::arch::asm!("out dx, eax", in("dx") 0xf4u16, in("eax") (code.min(100) as u32).wrapping_add(16), options(nomem, nostack));
    }
    loop {
        unsafe { core::arch::asm!("hlt", options(nomem, nostack)) }
    }
}

static TSC_PER_MS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The time stamp counter. `lfence` first, so that it is read after every
/// earlier instruction has finished.
pub fn ticks() -> u64 {
    let (lo, hi): (u32, u32);
    unsafe { core::arch::asm!("lfence", "rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack)) };
    ((hi as u64) << 32) | lo as u64
}

/// Measure the TSC rate against PIT channel 0 (1.193182 MHz), by polling
/// its counter for 20 ms. Interrupts stay off, so its IRQ never fires.
pub fn timer_init() -> alloc::string::String {
    use core::sync::atomic::Ordering;
    const PIT_HZ: u64 = 1_193_182;
    const WANT: u64 = PIT_HZ / 50; // 20 ms
    unsafe fn count() -> u16 {
        outb(0x43, 0x00); // latch channel 0
        u16::from_le_bytes([inb(0x40), inb(0x40)])
    }
    let (pit, tsc) = unsafe {
        outb(0x43, 0x34); // channel 0, lobyte/hibyte, mode 2 (rate generator)
        outb(0x40, 0);
        outb(0x40, 0); // reload 65536
        let mut last = count();
        let (mut pit, mut spins) = (0u64, 0u64);
        let t0 = ticks();
        while pit < WANT && spins < 50_000_000 {
            let c = count();
            pit += last.wrapping_sub(c) as u64; // counts down, wraps at 65536
            last = c;
            spins += 1;
        }
        (pit, ticks().wrapping_sub(t0))
    };
    if pit >= WANT {
        let per_ms = (tsc as u128 * PIT_HZ as u128 / (pit as u128 * 1000)) as u64;
        TSC_PER_MS.store(per_ms.max(1), Ordering::Relaxed);
        alloc::format!("TSC at {} MHz, measured against the PIT", per_ms / 1000)
    } else {
        TSC_PER_MS.store(1_000_000, Ordering::Relaxed);
        "TSC, rate not measured (no PIT): taken as 1 GHz".into()
    }
}

/// Microseconds since boot, from the TSC.
pub fn now_us() -> u64 {
    let per_ms = TSC_PER_MS.load(core::sync::atomic::Ordering::Relaxed).max(1);
    (ticks() as u128 * 1000 / per_ms as u128) as u64
}
