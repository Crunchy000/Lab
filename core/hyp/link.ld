/* QEMU -M virt: RAM at 0x4000_0000. The hypervisor sits at 0x4010_0000 and
   stays below 0x4800_0000, where the guest's memory starts (main.rs). */
ENTRY(_start)
SECTIONS
{
    . = 0x40100000;
    .text : { KEEP(*(.text.boot)) *(.text .text.*) }
    .rodata : ALIGN(16) { *(.rodata .rodata.*) }
    .data : ALIGN(16) { *(.data .data.*) }
    .bss (NOLOAD) : ALIGN(4096) {
        __bss_start = .;
        *(.bss .bss.* COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }
    . = ALIGN(16);
    . += 0x40000;
    __stack_top = .;
    ASSERT(__stack_top <= 0x47000000, "hypervisor overlaps the guest's memory")
    /DISCARD/ : { *(.comment) *(.eh_frame*) }
}
