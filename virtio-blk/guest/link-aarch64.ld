/* QEMU -M virt: RAM at 0x4000_0000 (DTB at its start). The guest image sits
   at 0x4008_0000, DMA buffers at 0x4100_0000 (DmaAlloc::guest_ram), heap at
   0x4200_0000..0x4800_0000. */
ENTRY(_start)
SECTIONS
{
    . = 0x40080000;
    .text : { KEEP(*(.text.boot)) *(.text .text.*) }
    .rodata : ALIGN(16) { *(.rodata .rodata.*) }
    .data : ALIGN(16) { *(.data .data.*) }
    .bss (NOLOAD) : ALIGN(16) {
        __bss_start = .;
        *(.bss .bss.* COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }
    . = ALIGN(16);
    . += 0x100000;
    __stack_top = .;
    ASSERT(__stack_top <= 0x41000000, "guest image overlaps the DMA region")
    /DISCARD/ : { *(.comment) *(.eh_frame*) }
}
