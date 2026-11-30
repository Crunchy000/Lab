/* QEMU -M microvm: RAM at 0. Guest image at 1 MiB, DMA buffers at
   0x0100_0000 (DmaAlloc::guest_ram), heap at 0x0200_0000..0x0800_0000. */
ENTRY(_start32)
SECTIONS
{
    . = 0x100000;
    .note : { KEEP(*(.note.Xen)) }
    .text : ALIGN(16) { KEEP(*(.text.boot)) *(.text .text.*) }
    .rodata : ALIGN(16) { *(.rodata .rodata.*) }
    .data : ALIGN(16) { *(.data .data.*) }
    .bss (NOLOAD) : ALIGN(4096) {
        *(.pagetables)
        __bss_start = .;
        *(.bss .bss.* COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }
    . = ALIGN(16);
    . += 0x100000;
    __stack_top = .;
    ASSERT(__stack_top <= 0x01000000, "guest image overlaps the DMA region")
    /DISCARD/ : { *(.comment) *(.eh_frame*) }
}
