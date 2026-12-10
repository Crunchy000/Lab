/* QEMU -M q35: RAM at 0. The guest image sits at 1 MiB (QEMU loads it
   there and enters it through the PVH note), DMA buffers at 0x0100_0000
   (DmaAlloc::guest_ram), heap at 0x0200_0000..0x0600_0000. */
ENTRY(_start32)
PHDRS
{
    text PT_LOAD;
    note PT_NOTE;
}
SECTIONS
{
    . = 0x100000;
    .note : { KEEP(*(.note.Xen)) } :text :note
    .text : ALIGN(16) { KEEP(*(.text.boot)) *(.text .text.*) } :text
    .rodata : ALIGN(16) { *(.rodata .rodata.*) } :text
    .data : ALIGN(16) { *(.data .data.*) *(.got .got.*) } :text
    .bss (NOLOAD) : ALIGN(4096) {
        *(.pagetables)
        __bss_start = .;
        *(.bss .bss.* COMMON)
        . = ALIGN(16);
        __bss_end = .;
    } :text
    . = ALIGN(16);
    . += 0x100000;
    __stack_top = .;
    ASSERT(__stack_top <= 0x01000000, "guest image overlaps the DMA region")
    /DISCARD/ : { *(.comment) *(.eh_frame*) *(.note.gnu*) }
}
