/* QEMU -M q35: RAM at 0, but the guest uses it from 0x4000_0000, at the
   addresses the aarch64 guests have (link-aarch64.ld): one layout for both.
   The image sits at 0x4010_0000 (QEMU loads it there and enters it through
   the PVH note), DMA buffers at 0x4100_0000 (DmaAlloc::guest_ram), heap at
   0x4200_0000..0x4600_0000. */
ENTRY(_start32)
PHDRS
{
    text PT_LOAD;
    note PT_NOTE;
}
SECTIONS
{
    . = 0x40100000;
    .note : { KEEP(*(.note.Xen)) } :text :note
    .text : ALIGN(16) { KEEP(*(.text.boot)) *(.text .text.*) } :text
    .rodata : ALIGN(16) { *(.rodata .rodata.*) } :text
    /* The table of addresses the runtime library's position-independent code
       calls through, in a section of its own: the panic audit counts a call
       through it as a direct call, having checked that no instruction of
       the core names the table for anything else. */
    .got : ALIGN(16) { *(.got .got.*) } :text
    .data : ALIGN(16) { *(.data .data.*) } :text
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
    ASSERT(__stack_top <= 0x41000000, "guest image overlaps the DMA region")
    /DISCARD/ : { *(.comment) *(.eh_frame*) *(.note.gnu*) }
}
