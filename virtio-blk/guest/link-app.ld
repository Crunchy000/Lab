/* The EL0 app, inside the app region 0x4800_0000..0x4c00_0000 (src/mmu.rs):
   image from 0x4800_0000, heap 0x4900_0000..0x4be0_0000 (user/arch.rs), stack
   below 0x4bff_f000 (initial sp set by the core, see linux.rs). */
ENTRY(_start)
SECTIONS
{
    . = 0x48000000;
    .text : { KEEP(*(.text.boot)) *(.text .text.*) }
    .rodata : ALIGN(16) { *(.rodata .rodata.*) }
    .data : ALIGN(16) { *(.data .data.*) }
    .bss : ALIGN(16) { *(.bss .bss.* COMMON) }
    ASSERT(. <= 0x49000000, "app image overlaps its heap")
    /DISCARD/ : { *(.comment) *(.eh_frame*) }
}
