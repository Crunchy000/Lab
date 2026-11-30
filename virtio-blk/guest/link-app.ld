/* The EL0 app, inside the app region 0x4800_0000..0x4c00_0000 (src/mmu.rs):
   image from 0x4800_0000, stack below 0x4900_0000 (sp_el0 set by the core),
   heap 0x4900_0000..0x4c00_0000 (user/arch.rs). */
ENTRY(_start)
SECTIONS
{
    . = 0x48000000;
    .text : { KEEP(*(.text.boot)) *(.text .text.*) }
    .rodata : ALIGN(16) { *(.rodata .rodata.*) }
    .data : ALIGN(16) { *(.data .data.*) }
    .bss : ALIGN(16) { *(.bss .bss.* COMMON) }
    ASSERT(. <= 0x48800000, "app image overlaps its stack")
    /DISCARD/ : { *(.comment) *(.eh_frame*) }
}
