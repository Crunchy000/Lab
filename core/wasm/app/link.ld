/* Static EL0 image in the app window (mmu.rs APP_START). */
ENTRY(_start)
SECTIONS {
  . = 0x48000000;
  .text   : ALIGN(4096) { *(.text._start) *(.text .text.*) }
  .rodata : ALIGN(4096) { *(.rodata .rodata.*) }
  .data   : ALIGN(4096) { *(.data .data.*) }
  .bss    : ALIGN(16)   { *(.bss .bss.*) *(COMMON) }
  /DISCARD/ : { *(.comment) *(.eh_frame*) }
}
