ENTRY(__kernel_start)
/* The loader copies [__kernel_start, __load_end) here, zeroes up to
   __bss_end, and starts the kernel with sp = __stack_top. */
SECTIONS
{
    . = 0x01000000;
    __kernel_start = .;
    .text : { *(.text .text.*) }
    .rodata : ALIGN(8) { KEEP(*(.*ENTRY*)) *(.rodata .rodata.*) }
    .data : ALIGN(8) { *(.data .data.*) }
    __load_end = .;
    .bss (NOLOAD) : ALIGN(16) {
        *(.bss .bss.*) *(COMMON)
        . = ALIGN(16);
        __stack_bottom = .;
        . += 0x10000;
        __stack_top = .;
    }
    __bss_end = .;
    /DISCARD/ : { *(.comment) *(.eh_frame*) *(.note*) }
}
