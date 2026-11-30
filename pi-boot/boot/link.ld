ENTRY(_start)
SECTIONS
{
    . = 0;
    .text : { KEEP(*(.text.boot)) *(.text*) }
    /DISCARD/ : { *(.data*) *(.bss*) *(.rodata*) }
}
