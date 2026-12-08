// Part of the aarch64 boot path on a Raspberry Pi 5 (feature "pi5"); see
// arch/aarch64.rs and pi5/README.md.
//
// pi5_relocate: called by _start on core 0 as its first act, with the MMU
// and data cache off, as the firmware leaves them (the arm64 boot protocol).
// The firmware loads kernel8.img wherever it likes (0x8_0000 or 0x20_0000)
// and passes the device tree in x0 wherever it put it. The core is linked
// at 0x4010_0000 and reads the device tree at 0x4000_0000, as on QEMU's
// `-M virt`, so this moves:
//
//   1. the device tree (its `totalsize`, at most 1 MiB) from x0 to 0x4000_0000,
//      unless it is there already or x0 holds no device tree (the firmware
//      passes it low, about 0x2efe_c500; asked for device_tree_address=
//      0x40000000 it passes x0 = 0x4000_0000 but leaves stale RAM there, so
//      tryboot.txt does not ask);
//   2. the image, `__image_end - _start` bytes, from where it runs to where
//      it is linked, unless it is there already (kernel_address).
//
// If a source overlaps a destination, or the tree is over 1 MiB, it writes
// nothing to memory, prints why on the debug UART (UART10, PL011, physical 0x10_7d00_1000, which the firmware
// has set to 115200 8N1) and stops the core.
//
// Caches: the stores are made with the data cache off, so a stale line of a
// destination left in the cache by an earlier boot stage could later be
// written back over them, or read instead of them, once the caches are on.
// So each destination is cleaned and invalidated by address before the copy
// (a dirty line goes to memory first, not over the copy) and invalidated
// after it; the instruction cache is invalidated before the jump into the
// copy.
//
// Returns into the moved copy: the return address is moved by the same
// distance as the image. Uses x1..x17 and the condition flags; x0 is
// left pointing at the device tree.
    .section .text.boot, "ax"
    .global pi5_relocate
pi5_relocate:
    mov     x17, x30                // the return address, in the image as loaded
    adr     x9, _start              // where the firmware put the image
    ldr     x10, =_start            // where it is linked
    ldr     x11, =__image_end
    sub     x11, x11, x10           // its length
    mov     x12, #0x40000000        // where the device tree goes
    add     x16, x10, x11           // [x12, x16): both destinations
    // Check everything first: nothing is written unless all is well.
    mov     x13, #0                 // bytes of device tree to move (0: none)
    cbz     x0, 2f
    cmp     x0, x12
    b.eq    2f                      // already in place
    ldr     w14, [x0]
    rev     w14, w14
    mov     w15, #0xfeed
    movk    w15, #0xd00d, lsl #16
    cmp     w14, w15
    b.ne    2f                      // no device tree: nothing to move
    ldr     w13, [x0, #4]
    rev     w13, w13                // totalsize
    mov     x14, #0x100000
    cmp     x13, x14
    adr     x15, msg_dtb_size
    b.hi    9f
    add     x13, x13, #7            // copy whole doublewords
    bic     x13, x13, #7
    add     x15, x0, x13            // the tree's source [x0, x15) must miss both destinations
    cmp     x0, x16
    b.hs    2f
    cmp     x12, x15
    adr     x15, msg_overlap
    b.lo    9f
2:  cmp     x9, x10
    b.eq    3f                      // the image is in place
    add     x15, x9, x11            // the image's source [x9, x15) must miss both destinations
    cmp     x9, x16
    b.hs    3f
    cmp     x12, x15
    adr     x15, msg_overlap
    b.lo    9f
3:  // 1. The device tree: clean and invalidate the destination, copy,
    // invalidate it.
    cbz     x13, 4f
    mov     x1, x12
    mov     x2, x13
    mov     x3, #0                  // dc civac
    bl      pi5_dcache
    mov     x1, x0
    mov     x2, x12
    mov     x3, x13
    bl      pi5_copy
    mov     x1, x12
    mov     x2, x13
    mov     x3, #1                  // dc ivac
    bl      pi5_dcache
    mov     x0, x12                 // the tree is now here
4:  // 2. The image, likewise, then the instruction cache.
    cmp     x9, x10
    b.eq    5f
    mov     x1, x10
    mov     x2, x11
    mov     x3, #0
    bl      pi5_dcache
    mov     x1, x9
    mov     x2, x10
    mov     x3, x11
    bl      pi5_copy
    mov     x1, x10
    mov     x2, x11
    mov     x3, #1
    bl      pi5_dcache
    ic      iallu
    dsb     sy
    isb
    sub     x17, x17, x9            // return into the copy
    add     x17, x17, x10
5:  mov     x30, x17
    ret
9:  // Stop with the message at x15 (NUL-terminated) on the debug UART.
    mov     x1, #0x1000
    movk    x1, #0x7d00, lsl #16
    movk    x1, #0x10, lsl #32      // PL011 at 0x10_7d00_1000
6:  ldrb    w2, [x15], #1
    cbz     w2, 8f
7:  ldr     w3, [x1, #0x18]         // FR: TX FIFO full?
    tbnz    w3, #5, 7b
    str     w2, [x1]
    b       6b
8:  wfe
    b       8b

// pi5_copy(x1 = from, x2 = to, x3 = bytes, a multiple of 8): uses x4.
pi5_copy:
    cbz     x3, 2f
1:  ldr     x4, [x1], #8
    str     x4, [x2], #8
    subs    x3, x3, #8
    b.hi    1b
2:  ret

// pi5_dcache(x1 = from, x2 = bytes, x3 = 0: clean and invalidate, 1:
// invalidate) to the point of coherence, by address, then dsb sy. Uses
// x4..x7.
pi5_dcache:
    mrs     x4, ctr_el0
    ubfx    x4, x4, #16, #4         // DminLine: log2 of words
    mov     x5, #4
    lsl     x5, x5, x4              // the smallest line, in bytes
    sub     x6, x5, #1
    bic     x4, x1, x6              // the first line
    add     x7, x1, x2              // the end
1:  cmp     x4, x7
    b.hs    3f
    cbnz    x3, 2f
    dc      civac, x4
    add     x4, x4, x5
    b       1b
2:  dc      ivac, x4
    add     x4, x4, x5
    b       1b
3:  dsb     sy
    ret

// pi5_stage: called by _start on core 0 right after pi5_relocate, with the
// MMU and data cache still off. tryboot.txt has the firmware load stage.img
// at 0x2000_0000 (it loads no initramfs above 1 GiB: "Failed to load ...
// initramfs disabled"); this copies 0x1f0_0000 bytes from there to
// 0x4600_0000, where QEMU's loaders put the same bytes and the core reads
// them: all the room up to the RAM log at 0x47f0_0000, whatever the file's
// length (the core counts only the part /chosen says the file covers:
// core.rs, check_stage, whose STAGE_LOAD and STAGE_MAX are these numbers).
// The source [0x2000_0000, 0x21f0_0000) and the destination [0x4600_0000,
// 0x47f0_0000) are fixed and apart, and miss the image and the tree, which
// pi5_relocate has already put at 0x4000_0000..__image_end, below
// 0x4100_0000 (link-aarch64.ld). Caches as in pi5_relocate: the destination
// is cleaned and invalidated before the copy and invalidated after it.
// Uses x1..x7 and x16; x0 is kept.
    .global pi5_stage
pi5_stage:
    mov     x16, x30
    mov     x1, #0x46000000
    mov     x2, #0x1f00000
    mov     x3, #0                  // dc civac
    bl      pi5_dcache
    mov     x1, #0x20000000
    mov     x2, #0x46000000
    mov     x3, #0x1f00000
    bl      pi5_copy
    mov     x1, #0x46000000
    mov     x2, #0x1f00000
    mov     x3, #1                  // dc ivac
    bl      pi5_dcache
    mov     x30, x16
    ret

    .section .rodata.boot, "a"
msg_dtb_size:
    .asciz  "\r\npi5: the device tree is over 1 MiB; stopped\r\n"
msg_overlap:
    .asciz  "\r\npi5: kernel8.img or the device tree is where the core must go (0x4000_0000..); stopped. Remove kernel_address= and device_tree_address= from tryboot.txt\r\n"
    .balign 4
