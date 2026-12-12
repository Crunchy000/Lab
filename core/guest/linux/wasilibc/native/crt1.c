/* The start of a program on the capability ABI, in place of wasi-libc's
 * crt1-command.c (which the WebAssembly linker drives): `_start` aligns
 * the stack; the main thread's TLS block is made from the program's TLS
 * segment and its thread pointer set (`thread_set_tls`); the constructors
 * run (`.init_array`: the environment, the preopened directories); then
 * `__main_void`, which fetches the arguments (`args_get`) and calls `main`;
 * `exit` runs `atexit` and flushes stdio. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "cap.h"

#define MEM_MAP 64
#define THREAD_SET_TLS 71

extern int __main_void(void);
extern int main(int, char **);

/* On WebAssembly the compiler names a two-argument main this. */
int __main_argc_argv(int argc, char **argv) {
    return main(argc, argv);
}

extern void (*__init_array_start[])(void) __attribute__((__weak__));
extern void (*__init_array_end[])(void) __attribute__((__weak__));
/* The ELF headers, as much of them as this needs (wasi-libc has no elf.h). */
typedef struct {
    unsigned char e_ident[16];
    uint16_t e_type, e_machine;
    uint32_t e_version;
    uint64_t e_entry, e_phoff, e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx;
} Elf64_Ehdr;
typedef struct {
    uint32_t p_type, p_flags;
    uint64_t p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align;
} Elf64_Phdr;
#define PT_TLS 7
extern const Elf64_Ehdr __ehdr_start;

/* Local-exec TLS, as the linker laid it out: on aarch64 (variant I) the
 * block follows a 16-byte header at the thread pointer; on x86-64
 * (variant II) it ends at the thread pointer, which points at itself. */
static void init_tls(void) {
    const Elf64_Phdr *ph = (const Elf64_Phdr *)((const char *)&__ehdr_start + __ehdr_start.e_phoff);
    const Elf64_Phdr *tls = 0;
    for (int i = 0; i < __ehdr_start.e_phnum; i++)
        if (ph[i].p_type == PT_TLS) tls = &ph[i];
    if (!tls) return;
    uint64_t align = tls->p_align < 16 ? 16 : tls->p_align;
    uint64_t size = (tls->p_memsz + align - 1) & ~(align - 1);
    uint64_t len = (size + 2 * align + 16 + 4095) & ~(uint64_t)4095;
    uint64_t mem = 0;
    if (__cap_svc(MEM_MAP, len, 3, (uint64_t)(uintptr_t)&mem, 0, 0, 0) != 0) abort();
    mem = (mem + align - 1) & ~(align - 1);
#if defined(__aarch64__)
    uint64_t tp = mem, block = tp + ((16 + align - 1) & ~(align - 1));
#else
    uint64_t block = mem, tp = block + size;
    *(uint64_t *)(uintptr_t)tp = tp;
#endif
    memcpy((void *)(uintptr_t)block, (const void *)(uintptr_t)tls->p_vaddr, tls->p_filesz);
    if (__cap_svc(THREAD_SET_TLS, tp, 0, 0, 0, 0, 0) != 0) abort();
}

_Noreturn void __wasilibc_native_start(void) {
    init_tls();
    for (void (**f)(void) = __init_array_start; f < __init_array_end; f++)
        (*f)();
    exit(__main_void());
}

#if defined(__aarch64__)
__asm__(".text\n.global _start\n.type _start,%function\n_start:\n"
        "  mov x29, #0\n  mov x30, #0\n  mov x0, sp\n  and sp, x0, #-16\n  b __wasilibc_native_start\n");
#elif defined(__x86_64__)
__asm__(".text\n.global _start\n.type _start,@function\n_start:\n"
        "  xor %ebp, %ebp\n  and $-16, %rsp\n  call __wasilibc_native_start\n  ud2\n");
#endif
