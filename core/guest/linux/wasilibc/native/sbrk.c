/* sbrk for the capability ABI: each increase is fresh memory from
 * `mem_map` (the core's verified mmap). It need not follow the last one,
 * so dlmalloc is built with MORECORE_CONTIGUOUS 0 (build.sh). It never
 * shrinks, as on WebAssembly. */
#include <unistd.h>
#include <stdlib.h>
#include <errno.h>
#include <stdint.h>
#include "cap.h"

#define MEM_MAP 64
#define PROT_RW 3

static uintptr_t brk_end;

void *sbrk(intptr_t increment) {
    if (increment == 0)
        return (void *)brk_end;
    if (increment < 0)
        abort();
    uint64_t addr = 0;
    uint64_t len = ((uint64_t)increment + 4095) & ~(uint64_t)4095;
    if (__cap_svc(MEM_MAP, len, PROT_RW, (uint64_t)(uintptr_t)&addr, 0, 0, 0) != 0) {
        errno = ENOMEM;
        return (void *)-1;
    }
    brk_end = (uintptr_t)addr + len;
    return (void *)(uintptr_t)addr;
}
