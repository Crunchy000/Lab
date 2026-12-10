/* Included first in every QuickJS file built for WASI (build.sh). */
#include <stddef.h>
static inline size_t malloc_usable_size(void *p) { (void)p; return 0; }
