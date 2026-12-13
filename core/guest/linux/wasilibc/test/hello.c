/* A C program on wasi-libc built native (../build.sh), run by
 * guest/wasilibc.sh under abi=cap: its only system calls are WASI
 * preview 1 calls. Prints "ok    wasilibc: ..." for each check, then
 * "wasilibc: all checks passed". */
#include <errno.h>
#include <stdint.h>
#include <limits.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/random.h>

static int failed;
static void check(int ok, const char *what) {
    printf("%s    wasilibc: %s\n", ok ? "ok" : "FAIL", what);
    if (!ok) failed = 1;
}

static int ctor_ran;
__attribute__((constructor)) static void ctor(void) { ctor_ran = 1; }
static void at_exit(void) { printf("wasilibc: atexit ran\n"); }

/* LP64: the limits agree with the types (bits/stdint.h is wasm32's,
 * patched; patch.py). */
_Static_assert(SIZE_MAX == UINT64_MAX && sizeof(size_t) == 8, "SIZE_MAX is 64-bit");
_Static_assert(INTPTR_MAX == INT64_MAX && UINTPTR_MAX == UINT64_MAX, "INTPTR is 64-bit");
_Static_assert(PTRDIFF_MAX == INT64_MAX && PTRDIFF_MIN == INT64_MIN, "PTRDIFF is 64-bit");
_Static_assert(LONG_MAX == INT64_MAX && LONG_BIT == 64, "long is 64-bit");

int main(int argc, char **argv) {
    check(ctor_ran, "constructors ran before main");
    check(argc >= 1 && argv[argc] == NULL, "argv is terminated");
    printf("wasilibc: argc %d, argv[0] %s\n", argc, argc ? argv[0] : "(none)");

    /* The heap: dlmalloc over mem_map. */
    size_t big = 8 << 20;
    unsigned char *p = malloc(big);
    check(p != NULL, "malloc of 8 MiB");
    if (p) { memset(p, 0xa5, big); check(p[big - 1] == 0xa5, "the 8 MiB is writable"); }
    void *small[1000];
    int ok = 1;
    for (int i = 0; i < 1000; i++) { small[i] = malloc(i * 7 + 1); ok &= small[i] != NULL; }
    for (int i = 0; i < 1000; i += 2) free(small[i]);
    for (int i = 0; i < 1000; i += 2) { small[i] = calloc(1, i * 3 + 1); ok &= small[i] != NULL; }
    for (int i = 0; i < 1000; i++) free(small[i]);
    free(p);
    check(ok, "1000 small mallocs, frees and callocs");
    char *s = strdup("capability");
    s = realloc(s, 4096);
    check(s && strcmp(s, "capability") == 0, "realloc keeps the contents");
    free(s);

    /* Formatting, floating point. */
    char buf[64];
    snprintf(buf, sizeof buf, "%d %x %.3f %s", -42, 0xbeef, 3.14159, "z");
    check(strcmp(buf, "-42 beef 3.142 z") == 0, "snprintf");
    check(strtod("2.5e3", NULL) == 2500.0, "strtod");

    /* Clocks. */
    struct timespec a, b;
    check(clock_gettime(CLOCK_MONOTONIC, &a) == 0, "clock_gettime(CLOCK_MONOTONIC)");
    struct timespec ten_ms = {0, 10 * 1000 * 1000};
    check(nanosleep(&ten_ms, NULL) == 0, "nanosleep 10 ms (poll_oneoff)");
    clock_gettime(CLOCK_MONOTONIC, &b);
    long long ns = (b.tv_sec - a.tv_sec) * 1000000000LL + (b.tv_nsec - a.tv_nsec);
    check(ns >= 10 * 1000 * 1000, "the monotonic clock moved at least 10 ms");
    struct timespec rt;
    check(clock_gettime(CLOCK_REALTIME, &rt) == 0, "clock_gettime(CLOCK_REALTIME)");
    printf("wasilibc: slept %lld us, realtime %lld\n", ns / 1000, (long long)rt.tv_sec);

    /* Entropy. */
    unsigned char r1[32] = {0}, r2[32] = {0};
    check(getentropy(r1, sizeof r1) == 0 && getentropy(r2, sizeof r2) == 0, "getentropy");
    check(memcmp(r1, r2, sizeof r1) != 0, "two draws differ");

    /* No files: nothing is preopened, so there is no path to open. */
    errno = 0;
    int fd = open("/etc/passwd", O_RDONLY);
    check(fd < 0, "open of a path fails: nothing is preopened");
    printf("wasilibc: open: %s\n", strerror(errno));
    check(write(7, "x", 1) < 0 && errno == EBADF, "write to a descriptor not held: EBADF");
    char c;
    check(read(0, &c, 1) == 0, "stdin is at end of file");

    atexit(at_exit);
    if (failed) { printf("wasilibc: FAILED\n"); return 1; }
    printf("wasilibc: all checks passed\n");
    fflush(stdout);
    return 0;
}
