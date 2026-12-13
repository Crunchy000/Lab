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
#include <sys/stat.h>
#include <dirent.h>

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

    /* Files: /etc is granted read-only (dir=/etc::/etc:ro), nothing else. */
    int fd = open("/etc/hosts", O_RDONLY);
    check(fd >= 0, "open a file beneath the granted directory");
    char fbuf[256] = {0};
    ssize_t n = read(fd, fbuf, sizeof fbuf - 1);
    check(n > 0 && strncmp(fbuf, "127.0.0.1", 9) == 0, "read it");
    struct stat st;
    check(fstat(fd, &st) == 0 && st.st_size == n && S_ISREG(st.st_mode), "fstat: a regular file, the size read");
    char again[16] = {0};
    check(lseek(fd, 4, SEEK_SET) == 4 && read(fd, again, 5) == 5 && memcmp(again, fbuf + 4, 5) == 0, "lseek, then read from there");
    check(pread(fd, again, 3, 0) == 3 && memcmp(again, "127", 3) == 0, "pread at an offset");
    check(read(fd, again, sizeof again) >= 0 && write(fd, "x", 1) < 0, "the file cannot be written");
    close(fd);
    check(stat("/etc/motd", &st) == 0 && st.st_size > 0, "stat a path beneath it");
    DIR *d = opendir("/etc");
    int seen = 0;
    if (d) {
        struct dirent *e;
        while ((e = readdir(d))) seen |= (strcmp(e->d_name, "hosts") == 0) | (strcmp(e->d_name, "motd") == 0) << 1;
        closedir(d);
    }
    check(seen == 3, "readdir lists the directory");
    errno = 0;
    check(open("/etc/hosts", O_WRONLY) < 0, "no file opens for writing");
    check(open("/etc/new", O_WRONLY | O_CREAT, 0644) < 0, "no file is created");
    check(open("/etc/../../etc/hosts", O_RDONLY) < 0, "a path cannot climb above the directory");
    errno = 0;
    fd = open("/bin/sh", O_RDONLY);
    check(fd < 0, "a path outside it fails");
    printf("wasilibc: open outside: %s\n", strerror(errno));
    check(write(7, "x", 1) < 0 && errno == EBADF, "write to a descriptor not held: EBADF");
    char c;
    check(read(0, &c, 1) == 0, "stdin is at end of file");

    atexit(at_exit);
    if (failed) { printf("wasilibc: FAILED\n"); return 1; }
    printf("wasilibc: all checks passed\n");
    fflush(stdout);
    return 0;
}
