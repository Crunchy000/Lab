/* A run's ephemeral files on wasi-libc built native (../build.sh), run by
 * guest/tmpfiles.sh under abi=cap with tmp=64 (a writable /tmp of 64 KiB)
 * and dir=/etc::/etc:ro: the ordinary C and POSIX file calls on /tmp,
 * each a WASI preview 1 call of the capability ABI, and the limits.
 * Prints "ok    tmpfiles: ..." for each check, then "tmpfiles: all
 * checks passed". */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failed;
static void check(int ok, const char *what) {
    printf("%s tmpfiles: %s\n", ok ? "ok   " : "FAIL ", what);
    if (!ok) {
        printf("tmpfiles: errno %d (%s)\n", errno, strerror(errno));
        failed = 1;
    }
}

static int has_entry(const char *dir, const char *name, int want_dir) {
    DIR *d = opendir(dir);
    if (!d) return 0;
    int found = 0;
    struct dirent *e;
    while ((e = readdir(d)))
        if (strcmp(e->d_name, name) == 0) found = want_dir ? e->d_type == DT_DIR : e->d_type == DT_REG;
    closedir(d);
    return found;
}

static long size_of(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 ? (long)st.st_size : -1;
}

int main(void) {
    /* An empty /tmp, a directory. */
    struct stat st;
    check(stat("/tmp", &st) == 0 && S_ISDIR(st.st_mode), "/tmp is a directory");
    DIR *d = opendir("/tmp");
    int n = 0;
    if (d) {
        struct dirent *e;
        while ((e = readdir(d))) n += strcmp(e->d_name, ".") && strcmp(e->d_name, "..");
        closedir(d);
    }
    check(d && n == 0, "it starts empty");

    /* stdio: write, read back, append. */
    FILE *f = fopen("/tmp/a.txt", "w");
    check(f != NULL, "fopen(\"w\") creates a file");
    if (f) { fprintf(f, "hello %d\n", 42); check(fclose(f) == 0, "fclose flushes it"); }
    char line[64] = {0};
    f = fopen("/tmp/a.txt", "r");
    check(f && fgets(line, sizeof line, f) && strcmp(line, "hello 42\n") == 0, "fopen(\"r\") reads it back");
    if (f) fclose(f);
    f = fopen("/tmp/a.txt", "a");
    if (f) { fputs("more\n", f); fclose(f); }
    f = fopen("/tmp/a.txt", "a");
    if (f) { fputs("end\n", f); fclose(f); }
    check(size_of("/tmp/a.txt") == 18, "fopen(\"a\") appends at the end each time");

    /* POSIX: read and write one descriptor, seek, pread and pwrite. */
    int fd = open("/tmp/b.bin", O_RDWR | O_CREAT | O_EXCL, 0600);
    check(fd >= 0, "open(O_RDWR|O_CREAT|O_EXCL)");
    check(write(fd, "abcdefgh", 8) == 8, "write 8 bytes");
    check(lseek(fd, 0, SEEK_CUR) == 8, "the position moved past them");
    char buf[32] = {0};
    check(lseek(fd, 2, SEEK_SET) == 2 && read(fd, buf, 3) == 3 && memcmp(buf, "cde", 3) == 0, "lseek, then read");
    check(pwrite(fd, "XY", 2, 6) == 2 && pread(fd, buf, 8, 0) == 8 && memcmp(buf, "abcdefXY", 8) == 0, "pwrite, then pread");
    check(lseek(fd, 0, SEEK_CUR) == 5, "pread and pwrite leave the position");
    check(pwrite(fd, "Z", 1, 20) == 1 && fstat(fd, &st) == 0 && st.st_size == 21, "a write past the end grows the file");
    memset(buf, 1, sizeof buf);
    check(pread(fd, buf, 13, 8) == 13 && buf[0] == 0 && buf[11] == 0 && buf[12] == 'Z', "the gap reads as zeros");
    check(ftruncate(fd, 4) == 0 && fstat(fd, &st) == 0 && st.st_size == 4, "ftruncate shrinks it");
    check(ftruncate(fd, 4096) == 0 && size_of("/tmp/b.bin") == 4096, "ftruncate grows it");
    check(fsync(fd) == 0 && fdatasync(fd) == 0, "fsync and fdatasync");
    check(open("/tmp/b.bin", O_WRONLY | O_CREAT | O_EXCL, 0600) < 0 && errno == EEXIST, "O_EXCL on a file that is there: EEXIST");
    struct stat a, b;
    check(fstat(fd, &a) == 0 && stat("/tmp/b.bin", &b) == 0 && a.st_ino == b.st_ino && S_ISREG(a.st_mode), "fstat and stat give one inode");
    close(fd);
    fd = open("/tmp/b.bin", O_WRONLY | O_TRUNC);
    check(fd >= 0 && size_of("/tmp/b.bin") == 0, "O_TRUNC empties it");
    if (fd >= 0) close(fd);

    /* A read-only descriptor stays read-only. */
    fd = open("/tmp/a.txt", O_RDONLY);
    errno = 0;
    check(fd >= 0 && write(fd, "x", 1) < 0 && errno == EBADF, "a descriptor opened O_RDONLY is not written: EBADF");
    check(ftruncate(fd, 0) < 0 && size_of("/tmp/a.txt") == 18, "nor truncated");
    if (fd >= 0) close(fd);

    /* Directories: mkdir, a file in one, readdir, rename, rmdir. */
    check(mkdir("/tmp/d", 0700) == 0, "mkdir");
    check(mkdir("/tmp/d", 0700) < 0 && errno == EEXIST, "mkdir again: EEXIST");
    check(mkdir("/tmp/x/y", 0700) < 0 && errno == ENOENT, "mkdir beneath nothing: ENOENT");
    f = fopen("/tmp/d/f", "w");
    if (f) { fputs("in d", f); fclose(f); }
    check(has_entry("/tmp", "d", 1) && has_entry("/tmp", "a.txt", 0) && has_entry("/tmp/d", "f", 0), "readdir lists files and directories");
    check(rmdir("/tmp/d") < 0 && errno == ENOTEMPTY, "rmdir of a directory with a file: ENOTEMPTY");
    check(rename("/tmp/d/f", "/tmp/g") == 0 && size_of("/tmp/g") == 4 && size_of("/tmp/d/f") < 0, "rename a file");
    check(rename("/tmp/a.txt", "/tmp/g") == 0 && size_of("/tmp/g") == 18 && size_of("/tmp/a.txt") < 0, "rename over a file replaces it");
    f = fopen("/tmp/d/h", "w");
    if (f) fclose(f);
    check(rename("/tmp/d", "/tmp/e") == 0 && size_of("/tmp/e/h") == 0 && stat("/tmp/d", &st) < 0, "rename a directory, with what is in it");
    check(rename("/tmp/e", "/tmp/e/inner") < 0 && errno == EINVAL, "a directory is not moved beneath itself");
    check(unlink("/tmp/e/h") == 0 && rmdir("/tmp/e") == 0 && stat("/tmp/e", &st) < 0, "unlink, then rmdir");
    check(unlink("/tmp/nothing") < 0 && errno == ENOENT, "unlink of nothing: ENOENT");
    check(rmdir("/tmp") < 0, "/tmp itself stays");

    /* A file removed while open stays readable through its descriptor. */
    /* (wasi-libc has no mkstemp; Python's tempfile does this itself.) */
    char tmpl[] = "/tmp/tmpk3x9q2";
    fd = open(tmpl, O_RDWR | O_CREAT | O_EXCL, 0600);
    check(fd >= 0, "a temporary file, O_EXCL");
    check(unlink(tmpl) == 0 && stat(tmpl, &st) < 0, "unlink it while open");
    check(write(fd, "still here", 10) == 10 && pread(fd, buf, 10, 0) == 10 && memcmp(buf, "still here", 10) == 0, "it is written and read through its descriptor");
    check(fstat(fd, &st) == 0 && st.st_size == 10, "and fstat sees it");
    close(fd);
    fd = open("/tmp/r1", O_RDWR | O_CREAT, 0600);
    write(fd, "follow", 6);
    check(rename("/tmp/r1", "/tmp/r2") == 0 && pread(fd, buf, 6, 0) == 6 && memcmp(buf, "follow", 6) == 0 && write(fd, "!", 1) == 1 && size_of("/tmp/r2") == 7,
          "a descriptor follows its file through a rename");
    close(fd);
    unlink("/tmp/r2");

    /* Nowhere else, and no way out. */
    check(open("/etc/new", O_WRONLY | O_CREAT, 0644) < 0, "no file is created beneath a read-only directory");
    check(open("/etc/hosts", O_RDONLY) >= 0, "which still reads");
    check(mkdir("/etc/d", 0700) < 0 && unlink("/etc/hosts") < 0 && rename("/tmp/g", "/etc/g") < 0, "nor changed");
    check(open("/tmp/../etc/hosts2", O_WRONLY | O_CREAT, 0644) < 0 || stat("/etc/hosts2", &st) < 0, "a path cannot climb out of /tmp");

    /* Its limits: 64 KiB in all, and a write over them changes nothing. */
    fd = open("/tmp/big", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    static char block[48 * 1024];
    memset(block, 'b', sizeof block);
    check(write(fd, block, sizeof block) == (ssize_t)sizeof block, "48 KiB fits");
    errno = 0;
    check(write(fd, block, 32 * 1024) < 0 && errno == ENOSPC, "32 KiB more is over 64 KiB: ENOSPC");
    check(fstat(fd, &st) == 0 && st.st_size == (off_t)sizeof block, "and the file is as it was");
    check(ftruncate(fd, 1 << 20) < 0, "nor grows past the cap with ftruncate");
    close(fd);
    check(unlink("/tmp/big") == 0, "unlinked, its bytes are free again");
    fd = open("/tmp/big2", O_WRONLY | O_CREAT, 0600);
    check(write(fd, block, sizeof block) == (ssize_t)sizeof block, "so 48 KiB fits again");
    close(fd);
    unlink("/tmp/big2");
    int made = 0;
    char name[32];
    for (int i = 0; i < 200; i++) {
        snprintf(name, sizeof name, "/tmp/n%d", i);
        int k = open(name, O_WRONLY | O_CREAT, 0600);
        if (k < 0) break;
        close(k);
        made++;
    }
    check(made > 100 && made < 200 && errno == ENOSPC, "files stop at the store's limit (ENOSPC)");
    printf("tmpfiles: %d files made before the limit\n", made);

    if (failed) { printf("tmpfiles: FAILED\n"); return 1; }
    printf("tmpfiles: all checks passed\n");
    fflush(stdout);
    return 0;
}
