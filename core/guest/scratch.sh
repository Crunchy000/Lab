#!/usr/bin/env bash
# A scratch disk in the process's own memory. A has mem=256 scratch=128:
# its overlay files' bytes live in the top 128 MiB of its own window, not in
# the core's heap. It writes 112 MiB of files, reads every byte back,
# scribbles over part of the region (its own memory: the core must not care),
# deletes everything and writes again, then reads, writes and truncates at
# odd offsets against a plain copy. B has no scratch region: its overlay
# is in its heap share, as before, with its 8 MiB file limit (EFBIG).
# Then a boot that must stop: scratch= larger than the memory above the
# first unit.
set -euo pipefail
cd "$(dirname "$0")"
cargo build --release --features isolation -q
(cd linux/hello && cargo build --release -q)
hello=linux/hello/target/aarch64-unknown-linux-musl/release/hello
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
tar --format=ustar --owner=0 --group=0 -C linux/rootfs -cf "$tmp/base.tar" .
boot() { # boot LOG CMD0 CMD1
  printf '%s\0' "$2" > "$tmp/cmd0"
  printf '%s\0' "$3" > "$tmp/cmd1"
  timeout 600 "${QEMU_AARCH64:-qemu-system-aarch64}" -M virt -cpu cortex-a57 -m 512M ${QEMU_SMP:+-smp $QEMU_SMP} -display none \
    -nodefaults -no-reboot -serial "file:$1" -semihosting-config enable=on,target=native \
    -kernel "${CORE_KERNEL:-target/aarch64-unknown-none/release/core}" \
    -device "loader,file=$hello,addr=0x47000000,force-raw=on" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" \
    -device "loader,file=$tmp/cmd0,addr=0x46ff0000,force-raw=on" \
    -device "loader,file=$tmp/cmd1,addr=0x46ff1000,force-raw=on" \
    -global virtio-mmio.force-legacy=false \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-device,rng=rng0 || true
}
# A's window is 256 MiB from 0x48000000; its scratch region is the top 128 MiB.
boot "$tmp/a.log" "hello scratch A 112 0x50000000 mem=256 scratch=128" "image=0 hello scratch B 112"
boot "$tmp/b.log" "hello scratch A 16 mem=128 scratch=128" "image=0 hello scratch B 16"
python3 - "$tmp" <<'PY'
import re, sys
d = sys.argv[1]
a, b = (open(f"{d}/{x}.log", errors="replace").read() for x in "ab")
def need(cond, what, log=a):
    if not cond:
        print(log[-4000:])
        sys.exit(f"FAIL  {what}")
    print(f"ok    {what}")
def line(p, start):
    return next((l for l in a.splitlines() if l.startswith(f"scratch-probe {p}: {start}")), "")
need("ok    scratch: process 0 keeps its files' bytes in 128 MiB of its own memory" in a, "the core set up A's scratch region")
need("wrote 112 MiB in 7 files; stopped by None" in line("A", "wrote"), f"A wrote 112 MiB of files: {line('A', 'wrote')}")
need("read back 112 MiB, 0 bad chunks" in line("A", "read"), "and read every byte back intact")
m = re.search(r"mmap gave (\d+) MiB", line("A", "mmap"))
need(m and 64 <= int(m[1]) <= 96, f"A's mmap area is its 256 MiB window less the scratch region and the program's part: {line('A', 'mmap')}")
need("scribbled over 1 MiB of the region; /tmp/s0 still reads 16 MiB" in line("A", "scribbled"), "A scribbled on its own scratch region; the core carried on")
need("wrote 8 MiB again: true, read back: true" in line("A", "after"), "after deleting everything the blocks are used again")
g = re.search(r"grew a file to 96 MiB and back 200 times: true, in (\d+) ms", line("A", "grew"))
need(g and int(g[1]) < 5000, f"growing a file with zeros is quick (holes, not bytes): {line('A', 'grew')}")
mb = re.search(r"wrote (\d+) MiB in \d+ files; stopped by Some", line("B", "wrote"))
need(mb and int(mb[1]) < 32, f"B (no scratch region) is stopped by its small heap-backed limits (8 MiB a file): {line('B', 'wrote')}")
need("0 bad chunks" in line("B", "read") and "wrote 8 MiB again: true, read back: true" in line("B", "after"), "B's files are intact too")
need('odd offsets: Ok("3000 reads, writes and truncates, 0 differences")' in line("A", "odd"), f"A's reads, writes and truncates at odd offsets match a plain copy (blocks in its scratch region): {line('A', 'odd')}")
need('odd offsets: Ok("3000 reads, writes and truncates, 0 differences")' in line("B", "odd"), f"and so do B's (blocks in the core's heap): {line('B', 'odd')}")
need("restarting" not in a and "FAIL" not in a, "nothing was restarted")
need("exited normally after 0 restarts" in a, "both exited normally")
need("scratch=128 needs mem=192 or more" in b and "scratch-probe" not in b, "scratch= larger than the memory above the first unit stops the boot", b)
print("scratch: all checks passed")
PY
