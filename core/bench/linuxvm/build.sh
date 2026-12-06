#!/usr/bin/env bash
# Build the Linux side of the comparison: an Alpine 3.20 aarch64 VM (kernel
# linux-virt 6.6, Docker from Alpine's packages) that boots under exactly the
# QEMU command line the core boots under (`-M virt,highmem-ecam=off -cpu cortex-a57`, virtio-pci,
# user-mode networking), plus one virtio-blk disk for its root filesystem.
#
# Output in out/: Image (the kernel), initramfs.cpio.gz (loads the disk
# drivers and switches to the disk), disk.img (ext4 root with Docker and the
# benchmark images already loaded), packages.txt (exact versions).
#
# Needs: docker (to run apk and to package the app images), qemu-system-aarch64,
# mke2fs, cpio, the aarch64 musl builds of the apps (built here).
# Behind a TLS-intercepting proxy, set BENCH_CA=/path/to/ca-bundle.crt.
set -euo pipefail
cd "$(dirname "$0")"
here="$PWD"
guest="$(cd ../../guest && pwd)"
ALPINE="${ALPINE_MIRROR:-https://dl-cdn.alpinelinux.org/alpine}/v3.20"
rm -rf out && mkdir -p out/images

# 1. The apps, built once, the same static aarch64 musl binaries the core runs.
for app in web udp bench; do (cd "$guest/linux/$app" && cargo build --release -q); done
for app in web udp bench; do
  d="$(mktemp -d)"
  cp "$guest/linux/$app/target/aarch64-unknown-linux-musl/release/$app" "$d/$app"
  cp -r "$guest/linux/rootfs/etc" "$d/etc"
  printf 'FROM scratch\nCOPY etc /etc\nCOPY %s /%s\nENTRYPOINT ["/%s"]\n' "$app" "$app" "$app" > "$d/Dockerfile"
  docker build -q --platform linux/arm64 -t "bench/$app:1" "$d" >/dev/null
  docker save "bench/$app:1" -o "out/images/$app.tar"
  rm -rf "$d"
done

# 2. Root filesystem: apk (in an x86 Alpine container) installs the aarch64
#    packages, checking their signatures against Alpine's aarch64 keys.
ca=()
[ -n "${BENCH_CA:-}" ] && ca=(-v "$BENCH_CA:/etc/ssl/certs/ca-certificates.crt:ro")
docker run --rm --network host -e HTTPS_PROXY -e https_proxy -e HTTP_PROXY -e http_proxy "${ca[@]}" \
  -v "$here/out:/w" alpine:3.20 sh -c "
    apk --arch aarch64 -X $ALPINE/main -X $ALPINE/community -U --root /w/root --initdb \
        --keys-dir /usr/share/apk/keys/aarch64 --no-scripts \
        add alpine-base linux-virt docker iptables ip6tables busybox-static >/dev/null
    apk --arch aarch64 --root /w/root info -v 2>/dev/null | sort > /w/packages.txt"
root=out/root
kver="$(ls $root/lib/modules)"
cp $root/boot/vmlinuz-virt out/Image
install -m 755 bench-init $root/sbin/bench-init
mkdir -p $root/images $root/proc $root/sys $root/dev $root/run $root/tmp
cp out/images/*.tar $root/images/
mkdir -p $root/images/bin
for app in web udp bench; do cp "$guest/linux/$app/target/aarch64-unknown-linux-musl/release/$app" $root/images/bin/; done
echo bench > $root/etc/hostname
printf 'root:x:0:0:root:/root:/bin/sh\n' > $root/etc/passwd

# 3. initramfs: static busybox, the modules for virtio-pci, virtio-blk and
#    ext4, and an init that mounts the disk and switches to it.
ir="$(mktemp -d)"
mkdir -p "$ir"/{bin,proc,sys,dev,newroot,mods}
cp $root/bin/busybox.static "$ir/bin/busybox"
for m in drivers/virtio/virtio_pci_legacy_dev drivers/virtio/virtio_pci_modern_dev drivers/virtio/virtio_pci drivers/block/virtio_blk lib/crc16 crypto/crc32c_generic \
         lib/libcrc32c fs/mbcache fs/jbd2/jbd2 fs/ext4/ext4; do
  f="$root/lib/modules/$kver/kernel/$m.ko.gz"
  [ -f "$f" ] && gunzip -c "$f" > "$ir/mods/$(basename "$m").ko"
done
cat > "$ir/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
for m in virtio_pci_legacy_dev virtio_pci_modern_dev virtio_pci virtio_blk crc16 crc32c_generic libcrc32c mbcache jbd2 ext4; do
  [ -f /mods/$m.ko ] && insmod /mods/$m.ko
done
i=0; while [ ! -b /dev/vda ] && [ $i -lt 100 ]; do sleep 0.05; i=$((i+1)); done
mount -t ext4 -o noatime /dev/vda /newroot || { echo "initramfs: no root disk"; exec sh; }
umount /proc /sys; mount --move /dev /newroot/dev
exec switch_root /newroot /sbin/bench-init
INIT
chmod 755 "$ir/init"
(cd "$ir" && find . | cpio -o -H newc --quiet | gzip -9) > out/initramfs.cpio.gz
rm -rf "$ir"

# 4. Disk: ext4 from the root directory, then one boot to install busybox's
#    links and load the app images into Docker, so every benchmark boot finds
#    them ready (benchmark boots use -snapshot and never change the disk).
mke2fs -q -t ext4 -L root -d $root out/disk.img 2G
rm -rf $root
QEMU_SMP=2 ../vm.sh linux prep -- | tee out/prep.log | grep -a "^bench:" || true
grep -aq "bench: prep done" out/prep.log || { echo "FAIL  preparing the disk"; exit 1; }
echo "ok    Linux VM ready in $here/out"
