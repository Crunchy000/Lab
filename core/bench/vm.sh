#!/usr/bin/env bash
# Boot one benchmark VM. Every target gets the same QEMU machine: aarch64
# `-M virt,highmem-ecam=off -cpu cortex-a57`, QEMU_MEM of RAM, QEMU_SMP cores, virtio-pci
# (a virtio-rng and a virtio-net device on the PCI root bus) on QEMU user-mode networking with the
# same host port forwards. Only the guest differs:
#
#   vm.sh core    APP   the isolation core, APP as its container(s)
#   vm.sh docker  APP   Alpine Linux 6.6, APP in Docker container(s) (bridge network, -p)
#   vm.sh process APP   Alpine Linux 6.6, APP as plain process(es)
#   vm.sh linux   prep  (build.sh) load the images into the Linux disk
#
# APP is web (HTTP on 8080+i, the tokio + hyper server), udp (echo on 9000+i)
# or bench (micro-benchmarks, then power off). N instances (web, udp: 1 or 2).
# BENCH_ARGS are extra arguments for bench. FWD is QEMU hostfwd rules,
# comma separated. SERIAL is a file for the console (default: stdout). MONITOR is
# a unix socket path for the QEMU monitor (run.py reads guest memory through it).
# The Linux targets need linuxvm/out from linuxvm/build.sh. On an arm64 host
# with KVM, QEMU_ACCEL=kvm QEMU_CPU=host runs both sides on real cores
# (not yet tried: the published numbers are TCG).
#
# For kvm/kvm.py (the KVM benchmark on a Pi 5), all optional:
#   NETDEV  the -netdev value instead of user-mode networking (keep id=n0),
#           e.g. tap,id=n0,ifname=tap-bench,script=no,downscript=no,vhost=on
#   QMP     a unix socket path for QMP (vCPU thread ids, for pinning)
#   APPMEM  mem=APPMEM on each web server's command line (MiB; default 64)
#   QEMU_ARGS  more QEMU arguments (word split), such as -S
#   LOCKSTATS  set: lockstats=on, so the core prints how long the big lock is
#              waited for and held, and by which calls, every 10 s
#   YIELD_US   yield_us=YIELD_US: after how long a thread gives way at a call
#              to another that can run on its core (default 250; 10000: never)
# On the core every app runs its own TCP (tcp=own: smoltcp linked into the
# app), and each program is staged once (image=0), so up to 16 processes fit:
#   web       N web servers (N <= 16) on 8080+i (webs, webown: the same)
#   lambda    a lambda pool of N copies sharing port 8090 (as guest/pool.sh)
#   volley    the volley load generator (../../volley/core/build.sh), N parts,
#             part i on core i, as `volley run VOLLEY_ARGS --part i/N`; it
#             may connect out to VOLLEY_OUT (IP:PORT), and the machine powers
#             off when every part has printed its result
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
guest="$here/../guest"
target="$1" app="$2"
mem="${QEMU_MEM:-512M}" smp="${QEMU_SMP:-1}" n="${N:-1}"
fwd=""
for f in ${FWD:+${FWD//,/ }}; do fwd+=",hostfwd=$f"; done
mon=()
[ -n "${MONITOR:-}" ] && mon=(-monitor "unix:$MONITOR,server,nowait")
[ -n "${QMP:-}" ] && mon+=(-qmp "unix:$QMP,server,nowait")
conns="${APPMEM:+mem=$APPMEM }${LOCKSTATS:+lockstats=on }${YIELD_US:+yield_us=$YIELD_US }"
serial=(-serial stdio)
[ -n "${SERIAL:-}" ] && serial=(-serial "file:$SERIAL")
qemu=("${QEMU_AARCH64:-qemu-system-aarch64}" -M virt,highmem-ecam=off -accel "${QEMU_ACCEL:-tcg}" -cpu "${QEMU_CPU:-cortex-a57}" -m "$mem" -smp "$smp" -display none
      -nodefaults -no-reboot "${serial[@]}" "${mon[@]}" -semihosting-config enable=on,target=native
      -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0
      -netdev "${NETDEV:-user,id=n0$fwd}" -device virtio-net-pci,romfile=,netdev=n0 ${QEMU_ARGS:-})

case "$target" in
core)
  bin() {
    if [ "$1" = volley ]; then echo "$here/../../volley/core/out/volley"
    else echo "$guest/linux/$1/target/aarch64-unknown-linux-musl/release/$1"; fi
  }
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  tar --format=ustar --owner=0 --group=0 -C "$guest/linux/rootfs" -cf "$tmp/base.tar" .
  # Process k: its image at 0x4700_0000 + k * 4 MiB, its command line at 0x46ff_0000 + k * 4 KiB.
  procs=()
  case "$app" in
    web | webs | webown) # each web server running its own TCP, as in containers.sh
      for ((i = 0; i < n; i++)); do procs+=("web|net=$((8080 + i)) image=0 tcp=own ${conns}web $((8080 + i))"); done ;;
    lambda) # copies of one lambda task, sharing its port (a port group)
      for ((i = 0; i < n; i++)); do procs+=("lambda|image=0 net=8090 lambda=8090 tenant=0 ${conns}lambda"); done ;;
    udp)
      ports=$(seq -s, 9000 $((9000 + n - 1)))
      for ((i = 0; i < n; i++)); do procs+=("udp|net=$ports udp $((9000 + i))"); done ;;
    bench) procs+=("bench|bench ${BENCH_ARGS:-}") ;;
    volley)
      for ((i = 0; i < n; i++)); do procs+=("volley|image=0 core=$i tcp=own out=$VOLLEY_OUT ${conns}volley run $VOLLEY_ARGS --part $i/$n"); done ;;
  esac
  dev=()
  staged=" "
  for k in "${!procs[@]}"; do
    p="${procs[$k]}"
    printf '%s\0' "${p#*|}" > "$tmp/cmd$k"
    # A command line with image=J runs the program staged in slot J: stage it once.
    slot=$k
    [[ " ${p#*|}" =~ \ image=([0-9]+) ]] && slot=${BASH_REMATCH[1]}
    if [[ $staged != *" $slot "* ]]; then
      staged+="$slot "
      dev+=(-device "loader,file=$(bin "${p%%|*}"),addr=$(printf '0x%x' $((0x47000000 + slot * 0x400000))),force-raw=on")
    fi
    dev+=(-device "loader,file=$tmp/cmd$k,addr=$(printf '0x%x' $((0x46ff0000 + k * 0x1000))),force-raw=on")
  done
  "${qemu[@]}" -kernel "${CORE_KERNEL:-$guest/target/aarch64-unknown-none/release/core}" \
    -device "loader,file=$tmp/base.tar,addr=0x46000000,force-raw=on" "${dev[@]}"
  ;;
docker | process | linux)
  out="$here/linuxvm/out"
  mode="$target"; [ "$target" = linux ] && mode="$app"
  args="${BENCH_ARGS:-}"
  snap=(-snapshot); [ "$mode" = prep ] && snap=()
  "${qemu[@]}" -kernel "$out/Image" -initrd "$out/initramfs.cpio.gz" "${snap[@]}" \
    -drive "if=none,id=d0,format=raw,file=$out/disk.img" -device virtio-blk-pci,drive=d0 \
    -append "console=ttyAMA0 quiet loglevel=3 bench.mode=$mode bench.app=$app bench.n=$n bench.args=${args// /,}"
  ;;
*) echo "unknown target $target"; exit 2 ;;
esac
