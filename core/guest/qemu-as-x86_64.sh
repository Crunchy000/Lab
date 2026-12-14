#!/usr/bin/env bash
# The aarch64 guest scripts' QEMU command line, run as the x86-64 core: what
# x86.sh puts in QEMU_AARCH64. It drops the Arm machine, CPU and semihosting
# flags, swaps the core's kernel and each guest program (-device loader,
# file=.../aarch64-unknown-linux-musl/...) for the x86-64 build, building it
# first, and runs QEMU through qemu-x86_64.sh (q35, KVM where there is some).
set -uo pipefail
g="$(cd "$(dirname "$0")" && pwd)"
args=()
# One build of a guest program for the x86-64 core, $1 its path on aarch64.
build() {
  local f=$1 x d
  x=${f//aarch64-unknown-linux-musl/x86_64-unknown-linux-musl}
  case $f in
    */linux/python/out/*|linux/python/out/*)
      d=${f%/out/*}
      [[ -e $d/out-x86_64/${f##*/} ]] || CORE_ARCH=x86_64 "$g/$d/build.sh" >&2 || exit 1
      return ;;
  esac
  d=${f%%/target/*}
  case $d in
    */linux/sqlrep|linux/sqlrep)   # libSQL's C, through Zig
      [[ -x $g/$x ]] || CORE_ARCH=x86_64 "$g/linux/sqlrep/build.sh" core >&2 || exit 1 ;;
    *) ex=()
       [[ $f == */release/examples/* ]] && ex=(--example "${f##*/}")
       (cd "$g/$d" && cargo build --release -q --target x86_64-unknown-linux-musl "${ex[@]}") >&2 \
         || { echo "x86 build of $d failed" >&2; exit 1; } ;;
  esac
}
while (($#)); do
  case $1 in
    -M|-machine|-cpu|-semihosting-config) shift 2 ;;
    -semihosting) shift ;;
    -kernel) args+=(-kernel "${2//aarch64-unknown-none/x86_64-unknown-none}"); shift 2 ;;
    -device)
      v=$2
      if [[ $v == loader,file=* ]]; then
        f=${v#loader,file=}; f=${f%%,*}
        case $f in
          *aarch64-unknown-linux-musl*) build "$f"; v=${v//aarch64-unknown-linux-musl/x86_64-unknown-linux-musl} ;;
          */linux/capabi/target/aarch64-unknown-none/*|linux/capabi/target/aarch64-unknown-none/*|\
          */linux/relay/target/aarch64-unknown-none/*|linux/relay/target/aarch64-unknown-none/*|\
          */linux/logship/target/aarch64-unknown-none/*|linux/logship/target/aarch64-unknown-none/*|\
          */linux/probe/target/aarch64-unknown-none/*|linux/probe/target/aarch64-unknown-none/*)
            # A capability task: no libc, built for the bare target.
            d=${f%%/target/*}; d=${d#"$g"/}
            ex=(); [[ $f == */release/examples/* ]] && ex=(--example "${f##*/}")
            (cd "$g/$d" && cargo build --release -q --target x86_64-unknown-none "${ex[@]}") >&2 || exit 1
            v=${v//aarch64-unknown-none/x86_64-unknown-none} ;;
          */linux/python/out/*|linux/python/out/*)
            build "$f"; v=${v/\/out\//\/out-x86_64\/} ;;
        esac
      fi
      args+=(-device "$v"); shift 2 ;;
    *) args+=("$1"); shift ;;
  esac
done
cd "$g" && X86_RAW=1 exec ./qemu-x86_64.sh "${args[@]}"
