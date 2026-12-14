#!/usr/bin/env bash
# Run one of the aarch64 guest scripts as the x86-64 core:
#
#   ./x86.sh SCRIPT [ARGS]      e.g. ./x86.sh tenants     ./x86.sh sqlrep
#
# It builds the x86-64 core, and the script's QEMU (QEMU_AARCH64) becomes
# qemu-as-x86_64.sh, which swaps in the x86-64 core and x86-64 builds of the
# guest programs (QuickJS, Python and sqlrep through Zig, CORE_ARCH=x86_64).
# What the script checks is unchanged, so a script that greps an Arm-only
# line (clock.sh: the PL031, bigmem.sh: the Arm memory line) fails here for
# that reason alone. The scripts that take an architecture argument
# (web.sh, threads.sh, ...) run it directly: ./web.sh x86_64.
set -euo pipefail
cd "$(dirname "$0")"
[[ $# -ge 1 && -f ${1%.sh}.sh ]] || { echo "usage: $0 SCRIPT [ARGS]  (a guest/*.sh script)" >&2; exit 2; }
s=${1%.sh}; shift
cargo build --release --target x86_64-unknown-none --features isolation,linux -q
# The scripts build the aarch64 core too and look for it where it is built.
export CORE_KERNEL="${CORE_KERNEL:-target/x86_64-unknown-none/release/core}"
CORE_ARCH=x86_64 QEMU_AARCH64="$PWD/qemu-as-x86_64.sh" exec "./$s.sh" "$@"
