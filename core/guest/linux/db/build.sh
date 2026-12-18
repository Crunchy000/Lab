#!/usr/bin/env bash
# Build the db task (Cargo.toml): SQLite's amalgamation fetched once, pinned
# by its SHA-256 (sqlite/), wasi-libc's headers (../wasilibc/build.sh: only
# its headers are used, none of its code), ring patched for the task's
# target (../captls/ring.sh: s3cap's TLS), then the task.
#
#   build.sh            the task, for the core (aarch64; CORE_ARCH=x86_64)
#   build.sh test       the library's tests on this machine
set -euo pipefail
cd "$(dirname "$0")"
v=3550000
year=2026
sha=c3408626159420e3096ff78825648787eb92e3e1250ecbae1ea096cfeb1fd782
if [[ ! -f sqlite/.ok-$v ]]; then
  rm -rf sqlite && mkdir -p sqlite
  curl -sSfL --retry 4 -o sqlite/a.zip "https://www.sqlite.org/$year/sqlite-amalgamation-$v.zip"
  echo "$sha  sqlite/a.zip" | sha256sum -c --quiet
  python3 -I -c 'import sys, zipfile; z = zipfile.ZipFile(sys.argv[1]); [open(sys.argv[2] + "/" + n.rsplit("/", 1)[1], "wb").write(z.read(n)) for n in z.namelist() if n.endswith(("sqlite3.c", "sqlite3.h"))]' sqlite/a.zip sqlite
  rm sqlite/a.zip
  touch "sqlite/.ok-$v"
fi
../captls/ring.sh
host="$(rustc -vV | sed -n 's/^host: //p')"
if [[ ${1:-} == test ]]; then
  shift
  # One test at a time: SQLite is built single-threaded (THREADSAFE=0, as
  # the task is), so two tests' databases on two threads at once share its
  # global state unguarded, and now and then crash.
  exec cargo test --release --target "$host" "$@" -- --test-threads=1
fi
arch="${CORE_ARCH:-aarch64}"
out=../wasilibc/out; [[ $arch == aarch64 ]] || out=../wasilibc/out-$arch
[[ -f $out/sysroot/include/string.h ]] || CORE_ARCH=$arch ../wasilibc/build.sh >/dev/null
cargo build --release -q --features task --target "$arch-unknown-none" "$@"
echo "built $PWD/target/$arch-unknown-none/release/db"
