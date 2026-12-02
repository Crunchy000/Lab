#!/usr/bin/env bash
# The control plane as containers: the real kube-apiserver (Kubernetes
# v1.34.2, 8 small wasip1 patches in k8s/apiserver-wasip1.patch) and etcdlite,
# an etcd stand-in (kine's etcd gRPC server over an in-memory log, with one
# fix: kine's watch loop spins on a closed channel, which cannot be
# preempted on wasm). Output: ../web/images/{kube-apiserver,etcdlite}.wasm.
#   ./build-cluster.sh            both
#   ./build-cluster.sh etcdlite   only etcdlite
set -euo pipefail
cd "$(dirname "$0")"
here=$PWD
export GOOS=wasip1 GOARCH=wasm
source ./overlay.sh
setup_overlay
work=$(mktemp -d)
trap 'chmod -R u+w "$work"; rm -rf "$work" "$overlay"' EXIT
out=$here/../web/images
mkdir -p "$out"

# --- etcdlite: kine v1.14.2, vendored, with the same small wasip1 tag fixes.
cp etcdlite/main.go etcdlite/memlog.go etcdlite/go.mod etcdlite/go.sum "$work/"
(
  cd "$work"
  GOFLAGS=-mod=mod GOOS= GOARCH= go mod vendor
  v=vendor
  cp "$here/etcdlite/wasip1/journal_wasip1.go" $v/github.com/coreos/go-systemd/v22/journal/
  cp "$here/etcdlite/wasip1/lock_wasip1.go" $v/go.etcd.io/etcd/client/pkg/v3/fileutil/
  sed -i 's|^//go:build !windows$|//go:build !windows \&\& !wasip1|' $v/github.com/coreos/go-systemd/v22/journal/journal_unix.go
  sed -i 's|^//go:build !windows && !plan9 && !solaris$|//go:build !windows \&\& !plan9 \&\& !solaris \&\& !wasip1|' $v/go.etcd.io/etcd/client/pkg/v3/fileutil/lock_flock.go
  sed -i 's|^//go:build !windows && !plan9 && !solaris && !linux$|//go:build !windows \&\& !plan9 \&\& !solaris \&\& !linux \&\& !wasip1|' $v/go.etcd.io/etcd/client/pkg/v3/fileutil/lock_unix.go
  sed -i 's|^// +build js nacl plan9|// +build js nacl plan9 wasip1|' $v/github.com/sirupsen/logrus/terminal_check_no_terminal.go
  sed -i 's|^// +build !appengine,!js,!windows,!nacl,!plan9|// +build !appengine,!js,!windows,!nacl,!plan9,!wasip1|' $v/github.com/sirupsen/logrus/terminal_check_notappengine.go
  patch -s -p1 -d $v/github.com/k3s-io/kine < "$here/etcdlite/kine-watch.patch"
  GOFLAGS="${GOFLAGS} -mod=vendor" go build -ldflags="-s -w" -o "$out/etcdlite.wasm" .
)
ls -l "$out/etcdlite.wasm"
[[ "${1:-}" == etcdlite ]] && exit 0

# --- kube-apiserver
git clone -q --depth 1 --branch v1.34.2 https://github.com/kubernetes/kubernetes "$work/k8s"
(
  cd "$work/k8s"
  patch -s -p1 < "$here/k8s/apiserver-wasip1.patch"
  GOFLAGS="${GOFLAGS} -mod=vendor" go build -ldflags="-s -w" -o "$out/kube-apiserver.wasm" ./cmd/kube-apiserver
)
ls -l "$out/kube-apiserver.wasm"
