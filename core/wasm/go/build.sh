#!/usr/bin/env bash
# Build Go programs for the core as GOOS=wasip1 containers (the Go toolchain
# is not modified: net and the scheduler are patched with `-overlay`, see
# overlay.sh). Output goes to ../web/.
#   ./build.sh            hello.wasm (goroutines, timers, files)
#   ./build.sh kubectl    also kubectl.wasm (k8s.io/kubectl v0.34.2, with the
#                         four small wasip1 patches in kubectl/*.patch)
set -euo pipefail
cd "$(dirname "$0")"
export GOOS=wasip1 GOARCH=wasm

here=$PWD
source ./overlay.sh
setup_overlay
trap 'rm -rf "$overlay"' EXIT
(cd hello && go build -ldflags="-s -w" -o ../../web/hello-go.wasm .)
(cd nettest && go build -ldflags="-s -w" -o ../../web/nettest-go.wasm .)
(cd miniapi && go build -ldflags="-s -w" -o ../../web/miniapi.wasm .)
mkdir -p ../web/images
(cd images/hello-web && go build -ldflags="-s -w -X main.version=1" -o ../../../web/images/hello-web-1.wasm . \
  && go build -ldflags="-s -w -X main.version=2" -o ../../../web/images/hello-web-2.wasm .)
(cd images/curl && go build -ldflags="-s -w" -o ../../../web/images/curl.wasm .)
(cd images/netctl && go build -ldflags="-s -w" -o ../../../web/images/netctl.wasm .)
ls -l ../web/hello-go.wasm ../web/nettest-go.wasm ../web/miniapi.wasm ../web/images/*.wasm
if [[ "${1:-}" == kubectl ]]; then
  work=$(mktemp -d)
  trap 'chmod -R u+w "$work"; rm -rf "$work" "$overlay"' EXIT
  cp kubectl/main.go kubectl/go.mod kubectl/go.sum "$work/"
  cd "$work"
  # Patched copies of the two modules that do not build for wasip1.
  for m in github.com/moby/term:moby-term k8s.io/kubectl:kubectl; do
    mod=${m%%:*} patch=${m##*:}
    dir=$(GOOS= GOARCH= go mod download -json "$mod" | python3 -c 'import json,sys; print(json.load(sys.stdin)["Dir"])')
    cp -r "$dir" "p-$patch"; chmod -R u+w "p-$patch"
    patch -s -d "p-$patch" -p1 < "$OLDPWD/kubectl/$patch.patch"
    go mod edit -replace "$mod=./p-$patch"
  done
  v=k8s.io/component-base/version
  go build -ldflags="-s -w -X $v.gitVersion=v1.34.2 -X $v.gitMajor=1 -X $v.gitMinor=34 -X $v.gitCommit=0000000 -X $v.gitTreeState=clean -X $v.buildDate=2025-01-01T00:00:00Z" -o "$OLDPWD/../web/kubectl.wasm" .
  ls -l "$OLDPWD/../web/kubectl.wasm"
fi
