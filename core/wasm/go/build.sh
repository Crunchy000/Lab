#!/usr/bin/env bash
# Build Go programs for the core as GOOS=wasip1 containers (no Go runtime
# changes: the core already answers WASI). Output goes to ../web/.
#   ./build.sh            hello.wasm (goroutines, timers, files)
#   ./build.sh kubectl    also kubectl.wasm (k8s.io/kubectl v0.34.2, with the
#                         four small wasip1 patches in kubectl/*.patch)
set -euo pipefail
cd "$(dirname "$0")"
export GOOS=wasip1 GOARCH=wasm
(cd hello && go build -ldflags="-s -w" -o ../../web/hello-go.wasm .)
ls -l ../web/hello-go.wasm
if [[ "${1:-}" == kubectl ]]; then
  work=$(mktemp -d)
  trap 'chmod -R u+w "$work"; rm -rf "$work"' EXIT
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
  go build -ldflags="-s -w" -o "$OLDPWD/../web/kubectl.wasm" .
  ls -l "$OLDPWD/../web/kubectl.wasm"
fi
