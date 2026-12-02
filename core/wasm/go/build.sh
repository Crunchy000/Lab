#!/usr/bin/env bash
# Build Go programs for the core as GOOS=wasip1 containers (no Go runtime
# changes: the core already answers WASI). Output goes to ../web/.
#   ./build.sh            hello.wasm (goroutines, timers, files)
#   ./build.sh kubectl    also kubectl.wasm (k8s.io/kubectl v0.34.2, with the
#                         four small wasip1 patches in kubectl/*.patch)
set -euo pipefail
cd "$(dirname "$0")"
export GOOS=wasip1 GOARCH=wasm

# Go's net package with TCP going through the core's sockets (src/net.rs):
# two small patches to GOROOT's net_fake.go and fd_fake.go, and one new file,
# applied with `go build -overlay` (the toolchain is not modified).
overlay=$(mktemp -d)
trap 'rm -rf "$overlay"' EXIT
goroot=$(GOOS= GOARCH= go env GOROOT)
for f in net_fake fd_fake; do
  cp "$goroot/src/net/$f.go" "$overlay/$f.go"
  patch -s "$overlay/$f.go" < "overlay/$f.go.patch"
done
cp overlay/core_net_wasip1.go "$overlay/"
cat > "$overlay/overlay.json" <<JSON
{"Replace": {
  "$goroot/src/net/net_fake.go": "$overlay/net_fake.go",
  "$goroot/src/net/fd_fake.go": "$overlay/fd_fake.go",
  "$goroot/src/net/core_net_wasip1.go": "$overlay/core_net_wasip1.go"
}}
JSON
export GOFLAGS="-overlay=$overlay/overlay.json"
(cd hello && go build -ldflags="-s -w" -o ../../web/hello-go.wasm .)
(cd nettest && go build -ldflags="-s -w" -o ../../web/nettest-go.wasm .)
(cd miniapi && go build -ldflags="-s -w" -o ../../web/miniapi.wasm .)
ls -l ../web/hello-go.wasm ../web/nettest-go.wasm ../web/miniapi.wasm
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
