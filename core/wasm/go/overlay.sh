# Sourced by the build scripts: sets up `go build -overlay` over GOROOT, and
# exports GOFLAGS with it. Sets $overlay (a temp dir; the caller removes it).
#
# Go's net package with TCP going through the core's sockets (src/net.rs):
# three small patches to GOROOT's net_fake.go, fd_fake.go and lookup_unix.go
# (sockets, accepted addresses, cluster DNS), one new file, and one patch to
# the runtime's scheduler (runtime/proc.go): the Go port for wasm has no
# sysmon and no preemption, so a container with always-runnable goroutines
# would never hand the thread back; every 5 ms the scheduler yields to the
# host (usleep) and polls the network.
setup_overlay() {
  overlay=$(mktemp -d)
  local goroot f
  goroot=$(GOOS= GOARCH= go env GOROOT)
  for f in net_fake fd_fake lookup_unix; do
    cp "$goroot/src/net/$f.go" "$overlay/$f.go"
    patch -s "$overlay/$f.go" < "$here/overlay/$f.go.patch"
  done
  cp "$goroot/src/runtime/proc.go" "$overlay/proc.go"
  patch -s "$overlay/proc.go" < "$here/overlay/proc.go.patch"
  cp "$here/overlay/core_net_wasip1.go" "$overlay/"
  cat > "$overlay/overlay.json" <<JSON
{"Replace": {
  "$goroot/src/net/net_fake.go": "$overlay/net_fake.go",
  "$goroot/src/net/fd_fake.go": "$overlay/fd_fake.go",
  "$goroot/src/net/lookup_unix.go": "$overlay/lookup_unix.go",
  "$goroot/src/net/core_net_wasip1.go": "$overlay/core_net_wasip1.go",
  "$goroot/src/runtime/proc.go": "$overlay/proc.go"
}}
JSON
  export GOFLAGS="${GOFLAGS:-} -overlay=$overlay/overlay.json"
}
