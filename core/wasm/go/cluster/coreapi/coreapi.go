// Package coreapi is what a privileged container may ask of the core: the
// service table, DNS names, and starting, stopping and watching containers
// (the imports in core/wasm/src/wasi.rs). Anything else gets EPERM.
package coreapi

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"unsafe"
)

//go:wasmimport core_net service_set
//go:noescape
func serviceSet(vip, port uint32, eps *uint32, n uint32) uint32

//go:wasmimport core_net service_del
func serviceDel(vip, port uint32) uint32

//go:wasmimport core_net dns_set
//go:noescape
func dnsSet(name *byte, n, ip uint32) uint32

//go:wasmimport core_net load
//go:noescape
func load(digest *byte, dn uint32, data *byte, n uint32) uint32

//go:wasmimport core_net spawn
//go:noescape
func spawn(spec *byte, n uint32, id *uint32) uint32

//go:wasmimport core_net kill
func kill(id uint32) uint32

//go:wasmimport core_net state
//go:noescape
func state(id uint32, out *int32) uint32

// IPNum is an IPv4 address as the core numbers it.
func IPNum(s string) (uint32, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return 0, fmt.Errorf("bad IPv4 address %q", s)
	}
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), nil
}

type Endpoint struct {
	IP   string
	Port int
}

func errno(what string, e uint32) error {
	if e != 0 {
		return fmt.Errorf("%s: WASI errno %d", what, e)
	}
	return nil
}

// SetService makes vip:port forward round-robin to eps (none: refuse).
func SetService(vip string, port int, eps []Endpoint) error {
	v, err := IPNum(vip)
	if err != nil {
		return err
	}
	var flat []uint32
	for _, e := range eps {
		n, err := IPNum(e.IP)
		if err != nil {
			return err
		}
		flat = append(flat, n, uint32(e.Port))
	}
	var p *uint32
	if len(flat) > 0 {
		p = (*uint32)(unsafe.Pointer(&flat[0]))
	}
	return errno("service_set", serviceSet(v, uint32(port), p, uint32(len(eps))))
}

func DelService(vip string, port int) error {
	v, err := IPNum(vip)
	if err != nil {
		return err
	}
	return errno("service_del", serviceDel(v, uint32(port)))
}

// SetName points a DNS name at ip ("0.0.0.0" removes it).
func SetName(name, ip string) error {
	n, err := IPNum(ip)
	if err != nil {
		return err
	}
	b := []byte(name)
	return errno("dns_set", dnsSet(&b[0], uint32(len(b)), n))
}

// Load keeps an image (a wasm module) under its digest.
func Load(digest string, wasm []byte) error {
	d := []byte(digest)
	return errno("load", load(&d[0], uint32(len(d)), &wasm[0], uint32(len(wasm))))
}

type Spec struct {
	Digest string   `json:"digest"`
	Argv   []string `json:"argv"`
	Env    []string `json:"env"`
	IP     string   `json:"ip"`
	Priv   bool     `json:"priv,omitempty"`
}

// Spawn starts a container from a loaded image and returns its id.
func Spawn(s Spec) (uint32, error) {
	b, _ := json.Marshal(s)
	var id uint32
	return id, errno("spawn", spawn(&b[0], uint32(len(b)), &id))
}

func Kill(id uint32) error { return errno("kill", kill(id)) }

// State: running, or its exit code, or gone.
func State(id uint32) (running bool, code int32, err error) {
	var s int32
	if e := state(id, &s); e != 0 {
		return false, 0, errno("state", e)
	}
	switch {
	case s == -1:
		return true, 0, nil
	case s == -2:
		return false, 0, fmt.Errorf("no such container %d", id)
	}
	return false, s, nil
}
