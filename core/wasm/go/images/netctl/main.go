// netctl: program the core's cluster networking by hand (privileged
// containers only): the same calls kube-proxy and the DNS controller make.
//
//	netctl svc VIP PORT IP:PORT,IP:PORT   a service address forwarding round-robin
//	netctl svc-del VIP PORT
//	netctl dns NAME IP                    a name (IP 0.0.0.0 removes it)
package main

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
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

func ipn(s string) uint32 {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		fmt.Fprintln(os.Stderr, "netctl: bad IPv4 address", s)
		os.Exit(2)
	}
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func check(what string, e uint32) {
	if e != 0 {
		fmt.Fprintf(os.Stderr, "netctl: %s failed (WASI errno %d)\n", what, e)
		os.Exit(1)
	}
}

func main() {
	a := os.Args[1:]
	switch {
	case len(a) == 4 && a[0] == "svc":
		port, _ := strconv.Atoi(a[2])
		var eps []uint32
		if a[3] != "" {
			for _, e := range strings.Split(a[3], ",") {
				h, p, ok := strings.Cut(e, ":")
				pn, _ := strconv.Atoi(p)
				if !ok {
					fmt.Fprintln(os.Stderr, "netctl: endpoint must be IP:PORT:", e)
					os.Exit(2)
				}
				eps = append(eps, ipn(h), uint32(pn))
			}
		}
		var p *uint32
		if len(eps) > 0 {
			p = (*uint32)(unsafe.Pointer(&eps[0]))
		}
		check("svc", serviceSet(ipn(a[1]), uint32(port), p, uint32(len(eps)/2)))
	case len(a) == 3 && a[0] == "svc-del":
		port, _ := strconv.Atoi(a[2])
		check("svc-del", serviceDel(ipn(a[1]), uint32(port)))
	case len(a) == 3 && a[0] == "dns":
		b := []byte(a[1])
		check("dns", dnsSet(&b[0], uint32(len(b)), ipn(a[2])))
	default:
		fmt.Fprintln(os.Stderr, "usage: netctl svc VIP PORT IP:PORT,... | svc-del VIP PORT | dns NAME IP")
		os.Exit(2)
	}
}
