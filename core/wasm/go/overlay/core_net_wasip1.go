//go:build wasip1

package net

import (
	"os"
	"syscall"
	"unsafe"
)

// The core's sockets (core/wasm/src/net.rs), reached through the `core_net`
// import module. Addresses are always 127.0.0.1: the port names the listener.

//go:wasmimport core_net listen
//go:noescape
func coreListen(ip uint32, port uint32, fd *int32, boundPort *int32) uint32

//go:wasmimport core_net connect
//go:noescape
func coreConnect(ip uint32, port uint32, fd *int32) uint32

//go:wasmimport core_net sockname
//go:noescape
func coreSockname(fd int32, peer uint32, ip *uint32, port *int32) uint32

//go:wasmimport core_net resolve
//go:noescape
func coreResolveImport(name *byte, n uint32, ip *uint32) uint32

var _ = unsafe.Pointer(nil)

func ipNum(ip IP) uint32 {
	if v4 := ip.To4(); v4 != nil {
		return uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3])
	}
	return 0
}

func numIP(v uint32) IP { return IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)) }

func addrOf(fd int32, peer uint32) *TCPAddr {
	var ip uint32
	var port int32
	coreSockname(fd, peer, &ip, &port)
	return &TCPAddr{IP: numIP(ip), Port: int(port)}
}

// coreResolve is the cluster's DNS: the names the core knows (services, pods,
// localhost), with the pod's search domains. ok is false for any other name.
func coreResolve(host string) (IP, bool) {
	if len(host) == 0 || len(host) > 255 {
		return nil, false
	}
	b := []byte(host)
	var v uint32
	if coreResolveImport(&b[0], uint32(len(b)), &v) != 0 {
		return nil, false
	}
	return numIP(v), true
}

// coreSocket makes a stream socket through the core: a listener on laddr's
// port (raddr nil) or a connection to raddr.
func coreSocket(netw string, laddr, raddr sockaddr) (*netFD, error) {
	var fd, port int32
	if raddr == nil {
		var bind uint32
		want := 0
		if la, ok := laddr.(*TCPAddr); ok && la != nil {
			want = la.Port
			bind = ipNum(la.IP)
		}
		if e := coreListen(bind, uint32(want), &fd, &port); e != 0 {
			return nil, os.NewSyscallError("listen", syscall.Errno(e))
		}
		nfd := newFD(netw, int(fd))
		if err := nfd.init(); err != nil {
			nfd.Close()
			return nil, err
		}
		nfd.setAddr(addrOf(fd, 0), nil)
		return nfd, nil
	}
	ra, ok := raddr.(*TCPAddr)
	if !ok || ra == nil {
		return nil, os.NewSyscallError("connect", syscall.EINVAL)
	}
	if e := coreConnect(ipNum(ra.IP), uint32(ra.Port), &fd); e != 0 {
		return nil, os.NewSyscallError("connect", syscall.Errno(e))
	}
	nfd := newFD(netw, int(fd))
	nfd.isConnected = true
	if err := nfd.init(); err != nil {
		nfd.Close()
		return nil, err
	}
	nfd.setAddr(addrOf(fd, 0), ra)
	return nfd, nil
}

// coreAddrs fills in the addresses of an accepted connection.
func (fd *netFD) coreAddrs(listener *netFD) {
	f := int32(fd.pfd.Sysfd)
	fd.isConnected = true
	fd.setAddr(addrOf(f, 0), addrOf(f, 1))
}
