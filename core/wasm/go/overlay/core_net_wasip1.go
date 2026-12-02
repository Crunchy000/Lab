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
func coreSockname(fd int32, peer uint32, port *int32) uint32

var _ = unsafe.Pointer(nil)

func loopback(port int32) *TCPAddr {
	return &TCPAddr{IP: IPv4(127, 0, 0, 1), Port: int(port)}
}

// coreSocket makes a stream socket through the core: a listener on laddr's
// port (raddr nil) or a connection to raddr's port.
func coreSocket(netw string, laddr, raddr sockaddr) (*netFD, error) {
	var fd, port int32
	if raddr == nil {
		want := 0
		if la, ok := laddr.(*TCPAddr); ok && la != nil {
			want = la.Port
		}
		if e := coreListen(0, uint32(want), &fd, &port); e != 0 {
			return nil, os.NewSyscallError("listen", syscall.Errno(e))
		}
		nfd := newFD(netw, int(fd))
		if err := nfd.init(); err != nil {
			nfd.Close()
			return nil, err
		}
		nfd.setAddr(loopback(port), nil)
		return nfd, nil
	}
	rport := 0
	if ra, ok := raddr.(*TCPAddr); ok && ra != nil {
		rport = ra.Port
	}
	if e := coreConnect(0, uint32(rport), &fd); e != 0 {
		return nil, os.NewSyscallError("connect", syscall.Errno(e))
	}
	nfd := newFD(netw, int(fd))
	nfd.isConnected = true
	if err := nfd.init(); err != nil {
		nfd.Close()
		return nil, err
	}
	var lp int32
	coreSockname(fd, 0, &lp)
	nfd.setAddr(loopback(lp), loopback(int32(rport)))
	return nfd, nil
}

// peerAddrs fills in the addresses of an accepted connection.
func (fd *netFD) coreAddrs(listener *netFD) {
	var lp, rp int32
	coreSockname(int32(fd.pfd.Sysfd), 0, &lp)
	coreSockname(int32(fd.pfd.Sysfd), 1, &rp)
	fd.isConnected = true
	fd.setAddr(loopback(lp), loopback(rp))
}
