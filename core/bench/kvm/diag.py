#!/usr/bin/env python3
"""Where a request's time goes, seen from the client: connect (SYN to
SYN-ACK), first byte of the answer, end of stream. For one long-running web
service and a lambda pool, sequential requests on new connections.

    ./diag.py [smp] [pool]
"""
import os, socket, statistics, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import kvm  # noqa: E402


def phases(addr, path):
    t0 = time.perf_counter()
    s = socket.create_connection(addr, timeout=5)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    t1 = time.perf_counter()
    s.sendall(f"GET {path} HTTP/1.1\r\nHost: b\r\nConnection: close\r\n\r\n".encode())
    s.recv(65536)
    t2 = time.perf_counter()
    while s.recv(65536):
        pass
    t3 = time.perf_counter()
    s.close()
    return (t1 - t0) * 1e3, (t2 - t1) * 1e3, (t3 - t2) * 1e3


def show(name, rs):
    for i, what in enumerate(("connect", "request to first byte", "first byte to end")):
        v = sorted(r[i] for r in rs)
        print(f"{name:10} {what:24} p50 {v[len(v) // 2]:7.3f} ms  p90 {v[int(len(v) * .9)]:7.3f}  max {v[-1]:7.3f}")


if __name__ == "__main__":
    smp = int(sys.argv[1]) if len(sys.argv) > 1 else 1
    pool = int(sys.argv[2]) if len(sys.argv) > 2 else 4
    with kvm.VM("web", smp, tcp=[8080], tag="diag-web") as vm:
        a = vm.addr("tcp", 8080)
        kvm.wait_up(vm, [a])
        time.sleep(1)
        show("web", [phases(a, "/") for _ in range(200)])
    with kvm.VM("lambda", smp, n=pool, tcp=[8090], conns=None, tag="diag-lambda") as vm:
        a = vm.addr("tcp", 8090)
        kvm.wait_up(vm, [a], path="/up")
        time.sleep(1)
        show("lambda", [phases(a, f"/{i}") for i in range(200)])
