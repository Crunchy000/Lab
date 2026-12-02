## Results

Host: Intel(R) Xeon(R) Processor @ 2.10GHz (4 CPUs), KVM: no (TCG emulation), QEMU emulator version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.18), host kernel 6.18.44-fc-v1098, wrk debian/4.1.0-4build2 [epoll] Copyright (C) 2012 Will Glozer. Run 2026-12-02; each load figure is the median of 3 runs of 10 s; VM memory 512M and 1 core unless stated. "Core vs Docker" is how many times better the core is (above 1: core better).

### HTTP (tokio + hyper, `GET /`, keep-alive, wrk)

| | Core (container) | Linux + Docker | Linux process | Core vs Docker |
|---|---:|---:|---:|---:|
| 1 connection: requests/s (req/s, higher is better) | 1,304 | 672 | 1,263 | 1.94x |
| 1 connection: p50 latency (ms, lower is better) | 0.71 | 1.21 | 0.68 | 1.70x |
| 1 connection: p99 latency (ms, lower is better) | 2.47 | 14.0 | 10.6 | 5.68x |
| 16 connections: requests/s (req/s, higher is better) | 4,029 | 939 | 1,894 | 4.29x |
| 16 connections: p50 latency (ms, lower is better) | 2.51 | 14.0 | 6.67 | 5.59x |
| 16 connections: p99 latency (ms, lower is better) | 12.6 | 76.1 | 208 | 6.05x |
| 16 connections: failed requests (count, lower is better) | 2.00 | 0.00 | 0.00 | n/a |

### UDP echo (64-byte datagrams)

| | Core (container) | Linux + Docker | Linux process | Core vs Docker |
|---|---:|---:|---:|---:|
| 1 in flight: datagrams/s (pps, higher is better) | 1,277 | 1,005 | 2,120 | 1.27x |
| 1 in flight: p50 round trip (ms, lower is better) | 0.79 | 0.74 | 0.34 | 0.93x |
| 1 in flight: p99 round trip (ms, lower is better) | 1.46 | 7.83 | 2.82 | 5.35x |
| 16 in flight: datagrams/s (pps, higher is better) | 8,160 | 1,774 | 4,000 | 4.60x |
| 16 in flight: p99 round trip (ms, lower is better) | 3.27 | 29.0 | 15.9 | 8.87x |

### Micro-benchmarks (one static binary, `guest/linux/bench`)

Files are in each container's own writable filesystem: the core's in-memory overlay; Docker's overlay2 on ext4 on virtio-blk (page cache, no fsync); the Linux process writes to ext4 directly.

| | Core (container) | Linux + Docker | Linux process | Core vs Docker |
|---|---:|---:|---:|---:|
| CPU work, control: should match (M iter/s, higher is better) | 372 | 343 | 372 | 1.08x |
| getpid syscall (ns, lower is better) | 3,476 | 2,120 | 2,159 | 0.61x |
| clock_gettime (Linux: vDSO, no syscall) (ns, lower is better) | 3,754 | 154 | 152 | 0.04x |
| Sequential write, 4 KiB writes, 4 MiB file (MB/s, higher is better) | 388 | 107 | 166 | 3.61x |
| Sequential read, 4 KiB reads (MB/s, higher is better) | 524 | 455 | 872 | 1.15x |
| Random 512-byte read (seek + read) (us, lower is better) | 9.45 | 11.6 | 6.48 | 1.23x |
| Create, write 1 KiB, close, unlink (us, lower is better) | 32.3 | 1,150 | 453 | 35.65x |
| open + close (us, lower is better) | 14.1 | 28.7 | 17.5 | 2.03x |
| mmap, first touch, munmap, per page (ns, lower is better) | 1,661 | 12,084 | 10,734 | 7.27x |
| Thread spawn + join (us, lower is better) | 935 | 1,049 | 931 | 1.12x |
| Futex handoff round trip (Mutex + Condvar) (us, lower is better) | 19.4 | 60.0 | 53.5 | 3.10x |

### Start and restart

Docker restarts the container by `--restart always`; the core restarts the container itself. A plain Linux process has no restarter (n/a).

| | Core (container) | Linux + Docker | Linux process | Core vs Docker |
|---|---:|---:|---:|---:|
| QEMU start to first HTTP response (s, lower is better) | 1.15 | 25.3 | 3.26 | 21.96x |
| App crash (`/panic`) to next response (s, lower is better) | 1.50 | 7.47 | n/a | 4.99x |

Linux + Docker start, from the guest's clock: kernel to init 1.86 s, dockerd ready at 18.9 s, `docker run -d` took 5.92 s.

### Memory

Non-zero pages are counted the same way for every guest (dump guest RAM through the QEMU monitor); they include staged images and the page cache, and for Linux also freed pages that were not cleared, so they are an upper bound. The QEMU process's RSS is not used: under TCG it is dominated by the translated-code cache.

| | Core (container) | Linux + Docker | Linux process | Core vs Docker |
|---|---:|---:|---:|---:|
| Guest RAM in use (non-zero pages), serving (MiB, lower is better) | 8.16 | 274 | 51.8 | 33.62x |
| Linux's own count (MemTotal - MemAvailable) (MiB, lower is better) | n/a | 74.4 | 22.5 | n/a |
| Docker daemons (dockerd, containerd, shim) RSS (MiB, lower is better) | n/a | 134 | 0.00 | n/a |
| Container cgroup memory (MiB, lower is better) | n/a | 1.98 | n/a | n/a |
| Smallest VM RAM that boots and serves (MiB, lower is better) | 256 | 256 | 96.0 | 1.00x |

### Idle cost

The VM's QEMU process, booted and serving nothing, measured over 10 s.

| | Core (container) | Linux + Docker | Linux process | Core vs Docker |
|---|---:|---:|---:|---:|
| Host CPU while idle, 1 core (% of a host CPU, lower is better) | 99.3 | 25.6 | 12.6 | 0.26x |
| Host CPU while idle, 4 cores (% of a host CPU, lower is better) | 83.1 | 39.2 | 19.4 | 0.47x |

### What boots

- Core: kernel 0.4 MB, plus the app (3.7 MB) and its netd (0.7 MB).
- Linux + Docker: kernel 9.2 MB, initramfs 1.2 MB, root filesystem 432.8 MB used (Alpine 3.20, Docker, containerd, runc, kernel modules), plus the same app as a 3.7 MB image.

### Scaling on 1, 2 and 4 cores

HTTP at 16 connections per server instance. One instance: one tokio server (current-thread runtime, as written). Two instances: two servers on two ports, each with 16 connections, requests/s summed (on the core each has its own netd). CPU: the same work on N threads, speedup over one thread.

| Cores | Core (container): 1 server | Linux + Docker: 1 server | Linux process: 1 server | Core (container): 2 servers | Linux + Docker: 2 servers | Linux process: 2 servers | Core (container): CPU speedup | Linux + Docker: CPU speedup | Linux process: CPU speedup |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 3,673 | 871 | 1,602 | 3,281 | 616 | 1,268 | 1x | 1x | 1x |
| 2 | 2,848 | 1,478 | 1,830 | 1,837 | 1,530 | 2,707 | 0.91x | 1.66x | 1.61x |
| 4 | 1,075 | 1,388 | 2,431 | 2,340 | 2,531 | 4,177 | 1.97x | 2.63x | 2.61x |

p99 latency (ms), 1 server, 16 connections:

| Cores | Core (container) | Linux + Docker | Linux process |
|---|---:|---:|---:|
| 1 | 8.34 | 240 | 39.3 |
| 2 | 13.8 | 34.6 | 21.4 |
| 4 | 28.8 | 66.5 | 22.6 |

