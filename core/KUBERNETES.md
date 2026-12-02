# Kubernetes on the core

Question: how far can a Kubernetes control plane run as containers on the
verified core, managed with `kubectl`?

**Answer so far.** A stock-library Go program now runs at EL0 and `kubectl`
talks to it over HTTPS through the core's network stack. The real control
plane (etcd, kube-apiserver, k3s) does not run yet; what stops it is listed
below, in the order it will be hit. "On the core" means a sandboxed EL0
container under the proofs, like every other container. The only EL1 changes
are the small syscall handlers in the table.

## What runs (`guest/goapi.sh`)

`guest/linux/goapi` is a small Kubernetes-shaped API server written in Go
(net/http, crypto/tls, goroutines, JSON objects stored in files in the
container's overlay). It runs behind its own `netd` and answers the release
`kubectl` (v1.31.4) from the host: `version`, discovery, `create configmap`,
`get configmaps`, `get cm hello -o jsonpath`. It works on 1 core and on 2 cores
of a 4-core machine.

Stock Go does not start on the core. It reserves over 1 GiB of address space
before `main` (page-summary arrays sized for 48-bit addresses, and a 64 MiB
heap arena), and a container's window is 64 MiB. `guest/linux/go/corevm.patch`
adds a `GOEXPERIMENT=corevm` to the pinned Go 1.24.7 that uses 36-bit heap
addresses and 4 MiB arenas; `guest/linux/go/build.sh` builds that toolchain
(checksum-pinned download, patch, `make.bash`). Programs are otherwise
unmodified.

## Syscalls the Go runtime and the control plane needed

Traced with `qemu-aarch64 -strace` running the real static aarch64 binaries
(etcd 3.5.17, k3s 1.31.4 server with the agent disabled, kubectl 1.31.4) on
Linux. Union of distinct syscalls: 50 (etcd), 69 (k3s server), 36 (kubectl).

| Syscall | Status | Notes |
|---|---|---|
| `mmap` with `MAP_FIXED` (anonymous) | **added, verified** | Go commits address space it reserved with `PROT_NONE`. Only inside the mmap area; returns exactly the address; pages recorded as the process's. `vmem.rs::mmap_fixed`, 3 new planted bugs rejected |
| `sched_getaffinity` (123), `sched_setaffinity` (122) | **added** | mask built from the container's cores in the core table; `GOMAXPROCS` follows `cores=N` |
| `tgkill`/`tkill`/`kill` | **changed** | signals 0, SIGCHLD, SIGURG, SIGWINCH return 0 (Go preempts goroutines with SIGURG); others end the process with `128+sig` as before |
| `clock_gettime` REALTIME, `gettimeofday` | **added** | wall clock from the PL031 RTC at boot plus the monotonic counter (TLS certificate dates, object ages) |
| `uname` | **added** | |
| `clone` (thread flags), `futex`, `epoll_*`, `nanosleep`, `sched_yield`, `sigaltstack`, `rt_sig*`, `getrandom`, `madvise`, `munmap`, `mprotect`, `brk`, sockets, `openat`/`read`/`write`/`pread64`/`pwrite64`/`getdents64`/`unlinkat`/`mkdirat`/`ftruncate`/`fsync`, `fcntl`, `getpid`, `gettid`, `getsockname`, `accept4` | already there | |
| `mmap` of a **file** (`MAP_SHARED`) | **missing** | etcd's bbolt maps its database file. Needs file-backed mappings in `vmem.rs` (or a copy-in/write-back shim) |
| `flock`, `fallocate`, `fdatasync`, `renameat`, `symlinkat`, `fchmod*`, `fchown`, `faccessat2`, `statfs`, `readlinkat`, `newfstatat` flags, `fstat` | **missing** (etcd, k3s) | filesystem calls; the overlay is flat, no symlinks or permissions yet |
| `inotify_init1`, `inotify_add_watch` | **missing** (k3s) | file watching; stubs returning `ENOSYS` are likely enough for the apiserver, not for kubelet-style use |
| `pipe2`, `dup3`, `wait4`, `execve`, `clone` without `CLONE_THREAD` (`CLONE_VFORK`) | **missing, by design** | k3s re-launches itself and starts helper programs. A new process is a new container here, so each service is run as its own container instead |
| `getpeername`, `getsockopt` options, `setsockopt` (keepalive etc.) | partly | accepted or answered for the common options |
| `prlimit64`, `capget`, `sysinfo`, `getuid`/`geteuid`, `set_tid_address`, `chdir` | missing or stubbed | trivial |
| `/proc` and `/sys` reads (`/proc/net/route`, `/proc/stat`, `/proc/cpuinfo`, `/proc/self/*`, `/proc/sys/net/core/somaxconn`, `/sys/kernel/mm/transparent_hugepage/hpage_pmd_size`) | **missing** | all optional for Go (it falls back), needed by k3s's network detection |
| address space and memory | **the gate** | see below |

## What stops the real control plane

1. **Memory per container.** The window is a fixed 64 MiB. Measured on Linux
   with the services run separately (etcd, kube-apiserver, kube-scheduler,
   kube-controller-manager, v1.31.4 / etcd 3.5.17, one idle Deployment created):

   | service | peak RSS |
   |---|---|
   | etcd | 45 MB |
   | kube-apiserver | 249 MB |
   | kube-scheduler | 57 MB |
   | kube-controller-manager | 98 MB |
   | k3s server (all in one, agent off) | ~780 MB |

   Only etcd and the scheduler are near what 64 MiB can hold. Raising the
   window means rewriting the page-map proof's constants (`APP_END`, `PAGES`,
   `L3_TABLES`, the `0x3ff_ffff` region mask, the stack, brk and mmap areas) and
   moving process regions above the core's identity-mapped memory. That is a
   change to the core isolation theorem, so it is its own PR.
2. **File-backed `mmap`** for etcd (bbolt).
3. **One container per service**, because k3s cannot start its own children.
   The standalone binaries (`etcd`, `kube-apiserver`, `kube-scheduler`,
   `kube-controller-manager`) run fine as separate Linux processes talking
   over TCP, which is exactly the container model.
4. The filesystem and `/proc` items in the table.

## Minikube

Not a fit. Minikube starts a VM or a Docker container per node and drives
`kubeadm`, containerd and systemd inside it. The core has no VM driver and no
container runtime, and no second process per container.

## Joining as a worker node (outline, not built)

A virtual-kubelet style shim: a Go program in one container that registers a
`Node` with the apiserver, watches pods bound to it and starts each as one of
the core's containers. It needs a control path from a container to the core's
container manager (today containers are fixed at boot by the staged images and
command lines), pod networking through `netd` ports, and the pod's image as a
staged ELF. Only worth building once the apiserver runs on the core.

## Next steps

1. Larger container window (own PR, re-proves `mmu.rs`).
2. File-backed `mmap`, filesystem calls, `/proc` stubs.
3. etcd, then kube-apiserver, scheduler and controller-manager as containers.
4. Worker-node shim.
