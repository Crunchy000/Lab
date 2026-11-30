# What is assured, and how

A map of every claim this project makes about its isolation core and the
container workloads it runs, with how each one is checked. "Proven" means
machine-checked by Verus for all inputs; "tested" means exercised by a script
under QEMU and checked from the host; "trusted" means assumed.

## Proven (Verus, `./verify.sh --verify`)

| Claim | Where |
|---|---|
| For every one of the 2^32 virtual addresses, a process's page tables let EL0 reach only that process's own physical region: nothing of the core, the devices or any other process | `src/mmu.rs`: `lemma_isolated`, `lemma_app_reach` |
| The regions of two different processes never overlap, and every region lies above the core's memory and inside the addressable range | `lemma_procs_disjoint`, `lemma_proc_region_ok` |
| **With process p's tables, nothing EL0 can read, write or execute is in the region of another process q, in the core, or in the device window** | `lemma_no_cross_process` |
| The core never executes app memory (no return-to-user attacks), and device memory is never executable | `isolated` |
| Every pointer and length an app passes to the core is checked against its region before the core touches memory; a length that wraps is refused; an ELF segment outside the region is refused | `src/sys.rs`: `user_range`, `read_user`, `write_user`, `clear_user`, `load_segment` |
| What the core touches on an app's behalf, the app could touch itself (no confused deputy) | `lemma_app_rw` |
| The virtio queues are memory safe: no descriptor is reused while the device owns it, chains are well formed, a hostile device's used-ring entries are refused | `src/virtq.rs` |
| The virtio 1.2 initialisation sequence is followed in order; the device is only used after DRIVER_OK | `src/hw.rs`, `src/blk.rs`, `src/net.rs`, `src/rng.rs` |
| The entropy device only ever writes inside the buffer it was given, and a length it makes up is rejected | `src/rng.rs` |
| **Paths.** Every path the filesystem sees is absolute, with no `.`, no `..` and no empty component, whatever the app sends (so it cannot name anything outside the one root, and `..` at the root stays there) | `src/policy.rs`: `normalize`, `canon` |
| **Caps.** The overlay's byte and entry counts, a process's descriptors and streams, and the machine's sockets can never be pushed over their cap (no overflow, no underflow, a failed request changes nothing, give-backs are exact) | `policy.rs`: `Budget` |
| **Descriptors.** Any number the app passes as a file descriptor either names a slot inside the table or is refused; allocation hands out the lowest free slot | `policy.rs`: `fd_index`, `first_free` |
| **Ports.** One owner per TCP port, machine-wide; a port outside a process's allow-list is never granted; a process can release only its own ports | `policy.rs`: `PortTable::claim`, `release` |
| **Restart releases everything.** When a process ends or is restarted, no port is left in its name, and every other process's ports are untouched | `policy.rs`: `release_owner` |

**Do the proofs say anything?** `tests/mutants.py` plants 52 realistic bugs,
one at a time (a window that ignores its region, overlapping regions, a missing
range check, a descriptor freed twice, a port granted outside the allow-list,
a `..` left in a path, a file allowed to grow past the cap, ...). Verus must reject every one, and
does.

## Tested from the host (QEMU `-M virt`)

| Claim | Script |
|---|---|
| A tokio + hyper server runs unmodified at EL0 and speaks HTTP/1.1 and HTTP/2 (h2c) on one port; a 256 KiB download is byte-identical over both | `guest/web.sh` |
| Bad pointers passed to the core, including a wrapping length, are refused with `EFAULT` | `guest/linux.sh`, `web.sh`, `procs.sh` |
| A panic, a read of core memory, a read of another process's memory, and a hang are each contained: the core reports the fault, restarts only that process, and it serves again | `guest/web.sh`, `guest/procs.sh` |
| A hung process is restarted by the CPU-time watchdog while the other keeps answering | `guest/procs.sh` |
| Two processes have separate memory (the same variable at the same address holds different values), separate overlay filesystems, and separate ports | `guest/procs.sh` |
| A restart gives the process a pristine filesystem and no leftover sockets | `guest/web.sh` |
| The filesystem refuses over-size files and floods, and a path cannot climb above the root | `guest/linux.sh` |
| The same server speaks TLS 1.3 and 1.2 with ALPN (`h2`, `http/1.1`) on one port, terminated inside the isolated process; a client checking the name rejects a wrong certificate | `guest/tls.sh` |

## Trusted (not proven)

* The hardware's page-table walk matches the model in `mmu::walk`. A
  cross-check against Arm's Sail model (`tools/isla/`) was started but did not
  finish.
* The scheduler, the context switch, the code that installs the tables and
  switches `TTBR0`, and exception-vector assembly. The tables are proven; the
  code that loads them is not.
* The TCP/IP stack (smoltcp) and, today, it runs inside the core: a bug there
  is a bug in the core. (Planned: shrink the core to a verified UDP/IP layer
  and move transport protocols into each process.)
* The glue that calls the verified policy: that every file change, every
  descriptor and every port goes through `policy.rs` is checked by tests and
  planted bugs, not proven. The socket, epoll and filesystem logic around the
  policy, and the Linux syscall dispatch, are tested, not proven. Every
  pointer they receive goes through the verified checks.
* TLS (rustls with a pure-Rust provider) runs at EL0, so a flaw in it harms
  only that process, but it is not verified.
* QEMU, and the virtual hardware it provides.
* **Side channels.** Speculative execution (Spectre-style) is outside the
  proofs.
* **Entropy.** The bytes come from the host's pool through the verified
  driver; the pool itself is trusted. Without a virtio-rng device `getrandom`
  is not cryptographically secure, and the core says so.
