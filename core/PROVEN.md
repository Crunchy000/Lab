# What the core proves

The important design properties of the isolation core, and what has been
proven about each one, in plain words.

This is the overview. [ASSURANCE.md](ASSURANCE.md) is the complete map, claim
by claim, of what is proven, what is tested and what is trusted, and
[ASSURANCE-DIAGRAM.md](ASSURANCE-DIAGRAM.md) draws it. If the two ever
disagree, ASSURANCE.md is right and this file needs an update.

Figures are rounded and as of commit `ecfbca9` (6 December 2026). The exact
ones are printed by the tools named next to them.

## The short version

The core is a small kernel. It runs many tenants' programs (containers) side
by side on one machine, keeps them apart, and keeps the machine up. The
design rule is simple: every decision that isolation or stability depends on
is made by a small piece of code whose behaviour is proven by machine for
every possible input, and everything else (TCP, TLS, HTTP, the applications)
runs outside the core, where a bug harms only the container it is in.

| # | Design property | The guarantee in one line | How it is established |
|---|---|---|---|
| 1 | Memory isolation | A container can reach its own memory and nothing else | Proven for every virtual address |
| 2 | A safe system-call boundary | The core touches a container's memory only where that container could itself | Proven |
| 3 | No data handed on through memory | Memory has one owner, and is wiped before it changes hands | Proven (the wipe itself is trusted) |
| 4 | Threads and cores | A thread only ever runs under its own container's page tables, and a killed container never runs again | Proven |
| 5 | Entering and leaving a container | The switch code moves exactly the right registers and nothing else | Proven on the machine code |
| 6 | Network ownership | Traffic goes only to and from the container that holds the port, and nobody can spoof | Proven |
| 7 | Hostile input | No packet or shared ring can make the core read or write out of bounds | Proven |
| 8 | Files, disk and secrets | No path escapes the root, disk limits hold, volumes and secrets stay with their owner | Proven |
| 9 | Resource limits | No cap can be exceeded, bypassed or made to drift | Proven |
| 10 | Admission and updates | A bundle is admitted only if it is validly signed and within limits, and an update never reaches another tenant | Proven (the strength of the signature scheme is assumed) |
| 11 | Untrusted devices | Whatever a device does, the drivers stay memory safe and consistent | Proven |
| 12 | The core does not crash | Nothing a container or a device does makes the core panic | Checked on the binary, with one bounded exception |
| 13 | Edge routing | The proxy routes on the name it read, and never decrypts | Proven |

Each row has a section below that says what exactly was verified, why it
matters, and what it still rests on.

## What "proven" means here

Four kinds of evidence appear in this document. They are not equally strong,
so each section says which one it uses.

* **Proven in the source.** The Rust in `src/` is verified with
  [Verus](https://github.com/verus-lang/verus). Each function carries a
  written contract (what it needs, what it promises), and the tool checks
  mathematically that the code keeps the contract for every possible input,
  not only the inputs a test happens to try. A proof that fails stops the
  build. Today about 700 functions and lemmas verify with no errors
  (`./verify.sh --verify`, on every pull request).
* **Proven on the machine code.** A few routines must be assembly: entering
  and leaving a container, turning on the MMU, flushing the TLB. Verus
  cannot see those, so the instructions of the linked binary are decoded and
  proved with an SMT solver (Z3). The proof is about the bytes that run, not
  the source.
* **Checked exhaustively in a model.** How a TLB flush on one core affects a
  thread on another depends on Arm's memory model. That is checked by
  enumerating every execution the model allows (herd7).
* **Audited on the binary.** The no-crash property is checked by finding
  every place in the built core that can still reach the panic handler, and
  requiring a reason for each.

"Proven" never means "the whole system is correct". A proof holds for the
code it covers and under the assumptions it states. Those assumptions are
listed per section ("rests on") and together at the end.

## The picture

```
   tenant A                    tenant B
 ┌──────────┐ ┌────────┐     ┌──────────┐ ┌────────┐
 │ workload │ │ lambda │     │ workload │ │ control│    containers: unprivileged (EL0),
 │ app + TCP│ │ copies │     │ app + TCP│ │  task  │    not trusted, restarted if they fail
 └────┬─────┘ └───┬────┘     └────┬─────┘ └───┬────┘
══════╪═══════════╪═══════════════╪═══════════╪══════  system calls, faults, interrupts
 ┌────┴───────────┴───────────────┴───────────┴────┐
 │                    the core                     │   privileged (EL1): small, and the
 │  page tables · memory · threads · ports · files │   decisions it makes are proven
 └───────┬───────────────┬───────────────┬─────────┘
      network           disk          entropy          virtio devices: not trusted either
```

A *container* is one process with its own address space. A *tenant* is the
owner of one or more containers. Each app runs its own TCP stack, linked
into it, so the core itself contains no TCP code.

## 1. A container reaches only its own memory

**The guarantee.** With a container's page tables installed, nothing it can
read, write or execute lies in the core, in a device, or in any other
container's memory.

**What is proven** (`src/mmu.rs`)

* **Every address, not a sample.** The proof walks the page tables the way
  the hardware does and covers each of the 2^32 virtual addresses. The only
  memory an unprivileged program can reach is its own memory units (1 to 14
  units of 64 MiB), and nothing past the end of them (`lemma_isolated`,
  `lemma_app_reach`).
* **Each page is exactly what the page map says.** A page that is not mapped
  faults. A mapped page lands on that page of the container's own memory,
  as read-only, read-write or read-execute. No page is ever writable and
  executable at once (W^X), so injected data cannot be run. Unmapping or
  changing a page always updates the real table entry (`lemma_page`).
* **The core never executes container memory**, which closes the classic
  "return to user code with kernel privilege" attack, and device memory is
  never executable.
* **The boot plan keeps containers apart.** The plan that hands out memory
  at boot gives each container its own range of the machine's units, inside
  the RAM and above the core's own memory. Containers with different ranges
  share no unit (`plan_units`, `unit_bases`, `lemma_ranges_apart`), and so
  no container's tables reach another's memory (`lemma_no_cross_process`).
* **The MMU is programmed the way the proof assumes.** The control register
  values the core writes decode to the page size, address width and
  permissions model the proof uses (`lemma_sysregs`).

**Why it matters.** This is the wall between tenants. A bug or an attacker
inside one container cannot read another tenant's data, change the core, or
talk to a device directly.

**Rests on.** The hardware walking page tables as the model says. The small
glue that copies the proven map into the live tables (the fuzzer compares
the two after every call). The assembly that switches tables (section 5).

## 2. The core touches a container's memory only where the container could

**The guarantee.** Every pointer and length a container hands to the core is
checked against that container's own page map before the core reads or
writes anything, and every system-call argument is decoded without any way
to crash the core.

**What is proven** (`src/sys.rs`, `src/abi.rs`, `src/vmem.rs`)

* **Checked copies.** The core reads only pages the container can read and
  writes only pages it can write. A length that wraps around is refused. A
  buffer that runs into an unmapped or read-only page is refused
  (`read_user`, `write_user`, `clear_user`, `load_segment`).
* **No confused deputy.** Whatever the core touches on a container's behalf,
  the container could have touched itself (`lemma_range`). So a system call
  can never be used to read or write memory the caller has no right to.
* **Structures are decoded safely.** `timespec`, `iovec` arrays, `msghdr`,
  socket addresses, `epoll` and `poll` records: each field is exactly the
  bytes at its offset, no index goes out of bounds, no size or time
  conversion overflows (a huge timeout becomes "never").
* **The memory calls are verified whole.** `brk`, `mmap`, `munmap`,
  `mremap`, `mprotect` and `madvise` are proven for every value a program
  can put in its registers: no arithmetic wraps, every range they change is
  whole pages inside the container's window, and `mmap` hands out only pages
  that no live mapping holds.

**Why it matters.** The system-call interface is the whole attack surface a
container has. Fuzzing once found a wrapped bounds check in `munmap` that
let any container stop the machine. Verifying these calls whole rules out
that class of bug, not just that one.

**Rests on.** Three raw copy routines of a few lines each (the `memcpy` and
`memset` behind the checks). The dispatch code that routes each call to the
verified function is tested and fuzzed, not proven.

## 3. Memory has one owner and is wiped before it changes hands

**The guarantee.** A piece of RAM belongs to at most one container at a
time, and a container never sees what a previous owner left in it.

**What is proven** (`src/chunks.rs`)

* **One owner.** RAM is tracked in 2 MiB chunks. A chunk is free or has
  exactly one owner. A container can take only a free chunk, and a container
  that ends gives back exactly its own chunks and nobody else's.
* **Zero on transfer.** A chunk is handed over only when its contents are
  all zeros at that moment. A chunk that has been owned is never treated as
  clean, so it is always wiped before anyone gets it again. This covers
  restarts too: a restarted container starts from zeroed memory.

**Why it matters.** Without it, secrets (keys, request bodies) could leak
from one tenant to the next through reused memory.

**Page pool for clones** (`src/frames.rs`). Clones of a frozen template
own only the pages they write, taken one 4 KiB frame at a time from their
template's pool, made of units no process was given at boot. Proven: each frame is free or has exactly one owner; a
process can take only a free frame and give back only its own; ending a
process frees exactly its frames; frames never overlap and never touch a
process's units; a frame asked for zeroed is handed over only once it is
all zeros. The step that shows a clone's page is filled (copied from the
template, or zeroed) before it can be read comes with the page tables that
map pool frames.

**Clones of a frozen template** (`src/clones.rs`, the clone half of
`src/mmu.rs`). A template (a CPython that has done its imports) freezes
itself, and each clone slot runs from it one run after another, every run
from where it froze, discarded when it ends. A clone's window is its
template's. Proven for all 2^32 addresses: each page lands either on the
template's page, which neither the clone nor the core can write through
the clone's tables, or on the clone's own frame for that page. A write to a
template page faults; `cow` then takes a free frame from the pool, has it
filled with the template's page, and only then maps it. The frames a
clone's map uses are exactly the frames it owns in the pool, each used by
one page, and when its run ends `discard` gives every one back and resets
the map to the template's. With the pool's one owner per frame, no clone
can reach another clone's pages, and no clone can change the template.
A clone's record of its memory map starts as the template's where it
froze (`Mm::copy`), so its next `mmap` never hands out a page the frozen
program uses. Trusted: the 4 KiB copy into a new frame, and that the core
breaks a page before it writes into it for the clone.

**Rests on.** The wipe itself is trusted to zero the chunk it is told to:
it works out where the owner sees that chunk and calls one `memset`. Tests
plant a marker and check it is gone after a restart, on one core and on
four. (This is the step that went wrong on a misaligned stack, section 12:
the address was worked out from the wrong container's numbers.)

## 4. A thread runs only under its own container's page tables

**The guarantee.** Each container is pinned to one core, and its threads run
there only. Many containers may share a core, one after another. At every
moment, a thread on a core is running with its own container's page tables,
no two threads of one container are on cores at once, and once a container
is killed none of its threads runs again.

**What is proven** (`src/threads.rs`)

* **One thread per core, in its own address space.** At most one thread is
  on a core. Every thread on a core belongs to the container whose tables
  that core has installed. A core's tables change only when no thread is on
  it, and a thread is placed only on a core that already holds its
  container's tables (`own_space`, `one_per_core`, `install`, `dispatch`).
  Both checks run on every system call, so the table keeps a record of which
  thread is on each core and reads one entry of it rather than looking at
  every thread. That record is proven exact (`on_ok`): it names a thread
  only if that thread is on that core, and is empty only if no thread is.
  Together with section 1 this means a container on a shared core reaches
  none of the memory of the containers that ran there before or after it.
* **Pinned: one core per container.** A container is pinned to a core only
  while it has no thread, and a core installs only the tables of a container
  pinned to it and runs only its threads (`pinned`, `pin`, `install`,
  `dispatch`). With one thread per core, two threads of one container are
  never on cores at the same time (`lemma_one_thread_per_task`). So a
  container's state in the core is only ever worked on by one core, always
  the same one: the ground for giving each core its own containers' state
  with no lock shared between cores.
* **Thread slots are per container.** Each container has its own 16 slots,
  so one container cannot use up another's threads.
* **Futex isolation.** A wake changes only threads of the calling container
  that wait on exactly that address, and at most as many as asked. This
  matters because every container sees the same virtual addresses, so
  without it a wake in one container could wake a thread in another.
* **Kill really stops.** After a container is killed, none of its threads is
  ready, waiting or running. Its memory is wiped or reloaded only when it
  has no thread left in any state (`kill`, `quiet`), so no thread can still
  be using that memory on another core.

**Why it matters.** Multi-core scheduling is where isolation designs usually
go wrong: a thread resumed under the wrong address space is a full break.
Here that state machine is proven rather than tested.

**Rests on.** The scheduler loop asking the table at each step, and the
table switch in assembly following the record (section 5).

## 5. Entering and leaving a container moves exactly the right registers

**The guarantee.** The assembly that switches between the core and a
container gives the container exactly its own saved registers, takes every
one of them back on the way out, and touches nothing else.

**What is proven, on the machine code of the built core**

* **Entry and exit** (`tests/asm_proof.py`, 174 instructions). Entering a
  container loads exactly that container's saved registers, floating point
  included, and can only land in unprivileged mode with interrupts on. A
  system call, fault or interrupt saves every register into that
  container's own save area and returns to the core with the core's own
  registers intact, writing nothing outside the save area. So register
  contents never leak between containers, and a container cannot keep the
  CPU by masking interrupts.
* **MMU and TLB routines** (`tests/mmu_asm_proof.py`, 32 instructions).
  Turning on the MMU writes exactly the proven register values, in the
  required order. Switching tables flushes the core's cached translations.
  Invalidating a page stores the new table entry before a broadcast flush
  and waits for it.
* **A flush on one core reaches the others** (`tests/tlb_litmus.py`). In
  Arm's own model of translation and TLB maintenance, with every allowed
  execution enumerated: after the core unmaps a page, a thread on another
  core cannot keep reading it, cannot read data the core later puts in that
  memory, and cannot write to it after it was wiped.
* **The instruction meanings are Arm's.** The meaning the proof gives each
  of the 123 distinct instruction words is compared with Arm's official
  machine-readable specification (nightly).

**Why it matters.** This is the code where a one-instruction mistake (a
register not restored, a flush in the wrong order) breaks isolation
silently. Deleting any single instruction makes the proof fail.

**Rests on.** Arm's published models, the disassembler and the solver. The
proofs run with the MMU off, so address translation itself is covered by
section 1, not here. Entry and exit are proved for an aligned stack
pointer: the same check confirms each core starts with one, and compiled
code is trusted to keep it so.

## 6. Network traffic belongs to whoever holds the port

**The guarantee.** A container receives only traffic for ports it holds,
sends only from ports it holds, connects out only where it is allowed to,
and cannot pretend to be another container or another host.

**What is proven** (`src/policy.rs`, `src/netown.rs`, `src/egress.rs`)

* **Ports.** Each port has one owner, machine-wide. A port outside a
  container's allow-list is never granted when it asks by number. A
  container can release only its own ports. When a container ends or
  restarts, none of its ports is left behind and nobody else's is touched.
* **Sockets.** Every socket records the container that opened it, out of
  reach of the unverified code. A lookup, change or close on behalf of a
  container finds only that container's own sockets.
* **UDP delivery and sending.** UDP runs inside each app too. A UDP port
  has one holder, so a datagram is handed only to the container that holds
  its destination port, and a container's UDP leaves only from a port it
  holds, with this machine's addresses. A datagram larger than a frame is
  handed over whole, checked the same way, and the core fragments it, so an
  app never sends fragments of its own.
* **Each app's TCP is confined to it.** TCP runs inside each app, outside
  the core. A TCP frame is handed only to the container holding the
  destination port, or, for a port shared by the copies of one lambda task,
  to one of those copies. A frame from an app goes on the wire only with this
  machine's own hardware and IP address, and only if it is ARP or TCP from a
  port it or its group holds. A compromised app cannot impersonate another
  host, poison ARP, or send as another container.
* **Outgoing connections.** A container opens a TCP connection only to an
  address and port on its `out=` list (none without one), from a local port
  nobody else held.
* **Connections stay with their tenant.** The copies that share a port (a
  lambda pool) are containers of one tenant only, so a connection to a
  tenant's port reaches only that tenant's containers.
* **The raw network device** is handed to a program only on a machine that
  runs a single container.

**Why it matters.** On a shared machine the network is the second wall
after memory: without these, one tenant could read another's requests,
answer in its name, or reach internal services it was never allowed to.

**Rests on.** The unverified network glue passing the true caller's number
and acting on the verified answers. Which containers are copies of one
lambda task, and each container's tenant, come from the machine's
configuration, which is trusted.

## 7. No packet or shared ring can push the core out of bounds

**The guarantee.** Whatever bytes arrive from the network, and whatever a
container hands it to send, the core never reads
or writes outside the buffer in front of it and never acts on a field it
did not check.

**What is proven** (`src/udp.rs`, `src/ip.rs`)

* **UDP and IPv4 parsing.** The parser never reads outside the frame. The
  payload it returns lies inside both the frame and the packet's own claimed
  length, so lying length fields, short frames and bad header lengths are
  all refused. An accepted frame has a valid header checksum, is addressed
  to this machine, and reports the ports that are really in its bytes.
* **ICMP.** An echo reply returns exactly the request's data to its sender.
  A "port unreachable" quotes only the offending header and 8 bytes, never
  more of the core's memory.
* **Fragment reassembly.** Fragments are written only inside a fixed buffer
  whatever offsets and lengths they claim. A block that has arrived is never
  overwritten, so a later overlapping fragment cannot rewrite accepted data
  (a classic firewall-evasion trick). A datagram is complete exactly when
  every block is there.
* **Routing decisions use checked bytes.** ARP replies and the choice of
  which container gets a TCP frame are made from bytes proven to be inside a
  whole, valid packet.
* **Fragmenting an app's datagram.** Each fragment the core cuts from an
  app's whole datagram lies inside it, and together they carry exactly its
  payload once.

**Why it matters.** Parsers of attacker-controlled bytes are the most common
source of remote memory-safety bugs. Here "malformed input is refused, in
bounds" is proven for every possible frame.

**Rests on.** That the checksum is the right algorithm is tested (a
self-test at every boot, and fuzzing against independent parsers), not
proven.

## 8. Files, disk and secrets stay with their owner

**The guarantee.** A container cannot name a file outside its own root,
cannot exceed its disk limits, cannot touch another container's persistent
data, and cannot see another tenant's secrets.

**What is proven** (`src/policy.rs`, `src/files.rs`, `src/volume.rs`)

* **Paths.** Every path the filesystem sees is absolute with no `.`, no
  `..` and no empty component, whatever the program sends. So a path cannot
  climb out of the root.
* **Disk limits.** A container's writable overlay never holds more than its
  cap (at most 16 MiB), no file is longer than 8 MiB, and files plus
  directories never number more than 128. The byte count the limit is
  checked against always equals the real total, so it cannot drift. A
  refused request changes nothing. (With a scratch disk, below, the cap is
  the scratch region's size and a file may be up to 1 GiB; the same proof
  covers both.)
* **Reads and writes stay in the file.** A read returns exactly the bytes
  asked for, cut at the end of the file. A write changes exactly those
  bytes of that one file. No offset or length, however large, overflows.
* **Persistent volumes.** Each container's region of the disk lies on the
  disk and shares no sector with another's. The two copies kept in a region
  lie inside it and apart. A header read back from the disk is believed
  only if it carries its marker and its own check and its payload fits, so
  whatever the disk holds, a container reads back only from its own region.
* **Tenant secrets.** A path under `/secrets/` is visible to a tenant
  exactly when the next component is that tenant's name. Two tenants with
  different names never both see a path inside `/secrets/<name>`, even when
  one name is a prefix of the other (`lemma_secrets_apart`).

**Why it matters.** Path tricks, quota drift and prefix confusion are
ordinary ways multi-tenant storage leaks or falls over. Each one is ruled
out as a class.

**Rests on.** The map from names to files and the directory tree are tested,
not proven (whatever they do, the limits and bounds above hold). The order
of a volume save and its checksum are tested. That each container is given
its own store is trusted glue. A file's bytes are kept in 4 KiB pieces
(`src/pages.rs`): which bytes of a read or write go to which piece is
proven, and that a piece holds what was copied into it is trusted and
tested (fuzzing, unit tests, planted bugs).

The storage under a file (`src/pages.rs`: 4 KiB pieces and the table that
finds them) is trusted and fuzzed against a plain model, not proven: the
proofs above take "a file gives back the bytes it was given" as its
specification. A process started with `scratch=` keeps those pieces in the
top of its own memory instead of the core's heap, where it can overwrite
them itself, so for such a process the specification holds only as far as
the process leaves its own files alone. Nothing of another container is
reachable that way: the blocks are in its own memory units (section 1).
The core writes them at EL1, so the glue keeps that region mapped
read-write whatever the process asks (section 12).

## 9. Limits cannot be exceeded or made to drift

**The guarantee.** Every cap the core enforces is enforced by a counter or
table that provably cannot overflow, underflow, be bypassed or hand out the
same slot twice.

**What is proven** (`src/policy.rs`, `src/slots.rs`, `src/tasks.rs`,
`src/heap.rs`)

* **Budgets.** One verified counter type backs the disk bytes and entries, a
  container's descriptors and streams, the machine's sockets, and the
  per-tenant caps. It can never be pushed over its cap, a failed request
  changes nothing, and what is given back is exactly what was taken.
* **Descriptors and slot tables.** Any number a program passes as a file
  descriptor either names a slot inside its table or is refused. Tables
  never grow past their cap, fill the lowest free slot, and never overwrite
  a live entry.
* **Task ids are never reused.** A task is named by its slot and a
  generation number. Ending a task raises the generation, and none ever goes
  down, so a stale id can never reach whatever uses the slot next.
* **The heap reserve.** The core's own heap is split into one share per
  container plus a reserve of one 1 MiB segment each. Reserve segments are
  proven never to overlap, and an empty segment is proven to serve a full
  1 MiB (of blocks and the padding their alignments need). This is what
  turns "a container used up its share of the core's heap" into a restart
  of that one container (section 12).

**Why it matters.** Limits are what stop one tenant from starving the
others. A limit that can be tricked is a denial of service.

**Rests on.** The glue calling the check before every use, which is tested
and covered by planted bugs, not proven. The allocator's ordinary arenas
are trusted.

## 10. A bundle is admitted only if it is valid, and updates stay inside a tenant

**The guarantee.** A signed bundle is accepted exactly when it is well
formed, inside the core's limits and correctly signed. A program image is
checked before it is loaded. A tenant's update mechanism can replace only
that tenant's own workloads.

**What is proven** (`src/bundle.rs`, `src/lms.rs`, `src/sha256.rs`,
`src/elf.rs`, `src/envelope.rs`, `src/logauth.rs`)

* **Bundle admission is exact.** For every byte string, key and set of
  limits, the check accepts if and only if the bundle is well formed, every
  value in its manifest (heap, memory, ports) is within the core's limits,
  and the signature verifies under the release key built into the core,
  over exactly the header, manifest and program. What it returns is what
  the signed bytes say. It never reads outside the bytes.
* **The signature check cannot be crashed.** The signatures are HSS/LMS
  (RFC 8554), a hash-based, post-quantum scheme. The verification code and
  the SHA-256 under it are written in this project and proven total: for
  every key, message and signature, nothing panics, every length is checked
  exactly, and every loop ends within fixed bounds.
* **Program images are checked.** For every byte string, the ELF check
  never reads outside it. Every segment it accepts lies inside the
  container's window, never asks for write and execute together, and gets
  exactly the permission its flags ask for.
* **Updates stay inside the tenant.** A tenant's control task may load a new
  program only into a workload of its own tenant, never into itself or
  another control task, and only when the target's image slot is
  the target's alone. So an update never reaches another tenant's container
  (`lemma_load_within_tenant`, `lemma_other_tenant_untouchable`,
  `lemma_slot_exclusive`).
* **A shared runtime's tenants read only their own logs.** A tenant with no
  process of its own reads its log through a control task it shares with
  others. The core hands the log over only for a request the tenant signed
  with its own key over a nonce the core issued to that control task, and
  each nonce works once: a captured request cannot be replayed, and the
  relaying task cannot read a tenant's log on its own say-so
  (`src/logauth.rs`, `lemma_no_replay`;
  `lemma_tenant_log_unsigned_unreadable`). The operator's log shipper,
  which stores every tenant's log in object storage, reads tenants' logs
  and nothing else: no process's log, and it can load no program
  (`lemma_shipper_only_tenant_logs`).

**Why it matters.** This is the supply chain: what code is allowed to run,
and who may change it.

**Rests on.** That HSS/LMS with SHA-256 cannot be forged is assumed, as is
usual for cryptography. That the code computes the standard's algorithm is
tested (the RFC's own vectors and an independent implementation), not
proven, and one stated assumption links the two. That the core checks a
registry tenant's request against the key on that tenant's own line, and
keeps each tenant's output in its own log, is core code that is tested
(`guest/logs-registry.sh`), not proven. Which container is a
control task, and its tenant, come from the machine's configuration. The
proof is about bundles: that a core with a release key starts nothing else
is the boot code's doing and is tested, not proven (`guest/bundle.sh`: a
plain, unsigned program image staged in place of a bundle is refused, alone
or beside a good bundle). After boot the core checks no signatures: a
tenant's control task, itself started from a signed bundle on such a core,
checks its tenant's updates with the tenant's own key. A process's tenant
is what its command line says; the boot stops rather than put a process in
a tenant its command line does not name (`guest/secrets.sh`), but the
command lines themselves are not signed.

## 11. Devices are not trusted

**The guarantee.** The drivers for the network, disk and entropy devices
stay memory safe and consistent whatever the device does.

**What is proven** (`src/virtq.rs`, `src/blk.rs`, `src/net.rs`,
`src/rng.rs`)

* **The shared queue.** Every buffer descriptor is either free or belongs to
  exactly one request in flight. The driver never changes memory the device
  may be reading, and the device never sees a half-built request.
* **Device answers are untrusted input.** Out-of-range ids, completions for
  requests that were never made, duplicates and jumps are detected and
  refused, and the driver's state stays consistent. Every request completes
  at most once, with its own buffers.
* **Lengths the device reports are checked.** A received frame, or the
  number of random bytes returned, always lies inside the buffer that was
  lent. A length the device made up is rejected.
* **Start-up follows the virtio standard** step by step, accepts only
  features the device offered, and uses the device only once it is ready.

**Why it matters.** The devices belong to the host. Treating them as
untrusted keeps a faulty or hostile device from corrupting the core.

**Rests on.** `src/hw.rs`, the one file of typed access to device memory and
registers. Everything the driver proofs assume about hardware is written
there.

The proofs are about safety, not about what a device is good for. A device
that is slow, or says nothing, is handled by unverified code around the
drivers, and tested. For entropy that code matters to security: `getrandom`
gives the device's bytes or waits for them, and never anything weaker
because the device was slow (`guest/entropy.sh`; before the review behind
this document, a device that was slow once left every process with a
seeded generator). The quality of the bytes is the host's, and trusted.

## 12. The core does not crash

**The guarantee.** Once the core has booted, nothing a container does (any
system call with any arguments) and nothing a device
does makes the core panic. A panic would stop every tenant at once, so this is the stability
counterpart of isolation.

**How it is checked** (`tools/panic_audit.py`, on every pull request)

The audit takes the built binary, finds every instruction that can still
reach the panic handler, and requires each one to be in one of three
accepted classes. Anything else fails the build.

| Class | Sites | Why it cannot fire |
|---|---|---|
| verified | about 370 | Inside code Verus verified: the index is proven in bounds, the sum proven not to overflow |
| library | about 80 | Inside the standard library's own collections, guarding the library's own invariants |
| heap | about 150 | Allocation failure (see below) |
| open | **0**, enforced | Anything else |

The stops that are allowed at boot (a bad image, a failed self-test) go
through one function, and the audit checks it cannot be reached once the
scheduler is running.

**Running out of heap is a restart, not a stop.** Everything the core
allocates while working for a container is charged to that container's
share of the core's heap. If the share runs out in the middle of a call,
the call finishes from that container's reserve segment (section 9), and
then that container alone is restarted.

**The one bounded exception.** The machine can still stop if a single call
allocates more than its container's share plus the 1 MiB reserve. That no
call does so is measured (tests print the peak, and the fuzz build fails
above 1 MiB), not proven. It is the main thing this property rests on.
The review behind this document found calls that did: a list of unknown
system call numbers that grew without limit, the copy of `/data` a volume
sync builds (and the one read back at a start), the copy LOAD makes of a
program, and the table of a very long file's pieces on a scratch disk.
Each now ends in an error for the caller, or allocates in small steps,
and `guest/hostile.sh` runs them on every pull request next to a web
server that must keep answering.

**Rests on.** The bound above. The standard library keeping its own
invariants. The unverified glue meeting the preconditions of the verified
functions it calls (the non-obvious ones are checked at run time). The
core never faulting on memory it touches itself: every pointer a container
passes in is checked against its page map first, and the one region the
core writes on its own account, a scratch disk's blocks in the process's
memory, cannot be unmapped or protected by the process (the audit looks
for panics, not faults, so this is glue and a test, `guest/hostile.sh`).
And the compiled code running under the conditions it was compiled for.
The review found one that did not hold: the cores after the first ran on
stacks the linker had placed 8 bytes out of alignment, and there a
container that crashed stopped the machine with a fault in the core.
Their alignment is now part of the stacks' type, the assembly proof
checks on every build that each core starts on an aligned stack, and the
same test restarts crashing containers on four cores.

## 13. The edge proxy routes on what it read, and reads nothing it should not

**The guarantee.** The front proxy picks a backend from the first bytes of
a TLS connection without decrypting anything, and no client can crash it or
steer it by malformed input.

**What is proven** (`src/edge.rs`)

* **Safe parse.** For every byte string a client can send, the parse never
  reads outside its input, and buffers at most one TLS record.
* **What it reads is where TLS puts it.** A server name it reports lies
  inside the record and the handshake message, and is a valid host name. An
  Encrypted ClientHello `config_id` is the byte at its proper place.
* **A deterministic decision.** The chosen pool depends only on the server
  name and `config_id` read, by fixed precedence, and the rule table can
  never hold two answers for the same input.

**Why it matters.** The proxy is the first code that every outside
connection reaches. It holds no keys, so it sees only ciphertext.

**Rests on.** The byte forwarding and health checks in the proxy process are
unverified. They run as an ordinary container, so a bug there can drop or
misdeliver connections but not read them.

## Do the proofs mean anything?

A proof can be correct and still say too little. Three checks guard against
that.

* **Planted bugs.** `tests/mutants.py` plants more than 250 realistic bugs
  in the verified code, one at a time: a window that ignores its region, a port
  granted outside the allow-list, a `..` left in a path, a fragment allowed
  to overwrite another, a signature checked over the header only, an update
  let into another tenant. Verus must reject every one, and does (nightly).
  The same is done for the panic audit (9 planted panics, on every pull
  request), the assembly proofs (each instruction deleted in turn) and the
  TLB check (each barrier dropped in turn).
* **Fuzzing with the invariants switched on.** A coverage-guided fuzzer
  runs inside a container and throws every system call at the core. After
  each call the core re-checks the proven invariants against its live state.
  A second container must keep answering requests throughout (nightly).
* **Independent references.** The parsers are fuzzed against independently
  written ones, the signature check against the RFC's vectors and another
  implementation, the instruction meanings against Arm's specification.

## What the proofs rest on

Nothing above is unconditional. The main things that are assumed or only
tested, in rough order of how much rests on them:

* **The hardware matches the models**: the page-table walk, Arm's memory
  model, and QEMU's virtual devices.
* **The unverified glue uses the verified pieces correctly.** The scheduler
  loop, the system-call dispatch, and the socket, file and network glue are
  tested and fuzzed, not proven. They decide *when* to ask the verified
  code, and they act on its answers. Most verified tables have private
  fields, so the glue can only go through the proven functions. A few (the
  page map and the chunk, port and thread tables) have public fields, and
  there the glue is trusted, by review, not to write them directly.
* **The machine's configuration is trusted.** Which container is which
  tenant, which is a control task, which are copies of one lambda task, and most limits come from
  the command line the operator provides.
* **The heap bound** of section 12 is measured, not proven.
* **Liveness is not proven.** The proofs say the core does not crash and
  does not mix tenants. They do not say every request is served in bounded
  time. A watchdog restarts a container that hangs, and tests cover that.
  The review found one way a container could hold up its neighbours: on a
  one-core machine, a container restarting in a loop took the turn of the
  thread scheduled after it, every time. That is fixed and tested; fairness
  stays a tested property of the scheduler, not a proven one.
* **Cryptography.** The strength of HSS/LMS and SHA-256 is assumed, and that
  the code computes them is tested.
* **Side channels** such as speculative execution are outside the proofs.
  The core is hardened against them between tenants (branch history
  cleared on every entry from EL0, an ASID per process, speculative store
  bypass off, masked indices, a coarse clock on request), and that the
  entry code clears the history is checked on the binary; that the
  processor then behaves is Arm's word (ASSURANCE.md, "Side channels").
* **The tools.** Verus, Z3, the Rust compiler and the standard library.

ASSURANCE.md lists each of these in full, next to the tests that cover
them.

## The browser build

The same verified modules for pointer checks, the file store, slot tables,
budgets, paths and the task table are compiled into the WebAssembly build of
the core (`core/wasm`), which gets the same no-panic audit. There, isolation
between tasks comes from the browser's WebAssembly engine, not from these
proofs.

## Words used here

| Word | Meaning |
|---|---|
| core | The small privileged kernel (runs at EL1, the Arm kernel level) |
| container, process | One isolated program with its own address space (runs at EL0, the unprivileged level) |
| tenant | The owner of one or more containers |
| lambda copies | Copies of one task of one tenant that share a port; each keeps its memory between requests |
| glue | Code in the core that is not verified, connecting the verified pieces |
| page tables, MMU | The hardware mechanism that decides which memory a program can reach |
| TLB | The processor's cache of page-table lookups, which must be flushed when the tables change |
| W^X | "Write xor execute": memory is never writable and executable at once |
| Verus | The verifier that proves the Rust code against its contracts |
