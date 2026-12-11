# Per-core ownership: a core with no lock shared between cores

The goal, decided on 2026-12-09:

* **No global lock.** Remove the big lock (`BKL` in `guest/core.rs`) and the
  scheduler's lock (`SCHED`), and every other lock that can go. What the
  cores must still share is lock-free (verified rings, verified atomic
  tables) or changes by message to the core that owns it.
* **Per-core ownership.** Each process is pinned to one core. That core owns
  the process's state: its threads, process record, sockets, files and
  logs. Nothing else ever touches it.
* **No multicore threading.** A process's threads share its one core
  (`clone` and futex still work, for compatibility). A program scales out by
  running more copies of it, each on a core of its own.
* **Zero-copy networking.** Frames and socket data move through shared
  rings, not copies across system calls.
* **SMP stays verified.** And more: everything in the core gets proof
  coverage again, except TCP (smoltcp, in each app), the drivers' unverified
  glue and the system call glue (`linux.rs`, `sock.rs`, `vfs.rs`).
* The Raspberry Pi 5 bare-metal build and the hypervisor are gone: the core
  is a KVM or QEMU guest only.

Why: one lock over the network card, the sockets, the files and the
process records means system-call-heavy work does not scale. On the Pi 5
benchmark two cores served about what one does (`bench/`). Apps and each
container's `netd` (its TCP server then) scaled, because they run outside
the lock.

Since stage 6a there is no `netd`: each app runs its own TCP. The stages
before it describe the machine as it was when they were done.

## Where it ends up

| State | Today | Per-core design |
|---|---|---|
| Threads, run queues, CPU time | `SCHED`, one table for all cores | each core's own table and run queue, no lock; cross-core events by message |
| Process records, lifecycle, logs, scratch disk | `BKL` | the owning core's, no lock |
| Sockets, epoll, files, overlays | `BKL` | the owning core's, no lock |
| An app's frames | `BKL` (through `netd`) | done: the app's own inbox, no lock (stage 6a) |
| Core heap | one allocator under its own lock | done: each container's arena its home core's, a cache per core for the core's own, remote frees by a lock-free list |
| Network card | `BKL` | a queue pair per core, no lock; card setup by one core |
| TCP/UDP port table | `BKL` | a verified lock-free table (one atomic owner word per port) |
| Memory chunk table | `BKL` | done: one verified table per process, its region's chunks only, its home core's, no lock |
| Tenants, envelopes, images | `BKL` | read-only after boot (`verus-multicore`'s `ro_table`) |
| Cross-core messages | flags and a wake SGI (stage 2) | one verified inbox per core: many producers (a slot claimed with one atomic add, published by its sequence number, as the disruptor's multi-producer ring), one reader, its own core; plus a wake SGI. SPSC rings (`verus-multicore/src/spsc.rs`) where there is one producer, as between an app and its `netd` |

## Stages

Each stage lands as its own pull request, keeps every test passing, and
keeps the proofs green.

### 1. Pin each process to one core (done in this change)

The verified thread table (`src/threads.rs`) gains a pin per task. A task
is pinned only while it has no thread at all; `install` takes only the
tables of a task pinned to that core, and `dispatch` puts a thread only on
its task's core. New invariant `pinned`: every thread on a core is on the
core its task is pinned to. With one thread per core this gives
`lemma_one_thread_per_task`: two threads of one task are never on cores at
the same time. That is the fact every later stage builds on: a task's
state is only ever worked on by one core, always the same one.

The scheduler (`guest/core.rs`) pins every process at boot (`homes`:
`core=N`, else its served process's core for a `netd`, else round robin)
before its first thread starts. A thread a process starts runs on the
process's core; a core never takes another core's thread, even when idle
(no work stealing). The tests that wanted a process's threads on several
cores now check the opposite (`threads.sh`, `images/check.sh`).

Cost: one process no longer uses more than one core. A multi-threaded
server (tokio's multi-thread runtime) runs, but on one core; to use four
cores, run four copies on one port through a lambda pool or `edge`.

### 2. Per-core scheduler, verified (done: the lock goes; the decisions' proof is next)

Done: each core builds its own verified thread table at boot
(`ThreadTable::for_core`: exactly the tasks whose home it is are pinned,
to it; `lemma_tables_apart`: two cores' tables never pin the same task) and
reaches it through `percore::PerCore` with no lock. `SCHED` is gone. Each core
does its own processes' lifecycle work (`CHORES` is a bit per core); a
LOAD into another core's process asks that core (`load_pending`, its
`CHORES` bit, a wake SGI). CPU caps are atomics. A core that makes progress
wakes a napping core only if that core has a thread parked until progress
(`WANTS`) or lifecycle work. Still to do in this stage: the decisions'
proof (`src/sched.rs`, below).


Split `Sched` into one per core, reached only by that core: its threads,
their timing, its run queue. The pins are the partition, so the thread
table splits with them. `SCHED` goes.

What still crosses cores becomes a message on the receiver's inbox,
followed by the wake SGI. One inbox per core rather than a ring per pair
of cores (n(n-1) rings: about 4000 at 64 cores): any core may write to it,
only its own core reads it. A writer claims a slot with one atomic add on
the inbox's tail (`ldadd`), writes it and publishes it by the slot's
sequence number; the reader takes slots in order while they are
published, and never spins on one that is claimed but not yet published
(under KVM the writer's vCPU may be descheduled there): it goes back to
its own work and looks again next pass. Verified beside `spsc.rs` and
`workq.rs` in `verus-multicore`: each slot written by exactly one claimant,
read once, in order, nothing lost. What crosses cores:

* a container killed or restarted from another core (`kill`, then the
  target core reaps),
* progress that may unblock a thread on another core (today `wake_mask`),
* a lambda start for a connection that arrived elsewhere.

Tenant CPU caps span cores: each core counts its own use against a
per-core slice of the tenant's budget, settled at each window (no shared
counter on the hot path).

Proof: the scheduler's decisions move out of `core.rs` into a verified
`src/sched.rs`: which thread runs next (round robin over able threads, so
every able thread runs within a bounded number of turns), when a core may
sleep and until when (no lost wake-up: a message posted before the core
naps is seen before it sleeps), CPU caps (a tenant never runs past its
budget by more than one tick per core). The loop in `core.rs` only calls
it, as it calls `threads.rs` today. Covers today's `sched` and
`threadglue` entries in `assurance.toml`.

### 3. Per-core process state: the big lock goes

Where the lock goes now (`lockstats=on`, `LOCKSTATS=1 bench/vm.sh`; QEMU
TCG, two web servers with their `netd`s on two cores, 16 connections
each, about 6,000 requests a second in all). Per core, every 10 s: the
lock is held about 3.1 s and waited for about 1.7 s. Of the time it is
held:

| Held by | Share | Calls a second |
|---|---:|---:|
| `netd` asking for its next message (`0x1000`) | 25% | 25,700 |
| `netd` sending a frame or socket update (`0x1001`) | 38% | 18,300 |
| the app's `writev` (66) | 21% | 6,100 |
| the app's `recvfrom` (207) | 13% | 6,100 |
| `epoll_wait` (22), everything else | 3% | |

So the first thing out of the lock is the channel between a `netd` and
the core, both ways (63%); the app's socket calls next (34%). A `netd`
asks for a message about four times a request, and every ask polls the
card under the lock. Order within this stage:

* **3a. The `netd` inbox off the lock.** Each `netd`'s inbox becomes a
  ring its own core reads with no lock. Its producers (the core polling
  the card, an app's socket call) are serialized by `BKL` for now, so it
  is a single-producer ring (the verified SPSC ring). An ask that finds a
  message takes no lock; only an empty one goes on to poll the card.
  *Done.* The ring is `netstack::Inbox` (256 slots, the design of the
  verified ring, proof still to do); what does not fit waits in an
  overflow under the lock, in order. Measured as above: of about 265,000
  asks in 10 s, 252,000 found a message and took no lock; the lock's
  sections per core fell from about 290,000 to 168,000, and the asks'
  share of the time it is held from 25% to 9%. Requests a second moved
  only a little (2 cores: 6,550 to 6,790; 1 core: unchanged), because
  `netd`'s sends and the app's socket calls still hold it.

  What holds the lock after 3a (same setup, with the time inside `netd`'s
  sends split by kind): sending a frame on the card, about 30 µs each
  under QEMU (54,000 frames, 1.6 s of the 2.9 s `netd`'s sends hold it);
  socket updates are cheap (0.15 s). Most of a frame's cost is QEMU
  emulating the card (the notify that hands it over), so it is far
  smaller under KVM. Two shortcuts were tried and dropped: app socket
  calls not polling the card (fewer polls left frames waiting: 6,790 to
  5,970 requests a second on 2 cores) and ringing the card's doorbell
  after the lock is let go (2 cores fell to 3,600). The card leaves the
  lock in stage 4/5, which first needs the port table without a lock
  (`netd`'s sends are checked against it, `netown::netd_egress`).
* **3c. Process records per core** (this step, done): each process's
  `linux::Proc` (descriptors, files, memory map, arguments) moves out of
  `Core` into `PROCS`, a `percore::PerProc` its own core reaches with no
  lock. A system call takes `BKL` only when it reaches the network, the
  logs, the entropy device or a volume (`Big`, taken on first use); the
  logs, entropy device and volumes ask for a `Held` token made from the
  guard. The thread calls (clone, futex, sleeps, gettid, getpid, getcpu)
  and the calls on the process's own memory, files, eventfds and epoll
  lists take no lock. `Core.procs` keeps what other cores read (whether a
  process is a TCP server, whom it serves, the ports it may hold).
* **3b. Socket records per core.** A socket's record (state, receive
  queue, send credit) belongs to its process's core, so the app's socket
  calls and `netd`'s socket updates (both on that core) take no lock.
  Only frames to the card and the port table stay shared.

  *Step 1, done: frames in without the lock.* Looking at the card was
  36% of the time the lock is held (two web servers on two cores: 1.07 s
  of 2.97 s per 10 s, about 6 looks per request, most finding nothing).
  Now a network call looks before it takes the lock (`poll_card`, once
  per call: its polls under the lock skip the card), and so does a `netd`
  that finds its inbox empty. Each TCP segment goes straight to its
  server's inbox, routed by lock-free copies of the port table and of the
  verified routing (`PORT_OWNER`, `ROUTE`), in the order the card gave
  them (the core still holds the card); since UDP moved into the apps
  (December 2026) each UDP datagram goes the same way, by the copy
  `UDP_OWNER` of the UDP port table. The inbox has many producers now
  (Vyukov's bounded queue: a compare-and-swap to claim a slot, a sequence
  number to publish it), since any core may fill it. ARP, ICMP and
  fragments wait in the core's stash for the stack under the lock, which
  takes them at once. Measured (QEMU TCG, two web servers on two cores,
  `LOCKSTATS=1`, per 10 s, the same number of requests): the lock held
  3.44 s, now 2.19 s (-36%); waited for 0.94 s, now 0.62 s. Requests a
  second are even under TCG (five paired runs of 15 s: 1 core 6,029 and
  5,943; 2 cores 6,169 and 6,209): what limits them there is QEMU
  emulating the card, not the lock. Two bugs found on the way: what a
  lock-free path allocates must come from the core's arena, not the
  calling container's (stage 4's copy into a busy card's ring had this
  too); and a call that already held the lock must still look at the card
  under it (the fuzzer's canary slowed to seconds a request).

  *Step 2, dropped:* the socket records themselves. TCP moves into each
  app (smoltcp linked in, no `netd`), so the records go with it; that work
  has a thread of its own.

**The heap without its lock (done).** Every allocation on every core took
the heap's spinlock: about 2.1 million times per 10 s with two web
servers on two cores (fifteen times as often as `BKL`), 3.4% of them
finding it taken. Now (`guest/rt.rs`) a container's arena belongs to its
home core (`rt::set_home`, from boot's placement): only that core
allocates from it, with no lock. The core's own allocations come from a
cache per core, 64 KiB chunks taken from the core's pool under the lock
and then carved by that core alone. A block freed on a core that does not
own it goes on its owner's list of remote frees (a lock-free stack), and
the owner takes them back on its next allocation. The lock is left for the
pool (chunks, the core's blocks of 64 KiB and more, boot), the verified
reserve, and boot's set-up. Measured (QEMU TCG, five paired runs of 15 s
against main): two web servers on 1 core 5,346 to 5,678 requests a second
(+6%), on 2 cores 5,867 to 5,930 (+1%, within noise); the system call
micro-benchmarks unchanged once the host's own speed (`cpu_single`) is
taken out. No allocation for a container away from its home in any test
(`lockstats` counts them).

**The logs without the lock (done).** Each process's log is a ring any
core appends to and LOGS reads with no lock: a writer claims its range of
byte numbers with one `fetch_add`, writes the bytes, and publishes them in
order; a reader drops whatever a writer may have overwritten while it
copied. A process's writes to stdout and stderr no longer take `BKL` (the
serial console keeps its own leaf lock).

**The lifecycle, verified (done).** The restart logic in `core.rs`
(ending, restarts, backoff, trial and rollback, the wait for the heap and
the wipe, a lambda's wait for a connection) is now one verified state
machine, `src/life.rs`: running, ending, backing off, reloading, held,
done. A container goes to be reloaded only from a call that has just found
no thread of it left in the verified thread table (or from backing off,
entered the same way), and the core asks `may_load`, which checks the
table again, before it wipes or loads its memory; a crash loop waits its
backoff, and a restart never passes `restarts=N`.

**The chunk table per process (done).** One table of every 2 MiB chunk
of a 4 TiB machine (two million entries, about 4 MiB of the core's heap)
under `BKL`, with a pass over all of it on every restart (every lambda
request), became one small table per process: the chunks of its own
region, reached only by its home core (`REGIONS`, a `percore::PerProc`),
with no lock. Verified (`src/chunks.rs`): a table holds only chunks of its
region, and boot accepts the layout only if no two regions share a chunk
(`all_apart`), so no chunk has two owners; zero on transfer as before. A
restart's release and wipe no longer need the lock (they still run inside
its section until the rest of the lifecycle leaves it). Measured (QEMU TCG,
two lambda copies on two cores, every request a restart, three paired
runs of 10 s): 19.2, 17.8, 20.3 requests a second before, 21.6, 20.8, 22.1
after (+12%).

**Where the lock stands after `netd` went (#190).** Two web servers on
two cores, each running its own TCP (QEMU TCG, `LOCKSTATS=1`, 10 s, 7,730
requests a second): `BKL` taken in about 2,000 sections, held 34 ms in all
(0.2% of the two cores' time) and waited for 4 ms. Almost all of it is the
scheduler's own sections ("not a call": an idle core looking at the card,
lifecycle chores); the calls that take it are a server binding its ports
(`0x1002`) and the odd file call. The lock no longer limits throughput.

**Idle cores take no lock (after #228).** A core with nothing to run, and
not the card's home, used to take `BKL` just to choose how long to sleep
(`sleep`): under a lambda pool that was about 12,000 sections per core in
10 s, nearly all of the lock's traffic. It now reads what it needs without
it: its own thread table, the card's home (`NET_HOME`, set at boot), and
when its processes' backoffs end and whether one is being reloaded
(`LIFE_AT`, `LIFE_RELOAD`, which `note_chores` publishes at the end of every
section under the lock). A core that has a memory wipe to do still takes it (`idle`). Four cores serving a lambda pool under
QEMU: the three cores that are not the card's home took the lock 3 to 4
times in 10 s, from about 12,000.

**The card's home core idles with no lock too.** It looks at the card with
the card's own busy flag (`netstack::poll_card_if_free`: TCP segments go
straight to their servers' inboxes), asks it for an interrupt and rechecks
(`netstack::watch_card`), and sleeps as the others do (`sleep`: `WATCHER`,
`NET_IRQ`, `NET_PRESENT` are statics set at boot). It takes the lock only
when a frame came that needs the stack (ARP, ICMP, fragments: `netstack::stashed`).
Same run: 3 to 4 sections per core in 10 s, 17,000 on the card's home core
before. What still takes `BKL` is the calls that reach the stack (claiming
and releasing ports, TCP or UDP), getrandom, the volumes, and lifecycle work (`chores`, a
container ending).

Still to do in 3c: the lifecycle state off `BKL`. It sits in `Core.procs`
because a restart also drops the process's sockets in the network stack,
still under the lock (and being reshaped by TCP moving into the apps).

`Core.procs` and everything per process move into a per-core `Local`:
records, lifecycle, logs, scratch, sockets, epoll, overlays, the `netd`
channel. A system call takes no lock: its core owns everything it
touches. The heap becomes an arena per core.

What still needs another core goes by message: the control task's LOAD
into a process on another core, a `netd` restart that resets its served
apps' connections, a lambda connection.

Proof: the process lifecycle becomes a verified state machine
(`src/life.rs`): running, ending, quiet, wiping, backing off, restarting;
memory is reloaded or wiped only once the task is quiet (from
`threads.rs`), a restart only after its backoff, never past
`restarts=N`. The per-container heap shares move under proof with the
arena (`src/heap.rs`, `pages.rs`). Covers `watchdog`, `arenas`, `lock`.

### 4. Shared tables without a lock

**Done first: the network card and `netd`'s frames.** The card leaves the
lock (`guest/card.rs`). With one queue pair only one core can drive it at
a time, so the cores take turns without waiting: a core that finds it free
(one swap) puts its frame straight on, after any frames waiting; one that
finds it taken copies the frame into a ring of its own (64 slots, single
producer) and goes on, and the core that has the card sends those too and
looks again after it lets it go. Nobody spins on the card. A TCP server's
frames (`0x1001`, kind 1) then go out with no lock at all: the verified
parse (`netown::netd_frame_kind`, with `netd_egress`'s rule in its
`ensures`) and lock-free copies of the port table and of whom each server
serves (`PORT_OWNER`, `SERVES`), written under `BKL` after each change to
the verified tables. Its socket updates still take the lock (stage 3b).

Measured (QEMU TCG, `bench.sh`, two web servers on two cores, 16
connections each, 15 s, four runs each, against 3c): 2 cores 5,713 to
6,185 requests a second (+8%); 1 core even (5,678 and 5,650). With
`LOCKSTATS=1`, 2 cores, per 10 s: `netd`'s sends held the lock 1,845 ms
(108,600 sections), now 294 ms (82,000 socket updates; 40,900 frames went
out with no lock); the time cores waited for the lock fell from 1.9 s to
0.9 s. The lock is now held longest by the app's `writev` and `recvfrom`
(1.3 s and 0.9 s, which poll the card and queue for `netd`): stage 3b. A
first version scanned all 64 cores' rings on every send and cost 7% on
one core; a bit per core with frames waiting fixed it.

Still to do here:

* Ports: the lock-free copy (`PORT_OWNER`) becomes the table itself, one
  atomic owner word per port; bind is a compare-and-swap from
  free to the binding process, release a swap back, both verified with
  Verus's atomic invariants (`vstd::atomic_ghost`), and the allow-list
  check still `policy.rs`.
* Memory chunks: changed only by core 0; other cores ask by message.
* Tenants, envelopes, image slots: written once at boot, then read-only
  (`ro_table`).
* The few lock-free primitives get a litmus check against Arm's memory
  model, as `tests/tlb_litmus.py` does for the TLB shootdown.

### 5. The network card per core

* Multiqueue virtio-net (`VIRTIO_NET_F_MQ`) and ENA: a transmit queue per
  core, owned by that core, no lock.
* A receive queue per core. Cards spread flows by a hash, not by our port
  owner, so each core reads its own queue, looks the destination up in the
  verified port table, and hands a frame for another core's process to that
  core over the SPSC ring. Where a card can steer by destination port
  (flow director, n-tuple filters), steer by the port owner's core instead
  and skip the hand-off.
* Card setup, resets and interrupt routing stay with one core.
* Proof: the multiqueue setup in the verified drivers (`net.rs`, `ena.rs`,
  `virtq.rs` already prove one queue pair); the hand-off is the verified
  SPSC ring; the routing decision is `netown.rs`'s.

### 5b. Replicas: one service on several cores

No multicore threading means a service uses more cores by running more
copies. Instances are declared ahead of time, not started on demand:
memory is reserved per copy anyway (no overcommit, 16 process slots fixed
at boot), and an idle copy only sleeps in `epoll`, so starting copies late
would only put a cold start in front of the burst that asked for them.

* `replicas=N` on a service: N copies, each pinned to a core of its own,
  sharing one port as a port group in the verified port table (only
  copies of the same image and tenant, as a lambda pool today).
* Work is divided by connection: the card hashes a flow to a core's
  receive queue (stage 5) and that core gives it to its own replica, so a
  connection never crosses cores. A replica whose backlog is full spills
  new connections to another core's replica over the SPSC ring.
* Each replica has its own accept backlog, so the queue grows with N. The
  backlog stops depending on `conns=` (today half of it, 4 to 128, so 6 by
  default); a full backlog still drops the SYN for the client to retry.
* Proof: the port group in `policy.rs` (a connection reaches only a copy
  of the group, of the port's tenant), the spill on the verified ring.

### Benchmarks before proofs

Each choice below is built unverified first and measured; the proof
follows for the one kept (it must be one that can be proven: bounded
queues, no unbounded spinning). Measured on the Pi 5 under KVM
(`bench/kvm`), N web servers with their `netd`s on N cores, 1 to 4 cores:

1. **Pool with work stealing** (before stage 1, `0c05f96`): the baseline.
2. **Pinned, no forwarding** (stages 1 and 2): a connection is served on
   the core the card's hash gives it.
3. **Pinned, with overflow forwarding by the power of two choices (P2C)**:
   thread-per-core and shared-nothing as in 2, but when the core a
   connection arrives on is overloaded (its replica's backlog past a
   mark, or its run queue long: a noisy neighbour), it picks two other
   cores holding replicas at random and forwards to the less loaded one
   over a bounded queue. If both are past the mark too, it sheds the
   connection (the SYN is dropped for the client to retry) rather than
   queue it. Keeps cache locality (no stealing of running tasks, only new
   connections move) and cuts the p99 a busy core would otherwise add.
4. **The forwarding queue itself**: one MPSC inbox per core (above)
   against SPSC rings to a few peers. Each core gets K peers (K = 4, a
   fixed random graph, so overload spreads across the machine in a few
   hops) and an SPSC ring to each; P2C draws its two choices from them.
   At 192 cores that is 768 rings rather than about 36,000 for every
   pair, each the verified SPSC ring with no compare-and-swap. A core whose
   whole neighbourhood is past the mark sheds.

**Dispatch models as options.** Several of these can stay, chosen per
service (`dispatch=local`, `dispatch=p2c`, ...), since workloads differ.
The proofs do not depend on which core a policy picks: they cover what any
policy may do (forward only to a replica of the same service and tenant,
through a verified bounded queue, onto a core that replica is pinned to).
Which core is a choice of speed, not of safety, so a new model is new
policy code, not new proofs. Not an option: one process's threads on
several cores (the old pool), which would break the pinning everything
here rests on.

**Async within a process.** A pinned process still serves many requests
at once: an async server (tokio, say) interleaves them on its core, one
running while the others wait on the network. One process gets at most
one core's CPU; a CPU-heavy request delays the others in it, which is what
replicas and P2C are for.

What to report: requests a second and p50/p99/p99.9 per core count, with
and without one noisy neighbour (a process spinning on one of the cores).

### 6a. TCP inside the app: no netd (decided 2026-12-10)

The apps the core runs are HTTP servers and load generators, never
ordinary socket programs that need a shared TCP server, so `netd` goes:
each app runs its own TCP, as a library OS (DPDK, Seastar). Before, a
request went from the app to the core, to its `netd` (another process on
the same core), back to the core and to the app, a copy at each step.

* **First step.** An app started with `tcp=own` gets the frames for its
  ports straight in its inbox (`poll_card`, no lock). It takes them in batches (`0x1004`, no lock) and sends its own
  (`0x1005`, no lock), each checked by the verified `app_frame_kind`: our
  ARP, or TCP from a port it holds, and a connection opened only to a
  destination on its `out=` list. It waits on a descriptor of its own
  (`0x1006`, readable while frames wait) beside its other descriptors, so
  an epoll set that watches only its own takes no lock. Local ports for
  outgoing connections come a block of 1,024 at a time (`0x1007`, the
  verified `PortBlocks`), so a load generator opens a connection with no
  call to the core.
* **The library**: `guest/linux/apptcp`, smoltcp behind the libc socket
  calls (socket, accept4, read, write, epoll, poll, select and the rest),
  linked into the program ahead of musl. Rust programs depend on it; C
  programs (CPython, QuickJS) link `libapptcp.a`. Nothing else in the
  program changes.
* Measured (QEMU TCG, the tokio web server, wrk with 16 connections for
  15 s, one run each): 1 core 4,792 req/s with `netd`, 5,696 with its own
  TCP; 2 cores 3,677 and 7,195. Under TCG the emulated card limits both.
  Under KVM on the Pi 5 (tap + vhost-net, wrk): one server on one core
  70,513 req/s with `netd` and 114,359 with its own TCP at 16 connections
  (p99 0.24 and 0.15 ms); at 64 connections 75,951 and 92,122, but p99
  0.65 against 1.33 ms.
* **Done**: CPython and QuickJS run on it (`guest/apptcp.sh`). Lambda
  pools are port groups: the copies of one tenant's lambda task share its
  port, the core gives each connection to a copy that listens by a hash of
  the client's address and port (verified `netown::Groups`, `tcp_target`),
  and a copy keeps its memory between requests (it was wiped after every
  connection, about 10 ms each on KVM). `netd`, the core's TCP socket
  records and the messages between them are gone. Stage 6 becomes rings
  between the core and each app.

### 6. Zero-copy networking

* Received frames land in buffers the card fills and the app they are for
  reads in place: buffers from that container's own chunks, mapped into
  it. Transmit the same way in reverse. In place of the batch calls
  (`0x1004`, `0x1005`), an rx and a tx ring shared between the core and
  each app.
* Proof: the page-table proofs gain a ring region mapped into exactly one
  app and the core and nothing else (`mmu.rs`); a buffer is in
  exactly one owner's hands at a time (the ownership tokens `virtq.rs`
  already uses for the device).

### 7. The rest of the proof coverage

Done so far: the network card's per-core send rings are the verified
SPSC ring (`src/spsc.rs`, brought over from `verus-multicore`, with its
FIFO theorem); what stays trusted in `card.rs` is the hand-over of the
card (`busy`) and the pending bits. The heap's lists of remote frees are a verified
lock-free stack (`src/rfree.rs`): a freed block's link is written while
its pusher still holds the block's permission and is never touched after
the compare-and-swap that publishes it, and the owner's walk after its
one swap visits every published block once and ends (no cycle). Trusted
in `rt.rs`: making each freed block's permission, which rests on the
allocator's own bookkeeping.

The memory syscalls' page ranges are proven too (`PageMap::page_span`,
`perm_at_addr`: every page `set_pages` changes is a whole page of the window
below the scratch region). So is the wipe's placement (`mmu::wipe_at`: the
bytes written are exactly the physical range asked for, inside one unit of
one process's own window); what stays trusted in `zero_phys` is the write
and the tables that map unit `i` of a window to machine unit `first + i`.

What is left outside proof today and is not TCP, a driver's glue or the
system call glue: the table install (`ttbr`: copying the descriptors and
calling the TLB routine), secondary start and idle wake (`smp`), and the
checksum *builder* (`udp::build`, tested by the boot self-test). The
checksum that matters, the check on every frame that arrives, is proven
against RFC 1071's definition (`sum16`, `sum_ok`, `sum_words`); since UDP
moved into the apps (#239) the builder is used only by self-tests. Each
of the others gets a proof in Verus or, for assembly, in
`tests/asm_proof.py`'s style, if it turns out to be worth it: both are
small and run once at boot or on a wake, with the failure modes already
covered by the tests (`threads.sh` on four and twenty cores).
