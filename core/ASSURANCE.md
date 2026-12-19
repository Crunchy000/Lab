# What is assured, and how

A map of every claim this project makes about its isolation core and the
container workloads it runs, with how each one is checked. "Proven" means
machine-checked by Verus for all inputs; "tested" means exercised by a script
under QEMU and checked from the host; "trusted" means assumed.

The same map as a component diagram: [ASSURANCE-DIAGRAM.md](ASSURANCE-DIAGRAM.md)
(generated from `assurance.toml`; update it in the PR that changes a claim).
The design properties behind the proven claims, in plain words:
[PROVEN.md](PROVEN.md).

**Since December 2026 the core has no Linux layer.** Every task is on the
capability ABI (`svc #2`, [CAPABI.md](CAPABI.md)); the Linux calls (`svc #0`),
the native calls (`svc #1`), the vDSO, the socket and epoll layer, clone,
the writable file overlay and the per-process `/data` volumes are gone from
the core. Rows below about those (the x86-64 Linux translation in
`src/abi_x86.rs`, the native device calls, persistent volumes, the overlay's
disk limits) are proofs of code the core no longer runs on that path; they
stand until those modules are retired with the proofs that cover them.
Tests and results that name a Linux program (tokio, musl, CPython's own
HTTP server, `persist.sh`, `region.sh`) were run on the Linux layer and are
history; the apps behind them (sqlrep, objstore, edge) are to fix
(ROADMAP.md).

## Proven (Verus, `./verify.sh --verify`)

| Claim | Where |
|---|---|
| For every one of the 2^32 virtual addresses, a process's page tables let EL0 reach only that process's own memory units (1 to 14 of 64 MiB, its window), and nothing past the end of its window: nothing of the core, the devices or any other process | `src/mmu.rs`: `lemma_isolated`, `lemma_app_reach` |
| The boot's plan gives each process its own range of the machine's units, all inside one run of the RAM the firmware gives (above 4 GiB too, below the 2^40 physical addresses the tables hold); processes given different ranges share no unit, and every unit lies above the core's memory | `plan_units` (`in_runs`), `unit_bases`, `lemma_ranges_apart`, `lemma_unit_region_ok` |
| **With process p's tables, nothing EL0 can read, write or execute is in any unit of another process q, in the core, or in the device window** | `lemma_no_cross_process` |
| The core never executes app memory (no return-to-user attacks), and device memory is never executable | `isolated` |
| **Page map (W^X).** Inside its window each 4 KiB page is exactly what the process's page map says: unmapped pages fault; mapped pages land on that page of its own region with read-only, read-write or read-execute access; no page is ever writable and executable. Unmapping or changing a page always updates its level-3 descriptor | `src/mmu.rs`: `PageMap` (`wf`, `set`, `range_ok`), `lemma_page`, `lemma_isolated` |
| Every pointer and length an app passes to the core is checked against its page map before the core touches memory: the core reads only pages the app can read and writes only pages the app can write; a length that wraps is refused; a buffer that runs into an unmapped or read-only page is refused | `src/sys.rs`: `read_user`, `write_user`, `clear_user`, `load_segment`; `PageMap::range_ok` |
| What the core touches on an app's behalf, the app could touch itself (no confused deputy) | `lemma_range` |
| **The same on x86-64** (the tables the x86-64 core installs). For x86-64's four-level tables, against a model of that processor's walk (the rights gathered over all four levels, SMEP, never-execute): the same policy `isolated`, for every one of the 2^64 virtual addresses; each page of the window is what the shared page map says; a checked buffer is one the app could touch itself; no process reaches another's units. The control register values the model assumes are decoded bit by bit | `src/mmu_x86.rs`: `lemma_isolated`, `lemma_app_reach`, `lemma_page`, `lemma_range`, `lemma_no_cross_process`, `lemma_ctlregs` |
| The virtio queues are memory safe: no descriptor is reused while the device owns it, chains are well formed, a hostile device's used-ring entries are refused | `src/virtq.rs` |
| The virtio 1.2 initialisation sequence is followed in order; the device is only used after DRIVER_OK | `src/hw.rs`, `src/blk.rs`, `src/net.rs`, `src/rng.rs` |
| The entropy device only ever writes inside the buffer it was given, and a length it makes up is rejected | `src/rng.rs` |
| **NVMe queues are memory safe.** A submission queue entry is never written while the controller may read it (from its doorbell until its completion is read); at most `size - 1` entries are the controller's at once; each command completes exactly once with its own buffer; a completion naming a slot out of range or not in flight is refused and stops the queue. Every Read and Write the controller sees is of namespace 1, inside it, in whole blocks, no larger than the controller's MDTS allows, with PRP1, PRP2 and (past two pages) the PRP list covering exactly the caller's buffer, page by page in order, and every write has Force Unit Access. The controller is disabled before its admin queue is set and enabled only after | `src/nvme.rs`: `Queue::submit`, `Queue::poll`, `NvmeDev::submit`, `io_ok`, `NvmeDev::init` |
| **ENA rings are memory safe.** On the AWS network card, a descriptor is never written while the card may read it (from its doorbell until its completion is read); at most `size - 1` are the card's at once; each buffer comes back exactly once, from the ring it was posted on; a completion naming a slot out of range or not in flight is refused and stops the ring. Every frame sent is one descriptor covering exactly the frame inside its buffer; every receive buffer is posted whole and holds a full frame; a received length is used only if it lies inside its buffer and the frame is whole. The card is reset before its admin queue is set, and a ring is used only once the card has named its doorbell | `src/ena.rs`: `Queue::submit`, `Queue::poll`, `EnaDev::tx_send`, `EnaDev::rx_post`, `EnaDev::rx_poll`, `tx_ok`, `rx_ok`, `EnaDev::init` |
| **Paths.** Every path the filesystem sees is absolute, with no `.`, no `..` and no empty component, whatever the app sends (so it cannot name anything outside the one root, and `..` at the root stays there) | `src/policy.rs`: `normalize`, `canon` |
| **Caps.** The overlay's byte and entry counts, a process's descriptors and streams, and the machine's sockets can never be pushed over their cap (no overflow, no underflow, a failed request changes nothing, give-backs are exact) | `policy.rs`: `Budget` |
| **Descriptors.** Any number the app passes as a file descriptor either names a slot inside the table or is refused; allocation hands out the lowest free slot | `policy.rs`: `fd_index`, `first_free` |
| **Ports.** One owner per TCP port, machine-wide; a port outside a process's allow-list is never granted when the process asks for it by number (an ephemeral UDP source port, 49152 and up, picked by the core for an app's unbound UDP socket, is granted regardless, so allow-listed containers can send DNS queries); a process can release only its own ports | `policy.rs`: `PortTable::claim`, `release` |
| **UDP/IP in the core.** Whatever bytes arrive from the wire, the parser never reads outside the frame; the payload it returns lies inside both the frame and the packet's own claimed length (lying length fields, short frames and too-small header lengths are refused); an accepted frame has a valid IPv4 header checksum, is not a fragment, is UDP and is addressed to us; the ports it reports are the ones in the bytes. The builder produces frames with exactly the requested length, ports, IP total length and payload | `src/udp.rs`: `parse`, `build`, `sum_words` |
| **ICMP and IP fragments.** Echo requests for us get a reply that returns exactly the request's data to the sender (and nothing is answered unless header and ICMP checksums are valid); port-unreachable messages quote only the offending header and 8 bytes; fragment reassembly writes only inside its fixed buffer whatever offsets and lengths are claimed, never overwrites a block already received (first fragment wins, so a later overlapping fragment cannot rewrite accepted data), and calls a datagram complete exactly when every block is there; fragmentation produces pieces at multiples of 8 that tile the payload, only the last without more-fragments | `src/ip.rs`: `parse_ip`, `echo_reply`, `port_unreachable`, `Reasm::add`, `frag_at` |
| **ARP and TCP routing.** An ARP request for our address is answered from bytes proven to be inside the frame; a TCP frame is routed by a destination port read from bytes proven to be inside a whole (unfragmented) packet with a valid IPv4 header and a TCP header that fits, so a frame reaches only the TCP server of the process that owns the port | `src/ip.rs`: `parse_arp`, `arp_reply`, `parse_tcp_route` |
| **Outgoing TCP only where allowed.** A process opens a TCP connection only to an address and port on its `out=` list (none without one), from a local port in the ephemeral range (49152 and up) that nobody held, now held by it until the socket is gone; no one else's port changes | `policy.rs`: `dest_allowed`, `PortTable::claim_ephemeral` |
| **Edge proxy routing (TLS passthrough, ECH).** For every byte string a client sends, the edge proxy's ClientHello parse never panics, reads outside its input or wraps, and buffers at most one TLS record; a server name it reads lies inside the record and inside the ClientHello, after its fixed fields, and is a valid host name of at most 253 bytes; an ECH `config_id` (RFC 9849) is the byte at its place in an outer `encrypted_client_hello` extension whose fields fill it exactly. The pool it picks depends only on the server name and ECH fields read (`selects`): the (outer name, `config_id`) rule, else the name rule, else the default; at most one pool per input, since the rule table never holds a (name, `config_id`) twice; an inner-type ECH extension on the wire is refused. The proxy holds no ECH key and decrypts nothing | `src/edge.rs`: `client_hello`, `Rules` (`add`, `lookup`, `lemma_one_pool`), `select`, `decide`, `lemma_selects_functional` |
| **Restart releases everything.** When a process ends or is restarted, no port is left in its name, and every other process's ports are untouched | `policy.rs`: `release_owner` |
| **Each task pinned to one core.** A task is pinned to one core (`pin`, only while it has no thread in any state), and `install` and `dispatch` act only on that core: every thread on a core is on the core its task is pinned to (invariant `pinned`). With one thread per core, two threads of one task are never on cores at the same time (`lemma_one_thread_per_task`): whatever a task's thread does in the core, no other thread of that task is doing it anywhere, and always on the same core. Each core keeps its own table, built at boot for the machine's one pinning (`for_core`): a task is pinned in its own core's table and no other (`lemma_tables_apart`), so no core needs another's table or a lock for it. There is no multicore threading; a program scales out by running more copies of it | `src/threads.rs`: invariant `pinned`, `pin`, `for_core`, `install`, `dispatch`, `lemma_one_thread_per_task`, `lemma_tables_apart` |
| **Many tasks per core, each under its own page tables.** Many tasks share a core, one after another. At any time at most one thread is on a core (running, or killed there and not yet reaped), and every thread on a core is a thread of the task whose page tables that core has installed (invariant `own_space`). A core's tables change only through `install`, and only when no thread is on it; `dispatch` puts a ready thread only on a core holding its own task's tables. Both decide "is this core free?" from one entry of a per-core record of the thread on it, which is proven exact (invariant `on_ok`: it names a thread only if that thread is on that core, and is empty only if none is), so they answer what a look at every thread would. With the page-table proofs (a task's tables reach only its own region, `lemma_no_cross_process`), a task never reaches the memory of another task on the same core, before or after it. Each task draws thread slots from its own range of 16, so it cannot use up another's | `src/threads.rs`: invariant `own_space`, `one_per_core` and `on_ok`, `install`, `dispatch`, `lemma_runs_in_own_space`, `lemma_shared_core`, `spawn_in` |
| **Futex isolation.** A futex wake or requeue changes only threads of the calling container that wait on exactly that address, and wakes at most the number asked (when it wakes fewer, none is left waiting there); every other thread, in this container or another, is untouched. Every container's window is at the same virtual address, so without this a wake in one container could wake another's | `threads.rs`: `wake`, `requeue` |
| **A killed container's threads stop.** After `kill`, none of its threads is ready, waiting or running: each is freed, or marked dying on the core it was on, and is never dispatched again. `quiet` is true exactly when it has no thread left in any state; the core wipes, reloads or releases a container's memory only then, so no thread of it can still run on another core | `threads.rs`: `kill`, `quiet`, `exit` |
| **Restarts, reloads and crash loops.** A container's lifecycle is a verified state machine (running, ending, backing off, reloading, done). It goes to be reloaded only from a call that has just asked the verified thread table (`quiet`) and found no thread of it left in any state, or from backing off, entered the same way; the core asks `may_load`, true only then and only while the table still says so, before it wipes or loads the container's memory. A restart after a crash loop waits `backoff_us(streak)` (nothing for the first 3 quick crashes in a row, then 1 s doubling to 60 s, unless `backoff=off`), and the wait ends only once its time has come (`due`). The restart count never passes `restarts=N`; a crash with none left changes nothing and ends the run. A program on trial is rolled back only if its slot kept the previous one, and its crash streak then starts over. Trusted: that the core asks `may_load` before a wipe or load, and starts a first thread only after `started` (`guest/core.rs`) | `src/life.rs`: `Life` (invariant `wf`, `restart`, `due`, `exited`, `load`, `may_load`, `started`), `backoff_us`; 8 mutants |
| **Memory is exclusive.** RAM is split into 2 MiB chunks. Each container has its own table of its own region's chunks, fixed at boot and reached only by its home core with no lock; a table holds only chunks of its region, and the boot check accepts a layout only if no two regions share a chunk, so each chunk is held by at most one container (`lemma_one_owner`). A chunk is mapped only into the container holding it, and a container that ends frees all of its chunks and touches no one else's. Fragmentation stays inside the container (no lending for now). Trusted: that each table is made from the layout the check accepted (`guest/core.rs`, boot) | `chunks.rs`: `Region` (`claim`, `may_map`, `release`, `lemma_one_owner`), `all_apart`; 9 mutants |
| **Zero on transfer.** A chunk is handed to a container only when its memory is all zeros at that moment; a released chunk is never treated as clean, so it is wiped before anyone gets it again. Memory is modelled as ghost state (`Ram::z`), and the one trusted step that makes a chunk zero is a `memset` (`zero_phys` in `guest/core.rs`) | `chunks.rs`: `Region::claim`, invariant `wf` |
| **Page pool (for clones).** Each base template's pool is whole units no process was given at boot (`apart_from`, checked at boot by `pools_setup`), split into 4 KiB frames. Each frame is free or has one owner, and the free list is exactly the free frames, each once. `alloc` hands out only a free frame and changes no other; `free` takes back only the caller's own; `reclaim` frees exactly one owner's frames. Two frames never share a byte and each lies inside the pool's units (`lemma_frames_apart`, `lemma_in_pool`). `alloc_zeroed` hands a frame over only once it is all zeros; plain `alloc` is for a caller that overwrites the whole frame. Trusted: the wipe (`zero_phys`), as for chunks | `frames.rs`: `Pool` (`alloc`, `alloc_zeroed`, `free`, `reclaim`, `wf`), `apart_from`; 9 mutants |
| **Clones of a frozen template.** A template (`template=`) freezes itself; each clone slot (`clone_of=`) runs from it, one run after another (`guest/clone.sh`), or, for a capability template, one run per connection (`clone_take`). Every clone slot and layer that starts from one base template takes its pages from that base's pool (`pool=` on the base), under the pool's own lock, on any core; each frame has one owner, so what one slot gives back the next may take, filled before it is mapped. A layer's `pool=` is the most each of its clones may hold at once (`quota`), in MiB. A clone's window is its template's. Its tables map each page either to the template's page, read-only to both the clone and the core whatever the page's permission, or to the clone's own frame for that page with its permission (`cpte`; `lemma_page_c`, and `lemma_isolated_c` for all 2^32 addresses under `isolated_c`). So anything a clone can write is a frame of its own (`lemma_reach_c`). `holds` links a clone's map to its core's pool: every frame the map uses is one the clone owns there, no two pages share one, and it owns no other. `spawn`, `cow` and `discard` keep it. `cow` maps a frame only after it is filled with the template's page, and after `discard` the clone owns no frame and its map is the template's again. A clone's memory map record starts as its template's where it froze (`Mm::copy`: the same break and the same pages handed out). **Layers**: a clone slot that is a template too (`clone_of=` and `template=`) sets itself up further and freezes again, keeping its own frames; its clones (`spawn_layer`, `layer_of`) map each page to their own frame, or else to the frame the layer left there (`low`), or else to the base's page, the last two read-only to the clone and the core (`cpte`, `isolated_c`, `lemma_reach_c`); `discard` gives back only the clone's own frames and leaves `low` alone. Another tenant's layer may start only from a template marked `shared=1`, whose command line names no `/secrets` and no listener; a layer starts with its own arguments and its own listeners (`become_layer`), granted only to it and copied to its clone slots. Trusted: the fill (`cow_fill`, a 4 KiB copy through the clone's window), that the core breaks a page before it writes it for the clone (`cow_prep`, in `sys.rs`'s raw writes), and that the core changes a clone's frames only through `clones.rs` | `mmu.rs`: `cpte`, `isolated_c`, `lemma_page_c`, `lemma_isolated_c`, `lemma_reach_c`, `layer_of`; `clones.rs`: `holds`, `spawn`, `spawn_layer`, `cow`, `discard`; 10 mutants |
| **An app cannot spoof.** Every frame an app hands the core to send is parsed by verified code: never out of bounds; a frame goes on the wire only with our own source MAC and, for IPv4, our own address, or, for ARP, our own MAC and address as sender, so a compromised app cannot impersonate another host or poison ARP | `egress.rs`: `frame_ok` |
| **EL0 entry and exit.** For every saved context and every register value, `run_user` enters EL0 with exactly that context's registers (x0-x30, SP_EL0, PC, NZCV, FPCR, FPSR, q0-q31, TPIDR_EL0) and only NZCV from the saved SPSR (so it always lands in EL0t, AArch64, IRQs unmasked); a syscall, fault or IRQ saves every app register into its context and returns to the core with the core's callee-saved registers, stack pointer and FPCR as they were, writing nothing outside the context and its own frame; every other vector stops the machine. Checked on the machine code of the linked binary (decoded by Capstone, run symbolically, proved by Z3), not on the source; deleting any one of its 174 instructions is caught. All of it is proved for a stack pointer that is a multiple of 16 on entry, and the same script checks on the binary that the one every core starts with is (S0: the two addresses it is made from, and that each start-up stub sets it from its address in one instruction and nowhere else; moving either address 8 bytes or removing any of the 6 instructions is caught) | `tests/asm_proof.py` (PR CI; `--mutants` nightly), asm in `guest/asm/` |
| **Branch history cleared on every entry from EL0 (Spectre-BHB).** The core has seven vector tables, identical but for their two entries from EL0, and each core installs the one its design needs (`user::init`, from MIDR and the ID registers through `nospec::bhb`, which follows Linux's lists): none where the processor reports ECBHB or CSV2_3 or is in order, `CLRBHB; ISB` where it has FEAT_CLRBHB, else Arm's loop of k taken branches then `DSB NSH; ISB` for its design (8: A57, A72; 24: A76, N1; 32: V1, N2, A78; 38: A715, A720; 132: V2, X3, and any core not on the list). For every table: E1-E3 and X1-X3 hold as above, every other vector reaches `core_fault`, and before the entry reaches `trap_sync` or `trap_irq` (before any branch out of the entry) it executes at least k taken branches and then `dsb nsh; isb`, or `clrbhb; isb` (B1); each of the entries' 98 instructions replaced by a nop is noticed | `tests/asm_proof.py` (B1, `--mutants` nightly); which table for which core: `unit/src/tests/nospec.rs`, `guest/speculation.sh` |
| **MMU enable, table switch, TLB invalidation.** `mmu_enable` writes exactly `MAIR_EL1`, `TCR_EL1` and `TTBR0_EL1` with the values Verus shows decode to what `mmu::walk` assumes (`lemma_sysregs`), then runs `dsb ish; tlbi vmalle1; dsb ish; isb` before the one write to `SCTLR_EL1`, which sets exactly M, C and I and clears exactly WXN, A and DSSBS (so every exception into the core runs with speculative store bypass off). `ttbr_switch` writes `TTBR0_EL1` then flushes this core's TLB. `tlb_inval_page` and `tlb_inval_all` order the table stores before a broadcast invalidation and wait for it. Each returns to its caller, changes no register but the scratch `x3`, touches no memory. Core 0 (in `_start`, before its first store, with the boot map `BOOT_L1`) and every secondary core call the same routine; the boot map's bytes in the binary are exactly `mmu::build`'s device and core-region descriptors (`DEV_BLOCK`, `CORE_FLAGS` blocks), so core 0's later `ttbr_switch` onto process 0's tables changes no translation it uses | `tests/mmu_asm_proof.py` (every instruction nopped in turn must fail the proof); `src/mmu.rs`: `lemma_sysregs` |
| **Ring 3 entry and exit on x86-64.** For every saved context and every register value, `run_user` gives `iretq` a frame that can only land in ring 3: the two user segments as constants, the context's arithmetic and direction flags and nothing else of its flags (interrupts on, I/O privilege 0, no trap or nested-task flag), its stack pointer, and its instruction pointer made canonical so the `iretq` cannot fault in ring 0; the registers and the x87/SSE state are the context's, the one MSR written is the FS base (made canonical), and the program's GS base is the active one. A `syscall`, and an interrupt or exception through each of the 256 stubs, saves every register of the program into its context (with the vector, error code and CR2) and returns to the core's Rust with the callee-saved registers and stack pointer as they were, the core's GS base active and **the direction flag clear whatever the program left in it**, writing nothing outside the context, its own stack and three fields of the core's record. An interrupt taken while the core itself ran leaves its vector for the core and returns with every register as it was and interrupts off; an exception there reaches `core_fault`; an NMI changes nothing and never touches GS. Checked on the machine code of the linked binary (Capstone, Z3), for all 256 vectors; replacing any one of its 906 instructions by nops is caught. Writing it down found a hole: an interrupt carried a program's direction flag into the core (fixed in #222, and now an obligation) | `tests/asm_proof_x86.py --mutants` (PR CI), `guest/asm/x86_user.S` |
| **Table switch and TLB on x86-64, and who else could undo them.** `cr3_switch` writes CR3 once with exactly its argument; `tlb_inval_page` runs `invlpg` once on exactly its argument; `tlb_inval_all` reloads CR3 with its own value; each returns to its caller, changes no other register, MSR or GS base and writes no memory. Then every instruction of the binary is read (104,394 when this was written; a core's first instructions as 32-bit and 16-bit code) and the ones that write CR0, CR3, CR4 or an MSR or run `invlpg` are counted by function against a table: CR3 is written only by those two routines once a core is past its first instructions, `invlpg` only by the third, CR0 and CR4 only in the first instructions and in `user::cpu_setup`, and nothing runs `invpcid`, `lmsw`, `clts`, `xsetbv` or writes CR8. The values of CR0, CR4 and EFER themselves are not proved on the binary: `cpu_setup` sets `mmu_x86::CR0_SET`, `CR4_SET`, `CR4_CLR` and `EFER_SET` and reads the three registers back from the processor on every core at every boot, refusing to go on if they differ. Which MSR each `wrmsr` outside `run_user` writes is not checked either | `tests/mmu_asm_proof_x86.py --mutants` (PR CI; each of the 7 instructions as a nop and each of the 25 counts changed by one must fail), `guest/asm/x86_mmu.S` |
| **The TLB shootdown reaches threads on other cores.** In Arm's own axiomatic model of translation and TLB maintenance (herd7 `Variant=vmsa`, every execution enumerated), with the exact `tlb_inval_page` and `tlb_inval_all` sequences the binary proof pins (the script checks they match), after the core stores an invalid descriptor and runs the routine on one core: a thread of the same container on another core that has heard of the unmap (an acquire load of a flag set afterwards) faults on its next access to the page; a thread with no synchronisation never reads data the core then puts in the frame through another mapping; and its store never lands in the frame after the core has wiped it. Each test is also run with no maintenance, where the bad outcome must be possible. Dropping `dsb ishst`, the `tlbi` or the `dsb ish` makes each bad outcome possible; the final `isb` is not needed for these (it orders this core's own later accesses) | `tests/tlb_litmus.py` (PR CI, `--mutants`; herdtools7 pinned) |
| **The assembly proof's instruction semantics match Arm's own model.** Each of the 123 distinct instruction words in the entry/exit code is run through Isla on the Armv8.5-A Sail model (generated from Arm's ASL), at EL1 on `SP_EL1` with FP/SIMD enabled and the MMU off, for every register and memory value and every path that completes without an exception. Every register and memory write the model makes equals the hand-written version's, and neither writes anything the other does not. `eret` is checked directly: with an SPSR holding only NZCV, it lands at the PC in `ELR_EL1` at EL0t, AArch64, with D, A, I, F clear and NZCV copied. Deliberately wrong semantics (wrong mask, swapped registers, wrong offset, ...) are each caught | `tests/isla_check.py` (nightly; pinned Isla and snapshot) |
| **Task table.** Each task the core hosts has one slot, named by an id of the slot and its generation. A lookup with an id finds that slot or nothing; starting, changing or ending one task leaves every other slot (state, liveness, generation) exactly as it was; ending a task raises its slot's generation and none ever goes down, so an ended task's id never names anything again; a slot whose generation reaches the maximum is retired; the table never passes its cap | `src/tasks.rs`: `Tasks::start`, `get`, `get_mut`, `end`, `lemma_ended_id_dead` |
| **The link table: gateway to handlers, and the request queue.** Every read, write, poll and shutdown of a link acts only for the task that holds that end, and on an accepting end only once it was accepted; it changes no other link and no listener, and what one end writes is what the other reads, in order, at most 64 KiB of it unread. A link is made only by a task its listener grants (`link=NAME`, or the registry's gateways), and its connecting end is that task's. A request made for a template (a tenant's handler, or a registry layer) waits only in that template's backlog or on a run's copy bound to the listener it was made for, whose task the core said runs that template when it was handed over (`tpl_of`); it is accepted only by that copy's task, never by the template itself, so a template cannot take, before it freezes, a request meant for its clones. The template's task never reads, writes, polls or shuts a request no run has taken, and once a run has accepted a link it is never refused, handed or queued again. A registry runner is bound to another layer only with nothing waiting on it. A link is removed by its ends only once neither holds it. A task that ends holds no end afterwards. At most 1,024 links, and a link joins a listener's queue or a backlog only while fewer than 64 wait there. Trusted (the glue, `guest/links.rs`): the lock around every call, that `tpl_of` (read from the core's slot state) is true, and the order requests are placed in, which decides who waits, not who may read what | `src/linktab.rs`: `Table::wf` (`at_ok`), `read`, `write`, `shut`, `connect`, `accept`, `hand`, `bind`, `retire`, `drop_owner`, `refuse`, `queue`, `warm`, `Bytes`; 16 mutants; fuzzed against a record of who holds what (`fuzz/fuzz_targets/linktab.rs`) |
| **The shared gateway: each connection gets only its own requests' answers.** Every decision the gateway makes about a balancer's connection is the verified `Conn`'s; the gateway's loop (`guest/linux/relay`) only moves the bytes its steps name. For every sequence of calls, made by any driver: the requests answered, one after another, are exactly the client's bytes from the start (nothing skipped, nothing taken twice, nothing carried from one request to the next but the client's own unread bytes); each request's link is opened to the tenant its own head names (`h1::parse_head`, lower-cased), its handler is sent a prefix of that request's bytes (all of it unless it answered first), and bytes are taken only from the link that request opened (numbered per request); what the client gets for it is that handler's status line, its clean non-framing header lines (whole lines, in order), the gateway's own `Transfer-Encoding: chunked` and `Connection: close`, the blank line, then exactly that handler's body bytes in chunks and the last chunk (none for HEAD, 204, 304), or, only before any of that was sent, an error reply that depends on its status code alone, and then nothing more. Trusted (the driver, `guest/linux/relay`): that it writes each step's bytes where the step says, in order, and passes each link's bytes with that link's number; that smoltcp gives each connection only its own segments; that `reply`'s text is constant (it reads only the code) | `src/gateway.rs`: `Conn` (`wf`, `emits`, `same_from`, `lemma_story`), `ex_ok`, `reqs`, `body_ok`, `head_out`, `chunks`; 7 mutants; fuzzed (`fuzz/fuzz_targets/gwconn.rs`) |
| **WebSockets through the gateway.** A request with an Upgrade line is taken only as RFC 6455's handshake (a GET with no body, one `Upgrade: websocket`, `upgrade` among its Connection tokens, exactly one `Sec-WebSocket-Key` of 22 base64 bytes and `==`, version 13), and a handler's `101` is passed on only for one: the client gets the gateway's own head with the accept made from that one key and the handler's clean lines (none of its accept or extension lines). From then on, for every byte string either side sends: a client frame header is read as RFC 6455 5.2 lays it out and taken only masked, with no reserved bit, a known opcode, the fewest length bytes, a control frame whole and at most 125 bytes, a message at most 1 MiB, fragments in order; unmasking is 5.3 across any split; every frame and record header the gateway writes is exactly the spec's bytes; the handler is sent whole records in order and the client whole frames in order, at most one of each part way, its payload no longer than its header says; a session ends with a clean close only when no frame to the client is part way. Trusted: the driver (`guest/linux/relay`) writes each step's bytes where the step says; the SHA-1 and base64 of the accept value (plain Rust, `ws_accept_exec`, checked against RFC 6455's example and an independent SHA-1 by the fuzzer) | `src/h1.rs`: `ws_ok`, `key_form`, `response_head`; `src/gateway.rs`: `status101`, `ws_head_out`, `Conn` (`Upgraded`); `src/ws.rs`: `client_hdr`, `unmask_into`, `push_frame_hdr`, `push_rec_hdr`, `handler_hdr`, `Session` (`inv`, `lemma_story`); 11 mutants; fuzzed (`fuzz/fuzz_targets/h1.rs`, `ws.rs`); `guest/websocket.sh` |
| **The capability ABI's descriptors (`abi=cap`).** A task on the capability ABI holds only: its three standard streams, the listeners it was granted (a clone, its own copies of them), the link ends it accepted or opened (the gateway's, `link=NAME`), the network descriptor of its own TCP (the gateway's, `tcp=own`; a table made for a task that runs no TCP of its own never holds one, however it was made or restored, so only the gateway's calls reach the card), the directories it was granted (read-only, `dir=`; or its own `/tmp`, writable, `tmp=`) and what it opened beneath them. Every directory or file in its table is a canonical path (no empty, `.` or `..` component) at or beneath one of its granted directories: every way in (a grant, an open, a layer's restored table) checks this at run time against the task's own grants, and nothing else adds a path. A call changes at most the slot it names (or the lowest free one, for a new descriptor), and never what a live slot names; a directory or file may be written only if it lies at or beneath a directory granted writable (`/tmp`): an open for writing beneath any other is refused, and a restored table with a writable directory beneath none is refused. A clone keeps its template's numbers, with no link end (of either kind) or network descriptor, and each listener only as the clone's own copy. A table restored from the layer store, from any bytes, has no link end or network descriptor, listeners only among the layer's own, and paths only beneath the directories the layer was granted, or is refused. Trusted (the glue, `guest/cap.rs`): which call is made with a descriptor's contents; what that reaches is bounded here and by the link table, which answers only the holder | `src/captab.rs`: `Caps::wf` (`confined`, `wconfined`, `no_net`), `open`, `admits`, `admits_write`, `grant_dir`, `grant_tmp`, `accepted`, `connected`, `net`, `for_clone`, `restore`, `set_nonblock`, `set_pos`, `close`; 18 mutants |
| **Outgoing requests (`fetch_open`).** A run of a registry tenant makes at most its tenant's `fetch=` outgoing requests for each request it serves (never past 10,000), at most six open at once: `take` grants exactly while fewer than the cap were made since the run's last `start` (each request it accepts) and fewer than six are open, counts only what it grants, and a grant given back never goes below zero. Each is a link made only to the egress task's listener (never another, never a retired one), whose first bytes are the core's tag for the run's tenant, written before the run holds its end. A run's calls to other functions (`call_open`) take the same path: a count of their own on the same `Fetches` (32 a request, six open together with its outgoing requests), and the same tagged link to the egress task, which routes them to the callee's layer. The egress task's own connections leave only for its `out=` list or an address `public_dest` allows: port 80, 443, 8080 or 8443, outside every IANA special-purpose IPv4 range (private, loopback, link-local and so cloud metadata, shared, documentation, benchmarking, 6to4 relay, IETF assignments, multicast, reserved, broadcast), outside the node's own network and outside each `deny=` range. Trusted (the glue, `guest/cap.rs`, `guest/core.rs`, `guest/netstack.rs`): that `start` runs on each accept with the cap of the run's own tenant, that the open count it passes is the table's (`fetches_of`), that the tag names the run's tenant, that a call's tag names only a function on the run's `call=` (`call_tag`), each of its own tenant (checked as the tenants file is read), and the netstack's call of `public_dest` on each new connection | `src/fetch.rs`: `Fetches::start`, `take`, `give_back`, `public_dest`, `is_in_net`; `src/linktab.rs`: `connect_tagged`; 15 mutants; fuzzed (`fuzz/fuzz_targets/fetch.rs`, `linktab.rs`); `guest/fetch.sh`, `guest/calls.sh` |
| **Object calls (`obj_open`).** A run of a registry tenant makes at most its tenant's `obj=` object calls for each request it serves, six open at once, by the same verified count as `fetch=` (a second `Fetches` per run). Each is a link made only to the objects task's listener: `connect_tagged` makes a link only to a listener of the service asked for (`SVC_EGRESS` or `SVC_OBJECTS`, never `SVC_NONE`, so never a listener a task is granted by name), whose first bytes are the core's tag for the run's tenant. Trusted (the glue and the objects task, `guest/linux/objects`): that the tag names the run's tenant (`service_tag`), and that the objects task puts every key beneath that tenant's prefix; its key check and listing filter (`guest/linux/objproto`) are fuzzed, and `guest/objects.sh` checks a tenant never reaches another's objects | `src/linktab.rs`: `connect_tagged`, `service_listener`, `tagged_of`; 2 mutants; fuzzed (`linktab.rs`, `objproto.rs`); `guest/objects.sh` |
| **Database calls (`db_open`).** A run of a registry function whose line says `db` makes at most 32 database calls for each request it serves, six open at once, by the same verified count (a third `Fetches` per run). Each is a link made only to the db task's listener (`SVC_DB`), by the same verified `connect_tagged`, whose first bytes are the core's tag naming the function. Trusted (the glue and the db task, `guest/linux/db`): that the tag names the run's function (`db_tag`, from its registry line), and that the db task opens only that function's database; `guest/db.sh` checks two functions of one tenant keep databases apart and a function without `db` is refused | `src/linktab.rs`: `connect_tagged`, `service_listener`, `tagged_of`; fuzzed (`linktab.rs`); `guest/db.sh` |
| **A saved layer's header is read safely.** Whatever bytes the layer store gives back (they are first checked against digests kept only in the core's memory), the header read from them is refused or fits the window it is applied to: exactly that many pages, every permission run non-empty and at most read-execute (never writable and executable) and covering every page, its own pages each inside the window and none twice, and nothing but zeros after its bitmap; nothing outside the bytes is read | `src/layerhdr.rs`: `parse`, `fits`; 3 mutants |
| **A tenant's uploaded code is read safely.** The code loader hands the core a tenant's files from object storage (`core_code`, untrusted bytes): the records it reads tile those bytes exactly, from the first to the last with nothing left over, each name and file inside them, its lengths the ones its own header gives, each name 1 to 255 bytes of `a-z A-Z 0-9 . _ - /`, at most 4096 files; nothing outside the bytes is read. Trusted (the glue, `vfs::Tree::parse`): each name's normal form (verified `policy::normalize`), no name twice, no file also another's directory | `src/codetree.rs`: `records`, `rec`, `name_ok` (`tiles`, `rec_at`); 4 mutants |
| **The layer store's digests: the padding fed to the CPU's SHA-256 instructions.** Where the CPU has SHA-256 instructions, the store's digests are computed with them: the message's whole 64-byte blocks, then `tail`. For every message, those blocks followed by `tail` are exactly the message followed by its FIPS 180-4 padding (0x80, the fewest zeros, the length in bits as 8 bytes most significant first), a whole number of blocks. Trusted: the instructions' compression, which the store uses only after they give the verified `sha256.rs`'s digest for every length from 0 to 200 bytes and a whole 256 KiB group at boot (`store::sha_setup`; `guest/pyhttp.sh` checks they are used and agree); `sha256.rs` is proven to compute FIPS 180-4 (below), and this padding is proven to be its padding (`same_padding`) | `src/shapad.rs`: `tail`, `padded`; 3 mutants |
| **The registry's layer ids.** A layer id holds a tenant of the registry file exactly when it is not free, a process slot's id never does, and no tenant holds two: a tenant's requests reach one layer, its own. A run of a layer is counted from when it starts (`take`, only on a layer that is built and not being dropped) until it ends (`put_back`); a layer is dropped (`drop_start`) only with no run counted, none is counted after, and only a dropped layer is freed (`release`). Each `claim` gives its id a generation it never had, and the record of which tenant each (id, generation) went to only grows, so a runner whose page map was made at one generation and finds the same generation there again serves the same tenant. Trusted (the glue, `guest/registry.rs`, `guest/core.rs`): the lock around every call, that a run's end is reported once, and the order of drop and retire (listener first, under the link table's lock) | `src/regids.rs`: `Ids::wf` (`tenure`), `claim`, `take`, `put_back`, `drop_start`, `release`; 7 mutants; fuzzed against a model (`fuzz/fuzz_targets/regids.rs`) |
| **Whose memory a process starts from.** At boot, the core describes each process as it will run it (its template, role, tenant, ABI, `shared=1`, `tenants=`, whether it listens or names a tenant's secrets) and admits the machine only if: a clone's template is another process and a template, with the clone's ABI; a clone is its template's tenant unless that template is shared and the clone is a layer; a shared template names no secrets and does not listen; a clone listens only if it is a layer; the registry's runtime (one a machine) is a shared capability template and no clone, and its builders and runners are capability clones of it that are neither templates nor listeners. Proven from these (`chain`): any number of steps up a process's chain of templates, the memory is its own tenant's until the chain passes a shared template, so a process holds another tenant's memory only below a runtime that reads no secrets and takes no connections; and every registry tenant's layer is admitted on the registry's runtime (`registry_layers`). Trusted (the glue, `sharing_check`): that the description is read from the state the core then runs by, and that a command line naming `/secrets` is how a tenant's secrets are reached | `src/sharing.rs`: `ok`, `check`, `chain`, `registry_layers`; 6 mutants |
| **Slot tables.** The descriptor table is a verified type with private storage (the TCP socket table is `netown::Owned` and the table of UDP ports apps hold is `netown::UdpTable`, which proves the same and adds each slot's owner, below): a table never holds more slots than its cap; `insert` fills the lowest vacant slot (appending only below the cap) and never touches another slot, so a live descriptor or socket is never overwritten; a full table refuses and changes nothing; `remove` empties exactly one slot. Handles and descriptor numbers out of range, or negative, name no slot | `src/slots.rs`: `insert`, `remove`, `clear`; `policy::fd_index`; `netown.rs`: `Owned::insert`, `remove` |
| **Memory system calls cannot crash the core.** `brk`, `mmap`, `munmap`, `mremap`, `mprotect` and `madvise` are verified whole, not just their pointer checks: for every value an app can put in its registers, no arithmetic overflows or wraps, no index is out of bounds and nothing can panic (so one container cannot stop the machine through them, the class of the bug fuzzing found in #39). Every page range they ask the core to change is whole pages inside the app window, so the core's `set_pages` check never fires; `mmap` and `mremap` return only ranges inside the mmap area made of pages no live mapping held; `brk` stays in the brk heap; `madvise` is all or nothing: it succeeds only if every page of the range is the process's (mapped, or held in its mmap area), and a refused call changes nothing | `src/vmem.rs`: `Mm::{brk, mmap, munmap, mremap, mprotect, madvise, copy}`, trait `Space` |
| **System-call structures are decoded without panics.** Every structure an app passes in memory (`timespec`, `iovec` arrays, `msghdr`, `sockaddr_in`, `epoll_event`, `pollfd`, 32- and 64-bit words) is read and written by verified functions: no index out of bounds, no failed `unwrap`, no overflow in a count, size, offset or time conversion (a huge `timespec` saturates to "never"), each field exactly the little-endian bytes at its offset, every access through `sys::read_user`/`write_user`. Used by `writev`, `readv`, `ppoll`, `futex`, `nanosleep`, `clock_nanosleep`, `getcpu`, `clone`, `sendmsg`, `epoll_ctl` and `epoll_wait` (socket calls themselves are answered inside the app, by `apptcp`) | `src/abi.rs` |
| **x86-64's Linux system calls are turned into the core's without panics.** A program built for x86-64 numbers its calls differently, still has calls aarch64 never had, and packs `epoll_event`. For every number and every argument it can pass: the translation neither panics nor wraps; a number from 424 on (the same on every architecture, and the core's own calls) is left as it is with its arguments; a lower one comes out as an aarch64 number below 424 or is set apart as `X86_ONLY + n`, so it is never served as some unrelated call by accident of arithmetic; `struct stat` is written inside its 144 bytes; the packed `epoll_event` is read and appended as exactly 12 bytes through `sys::read_user`. Not proven: that each number, argument order and offset is Linux's. The unit tests check those against lists written from Linux's tables, and the two structures against the kernel the tests run on | `src/abi_x86.rs`: `translate`, `same_call`, `stat`, `read_epoll_event`, `push_epoll_event` |
| **Sockets belong to their process.** Every TCP socket slot and every UDP port an app holds carries the process that opened it, set when the slot is filled and out of the glue's reach. A lookup, change, bind or close on behalf of a process finds only that process's own sockets; a process that ends loses exactly its own | `src/netown.rs`: `Owned` (`get`, `get_mut`, `remove_own`, `set_key`, `release_owner`) |
| **UDP: delivery and source ports.** UDP sockets are in the app (`apptcp`, smoltcp). An app holds a UDP port only when the table grants it (by number only if the allow-list has it; an ephemeral port is picked by the core), and holds it until it gives it back or ends; no two processes hold one port. A datagram goes only to the inbox of the process holding its destination port, and a frame from an app leaves as UDP only from a UDP port it holds: an unfragmented, exactly-sized IPv4/UDP frame with our addresses, or one whole datagram larger than a frame with the same checks, which the core cuts into fragments with the verified `ip::frag_at` and `build_ip` | `netown.rs`: `UdpTable` (invariant `wf`, `open`, `bind`, `target`, `port_of`, `close`, `release_owner`), `app_frame_kind` (`udp_from`, `big_udp`); the glue's rule in `netstack::own_may_send`; 8 mutants |
| **An app's TCP is its own.** TCP is not in the core: an app started with `tcp=own` runs smoltcp in its own process (`guest/linux/apptcp`, linked in behind the libc socket calls). A TCP frame goes only to the process that holds its destination port, alone or through a block of its outgoing ports, or, when a port group holds the port, to a member of that group; a group (the copies of one lambda task) has the processes of one tenant only, and it is fixed at boot. A frame from an app goes on the wire only if it is our own ARP, or an unfragmented TCP segment (its source port read at the offset its IP header length gives) from a port it or its group holds, so one container cannot send as another; one that opens a connection (SYN without ACK) only to a destination its `out=` list names. The local ports of its outgoing connections come a block at a time (`PortBlocks`): a block is granted only if no one holds it and no port in it is held in the port table, and a port in someone else's block is never granted to listen on, so no port has two holders | `netown.rs`: `app_frame_kind` (`tcp_from`, `tcp_to`, `opens`), `tcp_route`; `policy.rs`: `PortBlocks` (`claim`, `owner_of`, `release_owner`), `claim_listen`, `PortTable::any_in`, `dest_allowed`; `netown.rs`: `Groups` (`new`, `pick`, `is_member`), `tcp_target`, `may_use_port`; the glue's rule in `netstack::own_may_send`; 17 mutants |
| **The raw device only on a single-process machine.** The native calls that hand over the device (`svc #1` RECV, SEND, INFO) are allowed exactly when the machine runs one process; with two or more, no process takes another's frames or sends a raw frame through them (the hole fuzzing found) | `netown.rs`: `device_call_allowed` |
| **Persistent volumes.** Each process's region of the disk lies on the disk and shares no sector with another's; the two halves of a region lie inside it and apart, each with room for its header; a header from the disk is believed only if it carries the magic and its own check and its payload fits in its half, so the payload read back is inside that process's region, whatever the disk holds | `src/volume.rs`: `Layout::new`, `region`, `lemma_disjoint`, `half`, `room`, `decode` (the SHA-256 self-check is named, not modelled); 5 mutants |
| **Raw disk regions.** A raw region of the disk (the layer store's, and the db task's own, `region=<MiB>`, its chunk cache through `region_read` and `region_write`; until December 2026 any Linux process's, `/dev/region`) is laid out by `Layout`; every request the glue sends for it goes through `at`, which gives a first sector only when the whole request lies in that process's region, so no offset or length an app passes reaches another process's sectors. Trusted: that `region=` is let only to the db task (`role=db`, `guest/core.rs`: `not_for_cap`, checked by `guest/cap.sh`), and that the db task checks each chunk it reads back by its SHA-256 (the disk is not trusted for content: `db/src/disk.rs`, its host tests, and `guest/db.sh`) | `src/volume.rs`: `at`, `bytes`; 1 mutant. Tested: `unit/src/tests/vol.rs` (random accesses at any offsets, a disk finishing in any order, read back against a model, requests never outside the region); `region_read` and `region_write` fuzzed for tasks without a region (`guest/capfuzz.sh`) |
| **Cache flushes (virtio-blk).** FLUSH is accepted only when offered; a flush request is the 16-byte header (type FLUSH, sector 0) and the status byte, and is sent only when FLUSH was negotiated | `src/blk.rs`: `init`, `submit_flush`, `request_ok`; 3 mutants. Tested: `unit/src/tests/blk.rs` |
| **Disk limits.** A file store (`files::Store`: the browser runtime's, `wasm/`; until December 2026 also a container's writable overlay in the core, which is now read-only) never holds more than its cap in all (16 MiB unless asked for more, and never over 1 GiB), no file is longer than the store's own limit (8 MiB; 1 GiB in a store of more than 16 MiB), and files plus directories never number more than 128, whatever it asks; the byte count the limit is checked against is always exactly the sum of the files' lengths, so it cannot drift; a refused request changes nothing | `src/files.rs`: `Store` (invariant `wf`, `lemma_limits`, `with_cap`, `create`, `write`, `truncate`, `remove`, `add_dir`) |
| **Tenant secrets.** A path in the base image under `/secrets/` is visible to a tenant exactly when its next component is that tenant's name, followed by `/` or the end; so two tenants with different names never both see a path inside `/secrets/<name>` (`lemma_secrets_apart`), however the names relate (one a prefix of the other included). The core drops every entry this refuses when it builds a process's view of the base image, so no later lookup, listing, copy-up or `env=` file can reach it (tested, `guest/secrets.sh`). Which tenant a process is comes from its command line; the boot stops rather than put a process in a tenant its command line does not name (unverified `check_tenants` in `guest/core.rs`, tested by the same script) | `src/policy.rs`: `visible`, `visible_spec`, `lemma_secrets_apart` |
| **The heap reserve.** Each container's reserve segment (and the core's) hands out only addresses inside its own 1 MiB, each block aligned as asked and after every block still live there, so segments never overlap; a segment whose blocks are all freed starts over, and a block is refused exactly when it does not fit after what the segment has handed out since it was last empty, so an empty segment serves any allocations whose sizes, each with the padding its alignment can cost (one byte less than the alignment), add up to 1 MiB. With the per-container shares this is what makes running out of heap a restart of one container rather than a stop (No panics, below) | `src/heap.rs`: `Reserve::alloc`, `free`, invariant `wf`, `seg_addr`, `seg_of` |
| **File reads and writes stay in the file.** A read returns exactly the bytes in `[off, off + len)` cut at the end of the file (overlay or base image); a write puts exactly the given bytes at `off`, zero-fills any gap and changes no other file; no offset or length, however large, overflows or panics | `files.rs`: `Store::read`, `Store::write` (`written`), `span` |
| **Tenant envelopes: LOAD stays inside the caller's tenant.** The gate for a control task's LOAD answers true exactly when the caller is its tenant's control task, the target is a workload (not a control task) of the same tenant, the target is not the caller, and the target runs from an image slot no other process uses. So a load never reaches another tenant's process (`lemma_other_tenant_untouchable`, `lemma_load_within_tenant`) and the slot it rewrites is the target's alone (`lemma_slot_exclusive`). The table has no call that changes it after boot. The rest of the target's envelope (region, ports, heap share) lives in the verified chunk, port and heap tables, which LOAD only uses through a restart of the target. **Logs:** the gate for LOGS answers true exactly when the caller is its tenant's control task and the target is a process of the same tenant, so no process reads another tenant's output (`lemma_other_tenant_logs_unreadable`); the ring buffer that holds the bytes is unverified core code. **Registry tenants' logs:** the gate for TLOGS answers true exactly when the caller is a control task and either has the registry tenant's own number or relays a request signed by that tenant's key over a nonce the core gave it, unused till then; so without the tenant's signature no other tenant's control task reads it (`lemma_tenant_log_unsigned_unreadable`) and no workload ever does (`lemma_tenant_log_control_only`). The one exception is the machine's log shipper (`role=logship`), which reads every registry tenant's log and nothing else: it reads no process's log and loads nothing (`lemma_shipper_only_tenant_logs`) | `src/envelope.rs`: `Envelopes::may_load_exec`, `may_load`, `may_read_log_exec`, `may_read_log`, `may_read_tenant_log_exec`, `may_read_tenant_log` |
| **Signed log requests: each nonce works once.** `Nonces::take` answers true exactly when the caller was given that nonce by `give` less than 60 s before, and afterwards no slot holds it for anyone, whatever it answered, every other slot unchanged; so a request is never accepted twice (`lemma_no_replay`). `authorize` spends exactly the nonce in the signed bytes (`nonce_of`) before it checks the signature (one try per nonce) and answers true only if the caller held it and `hss_verify` accepts the tenant's signature over the 96 bytes that hold the nonce, cursor and name. Not proven: that the core looks up the key on the named tenant's line (`Core::tlogs`), that the nonces are unpredictable (the entropy device), and the per-tenant log ring and line gathering (`guest/tlog.rs`), which `guest/logs-registry.sh` tests | `src/logauth.rs`: `Nonces::give`, `take`, `authorize`, `parse`, `lemma_no_replay`; 5 mutants |
| **ELF images are checked without panics, at boot and for LOAD.** For every byte string, `elf::check` never reads outside the bytes, overflows or panics; every segment it returns has its file bytes inside the image, is no larger in the file than in memory, lies inside the app window, does not ask for write and execute, and has exactly the permission its flags ask for; the entry point is in the window; at most 16 segments. This replaces the unverified header parse the core used at boot | `src/elf.rs`: `check`, `plan_ok` |
| **Signed task bundles.** For every byte string, key and limits, `admit` never reads outside the bytes, overflows or panics, and accepts the bytes *exactly* when they are well formed, every manifest value (heap, payload size, ports: in range, strictly increasing, at most 16) is inside the core's limits, and the signature verifies under the pinned release key over exactly the signed prefix (header, manifest and payload). What it returns (version, heap, ports, where the payload lies) is what those signed bytes say. The signature check's verdict is uninterpreted (Trusted, below), so this holds for any behaviour of it; that a forgery is infeasible is HSS/LMS's job, not the proof's | `src/bundle.rs`: `admit`, `admissible` |
| **The signature check is total.** HSS/LMS verification (RFC 8554, SHA-256, every LM-OTS and LMS type, 1 to 8 levels) and the SHA-256 under it, both written here: for every public key, message and signature, no index is out of bounds, no arithmetic overflows, nothing panics, and every loop ends (at most 8 levels, 25 path nodes, 265 chains of at most 255 steps). Every length is checked exactly before it is used. That the SHA-256 computes FIPS 180-4 is proven (next row); that the HSS/LMS computes RFC 8554 is tested, not proven (below) | `src/lms.rs`: `hss_verify`; `src/sha256.rs` |
| **SHA-256 computes FIPS 180-4.** For every message, absorbed in any pieces (`update`, `update_u8/16/32`), `finish` gives `sha256::digest` of the bytes absorbed: the standard written out as a specification in the same file, from its functions and constants (4.1.2, 4.2.2, 5.3.3), padding (5.1.1), blocks (5.2.1), message schedule and 64 rounds (6.2.2) to the digest's bytes. The layer store's hardware path pads exactly as this specification does (`shapad::same_padding`). Trusted: that the specification transcribes the standard (its constants are checked by NIST's example vectors and `sha2`, `fuzz/fuzz_targets/sha256.rs`), and the CPU's compression where its instructions are used | `src/sha256.rs`: `digest`, `Sha256::finish`, `compress`; `src/shapad.rs`: `same_padding`; 6 mutants |

**Do the proofs say anything?** `tests/mutants.py` plants 304 realistic bugs,
one at a time (an address above the mmap area wrapping a bounds check, the bug of #39; a window that ignores its region, overlapping regions, a missing
range check, a descriptor freed twice, a port granted outside the allow-list,
a `..` left in a path, a file allowed to grow past the cap, a UDP length
trusted past the frame, a fragment allowed to overwrite one that arrived, a
an app sending from another container's port, a file growing past its cap, a
heap reserve block past its segment, a bundle signature checked over the
header only, a bundle port outside its range, an LMS signature length not
checked exactly, a Winternitz chain one step too long, a `config_id` read from
the wrong offset, an outgoing destination checked by port only, a LOAD let into another
tenant's process, an ELF segment outside the window, ...). Verus must reject every one, and
does.

## No panics after boot (`tools/panic_audit.py`, on the linked binary)

A panic in the core stops the whole machine, so it is a denial of service
open to any container that can reach it. **Claim: once the core has booted,
nothing an app does (any system call, with any register and memory
contents) and nothing a device does (any frame, entropy or disk answer)
makes the core panic. Running out of heap included: a container that uses
up its share of the core's heap is restarted, and the machine stops only
if a single call allocates more than a 1 MiB reserve segment on top of its
share (the most any call has allocated in the tests is 152 KiB, and the
fuzz build fails above 1 MiB).**

How it is checked. The core is built with overflow checks on and line tables
kept (`guest/Cargo.toml`; neither changes what is loaded). The optimiser has
already deleted every bounds check, `unwrap`, `assert` and overflow check it
could show cannot fail, so the branches to the panic handler left in the
binary are exactly the panics that can still happen. `tools/panic_audit.py`
disassembles the binary, walks the call graph backwards from the panic
handler, finds every branch into a panic primitive (`unwrap_failed`, index
and slice failures, overflow, `assert`, `unreachable`, allocation failure)
and reads which source line it came from. Each one must be:

| Class | Count | Why it cannot fire |
|---|---|---|
| verified | 387 (413 with a release key: the bundle check and LMS) | inside code Verus verified (`src/*.rs`, not `external_body`): Verus proved, for every input meeting the function's `requires`, that the index is in bounds, the sum does not overflow, the `unwrap` is of a `Some` |
| library | 85 | inside the standard library's own `BTreeMap`, `VecDeque` and `format!` internals, guarding the library's own invariants (trusted, like the rest of `core`/`alloc`) |
| heap | 159 | allocation failure: reached only if one call allocates more than a reserve segment beyond its container's share (**The heap**, below) |
| open | **0** | anything else; one open site fails the check |

(Counts as of #100 and with the entropy pool; the script prints the current
ones, and only the zero is enforced.)

The boot-time stops (a bad image, a failed self-test, page tables not
where the proofs need them) go through one function, `fatal`, and the script
also checks that `fatal` is reachable only from `guest_main`: nothing the
scheduler or a system call runs can reach it. Nothing in the binary calls a
panicking function through a pointer.

To get there, every `unwrap`, index, slice, `assert`, `unreachable` and
unchecked sum in the unverified glue that an app or a device can reach was
replaced: lookups return "no such thing" (`EBADF`, `ENETDOWN`, `EINVAL`, or
the request is dropped), counters and time sums saturate, errno negation and
device addresses wrap, the ELF loader checks every header and segment once
at boot (`parse_image`), and a process that cannot be reloaded on restart
stays stopped instead of stopping the machine. `Ram::zero` can now refuse
(nothing is written outside one region), and the verified chunk table hands
out a chunk only when its wipe succeeded.

**Preconditions.** A verified site is safe only if its function's `requires`
hold, and unverified glue does not have to prove them. Every call from glue
into a verified function with a precondition beyond its own type's `wf` meets
it, and the non-obvious ones are checked at run time rather than assumed:

| Verified call | Precondition | How the glue meets it |
|---|---|---|
| `mmu::build` | tables page-aligned below 4 GiB | checked in `build_tables` (boot; `fatal` otherwise) |
| `PageMap::set`, `get`, `proc_base` | `lo <= hi <= PAGES`, `p <= P_RX`, `i < PAGES`, `k < MAX_PROCS` | `PageMap::page_span` (verified) gives `set_pages` its range; `load_app` clamps; a `const` assertion ties the window and the stack to `PAGES`; `page_perm` and `pm_of` check |
| `abi::read_iovecs`, `add_total` | `max <= 1024`; counts non-negative | constant 1024 or 64; added only after an `r < 0` return |
| `abi::rd64` | enough bytes | buffers come from `sys::read_user`, whose result has exactly the length asked (8) |
| `ip::build_ip`, `frag_count`, `frag_at`, `udp::build` | payload within `MAX_IP_PAYLOAD` / `MAX_UDP_PAYLOAD`; `idx < nfrag` | checked by `app_frame_kind` (a whole datagram is at most `netown::MAX_BIG`) and on reassembly; `idx` runs over `0..frag_count` |
| `heap::Reserve::alloc`, `seg_addr`, `seg_of` | segment below `SEGS`; size at least 1; alignment at most `SEG`; reserve below the top of memory | the context is clamped to `rt::CORE` (`SEGS - 1`); `size.max(1)`; checked against `SEG`; the reserve lies inside the 64 MiB heap |
| `run_user` (assembly, proved on the binary) | stack pointer and context multiples of 16; the context not in the frame | every core starts on an aligned stack (S0 in `tests/asm_proof.py`, per PR), compiled code keeps it so (AAPCS64) and the proven exits give it back; `Ctx` is `align(16)`, a static, and the frame is on a core's stack |
| `clones::spawn`, `cow`, `discard` | `holds` (the clone's map and the pool agree); for `cow`, the page in the window and still the template's; for `spawn`, no frame of the pool the clone's; for `discard`, the template's units | only these three change a clone's map or its frames; `clone_cow` checks the page number, `P_RW` and `NO_FRAME` first; a slot is spawned once (`pm_of` is `None` until then) and discarded at the end of each run, which leaves it no frame; a clone's map is `clone_of` its template's, so the units are the same |
| `DmaBuf::read_range`, `write_at` | inside the buffer | the verified drivers' results bound received lengths; `send_frame` checks; the trusted accessors also refuse out-of-range offsets themselves |

The glue never writes a verified type's fields directly (it only calls
`PageMap::pte_at` to install each descriptor), so each value stays `wf`.

**On x86-64.** The same script audits the x86-64 core, on every pull
request, with that processor's branches (`call`, `jmp`, the conditional
jumps): 0 open sites there too (407 verified, 82 library and 195 heap when
this was written). One thing differs. The runtime libraries come compiled
position-independent, and on x86-64 such code calls what lies outside its
own object file through a table of addresses the linker fills in
(`call *slot(%rip)`), where on aarch64 it branches directly. The audit
counts such a call as a direct call to the function the slot holds, which
is sound as long as nothing else uses the slot: the linker script keeps
the table in a section of its own (`.got`, `guest/link-x86_64.ld`), and
the audit checks that no instruction of the core names any address in a
slot it relied on, to read the address out or to write it. A function
whose address is read out of the table is reported as address-taken, like
one in a vtable. The set of direct calls the audit finds was compared once
with `objdump`'s reading of the same binary: 3925 calls, the same in both.
`tests/panic_mutants.py x86_64` plants 12 panics in the x86-64 build (the
nine shared ones and three in that processor's own code); all are caught.

**Does the check say anything?** `tests/panic_mutants.py` puts back 10 kinds
of panic site that were removed (an unchecked index, a heap pointer that
can wrap, a sum that can overflow, an errno negated without
wrapping, a slice by an app's length, a `fatal` reachable from the scheduler,
an `assert` in a trusted device step, ...), builds the core and runs the
audit, which must fail; it catches all 10. The audit and its planted panics
run on every pull request: each planted panic names lines of the source, so
the change that moves one of them has to move the panic with it. (They ran
nightly until two of the ten went stale with a change on 5 December 2026,
found in the proof review a day later.)

**The heap.** The core's heap is one fixed 64 MiB area. It is split at
boot (`rt::partition`) into one share per container (about 11.5 MiB
each), one for the core, and a reserve of one 1 MiB segment per container
and one for the core:

* **Charged to whom the work is for.** Everything allocated during a
  system call of container `k`, or while loading it, comes from `k`'s share
  (`rt::op_begin`/`op_end` around each call in `guest/core.rs`). A
  container that fills or fragments its share hurts only itself.
  `heap=<KiB>` on a container's command line gives it a smaller share.
* **Running out is a restart, not a stop.** If `k`'s share cannot serve an
  allocation in the middle of a call, the allocation comes from `k`'s
  reserve segment, the call finishes, and the core ends `k` and restarts
  it. The restart waits until every block taken from the segment has been
  freed (`rt::reserve_clear`), so each run of `k` starts with a whole
  empty segment. `guest/heap.sh` (per PR, and on 4 cores nightly) runs a
  container limited to 2 MiB that writes files until something gives: it
  is restarted over and over, and a web server in another container
  answers every request meanwhile. With the restart removed, the machine
  stops.
* **Proven** (`src/heap.rs`, used by the allocator for every spilled
  block): segments never overlap and each block lies inside its segment,
  aligned, after every block still live there; an empty segment has its
  whole 1 MiB free, and a block is refused exactly when it does not fit
  after the blocks before it. So allocations from an empty segment succeed
  as long as their sizes, each with the padding its alignment can cost
  (one byte less than the alignment), add up to 1 MiB. Padding counts: a
  byte and then a page-aligned page take two pages, not 4097 bytes.
* **What one call allocates is small.** App data is copied onto the heap in
  bounded pieces (a file read or write moves at most 64 KiB per call, the
  console 64 KiB, an app's whole UDP datagram 8 KiB, a TCP send at most the socket's 16 KiB,
  an `mremap` copy 64 KiB at a time, a raw
  frame 1,514 bytes). Overlay files are stored in 4 KiB pieces
  (`src/pages.rs`), and a piece of zeros takes no memory, so growing a file
  to 4 MiB in one call allocates a few KiB. The table that says which piece
  is where is in pieces too: leaves of at most 12 KiB, each covering 2 MiB
  of the file and made only where something is written, under a top table
  of one slot per leaf, so growing a file to 1 GiB (possible on a scratch
  disk) allocates 12 KiB. As one block per file the table was 1.5 MiB for a
  file over 128 MiB, and a process with a 256 MiB scratch disk stopped the
  machine by growing files of holes (`hostile.sh`). The allocator counts every
  byte each call allocates: the most in any test is 152 KiB (`linux.sh`),
  and the fuzz build stops with a violation if any call goes over 1 MiB.
* **The calls that need more can be refused.** One buffer is as large
  as the app's own data: the program a control task passes to LOAD (up to
  the target's image slot). It is asked for whole, in a way that can fail
  (`try_reserve_exact`), and filled 64 KiB at a time. If the caller's share
  cannot hold it, LOAD returns `ENOMEM` and nothing has changed. (Until
  December 2026 the snapshot of `/data` a sync wrote to a volume, and the
  copy read back at a start, were two more; they went with the Linux
  layer.) The list of unsupported
  system call numbers the core has reported for a process stops at 32.
  Before this each was an allocation that could not fail, larger than a
  reserve segment, and one container could stop the machine: with 200,000
  distinct unknown system calls, with one `fsync` of a 3 MiB `/data`, or
  with a LOAD from a control task whose share was full (found in the proof
  review, December 2026). `guest/hostile.sh` (per PR, and on 4 cores
  nightly) runs each, and the two scratch-disk cases (the piece table
  above, and `mprotect` of the scratch region, **Scratch regions** below),
  next to a web server that must keep answering, and fails on the core as
  it was. Its last case is no call at all: containers crashing on four
  cores (**Every core's stack pointer** below).
* **Large blocks are reused.** Blocks over 64 KiB are freed into an
  address-ordered list where neighbours merge, and a free block at the top
  of a share returns to its bump pointer (`guest/rt.rs`). Before this such
  blocks were never freed, and a container that grew and deleted a 4 MiB
  file stopped the machine within 8 rounds; `guest/linux.sh` runs 24 rounds
  plus an 8 MiB single write.

Measured, not proven: that one call never allocates more than a segment
beyond its share (above). Nothing checks it for code that is added later:
the panic audit accepts every allocation-failure site (they are all the
same panic), and the fuzzer reaches neither volumes nor control tasks, so
a new call that grows a buffer with the app's data has to be found by
reading or by a test like `hostile.sh`. Trusted: the arenas in `guest/rt.rs` (size
classes, the large-block list), that every allocation while working for a
container happens between `op_begin` and `op_end`, the heap's ownership
rule (a container's arena and a core's cache are reached without a lock
only by their own core; a block freed elsewhere goes back by the lock-free
list of remote frees, itself verified in `src/rfree.rs`, with only the
making of each freed block's permission trusted; an allocation for a container away from its home is
never served from its arena, and is counted), and `pages.rs` (plain
index arithmetic and the copy inside one piece, fuzzed against a model in
`fuzz/fuzz_targets/files.rs` and unit-tested around every piece boundary
for both kinds of piece in `unit/src/tests/pages.rs`, with bugs planted in
it by `unit/mutants.py`; its `read` and `write`, which walk a range piece
by piece, are verified).
Work the core does for nobody in particular (its tables, messages) comes
from its own share, sized at boot with 4 MiB to spare.

Also assumed: the standard library's collections keep their own invariants;
Verus and the compiler are right; and the scope is the core (`guest/core.rs`
and the glue it links). Apps at EL0 panic freely: the core contains and
restarts them (tested, below).

### The wasm core (`core/wasm`)

The browser build has the same two guarantees, checked the same way.

* **Memory safety.** The pointer, length and file-store checks are the same
  Verus-verified `sys.rs`, `mmu.rs`, `files.rs` and `pages.rs` as above. The
  unverified glue (`p3.rs`, `p2.rs`, `guest.rs`, `fs.rs`, `machine.rs`) is held to clippy's deny-lints:
  no `unwrap`, `expect`, indexing, unchecked arithmetic, `panic!` or slice
  casts (`cargo clippy -- -D warnings`, in CI).
* **No panics.** `tools/wasm_panic_audit.py` does for `core_wasm.wasm` what
  `panic_audit.py` does for the arm binary: it walks the call graph back
  from every panic primitive, maps each branch to a source line with the DWARF
  line table, and requires each to be inside a Verus-verified function, a
  library invariant, or an allocation failure. Currently 25 verified, 14
  library, 40 heap, 0 open (`slots.rs`, `policy.rs` and `tasks.rs` are
  compiled in too).
* **What this does not cover.** Isolation of a *task* (one run of a WASI 0.3
  program, such as an rbox command) from the core comes from the browser's
  WebAssembly engine, not from our proofs: the verified checks cover what the
  task hands the core, the engine keeps the task out of everything else.
* **The WASI 0.3 host (`p3.rs`).** The same checks cover every return area,
  string, list and stream buffer of the component model's canonical ABI.
  Proven, by reusing verified modules: the task's handle table and thread
  table are `slots.rs` (never more than 4096 handles or 64 threads, a live
  handle never overwritten, a refused insert changes nothing); its stdout
  and stderr caps are `policy::Budget` (16 MiB each, cannot overflow); every
  path goes through `policy::normalize` (no name outside the task's root).
* **Tasks on one core cannot reach each other's state (proven).** A core
  hosts many tasks at once. Everything it keeps for a task (handle table,
  streams, futures, threads, budgets, files) is in that task's slot of the
  verified task table (`tasks.rs`), found only by the task's id (slot and
  generation): a lookup finds exactly that slot or nothing; starting,
  changing or ending one task leaves every other slot exactly as it was;
  and an ended task's id never names anything again, even after its slot
  is reused. A call with an id that names no task touches no task memory.
  Memory between tasks is kept apart by the engine (each task its own
  linear memory); the page's choice of which memory the core copies into
  is trusted. Files are a disk image handed in and taken back through the
  verified `files::Store`; a trapped task keeps no changes. After a trap,
  the page moves new tasks to a fresh core instance (memory maximum
  256 MiB). Time: `p3plan` adds a fuel counter to each task's code (taken
  down at every function entry and loop back-edge), so even a task that
  makes no calls reaches the core at least every million steps, where its
  time limit is checked; it is stopped alone, and in `spawn` other tasks
  run meanwhile. Killing the Web Worker past the limit stays as a backstop.
  Enforced by the engine, `p3plan` and the page; tested, not proven.
* **WASI 0.2 and 0.1 (`p2.rs`).** A WASI 0.2 component uses the same
  canonical ABI without its async parts; its streams, pollables, errors and
  directory iterators are resources in the same verified handle table, its
  buffers go through the same verified checks and its files through the
  same `files::Store`. A WASI 0.1 program (a core module) is wrapped by
  `p3plan` with the standard `wasi_snapshot_preview1` adapter, which runs
  inside the task as one more of its core modules (its own code, under its
  memory budget and fuel), so a 0.1 program reaches the core only through
  the 0.2 functions. Checked by `test/compat.mjs` (rbox and a test task
  built for both), `test/prebuilt.mjs` (unmodified CPython and CRuby
  builds) and the fuzzer; trusted like `p3.rs`, and the adapter is trusted
  only to be the program's own code.
* **Randomness and re-entry.** `wasi:random/random` comes from
  `crypto.getRandomValues`. A task's `cabi_realloc` that calls back into the
  core is stopped, and the nested call never sees the task's state
  (`test/p3.mjs`).
* **Fuzzed.** `test/fuzz-p3.mjs` drives every task-reachable `p3_*` and `p2_*` export
  with random handles, pointers and task ids (live and ended), several
  tasks live at once; 500,000 calls over five seeds found no
  trap in the core (CI runs 200,000 with a new seed each night).
* **The same model on arm.** The arm core runs many tasks per core too
  (each a process with its own page tables): a proven invariant of the
  thread table says every thread on a core is under its own task's tables,
  and a core switches tables only when no thread is on it (`threads.rs`,
  in the proven table above). What stays trusted there is the `TTBR0`
  write and TLB flush that follow the verified record (`activate`, whose
  assembly `ttbr_switch` is checked by `tests/mmu_asm_proof.py`) and the
  register save and restore (`run_user`, checked by `tests/asm_proof.py`).
* **Still trusted in the wasm build.** The browser's engine; `web/*.js`
  (it tells the core which memory is the task's, and schedules threads);
  `p3/plan` (including the fuel it adds, and the 0.1 wrapping); the stream and future state machine in `p3.rs` (memory safe by
  lint, its protocol properties unproven).

## Tested from the host (QEMU `-M virt`)

| Claim | Script |
|---|---|
| **The functions path, end to end, on the default build.** Every task is on the capability ABI (`svc #2`) and any other call stops it unread. On that build: every capability call and its errors at EL0, the network descriptor only with `tcp=own` (`cap.sh`); the shared gateway, a capability task with its own TCP and the verified strict HTTP/1.1 parser, dispatching each request over a link to its tenant's handler (Rust on WASI preview 1 calls, Python, JavaScript) (`dispatch.sh`, `pyhttp.sh`, `jsrt-registry.sh`); registry tenants loaded on first request, run by shared runners, dropped when idle, with CPU accounting and caps per tenant (`registry.sh`, `cpu-registry.sh`); per-tenant logs and the log shipper (`logs-registry.sh`, `logship.sh`); the tenants file (`tenants.sh`); per-tenant control with signed updates, metrics and logs (`control.sh`); and the capability ABI fuzzed with hostile arguments with no role and as a tenant's control task (`capfuzz.sh`). Rows below that name a Linux program (tokio, musl, CPython's own HTTP server) were run on the Linux layer, which is gone (the note at the top) | `guest/cap.sh`, `dispatch.sh`, `pyhttp.sh`, `jsrt-registry.sh`, `registry.sh`, `cpu-registry.sh`, `logs-registry.sh`, `logship.sh`, `tenants.sh`, `control.sh`, `capfuzz.sh` |
| A tokio + hyper server runs unmodified at EL0 and speaks HTTP/1.1 and HTTP/2 (h2c) on one port; a 256 KiB download is byte-identical over both | `guest/web.sh` |
| **The devices are virtio-pci.** QEMU's virtio-net-pci, virtio-rng-pci and virtio-blk-pci on the PCI root bus: the core finds them on bus 0, puts their BARs in the PCI memory window and gives each queue its own MSI-X vector through the GICv2m frame; an idle core is woken by the network card's receive-queue vector; an app writing the card's PCI command register faults and is restarted | every guest test; `QEMU_SMP=4 guest/web.sh`, `guest/isolation.sh` |
| **virtio-mmio too (Firecracker's transport).** With QEMU's virtio-mmio devices in place of the virtio-pci ones, the core finds no virtio device on the PCI bus and takes the slots' (PCI first, then virtio-mmio, as Linux does): the attack suite, the tokio server on four cores (an idle core woken by the slot's interrupt), the persistent volume and the entropy device all pass unchanged | `guest/mmio.sh` |
| **A GICv3, as on AWS Graviton.** With QEMU's `gic-version=3` in place of the default GICv2, the core reads which controller it has from the device tree and drives the GICv3 through its system registers, each core's redistributor and affinity routing: the tokio server on four cores (wake-up SGIs between cores, the network card's MSI-X vector, an LPI through the ITS, routed to a sleeping core), containers crashing on four cores, and a cross-core unmap all pass unchanged | `guest/gic3.sh` |
| **The disk on NVMe, as on AWS Nitro.** With QEMU's NVMe controller in place of the virtio-blk disk, the core finds it on the PCI root bus by its class code, puts its registers in the memory window, resets and enables it, reads namespace 1 and creates a polled I/O queue pair; the persistent volume test (a crash, a reboot, a corrupted copy, nothing written outside the region) passes unchanged | `guest/nvme.sh` |
| Bad pointers passed to the core, including a wrapping length, are refused with `EFAULT` | `guest/linux.sh`, `web.sh`, `procs.sh` |
| A panic, a read of core memory, a read of another process's memory, and a hang are each contained: the core reports the fault, restarts only that process, and it serves again | `guest/web.sh`, `guest/procs.sh` |
| A hung process is restarted by the CPU-time watchdog while the other keeps answering | `guest/procs.sh` |
| **Speculation hardening per core, tenants apart, a coarse clock.** On QEMU's models of a Cortex-A57 (CI), Cortex-A76 (Pi 5) and Neoverse N1 and V1 (Graviton 2 and 3), the boot log names the core and the branch-history loop Arm lists for it (8, 24, 24, 32), speculative store bypass off where the core has SSBS, and a std program runs to its end through that table. Two tenants on one core are reported at boot; with `tenant_cores=own` on one of them the boot stops; on cores of their own (`core=`) it says so. With `clock_us=100` the counter read straight from the processor (`mrs cntvct_el0`, trapped and answered by the core), and the capability ABI's clock calls are all at 100 µs and never go backwards; without it the counter is the processor's own. QEMU does not speculate, so this checks the choices and that the code runs, not the processor | `guest/speculation.sh` |
| **Clones of a frozen CPython.** A template imports and builds a table, then freezes itself (`kill(getpid(), SIGSTOP)`); two clone slots run 10 runs each from it, one on the template's core and one on another (`QEMU_SMP=2 CLONE_CORE2=1`). Every run sees the template's state as it froze (a counter it bumps is 1 every time, a file an earlier run wrote is not there), fresh memory reads as zeros, the table is intact, and each run's `os.urandom` token is its own; the machine powers off once every run is made. Under QEMU on one core a run took about 1 ms to start, 13 ms to run and 1 ms to discard, with about 430 pages copied on write | `guest/clone.sh` |
| **A clone per request is about 100 times a fresh process.** The same CPython request (start, imports, a 2000-entry table, then the request) made the way the core restarts a process today (wipe, reload, interpreter start; `restarts=N backoff=off`) and as a run of a clone of a template that did the setup once: under QEMU on one core, 1.3 requests a second against 167 (128x; a clone run about 0.6 ms to spawn, 5 ms to run, 1 ms to discard). The ratio, not the numbers, is the point under QEMU's emulation | `guest/clone-bench.sh` |
| **Layered templates: a tenant on a shared CPython.** A shared runtime (tenant 0, `template=py shared=1`) imports the modules handlers commonly use and freezes; tenant 1's layer resumes from it, imports a 100-line app (routing, signed tokens, dataclasses, 700 objects of tables) and freezes again with about 1,400 pages (5.5 MiB) of its own; two of tenant 1's clone slots then answer a request per run from the layer's state, none seeing an earlier run's write, on one core and on two. Another tenant's layer on a template that is not shared, a shared template that names `/secrets` or listens, and a clone with a listener of its own stop the boot. Over HTTP (`guest/dispatch.sh`): a capability runtime (`shared=1`, no listener) freezes, tenant 7's layer starts from it with its own arguments and its own listener and freezes again, and the gateway's requests for it are answered by fresh clones of the layer, as tenant 7 | `guest/layers.sh`, `guest/dispatch.sh` |
| **The tenant registry.** Six process slots (two gateway copies, a shared `dispatch` runtime with a tenants file, a builder, two runners) serve 54 tenants: a tenant's first request is answered once its layer is built (with its own arguments and `env=` file); reuse=1 gives each request a fresh run of the layer, reuse=3 three to a run; tenants in turn on one connection, and six at once on two runners, are each answered by their own layer; an unknown name is 404; a tenant whose layer fails to build is 503 and is not built again for each request; with all 48 layer ids taken, a new tenant's layer replaces the one unused longest; after `idle_ms` every layer is dropped, its frames back to the pool, and the next request builds it again | `guest/registry.sh` |
| **The layer store.** A registry layer of a CPython runtime is saved to an NVMe (or virtio-blk) region after its build; dropped when idle, its next request is answered from the layer read back, page for page, with its thread resuming at its freeze call; with the disk zeroed behind the core's back, the load is refused (a group's SHA-256 digest, kept only in memory, does not match) and the layer is built again | `guest/pyhttp.sh` |
| **Read-only directories under the capability ABI.** A C program on wasi-libc (`abi=cap dir=/etc::/etc:ro`) opens, reads, `fstat`s, `lseek`s and `pread`s a file beneath the granted directory, `stat`s another and lists the directory; opening for writing, creating a file, a path that climbs above the directory with `..`, and a path outside it all fail. A writable `dir=`, one the task cannot see, and one on a Linux task stop the boot. Paths are resolved by the verified `policy::normalize` from the directory as root (`cap.rs`, `beneath`) | `guest/wasilibc.sh` |
| Two processes have separate memory (the same variable at the same address holds different values), separate overlay filesystems, and separate ports | `guest/procs.sh` |
| A restart gives the process a pristine filesystem and no leftover sockets | `guest/web.sh` |
| The filesystem refuses over-size files and floods, and a path cannot climb above the root | `guest/linux.sh` |
| At boot the core also checks, end to end: an echo request is answered with the same data and a corrupted one is not; a datagram for a closed port draws a port-unreachable quoting its header; fragments arriving out of order with an attacker's conflicting duplicate reassemble to the original | the "udp:" line of every guest run |
| At boot the core builds a UDP frame, parses it back, and checks that flipping any single bit covered by a checksum makes it refuse the frame (the checksum *algorithm* is tested here, not proven) | the "udp:" line of every guest run |
| TCP runs in the app: the core contains no TCP code, and the web and two-process suites pass with smoltcp linked into the app (`tcp=own`, `guest/linux/apptcp`); a capability task runs the same smoltcp on its network descriptor (`guest/linux/caprt`) | `guest/web.sh`, `procs.sh`, `dispatch.sh`, `control.sh` |
| **A connection stays with its tenant across a lambda pool.** A port group has the processes of one tenant only (`Groups::new`), and a frame for a group's port goes only to one of its members (`tcp_target`); a member may send only from its own ports or its group's (`may_use_port`); the tenant and group tables have no call that changes them after boot. So a connection to a tenant's port reaches only that tenant's tasks, whichever copy serves it | `src/netown.rs`: `Tenants`, `Groups`, `tcp_target`, `may_use_port` |
| **Many processes per core.** Under `-smp 4` each process is pinned to one core: In the four-core web test the app asks for core 2 (`core=2`) and runs there, and the network card's interrupt goes there too. In the web test a panic, a read of core memory and a hang (caught by the core's own timer) are each contained and restarted | `QEMU_SMP=4 guest/web.sh`; `procs.sh` also takes `QEMU_SMP` |
| The page map from inside a tokio app: partial `munmap`, `mprotect` to read-only, `mmap`/`mprotect` asking for write+execute refused (`EACCES`), the core refusing to read an unmapped page or write a read-only one on the app's behalf (`EFAULT`), reused pages reading as zero; a read of an unmapped page, a write to a read-only page and a jump into a writable page each fault and are restarted | `guest/web.sh` |
| Plain `std` threads (musl's `pthread_create`: `clone`, futex, `exit`) run on several cores of one container at once: spawn and join, 8 threads on one atomic counter and on one contended mutex, condvar hand-offs, barriers, `sleep`, a condvar wait that times out, the 16-slot limit (the 17th thread is refused and slots are reused after join); with 4 cores the busy threads ran on all four (each new thread starts on the core with the fewest threads) and the same work took a third to a half of the time on 4 threads | `guest/threads.sh` (`QEMU_SMP=4`) |
| Unmapping a page on one core stops a thread of the same container that is reading it on another core: its next read faults (the unmap's TLB invalidation is broadcast) and the container is restarted | `QEMU_SMP=4 guest/threads.sh` |
| A process's memory comes from the verified chunk table and is wiped before every run: a marker the web app leaves in its own memory is gone after a restart (and the test fails if the wipe is removed) | `guest/web.sh` |
| **Edge proxy, TLS passthrough by name and ECH `config_id`.** Through one port of the `edge` tenant, with real ECH (Go's crypto/tls client and backends on the host): ECH with config 7 reaches backend A and config 9 backend B under the same public name, each backend decrypting the inner ClientHello and the client checking the certificate for the inner name; a plain name reaches its own backend; a name with no rule, plain text, an inner-type ECH extension and two `server_name` extensions are refused; a dead pool member is marked down by the health check and its pool still answers; a stopped backend is marked down, then up when it is back; a pool member not on `out=` is never connected to (the host listener sees nothing); 24 ECH connections at once each reach the backend holding their key | `guest/edge.sh` (nightly) |

## Fuzzed (`guest/fuzz.sh`, `fuzz/run.sh`)

Fuzzing looks for what the proofs do not cover: the unverified glue around
them, and specs that are weaker than the claims above.

All of it runs nightly (`core-nightly.yml`), not on pull requests. Each night
starts from the corpora the last night saved, and `tools/fuzz_coverage.py`
reports how far they reach: source lines and functions of the verified
modules for the host targets (`fuzz/coverage.sh`, LLVM source coverage), and
edges of the fuzz build of the core per source file for the system-call
fuzzer (`FUZZ_EDGES`), with the change since the last night and the
functions never reached. It is in the nightly run's job summary. The seeds
kept in `fuzz/seeds/` alone reach every line of each module a host target
covers, except the lines `fuzz/unreachable.txt` lists with the reason no
input can reach them (`fuzz/coverage.sh` on a fresh checkout shows it).

| What | How | Oracle |
|---|---|---|
| Every Linux and native system call, at EL0 inside a container, with a second container (the tokio web app, running its own TCP) as a canary | `guest/fuzz.sh`: `guest/linux/fuzz`, a coverage-guided fuzzer, against the **fuzz build** of the core (below). Arguments aimed at the core, the devices, other windows, unmapped and read-only pages, buffers that run off a mapping, wrapping lengths, foreign descriptors, `..` paths, ports outside the allow-list | After every call the core re-checks the proven invariants on the live state and stops on a violation; the core must never fault or panic; the canary must answer every request from the host within 5 s for the whole run and is never restarted |
| The same calls with no coverage counters and the checks off, on 4 cores | `FUZZ_COV=0 FUZZ_CHECKS=0 FUZZ_REPLAY=corpus QEMU_SMP=4 guest/fuzz.sh` replays a saved corpus on a build with no instrumentation, so timing that the counters or checks would change is still exercised | the core never faults, the canary is never disturbed |
| May a Linux process reach the raw device through the native ABI? | `FUZZ_PROBE=1 guest/fuzz.sh` | it gets no frames and cannot send one |
| Every capability ABI call (`svc #2`), at EL0 from a task limited to it, granted one read-only directory, with the same canary | `guest/capfuzz.sh`: `capfuzz` (`guest/linux/capabi`, no std, no libc), random calls against the **fuzz build**: descriptors it holds and does not, pointers into the core, the devices, guard pages and off the end of its arena, wrapping lengths, `..`, `.` and empty path components aimed at a file outside its directory, iovecs, subscriptions and `path_open` blocks whose own pointers are as bad. Run twice: with no role (every control call refused), and as tenant 1's control task beside the canary as tenant 1's workload (`FUZZ_ROLE=control`: `core_logs`, `core_stats` and `core_tnonce` run past the verified envelope gate with hostile buffers; `core_load` aims random bytes at the canary). Then beside a registry (a gateway, a shared dispatch runtime, a builder and a runner): as two fuzzers linked to each other (`FUZZ_ROLE=links`: threads spawned with good and bad stacks, live links and messages between them, connects to the peer's name and near misses); as the code loader (`FUZZ_ROLE=loader`: `core_code` with hostile and with valid records at the registry's tenants, one of which has code); and as the log shipper (`FUZZ_ROLE=logship`: `core_tship` with hostile buffers). 30 s each on every push, 5 min each nightly with a fresh seed | the invariants hold after every call (the core stops on a violation); the outside file's contents never reach the task's memory; the core never faults; the canary answers throughout; opens, reads, directory listings, polls and maps each succeed (so the run reached them), and as the control task the logs, stats and nonce calls too; no control call succeeds without the role, and no load takes; in each role only that role's calls succeed, and the registry's canary tenant answers throughout. The first control-task run found a LOAD buffer that could be taken from the heap reserve, leaving too little of it for the rest of the call (fixed: `rt::arena_only`). A planted bug that lets an open escape the directory is caught |
| Hostile HTTP from the network into the functions path: the shared gateway and a registry of tenants behind it, on each runtime | `guest/gwfuzz.sh` (`GW_RT=dispatch`, `jsrt`, `python`), on the **fuzz build**: two copies of the gateway, a shared runtime with three tenants, a builder and two runners; from the host, several clients at once send random bytes, requests built and then broken (any method, target and version, repeated and folded headers, Content-Length wrong, huge or twice, chunked whole or broken, pipelined, a few bytes changed, sent in pieces, shut or reset part way), slow heads, idle connections, bursts of half heads, bodies cut off, and random bodies to an echo handler, each with a token made for its connection. 30 s each on every push, 5 min each nightly with a fresh seed | no response holds another connection's token or another tenant's greeting; a canary tenant asked every 250 ms answers each time within 10 s; the invariants hold; neither gateway copy faults; every tenant answers afterwards |
| UDP/IPv4 parse and build | `fuzz/fuzz_targets/udp.rs` | accepts exactly what an independent RFC 768/791/1071 parser accepts, same fields; `build` round-trips |
| IPv4, ICMP echo and port unreachable, ARP, TCP routing | `ip.rs` | same accept decisions and fields as independent parsers; every reply has valid IP and ICMP checksums, goes back to the sender, and returns (or quotes) exactly the right bytes |
| Fragment reassembly and fragmentation | `reasm.rs` | a block model: first fragment wins per block, a refused fragment changes nothing, complete exactly when every block is there; pieces tile |
| Frames an app sends | `egress.rs` | a frame goes on the wire exactly when it is from our MAC and address |
| Paths | `paths.rs` | `normalize` resolves `.` and `..` like a plain resolver (the proof shows the result is canonical, not that it is the same path); idempotent |
| Port, slot, core tables and budgets | `tables.rs` | random operation sequences against plain models |
| The port table, allow-lists, budgets, secrets | `policy.rs` | every function of `policy.rs` against a model: ephemeral ports (wrap-around, a full table), budgets from any state, `fd_index`, `first_free`, `dest_allowed`; `visible` against its description, and no path under `/secrets/` visible to two tenants |
| Slot tables | `slots.rs` | lowest free slot, never past the cap, `get_mut` (trusted) changes nothing but its own slot |
| The thread table | `threads.rs` | every operation, futex wake and requeue, timeout and quiet included, against the module's contract written out per thread: every slot, every core's tables and `on` agree after each step; one thread per core, under its own task's tables |
| Overlay store and its 4 KiB pieces | `files.rs` | random creates, reads, writes, truncates, removes and directories, in stores of every size `with_cap` gives, around piece, leaf and limit edges and runs of zeros, against a sparse model: every result and error code and every file's bytes match, the byte and entry counts match, the limits hold |
| A file's pieces, on the heap and in a process's scratch region | `pages.rs` | bytes match a `Vec` with pieces from a backing that hands out blocks, refuses, or gives a null block; while the owner is not live, a block piece reads as zeros and no block is written; every block is given back once |
| Page map | `page_map.rs` | every descriptor decoded independently: own region, W^X, PXN, the model's permission; `range_ok` matches the model for wrapping and out-of-window ranges |
| A process's whole page tables | `mmu.rs` | `build` over a `PageMap`, walked as the MMU walks them from `TCR_EL1`'s own fields: EL0 reaches only pages of its own units with the model's permission, never the core's memory or a device; everything outside the window faults; `plan_units` against a reference |
| The device tree | `fdt.rs` | on any bytes and on trees built around the nodes the core reads, the same properties under the same node paths as a reader written from the devicetree specification, and the same RAM end, reservations, initrd and model |
| Program images | `elf.rs` | the same plan, or the same reason for refusing, as a checker written from the ELF-64 specification and the loader's rules; `plan_ok` holds at run time |
| HSS/LMS signatures | `lms.rs` | the same answer as a verifier written from RFC 8554 (independent SHA-256) on valid signatures broken one field or bit at a time, cut, lengthened, swapped between keys, or any bytes |
| Signed bundles | `bundle.rs` | `admit` gives `admissible`'s answer, for the same reason, with the same manifest, on bundles signed for real around every limit |
| SHA-256 | `sha256.rs` | the same digest as `sha2` for any message absorbed in any pieces |
| Memory chunks | `chunks.rs` | every claim, release and lookup on four neighbouring regions against a plain map; a chunk is wiped exactly when it is granted and not known clean; a refused wipe hands nothing out; the boot layout check against a count of each chunk's regions |
| Page pool | `frames.rs` | every alloc, alloc_zeroed, free, reclaim and lookup by several owners against a plain map, over a whole unit's 16384 frames; every frame handed out once; a frame is wiped exactly when it is handed out zeroed, and a refused wipe hands nothing out; the boot check against a plain overlap test |
| Clones | `clones.rs`, `mmu.rs` | each descriptor of a clone decoded from its bits as the Arm ARM says, for every page: own pages land on their frame with their permission, a layer's clone's other pages on the layer's frame or the template's page, writable by nobody; each new page filled exactly once with the frame then mapped; a refused fill or an empty pool maps nothing; many clones on one pool against a plain model, and every frame back after discard |
| Core heap reserves | `heap.rs` | every allocation and free against a bump-and-count model; segments never affect one another |
| Load and log rights | `envelope.rs` | a control process loads only into a workload of its own tenant holding a slot no one else holds, and reads only its own tenant's logs; nobody else may do either; a registry tenant's log only for a control task of its number or with its signature, or the log shipper, which may do nothing else |
| The capability ABI's descriptor table | `captab.rs` | a model, slot for slot; `beneath` resolves like a plain resolver; every directory and file in the table, however it got there (`grant_dir`, `open`, `for_clone`, `restore` from any bytes), is canonical and beneath a granted directory, and one with the write right beneath a directory granted writable; a restored table holds no link end or network descriptor and only the layer's listeners; a clone's none either; a table of a task that runs no TCP of its own never holds the network descriptor |
| A saved layer's header | `layerhdr.rs` | a header written from random fields reads back as them; any bytes, or a real header changed or cut, are refused or read as one that fits its window |
| A tenant's uploaded code records | `codetree.rs` | records written from random names and files read back as exactly those; any bytes read the same as by a plain reader written from the layout, or refused by both; a cut record or a stray byte after the last is refused; 4096 files are taken and 4097 are not |
| The link table | `linktab.rs` | a record of who was given what, not the table's specs: an end answers only its holder; a template's request is accepted only by a run of it, never the template or another tenant's run; bytes arrive in order; a task that ended holds nothing; a registry listener in a retired slot never gets a request made for the one before; a service's listener (the egress, objects or db task's) reached only by a tagged connect for that service, its acceptor reading the tag first, each task's open links to it counted |
| One gateway connection (`gateway::Conn`) | `gwconn.rs` | driven as the relay drives it, by pipelined requests for three tenants cut at random, handlers that answer with their own token, forged framing and a forged second response, early, 204/304, broken or not at all, links that fail, stray bytes from other links and timeouts: what the client gets, read back by a parser written from RFC 9112, is one whole response per request in order, each with its own handler's token and exactly its body, or an error reply before any of it and then the end; each handler got exactly its own request's bytes (a prefix if it answered first); stray bytes reset and send nothing |
| Outgoing requests: the count and the destination check | `fetch.rs` | a plain counter for `Fetches`; for `public_dest`, IANA's special-purpose ranges written as CIDR text, the four ports, the node's network and `deny=`, and never an address the standard library calls private, loopback, link-local, multicast, documentation, broadcast or unspecified |
| Outgoing requests' bytes (the egress task's and the runtimes' parsers, `guest/linux/fetchproto`) | `fetchproto.rs` | any bytes parse without a panic; a run's request reads back as written and every strict prefix waits; what goes to the origin is one well-formed request with Host and `Connection: close`, as `httparse` reads it; bad URLs refused; the egress task's answer reads back in any pieces and never whole when cut; chunked bodies in any pieces; an origin's framing as RFC 9112 section 6.3 says; DNS answers give their addresses and least TTL |
| Object calls' bytes (the objects task's parser of a run's call and of the store's listing, `guest/linux/objproto`) | `objproto.rs` | any bytes parse without a panic; a key is taken exactly when a plain reference takes it, and a taken key beneath a tenant's prefix resolves (`.`, `..`, empty parts) to itself; a call reads back as written and every strict prefix waits; an answer reads back through the runtimes' parser with no field smuggled in, and never whole when cut; a listing keeps exactly the tenant's own keys and prefixes, its cursor past every name it gave |
| The registry's layer ids | `regids.rs` | a model of each id's state, tenant and runs: claims, builds, runs started and ended, drops and frees, on any id and for any tenant; no tenant holds two ids; an (id, generation) never names two tenants |
| Volume layout and headers | `volume.rs` | volumes packed in order, inside the disk, never overlapping; a header decodes exactly when its magic, check and length are right; `encode` round-trips |
| Edge proxy routing | `edge.rs` | the same server name, ECH fields and pool as a ClientHello parser written from RFC 8446, 6066 and 9849 and the routing rules as stated; refuses what it refuses; never decides on part of a record |
| Memory system calls | `vmem.rs` | brk, mmap, munmap, mprotect, madvise and mremap through the core's own page map and user-copy checks agree with a model of Linux's semantics on every answer, permission, held page, the break and every byte; a failed call changes nothing |
| System-call structures and user copies | `abi.rs`, `sys.rs` | each decoder reads exactly its fields and only bytes the process could read; each encoder writes exactly its bytes and only where the process could write; errors are the documented errno; every byte the core touches is one the process may touch that way |
| Network ownership | `netown.rs` | every socket lookup, change, bind, close and hand-over agrees with a plain owner map (only the owner's, only within its tenant); a UDP port is held by one process and a datagram goes only to its holder; a TCP frame goes only to its port's holder or to the member of the holding group that a plain model picks, and a group has one tenant's processes only; an app's frame goes out exactly when a reader written from the Ethernet, ARP, IPv4 and TCP layouts says it is our ARP, an unfragmented TCP segment from a port it or its group holds, UDP from a UDP port it holds, or one whole larger datagram of ours from such a port |
| The split virtqueue | `virtq.rs` | against an echo device (`unit/src/device.rs`, written from virtio 1.2 §2.7) finishing in any order and lying about any used element: every buffer comes back once with the length the device wrote, a full ring refuses, interrupts are asked for only when told; a lie is caught and the queue stops; the device model faults any access the specification forbids |
| The virtio disk, network and entropy drivers | `blk.rs`, `net.rs`, `rng.rs` | on PCI or virtio-mmio against the unit tests' devices: initialisation ends in the first error §3.1.1's order meets; what is written is read back, every frame received arrived whole and once, every frame sent goes out once and in order, every byte of entropy is the device's; every buffer comes back once; a request outside the rules is refused with its buffers; a lying used ring stops its queue |
| The NVMe driver | `nvme.rs` | against a controller model: initialisation in its specification's order (left running or fatal, slow to get ready or to stop, an admin command failed, slow, misnamed or posted twice, a namespace it cannot use, no DMA memory), then reads and writes in and out of order: the disk holds what was written, every command comes back once with the status posted, a full queue or a busy tail slot refuses, a completion naming another command stops the queue |
| The ENA driver | `ena.rs` | against a card model: register reads direct or readless (slow, naming another register, never answered), admin commands slow, failed, misnamed or doubled, any MTU and queue depth; then frames both ways, every buffer back once, events counted |
| virtio-pci and the PCI code under it | `pci.rs` | devices anywhere on bus 0, MSI-X or not, through a GICv2m frame or an ITS, from a device tree or ACPI tables: the nth device of a type is found, MSI-X exactly when it fits, each queue's interrupt is the one the device raises; with any configuration-space byte lying, or a reset that never finishes, no panic, no endless wait, and nothing touched outside configuration space, the device's part of the window, the GICv2m frame and DMA |
| Firmware tables | `firmware.rs` | QEMU's device trees and ACPI tables (MADT, MCFG, DSDT `_CRS`, IORT) changed in any way, checksums right or not: no panic, every address given below `PCI_LIMIT`, each device number's window inside the host's; unchanged, the tables give what the trees do; `its_lpi` and `its_event` invert each other

**Found so far** (each fixed in the PR that added the fuzzing):

* The egress task's URL parser panicked (a slice inside a multi-byte
  character) on a request line that was not ASCII: a tenant could have
  stopped every tenant's outgoing requests until the task restarted. It
  now refuses anything but visible ASCII first. Found by the host target
  `fuzz/fuzz_targets/fetchproto.rs`.
* `linktab::connect_tagged` still made links to the egress listener once
  it was retired (owner NOBODY), as `retire` keeps a slot's kind. Not
  reachable (the egress task is never a registry slot), but the proof
  allowed it; it now needs a live owner, with a planted mutant. Found by
  `fuzz/fuzz_targets/linktab.rs`.
* The link table's API let a request be touched or moved after a run had
  accepted it: a template's own task could read, write, poll or shut a
  request no run had taken yet; `refuse` could revoke a link a run had
  accepted; and `hand` and `queue` could place an accepted link again, so
  that a second run accepted it too. None was reachable through the
  capability ABI (a task names only the link ends it holds, and the glue
  calls these only on requests it has just made), but the proof allowed
  them. `may` and `mine` now exclude the first, and `refuse`, `hand`,
  `queue`, `warm` and `bind` are proven to change nothing on a link a run
  accepted, each with a planted mutant. Found by the host target
  `fuzz/fuzz_targets/linktab.rs`.
* Any process could stop the whole machine (every container) with one call:
  `munmap`, `mremap` or `mmap` on an address above the mmap area, or
  `mprotect`/`madvise` on an address above the app window. A bounds check of
  the form `len <= LIMIT - addr` wrapped for `addr > LIMIT`, the range passed,
  and an index out of bounds panicked the core (`linux.rs`: `in_mmap_area`,
  `mprotect`, `madvise`; `core.rs`: `set_pages` had the same check). No memory
  was reached: Rust's bounds check is what stopped it. These calls are now
  verified whole (`vmem.rs`), which rules out the class rather than this one
  bug, and the wrapping check is one of the planted mutants Verus rejects.
* Any Linux process could use the native ABI (`svc #1`) meant for the single
  native app: `RECV` took frames off the device that were meant for other
  containers (the probe took the canary's TCP segments; its requests slowed to
  seconds as TCP retransmitted), and `SEND` put any frame on the wire, with any
  source address, around the core's checks. `RECV`, `SEND` and `INFO` now work
  only when the machine runs a single process.
* (Found while proving the network ownership above, not by the fuzzer.) A
  container's TCP server (`netd`, before apps ran their own TCP) could send
  any IPv4 frame from our address, so it could send TCP or UDP from another
  container's port. The core now lets out only ARP and TCP from ports the
  sender or its group holds; a boot self-test checks it on every run ("app
  egress").
* `madvise(MADV_DONTNEED)` on a range that ran past the end of a process's
  memory zeroed every writable page of the range the process did have and
  skipped the rest, returning 0. The fuzzer passed one page of its arena and
  256 MiB, wiped its own stack and was restarted by the core 11 times in an
  hour (a 1-hour run under KVM on a Raspberry Pi 5). Isolation held: only the
  process's own pages were touched. `madvise` is now all or nothing, as
  `mprotect` already was (ENOMEM, nothing zeroed), proven in `vmem.rs`, with a
  regression test (`unit/src/tests/vmem.rs`) and a planted mutant.
* An ICMP echo reply to an all-zero echo request carried checksum 0 instead of
  0xffff, so the receiver dropped it (`ip.rs`: `icmp_with_checksum`). The
  proof's spec did not claim a valid ICMP checksum; the fuzz target's
  reference does.
* `mremap` grew or moved a range of several permissions, giving it the first
  page's permission throughout: a `PROT_NONE` guard page inside the range
  became read-write, and whatever followed a page that could not be read was
  lost (the copy stopped there). Linux moves only within one mapping; such a
  range now gets EFAULT and nothing changes, proven in `vmem.rs` (`mremap`'s
  postconditions), with a regression test and a planted mutant. Found by the
  host target `fuzz/fuzz_targets/vmem.rs`.
* `brk` mapped the new heap pages before it found the break's own page
  read-only (the process had `mprotect`ed it), then refused, leaving them
  mapped with the break unmoved. It now checks that page first, and a refused
  `brk` changes nothing (proven, `brk`'s postcondition), with a regression
  test and a planted mutant. Same target. Neither touched another process.
* A virtio device whose reset never finished (Status never read 0 again)
  hung the core at boot: `Transport::reset` waited for it without a bound,
  where the NVMe and ENA waits were bounded. A device on the PCI bus whose
  capabilities point the common configuration elsewhere can do it. The wait
  is now bounded (`RESET_POLLS`), and such a device offers no features, so
  each driver stops with its missing-features error and nothing else is
  written to the device. Found by the host target `fuzz/fuzz_targets/pci.rs`,
  with a regression test (`unit/src/tests/hw.rs`:
  `a_device_whose_reset_never_finishes_is_given_up_on`).

### The fuzz build is not production

`cargo build --features fuzz` (`guest/capfuzz.sh`) adds the run-time
invariant checks below (`guest/fuzz.rs`), which stop the machine on a
violation with the last call that ran. It adds no system call (the
coverage calls `FUZZ_CTL`, `FUZZ_COV` and `FUZZ_PC`, and `fuzz-cov`'s
SanitizerCoverage build, were the Linux fuzzer's and went with the Linux
layer). Nothing in this document's proven or tested claims is about a fuzz
build, and no production script builds one; the binary proofs
(`asm_proof.py`, `mmu_asm_proof.py`) are about the production build only.

The invariant checks (`fuzz.rs`), run after each call (on the pages that
call's process wrote) and, for every process, at most every 0.5 s:

* the installed level-3 tables equal the verified page map (this checks the
  trusted `install` glue), and every valid descriptor, decoded independently
  of `mmu.rs`, maps a page of that process's own region, has PXN, is never
  writable and executable, and has exactly the page map's permission;
* the level-1 and level-2 tables are still what `mmu::build` made;
* the core that handled the call still has that process's tables installed,
  and the saved SPSR holds only NZCV (EL0t);
* every running process owns its memory chunks and nobody else may map them;
  every owned core belongs to a running process that may run on it; every
  TCP and UDP port in use belongs to a running process whose allow-list has it;
* every registry layer's page map (never installed: its runners' maps are
  made from it) against its base's page pool, as `clones::holds` states it:
  each frame of its own is one the pool says the layer owns, no two pages
  share one, the layer owns no other; each descriptor it gives a page passes
  the decode above; and nothing of it changes while it is frozen. No frame
  of any pool is owned by a layer id with no map that no builder is
  building (a frame a drop left behind). This checks the trusted glue that
  moves a builder's map to its layer (`Core::built`, `pm_take`, `owner_id`)
  and drops it (`Core::layer_drop`), which no check reached before
  December 2026. A sweep decodes up to 2^18 layer pages, from where the last
  stopped.

Planting a bug in `install` (one descriptor written without UXN) is caught
within a second of fuzzing. Planting one in `owner_id` (a builder's frames
owned under its own slot, not its layer's id) is caught by the layer check
seconds into `FUZZ_ROLE=loader capfuzz.sh`, at the first layer built.

**Cost.** Coverage and the checks cost nothing measurable when no process is
fuzzing (a bench script since dropped, the tokio app with the TCP server of the time, `netd`, keep-alive GETs from the
host, QEMU TCG on a 4-CPU host, one run each): production 1173 req/s on one
connection and 2036 on four; fuzz build without counters 1212 and 2167; with
counters 1178 and 2210; with `-smp 4` and four connections, production 903 and
with counters 920. `QEMU_SMP=4` `web.sh` passed on the
counters build. The fuzzer itself makes about 1,500 calls per second with the
checks (decoding only the descriptors written since the last check) and 1,700
without.
| **Only signed bundles run.** A fresh HSS/LMS release key is built into the core. A std program in a bundle signed with it boots and runs under its signed manifest (the heap cap comes from the manifest, the command line's `net=` and `heap=` are ignored for it). The same bundle with one bit of the program changed, with one bit of the manifest changed, signed by another key, or correctly signed but asking for 1 GiB of heap is each refused at boot and nothing runs. So is the program itself with no bundle around it, alone or as a second process beside a good bundle: a core with a release key starts nothing unsigned (before this check it started a plain program without looking for a signature). Signing advances the stateful key file | `guest/bundle.sh` |
| **A tenant's control task updates only its own tenant.** A control task holding tenant 1's HSS/LMS key (checking signatures at EL0 with the same verified `lms.rs`, not in the core) loads `job v2` into tenant 1's workload, which restarts with it while tenant 2's workload keeps running `job v1`. An update signed by another key is refused by the control task. Correctly signed updates for tenant 2's workload and for the control task itself are passed to the core and refused by it (EPERM); a correctly signed image with a segment outside the window is refused by the core (ENOEXEC); an older version is refused by the control task. Both workloads run throughout and the core reports no failure | `guest/control.sh` |
| **Deploys are checked before the client holds anything, and nodes run only code its tenant signed.** The deploy service reads a message's signed head and signature (they come before the zip) and checks them against the tenant's key, and the version against the manifest's, before it takes its one-deploy-at-a-time lock or reads the zip: a bad signature and a replayed version are answered before the zip is sent; an unsigned client that sends its head and then nothing holds no lock (a signed deploy meanwhile is served) and is closed after 10 s; 24 idle connections, more than its 16 slots, do not keep a signed deploy out (the oldest not holding the lock gives up its slot). Each version's head and signature are stored beside the zip. A node's code loader checks them against the tenant's key in the registry file before it runs a zip: a manifest put in the store naming code with no signed record, one whose record another tenant's key signed, and one naming an older version's genuine record (a rollback) are each refused, and the tenant keeps answering with the version it runs | `guest/deploy.sh`, `guest/codeload.sh` |
| The signature check computes RFC 8554: both of the RFC's HSS test vectors (Appendix F) verify, and each is refused with any bit of its key or message flipped, a bit of any signature byte flipped, or the signature cut or extended. Against an independent implementation (Fraunhofer AISEC's `hbs-lms`, which signs): every LM-OTS type at heights 5 and 10, one and two levels, its signatures verify here and both refuse the same corrupted ones. SHA-256 matches FIPS 180-4's examples and the `sha2` crate for every length to 1000 bytes, whole and in pieces | `tools/bundle` (`cargo test`) |
| `admit` with the real check on the host: a signed bundle is admitted with its manifest; every single flipped bit (header, ports, payload, signature) is refused, as is every truncation, another key, another bundle's signature, lying length fields (payload, ports, signature), signed-but-over-limit manifests and random bytes | `tools/bundle` (`cargo test`) |

## Unit tested on the host (`unit/`, `cargo test`)

Ordinary unit tests of the modules in `src/`, compiled for the host as the
guest compiles them and run on every pull request in about a second
(`core-unit.yml`). They check what the proofs leave: the code the proofs
take at its word (`pages.rs`, the tables' `get_mut`, the raw copies behind
`sys.rs`, run there over a test memory that records every access), that a
good request is granted and not only that a bad one is refused, that each
spec says what this document says (against a reference written
independently in the test), which error a refusal gives and that it changed
nothing, that every limit can be met exactly and not passed, and how the
limits of separately verified modules fit together
(`unit/src/tests/limits.rs`, the ledger of the core's limits). What the
core reads off the network (`udp.rs`, `ip.rs`, `edge.rs`) is checked
against frames written from the standards, with their published examples
byte for byte (RFC 1071's checksum, RFC 8448's ClientHello) and every
length a sender can lie about made to lie. The virtio drivers, and the
trusted `hw.rs` under them, run against a model of the machine written from
the virtio 1.2 specification (`unit/src/device.rs`): its devices fault any
register access, memory access or missing barrier the specification
forbids a driver, and can be made to lie in every way the drivers must
survive. The devices sit on a PCI bus (QEMU's `-M virt` host, its GICv2m
frame and QEMU's virtio-pci layout around them, `unit/src/tests/pci.rs`):
the host is found from QEMU's own device tree, each queue's MSI-X
vector is the interrupt the device raises (on the `gic-version=3`
machine, the LPI its event becomes through the ITS), and a device that lies about
its BARs or capabilities cannot make the driver touch anything outside
bus 0's configuration space, its own part of the memory window and the
GICv2m frame. The NVMe and ENA drivers run against an NVMe controller
and an ENA written from their published interfaces (`unit/src/device/`),
which check each register access, queue entry, doorbell and barrier and
can be made to lie; QEMU has no ENA, so that card is tested only there
until the core runs on an instance. Four files of the unverified glue build there too and run on the
same machine, with a clock and a console of the tests' own: the volumes
(`guest/vol.rs`), entropy (`guest/entropy.rs`), the network device's
buffers (`guest/phy.rs`) and the file system view (`guest/vfs.rs`); what
their tests show is under Trusted, below. Nightly, `unit/mutants.py` runs
the tests against the bugs planted for the proofs, and against three lists
of its own that the proofs cannot see: bugs in trusted code (`pages.rs`,
`hw.rs`), bugs in verified code that break a promise no spec states (a
block driver that reports IOERR as UNSUPP, or never tells the device of a
request, verifies), and bugs in that glue. Some test must fail for each.
`unit/coverage.sh` reports the lines they reach. `unit/README.md` says
which modules have tests so far and the rules the tests are written by.

## Trusted (not proven)

* **The shared gateway's `unsafe`, all in `capabi`** (`guest/linux/capabi`,
  Rust's counterpart to wasi-libc for capability tasks). The gateway, its
  runtime (`caprt`) and smoltcp each `forbid(unsafe_code)`, so the
  compiler refuses any `unsafe` in them (`tools/unsafe_check.py`, in CI).
  What Rust only allows as `unsafe` is in `capabi`: the raw call (`svc #2`,
  inline assembly) and its one-line wrappers, each passing a slice's own
  pointer and length (the core checks every one against the task's page
  map, verified `sys::read_user`, `write_user`); the entry point; a
  one-thread `static` (`Global`); and the heap (`heap::Alloc`, free lists
  over `mem_map`). smoltcp's TCP itself (which segment belongs to which
  connection) is trusted.
* **The tenant registry** (`guest/registry.rs`, and its parts of
  `guest/core.rs`), around its proven bookkeeping (`src/regids.rs`, above:
  which tenant each layer id holds, its runs under way, its generation,
  and that a layer is dropped only with none under way): which runner a
  run is bound to (the link table checks each request's run against the
  core's word for it, `src/linktab.rs`), and when a layer is dropped. The pages
  themselves stay under the proofs: a builder's frames are owned in the
  pool by its layer's id from the start (`owner_id`), a runner's map is
  made by `spawn_layer` from the layer it is bound to and given back by
  `discard`, and a dropped layer's frames go back by `discard` as their
  owner. What is trusted is the bookkeeping around them: a layer is
  dropped only when its listener is retired under the link table's lock
  with no run of it counted (`registry::refs`; `clone_take` counts a run
  under that lock, and the proof refuses to count one on a layer being
  dropped or to drop one with a run counted); that each run is counted
  until it ends (`regids::put_back`, in `clone_end`); a runner makes a new
  map whenever its layer, or the generation of its layer id, differs from
  the last run's (the proof gives each claim a generation its id never
  had); and a runner or builder acts with its
  layer's tenant number (`DYN_TENANT`) for that run only, and its CPU is
  charged, and capped, as that tenant's for that run (`guest/cpu.rs`), and
  its output goes to that tenant's log for that run (`guest/tlog.rs`). One
  limit: a runner slot keeps one ASID across the tenants it serves, so its
  TLB entries are dropped whenever its map changes (`install`) but the
  branch predictors' context is per runner, not per tenant
  (`ROADMAP.md`).

* **The device registers** (`src/hw.rs`, outside `verus!`): how each
  operation of `Transport` reaches the device over virtio-pci, and the
  generic PCI code under it (bus 0's configuration space, BAR placement,
  the capability walk, MSI-X through the GICv2m frame or a GICv3 ITS, the
  device tree's PCI host). The proofs take each operation at its spec, which does not
  depend on the transport. The PCI
  code reaches only bus 0's configuration space, the device's own 16 MiB
  of the memory window (every structure, table and notification address a
  device names is checked to lie there) and the GICv2m frame, all below
  1 GiB, so a device that lies cannot point it at RAM or another device;
  that, and that each queue's interrupt is the one the device raises, is
  what `unit/src/tests/pci.rs` and the guest tests check. QEMU's ECAM must
  be below 1 GiB (`-M virt,highmem-ecam=off`); with the default, the core
  finds no devices.

* **The firmware's description of the machine** (`src/hw.rs`: `GicInfo`,
  `PciHost`, `Acpi`): a device tree, or ACPI tables (the MADT, MCFG, the
  DSDT's PCI host bridge `_CRS` and the IORT) for a machine booted through
  UEFI. Firmware is trusted to describe the machine truly; what the parsers
  promise is that no bytes make them panic or read outside what firmware
  left, that a table whose checksum is off is not used, and that every
  address they give is below 1 GiB, inside the window the core maps as
  device memory, but for a host bridge's memory window, which may also be
  the core's second device gigabyte, 3..4 GiB (`hw::PCI_HIGH`: the top of
  AWS Graviton's window, 0x8000_0000..0xffff_ffff, where the core then
  puts its BARs) (`unit/src/tests/gic.rs`, `unit/src/tests/acpi.rs`, on
  QEMU's own trees and tables, cut and changed at random). The DSDT is not
  interpreted: a host bridge whose `_CRS` is a method rather than a static
  buffer is not found. The same holds for the console the SPCR names
  (`Acpi::console`: a PL011 or a 16550 in the device gigabyte, or none)
  and for the UEFI memory map the loader leaves after the tables
  (`EfiMap`): the core takes the run of memory the map says is free (or
  the loader's, or boot services') from 0x4000_0000 up to the first
  memory the firmware keeps, and never memory past it; a run it gives
  holds only usable descriptors, whatever the bytes (`unit/src/tests/acpi.rs`,
  `fuzz/fuzz_targets/firmware.rs`). Booted through UEFI on a machine whose
  tables are not QEMU's (their OEM id is not `BOCHS `), the core does not
  probe QEMU's fixed devices (fw_cfg, the PL031 clock, the virtio-mmio
  slots), and exits with PSCI SYSTEM_OFF.

* **The interrupt controller** (`guest/gic.rs`): GICv2, or GICv3 with its
  ITS, from the device tree; untested by the unit tests, run by every
  guest test (`guest/gic3.sh` for the GICv3). With an ITS the GIC itself
  reads and writes memory of the core's: the LPI configuration and pending
  tables, the ITS's device and collection tables, its command queue and
  the interrupt translation tables, all static, 64 KiB-aligned buffers in
  the core's image that nothing else uses. What is trusted is that each
  register points at the buffer meant for it and each table is as large as
  the ITS was told, so the GIC writes nothing else; and that an MSI-X
  write, which any PCI device can make with any event id, can only raise
  an LPI the core mapped for that device (the ITS drops an event it has
  no mapping for).

* **The EFI loader** (`uefi/`): on a machine booted through UEFI, it runs
  before the core, with the firmware's boot services. It checks that the
  core's memory (0x4000_0000..0x4c00_0000) holds nothing that stays the
  firmware's after boot services end, claims the parts it writes, copies
  the ACPI tables and the core's ELF segments there, leaves boot services,
  puts the memory map as it stood when they ended after the tables,
  cleans the data caches over that memory, turns the MMU off and jumps to
  the core's entry. Before it leaves, it prints the tables and the memory
  map on the firmware's console, and once it has left, one line on the
  SPCR's UART. Built for a disk image (`images/graviton.sh`) it also
  copies the programs built into it to 0x4600_0000 with the MMU off, counts
  boots in a UEFI variable and powers the machine off past a limit, and
  powers it off on any failure of its own. It is trusted to do that and nothing else; it is tested by
  booting through QEMU's edk2 (`guest/uefi.sh`) and at
  RAM sizes from 256 MiB to 5 GiB (`guest/uefi-memory.sh`).

* **The edge proxy's forwarding** (`guest/linux/edge`): copying bytes between
  client and backend, which healthy member of a pool gets a connection, and
  the health checks. It runs as an ordinary tenant at EL0 (contained), and it
  only ever sees TLS ciphertext: a bug in it can misdeliver or drop
  connections, not read them. Its routing decision is proven (above).
  Outgoing TCP's wiring in the core (`tcp_connect` in `guest/netstack.rs`)
  is unverified glue around the verified allow-list and port checks. (The
  edge proxy is a Linux program, to fix: ROADMAP.md.)

* **The signature check's verdict.** Bundle admission (`src/bundle.rs`) is
  proven around an uninterpreted `sig_ok`, and one `assume` in `sig_verify`
  says that `lms::hss_verify` decides it. `hss_verify` and the SHA-256 under
  it are written here and proven total (above), so the core links no crypto
  library and the panic audit needs no exceptions; the SHA-256 is proven to
  compute FIPS 180-4 (above); that `hss_verify` computes RFC 8554 is shown
  by the RFC's vectors and an independent implementation (above), not
  proven. That HSS/LMS with SHA-256 is
  unforgeable (NIST SP 800-208; it rests only on properties of SHA-256, so it
  is post-quantum) is assumed. The comparison of the root with the key is
  constant-time; the rest need not be (everything it handles is public).
  **The signer** (`tools/bundle`, `hbs-lms` 0.2.0-alpha.1, pre-release) is
  stateful: each signature spends a one-time key, and `sign` saves the
  advanced key before it writes the bundle. Signing twice from one state (a
  copied or restored key file, two signers) would break the scheme; keep one
  key file, offline. The default key (2 levels, height 10, Winternitz 4)
  makes about a million signatures of 5076 bytes. Rollback (the manifest's
  `version` against a monotonic counter) is not checked yet. Updates while
  the machine runs do not reach the core's check: a tenant's control task
  checks its own updates at EL0, with its own key and its own copy of
  `lms.rs` (`guest/linux/control`), and the core's LOAD call never checks a
  signature (`src/envelope.rs`).
* **Per-tenant control, what is not yet covered.** The LOAD glue in
  `guest/core.rs` (copy, slot write, restart) is unverified; its gate and
  ELF check are verified, and the panic audit covers it. Which process is a
  control task, and each process's tenant, come from the command line
  (`role=control`, `tenant=T`), not yet from a signed manifest: whoever
  can change a command line can move a signed program into another tenant.
  (A process that names no tenant is a tenant of its own, numbered as the
  process; the boot stops if another process names that number, or if a
  `tenant=` is not a number from 0 to 255.) The control
  task's rollback counter is in memory only. Its channel is a small signed
  message over TCP, not gRPC. A tenant's and a task's CPU caps
  (`tenant_cpu=`, `task_cpu=`, `run_cpu_ms=`) and the CPU accounting are
  kept by unverified scheduler code (`guest/cpu.rs`); there are no shares. A tenant's signing key is stateful
  HSS/LMS, like the release key: the tenant must keep one key file.
* Scratch regions (`scratch=`). The overlay's file bytes then live in 4 KiB
  blocks of the process's own memory rather than the core's heap.
  `pages.rs` was already trusted (`external_body`, specified as the bytes it
  holds); its blocks now come from a provider (`pages::Backing`, in
  `guest/core.rs`) whose record of free blocks is in core memory, and are
  touched only while their owner's address space is active. The disk limits
  are still proven; that a block holds what the file was given is not, and
  the process can overwrite its own blocks directly (`guest/scratch.sh`).
  The core writes those blocks itself, at EL1, through the process's own
  tables, so the region must stay mapped read-write for as long as the
  process runs: a fault there is a fault in the core, which stops the
  machine. The page-map glue (`set_pages`, `page_perm` in `guest/core.rs`)
  therefore treats the region as outside the window: the process cannot
  `mprotect` or unmap it (`ENOMEM`; one `mprotect` and one file write
  stopped the machine before, `guest/hostile.sh`). That limit is now
  proven (`PageMap::page_span`, `perm_at_addr`: every page `set_pages`
  changes is a whole page of the window below the scratch region, and the
  region reads as not mapped); that `load_app` maps the whole region
  read-write is not.
* The hardware's page-table walk matches the model in `mmu::walk`. A
  cross-check against Arm's Sail model (`tools/isla/`) was started but did not
  finish. The unit tests carry a second walker, written from the Arm ARM and
  not from the model, and run it over the tables `mmu::build` and `PageMap`
  produce for every page of the 4 GiB address space
  (`unit/src/tests/mmu.rs`): two readings of the manual agree on these
  tables, which is evidence about the model and none about the hardware.
* **Page-map glue.** The memory system calls are verified (`vmem.rs`,
  above); the `Space` implementation they call (`Cur` in `guest/linux.rs`,
  forwarding to `set_pages`, `page_perm` and the verified `sys` copies) and
  which pages the loader asks for are unverified (the range `set_pages`
  changes and the permission `page_perm` reads are computed by verified
  `PageMap::page_span` and `perm_at_addr`); whatever they ask, the
  verified map keeps W^X and keeps every page inside the process's region. Copying the
  map's descriptors into the installed level-3 tables (`install` in
  `guest/core.rs`), and calling the TLB routine after it, are trusted; the
  routines themselves are proven (above).
* **Arm's Sail model and Isla** (the reference the assembly check relies on),
  and the scope of that check: it runs with the MMU off, so how the hardware
  translates an address is not part of it (that is the page-table walk item
  above), only what each instruction does to registers and memory.
* **Memory wipes.** Where a wipe lands is proven (`mmu::wipe_at`: the
  bytes of the process's window it writes are exactly the physical range
  asked for, inside one of that process's own units, and nothing is written
  for a range that is not). `zero_phys` (the `write_bytes` behind
  `Ram::zero`, reaching a process's region through the app window with that
  process's tables) is trusted: that the window's unit `i` is backed by
  machine unit `first + i`, and the write itself. Processes have the memory units given at boot (`mem=`, a signed
  manifest's `mem_units`); the chunk table hands each process its units
  (wiping them) at boot and again on every restart. The RAM size the plan
  is checked against comes from the device tree (unverified parse).
  Moving chunks between containers comes with the per-container page map.
* **The system-call glue's logic.** The capability ABI's calls in
  `guest/cap.rs`, a task's per-run record in `guest/linux.rs`, the thread
  calls in `guest/core.rs` and the network and filesystem glue cannot panic (above),
  and they decode the app's structures with verified code (`abi.rs`) and
  touch its memory only through `sys.rs`; that they compute the right answer
  is tested and fuzzed with the invariant checks on (below), not proven.
* **Thread glue.** `clone`, `futex`, `exit`, sleeps and the scheduler loop
  in `guest/core.rs` are unverified, but every change of a thread's state goes
  through the verified table (above). Trusted: that the glue asks it at each
  step (dispatch before entering EL0, reap a dying thread when its core comes
  back, wipe or reload memory only when `quiet`), that a thread's saved
  registers are touched only by its process's core (pinned: every thread of
  a process is in that core's own table, and no other core reaches it), and
  that a container is killed only by its own core (another core asks it to,
  `CHORES`). A TLB
  invalidation after a page-map change is broadcast to every core (the
  routine is proven on the binary, and that it stops a thread already
  running on another core is checked in Arm's memory model, both above);
  that `install` stores the descriptor before calling it, and passes the
  right page, is trusted. Arm's VMSA model and herd7 are trusted. The lock keeps the core
  from changing a map while it copies to or from that container.
* The scheduler, and the Rust that decides when to install tables and switch
  `TTBR0` (which table address it passes, that it stores before it
  invalidates). The routines that turn the MMU on, switch `TTBR0` and
  invalidate the TLB are proven on the binary (above); that the sequence is
  enough on real hardware, rather than on QEMU, rests on Arm ARM D8.14. The EL0 entry/exit assembly is proven (above), against
  instruction semantics written by hand in `asm_proof.py`, which are checked
  against Arm's Sail model (below). On x86-64 the same two proofs exist
  (`asm_proof_x86.py`, `mmu_asm_proof_x86.py`), but their hand-written
  semantics of some 25 instructions are not yet checked against a vendor
  model, and what the processor does at an interrupt, an exception and a
  `syscall` (the frame it pushes, the flags it clears) is written into the
  proof from the manuals; that Rust sets up the IDT, the TSS stacks and
  the `syscall` MSRs as the proof assumes is trusted.
* **SMP mechanics.** The secondary-core start (PSCI, MMU bring-up in
  assembly), the spinlock, the sleep-and-wake of idle cores (WFI, a
  physical-timer nap, a wake interrupt between cores, and the network card's
  interrupt, asked for by the card's home core when it sleeps and kept
  routed to that core while it is off, since QEMU's GICv2 drops an edge
  that comes while an interrupt is routed to no core) are tested, not
  proven, and not litmus-checked against Arm's memory model yet (the spinlock
  itself, its acquire/release ordering, is trusted). Which process a core may
  run is proven (above); which of its own threads it runs first is a choice
  of speed, not of safety. Each core's scheduler (its verified thread table
  and its threads' timing) is its own, with no lock: `percore::PerCore` hands a
  core only its own value, picked by the core number the core wrote into
  `TPIDR_EL1` at boot, and one guard at a time on that core. Trusted: that
  core number being unique, and the `unsafe` lines in `percore::PerCore` and
  `percore::BootOnce` (what boot writes once and every core then only reads:
  each process's core, tenant and name). Each process's
  record (`linux::Proc`: its descriptors, files, memory map and arguments)
  is its own core's, with no lock (`PROCS`, a `percore::PerProc`, which
  hands it out only on the core boot pinned the process to, one guard at
  a time): its system calls and its lifecycle run there and nowhere else.
  One lock, `BKL`, guards the rest of what the cores share: the devices,
  the network stack and the processes' lifecycle state. A system call takes
  it only if it reaches them (`Big`): the thread calls (clone, futex,
  sleeps, gettid, getpid) and the calls on a process's own memory, files,
  eventfds and epoll lists take none. That a core holds it whenever it
  touches the network stack or `Core` is enforced by the compiler: they are
  only reachable through the guard it returns (`rt::Locked`). The entropy
  device and the volumes, which are statics, are reached by the system call
  glue only with a `Held` token, made from the guard (or at boot,
  `unsafe`). The logs take no lock (`LOGS` in `core.rs`): a writer claims
  its byte numbers with one `fetch_add`, writes them, and publishes them in
  order (`total`, release); a reader drops from what it copied any byte a
  writer may have overwritten meanwhile, so a cursor always names the byte
  it returns. Tested, not proven (`control.sh`, `backoff.sh`). Only the two `unsafe` lines in `rt::Locked` and the
  `unsafe` lines in `percore` are trusted. Reviewed, not checked: that the
  scheduler lets every guard go before it enters EL0 (`run`), and that
  every caller of `PerProc::mine` passes the process's home as boot fixed
  it (`proc_home`). The per-process register
  slots (`CTXS`) are touched only by the process's core. An app's
  inbox (`netstack::Inbox`, for an app that runs its own TCP) is a bounded ring with many producers and one
  consumer (Vyukov's design: a producer claims a position by a
  compare-and-swap and publishes the slot by its sequence number): any core
  puts frames in, with or without `BKL`, and the app takes the waiting
  ones on its own core without the lock. Tested, not
  proven yet: the ring's `unsafe` slot accesses and its acquire/release
  ordering. A core looks at the card before it takes the lock for a
  network call (`netstack::poll_card`) and hands each TCP segment to the
  inbox of the app it is for with no lock: the verified `tcp_target` on
  copies of the tables (the port's holder from `PORT_OWNER`, written under
  `BKL` after each change; the port groups, fixed at boot; which members
  listen, `UP`), and each UDP datagram to its port's holder (the copy `UDP_OWNER`); the rest (ARP, ICMP, fragments)
  waits in that core's stash for the stack under the lock. What it
  allocates comes from the core's arena (`rt::as_core`), not the calling
  container's. The
  network card is outside the lock too (`guest/card.rs`): one core at a
  time drives it (`busy`, taken with a swap, never waited on), and a core
  that finds it taken leaves its frame in a ring of its own for the core
  that has it (the verified single-producer, single-consumer ring,
  `src/spsc.rs`: no data race on a slot, and what the card's holder takes
  out is a prefix of what the core put in, in order, nothing lost or
  repeated), which looks again after letting the card go (a set bit per
  core with frames, and a sequentially consistent fence on each side, so
  no frame is left behind). An app's frame goes out with no lock: the
  verified parse decides what it is (`netown::app_frame_kind`: refused,
  our ARP, TCP from a given port to a given destination, or UDP from a given port), and the
  port's holder is read from the copy of the verified port table
  (`PORT_OWNER` in `netstack.rs`) written under `BKL` right after each
  change, and checked with the verified `may_use_port`. Tested, not
  proven yet: the card's `busy` hand-over and its pending bits, that each
  ring's producer end is reached only by its own core and its consumer end
  only by the card's holder (the `unsafe` lines in `card.rs`), and that the copies
  match the tables (each is written from the table it copies, after every
  change to it). Beside the lock
  are atomics: the progress count, which moves under `BKL` in the same
  section as the change it counts (so a thread that would block never parks
  on a count that already includes what it waits for), each process's CPU
  time, and each process's and tenant's CPU counts and caps (`guest/cpu.rs`:
  added to by each core; a cap's window and its count are one word,
  changed by compare-and-swap, so a new window loses no charge), the cores with lifecycle work (`CHORES`) and
  the cores with a thread parked until progress (`WANTS`): a core sets its
  own bit before it says it naps, and a waker reads both after it sees the
  nap, so no wake-up is lost. The
  serial console has a lock of its own, a leaf (nothing else is taken while
  it is held), so lines printed by two cores do not interleave. Cache
  maintenance assumes QEMU's coherent model: on real hardware the I-cache and
  D-cache steps around loading an image would need another look.
* **Every core's stack pointer is a multiple of 16**, which AArch64 code is
  compiled to rely on (AAPCS64), and which the proof of the EL0 entry and
  exit takes as given. Where it starts is checked on every pull request, on
  the linked binary: `tests/asm_proof.py` (S0) reads the two addresses the
  cores' first stack pointers are made from (`__stack_top` for core 0,
  `SEC_STACKS` for the others) and the two start-up stubs, where one
  instruction alone may name the stack pointer and must set it from that
  address. That compiled code keeps it aligned from there is the compiler's
  contract, trusted; the proven entry and exit give it back as they found it.
  In the source, core 0's stack top is aligned by the linker script and the
  other cores' by the type of `SEC_STACKS`, with a `const` assertion beside
  it (`guest/arch/aarch64.rs`). Until December 2026 the other cores' stacks
  were an array of bytes, which has no alignment of its own. For six merges
  the linker put it 8 bytes off: compiled code on those cores then read the
  wrong half of a 16-byte stack slot, and the wipe at the restart of an
  odd-numbered process went to the wrong address, a fault in the core. One
  container that crashed on a core other than the first stopped the machine
  (found in the proof review). QEMU leaves out the architecture's
  stack-alignment check, and no per-PR test ran on more than one core, so
  nothing said so until a restart happened there. `guest/hostile.sh` now
  restarts two crashing containers in a loop on four cores on every pull
  request, next to the web server, each run leaving a marker that the next
  must find wiped; it fails on a core whose other stacks are moved 8 bytes
  and on one that leaves a chunk unwiped, and S0 fails on the builds that had
  the fault. On hardware with `SCTLR_EL1.SA` set, a stack like that faults at
  its first use.
* **A thread's turn is its own, but the core's own work is not preempted.**
  Fairness between containers is the scheduler's (unverified, tested): round
  robin, one tick (10 ms) a turn, and the tick is set again whenever a core
  enters a thread other than the one it was running. Until December 2026 it
  ran on from the turn before. The core works with interrupts masked, so a
  tick that fell due while it restarted a container (the wipe of its region:
  tens of milliseconds under QEMU) stayed pending and ended the next
  thread's turn the moment it began. On one core, beside a container
  restarting in a loop (`backoff=off`), the thread after it in the ring ran
  only by accident: a restart that takes under 100 ms took 1.5 to 2.4 s, a
  first start came almost 2 s late, and a 2.5 s sleep ended up to 6 s late
  (found in the proof review; `guest/backoff.sh` on one core fails on a
  core without the change). What remains: a restart's wipe and load run to
  the end with the lock held, and time in the core is charged to nobody (the
  CPU caps count time at EL0 and in a task's own calls). On one core the others wait that long behind
  every restart of a `backoff=off` container. (Lambda copies were once
  wiped after every connection: under QEMU, 24 connections a second to one
  held a neighbouring service to 34 requests a second, from over 800. They
  now keep running and are wiped only when they crash.)
* **Watchdog under an oversubscribed host.** The watchdog counts time spent
  at EL0, measured on the wall clock; if the host deschedules a vCPU (more
  QEMU cores than host CPUs) that time is counted too. Under QEMU we run at
  most as many cores as the host has CPUs; beyond that, throughput also
  collapses (lock holders get descheduled).
* **TCP is not in the core.** It runs in the app (`tcp=own`: smoltcp,
  `guest/linux/apptcp`, linked in behind the libc socket calls); the core
  binary contains no TCP code. The core applies the verified port policy to
  every port an app claims, gives each TCP frame to the process that holds
  its destination port (or a member of the group that holds it), and lets
  an app's frames out only from its own ports or its group's, and an
  opening segment only to a destination its `out=` list names (all proven,
  above). A bug in an app's TCP can disturb and read or alter that app's
  own traffic, and that of the other copies of its lambda task; it cannot
  touch the core, any other process's memory, or another container's
  traffic. ARP replies go to every app that runs its own TCP (they carry no
  container's traffic). Which processes are copies of one lambda task (its
  `lambda=` port, of one tenant) is the machine's configuration (its
  command line), which is trusted.
* **Network and filesystem glue** (`guest/netstack.rs`, `guest/vfs.rs`).
  Every ownership decision and every limit is made by the verified tables
  above, whose fields the glue cannot reach. Trusted: that the glue passes
  the calling process's own number (the core knows which process trapped),
  hands a delivered datagram to the process the verified `target` named,
  sends an app's frame only when `app_frame_kind`, the copy of the port
  table and `may_use_port` say yes (`own_may_send`), and that each
  container's `Vfs`, and so its `Store`, is its own. The map from file names
  to the store's file numbers, whiteouts and the directory tree are tested,
  not proven; whatever they do, the limits and bounds above hold. On the
  host (`unit/src/tests/vfs.rs`) `guest/vfs.rs` is driven by random mixes
  of calls against a plain tree of names, over base archives spelled every
  way ustar allows, and a tenant is checked to see its own secrets and no
  other tenant's however the archive spells their names. That found that a
  write or truncate through a descriptor opened before its base file was
  deleted or renamed away brought the file back with its original bytes,
  and that a read through one whose name had since become a directory
  still read them; neither does now (December 2026).
  `guest/phy.rs`, the network device's buffers under the stack, is tested
  there too: every receive buffer is posted again after each frame, even
  one the device gave a made-up length, a queue the device lies about is
  fenced off and the other goes on, a frame sent is the bytes given, and
  the idle core's interrupt is asked for only while the receive queue
  works. Where there is no virtio-net card but an ENA (AWS Nitro), it
  runs on the ENA model (`unit/src/device/ena.rs`): frames go both ways
  intact through many passes of its rings, a frame split over buffers is
  counted and its buffers posted again, and the card's events are drained;
  the ENA is polled, so an idle core naps on a short timer instead of
  waiting for its interrupt.
* Reassembly keeps 4 datagrams of up to 8 KiB for 30 s; IPv4 only;
  ARP replies go to every app that runs its own TCP and UDP (each app's smoltcp
  keeps its own neighbour cache); any other frame the verified code does not
  recognise is dropped.
* **Raw region I/O** (`guest/vol.rs`, the layer store's region): cutting a
  request into 4 KiB blocks, up to four requests in flight, a partial first
  or last block read first and written back whole. Tested on the host
  (`unit/src/tests/vol.rs`: random accesses at any offsets and lengths, a
  disk finishing requests in any order, read back against a model,
  requests never outside the region), not proven. (The per-process `/data`
  volumes, their save order and SHA-256 check, went with the Linux layer.)
* **Per-tenant caps** (`tenant_heap=`): that the glue splits it evenly
  among the tenant's processes and holds each to its part is tested
  (`guest/codeload.sh`: the code loader's tenant, whose loader is refused
  code over its half), not proven. `tenant_tcp=` and `tenant_udp=` are
  refused at boot: capability tasks keep their TCP in their own memory and
  hold no UDP, so there was nothing left for them to cap (their test,
  `tenants.sh`, ran Linux programs and went with that layer in #349).
* The glue that calls the verified policy: that every file change and every
  port goes through `policy.rs`, and that the per-process stream and UDP
  port counts are checked, is checked by tests and planted bugs, not proven. (The
  descriptor table and the TCP socket table and the UDP port table no longer depend on
  that: they are the verified `Slots`, `netown::Owned` and `netown::UdpTable`, above.) The socket, epoll and filesystem logic around the
  policy, and the Linux syscall dispatch, are tested, not proven. Every
  pointer they receive goes through the verified checks.
* TLS (rustls with a pure-Rust provider) runs at EL0, so a flaw in it harms
  only that process, but it is not verified.
* QEMU, and the virtual hardware it provides.
* **Side channels.** What speculation the processor does is outside the
  proofs; the core is hardened against it between tenants, and those
  measures rest on Arm's documentation of each core, not on a proof:
  * Branch history: cleared on every entry from EL0 (above, B1 proves the
    sequence is there; that the sequence clears the history is Arm's
    word, as Linux takes it).
  * Branch targets and other predictors: every process has its own ASID
    (`user::switch_tables`), and FEAT_CSV2 (A76, N1, V1, V2 all have it)
    keeps what one hardware-described context trains from steering
    another. Until December 2026 every process ran with ASID 0: one
    context.
  * Speculative store bypass: PSTATE.SSBS is 0 at EL0 (`run_user` gives
    SPSR only NZCV) and in the core (SCTLR_EL1.DSSBS clear in
    `mmu_enable`, so every exception into the core clears it; `msr ssbs,
    #0; isb` at each core's start, the ISB for erratum 3194386).
  * Bounds checks on indices a process chooses: the descriptor and socket
    tables recompute the index after the check with a select and `CSDB`
    (`nospec::index`, inside the verified `slots.rs`), the core is built
    with no jump tables (`-C jump-tables=no`: a system call number would
    index one), and a copy to or from app memory clamps its address into
    the app window the same way (`sys.rs`, `nospec::window`). Not done:
    a sweep of every other table the glue indexes with a value from a
    process; the virtqueue and NVMe ring indices come from the device,
    which is the host, not a tenant.
  * Meltdown (rogue data cache load): A76, N1, V1 and V2 report CSV3, so
    the core's own memory stays mapped (EL1 only) in every process's
    tables. The boot log prints CSV2 and CSV3 as each core reports them.
  * Cache timing between tenants on one core: not closed. The boot log
    says which cores run more than one tenant, `tenant_cores=own` refuses
    to boot that way, and `clock_us=` takes the fine clock away from a
    process (its threads share one core, so a counting thread is no
    substitute). Cores always share the last-level cache and the memory
    bus: a tenant that must not leak through those needs a machine of its
    own.
  * x86-64: only the jump-table and index measures apply; the rest is to
    do (`ROADMAP.md`).
* **Entropy.** The bytes come from the host's pool through the verified
  driver; the pool itself is trusted. The glue that hands them out
  (`guest/entropy.rs`) is unverified and tested (`guest/entropy.sh`, and on
  the host `unit/src/tests/entropy.rs`, against a model device that can
  stay silent, answer with nothing, make up a length or break its queue):
  `getrandom` gives the device's bytes, each to one caller, or waits for
  them (`EAGAIN` with `GRND_NONBLOCK`), and never gives a slow device's
  callers anything else. (Until the proof review of December 2026 a device
  that once took over a second to answer was given up on for good, and
  every process then got a seeded generator's bytes.) Two cases are not the
  device's bytes, and the core says so each time: a process's `AT_RANDOM`
  bytes when the device has not answered within 20 ms of its start, and
  everything on a machine with neither a virtio-rng device nor a CPU
  generator. Without the device (an AWS instance), the CPU's generator is
  trusted instead: RNDR (Graviton3 and later) or RDRAND, numbers drawn for
  each call and given to it alone (`unit/src/tests/entropy.rs`, against a
  model generator that can run dry or never give). A caller that passes
  `GRND_INSECURE` asks for no more than the seeded generator.
