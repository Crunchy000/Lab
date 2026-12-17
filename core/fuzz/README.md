# Host fuzz targets for the verified core

`run.sh` builds each target in `fuzz_targets/` against the core's own sources
(`../src`, compiled as the guest compiles them: plain rustc, ghost code erased)
with libFuzzer, and runs them, one per core:

    fuzz/run.sh                  # every target, 60 s each
    FUZZ_SECS=600 fuzz/run.sh ip # one target, longer

A failing input is saved under `artifacts/<target>/`; run the target binary
on it to replay. Each target checks the claims in `../ASSURANCE.md` against a
reference written independently here (RFC parsers, plain models, the Arm
ARM's own encodings), not against the Verus specs, so a spec weaker than its
claim shows up as a disagreement.

`src/lib.rs` compiles every module the deployed core links (`guest/core.rs`),
`edge.rs` (the edge proxy's routing) and `h1.rs` (the shared gateway's
heads), with the unit tests' model of the machine under them (`../unit/src/machine.rs`): the process memory that
`sys.rs` reads and writes, which records every access so a
target can check where the core reached, and the physical memory
`chunks.rs` wipes. The drivers run against the unit tests' devices
(`../unit/src/device.rs`, written from the virtio, PCI, NVMe and ENA
specifications), which fault every access a driver may not make: the fuzz
build sets `cfg(model)` (`build.rs`), so `hw.rs` takes the same model bus
the unit tests do.

| Target | Module | What must hold |
|---|---|---|
| `udp` | `udp.rs` | `parse` accepts exactly what an independent RFC 768/791/1071 parser accepts, same fields, each refusal reached; `build` round-trips, and a checksum that computes to 0 goes out as 0xffff |
| `ip` | `ip.rs` | IPv4, ICMP echo and port unreachable, ARP, TCP routing: same accept decisions and fields as independent parsers; replies have valid checksums, go back to the sender and quote the right bytes |
| `reasm` | `ip.rs` | fragment reassembly against a block model; fragmentation tiles |
| `egress` | `egress.rs` | a frame from an app goes on the wire exactly when it is from our MAC and address |
| `paths` | `policy.rs` | `normalize` resolves like a plain resolver; idempotent |
| `policy` | `policy.rs` | the port table (claims, allow-lists, ephemeral ports with wrap-around, a full table, releases), destination allow-lists, budgets from any state, `fd_index`, `first_free`, which tenant sees which path under `/secrets/` (and no two tenants one path) |
| `tables` | `policy.rs`, `slots.rs`, `threads.rs` | the ownership tables together, against plain models |
| `slots` | `slots.rs` | lowest free slot, never past the cap, `get_mut` (trusted) keeps every other slot |
| `captab` | `captab.rs` | the capability ABI's descriptor table against a model, slot for slot; `beneath` resolves like a plain resolver; every directory and file in the table, however it got there (`grant_dir`, `open`, `for_clone`, `restore` from any bytes), is canonical and beneath a granted directory, and one with the write right beneath a directory granted writable (`grant_tmp`); a restored table holds no link end and only the layer's listeners |
| `layerhdr` | `layerhdr.rs` | a layer header written here from random fields reads back as them; any bytes (or a header with bytes changed or cut off) are refused or read as a header that fits its window: runs non-empty, at most the permission asked, covering every page; own pages strictly increasing inside the window; only zeros after the bitmap |
| `linktab` | `linktab.rs` | the link table (gateway to handlers, the request queue, registry listeners) against a record of who was given what: an end answers only its holder; a request for a template is accepted only by a run of it, never the template or another tenant's run; bytes arrive in order; a task that ended holds nothing; a listener the registry makes in a retired slot never gets a request made for the one before; a service's listener (the egress task's, the objects task's) is reached only by a tagged connect for that service (never by name, by `connect` or for another service), its acceptor reads the tag first, and `tagged_of` counts each task's open links to it |
| `fetch` | `fetch.rs` | a run's outgoing-request count against a plain counter (granted while under the cap and under six open, Spent at the cap, only grants counted, `start` clamped to `MAX_CAP`); `public_dest` against IANA's special-purpose ranges written as CIDR text, the four ports, the node's own network and `deny=`, and never an address the standard library calls private, loopback, link-local, multicast, documentation, broadcast or unspecified |
| `fetchproto` | `guest/linux/fetchproto` | outgoing requests' bytes: any bytes parse without a panic; a run's request reads back as written (method, origin, path, fields less the egress task's own, body), every strict prefix waits, and `upstream` is one well-formed request with Host and `Connection: close`; bad URLs refused; the egress task's answer to a run reads back in any pieces and is never whole when cut; chunked bodies in any pieces; an origin's framing as RFC 9112 6.3 says; DNS answers give their addresses and least TTL |
| `objproto` | `guest/linux/objproto` | a run's object calls and the objects task's answers: any bytes parse without a panic; a call written by `call_bytes` reads back as itself (method, key, conditions, listing options, body), every strict prefix waits, bytes after it change nothing; a key that is empty in a part, `.` or `..`, has a control character or a backslash, or is too long is refused, and an accepted key never leaves the tenant's prefix; a listing from S3 keeps only the tenant's own names with the prefix taken off, and its cursor is past every name it gave |
| `regids` | `regids.rs` | the registry's layer ids against a model: claims, builds, runs, drops and frees in any order; a tenant holds at most one id, never a process slot's; a run starts only on a built layer, a layer is dropped only with no run, freed only once dropped; an (id, generation) never names two tenants |
| `threads` | `threads.rs` | every operation (spawn, install, dispatch, park, wait, timeout, exit, futex wake and requeue, kill, quiet) against a model of the module's contract; one thread per core, under its own task's tables, `on` exact |
| `files` | `files.rs`, `pages.rs` | the overlay store in every size `with_cap` gives, around piece, leaf and limit edges: every result and error code, every file's bytes, the byte and entry counts |
| `pages` | `pages.rs` | the trusted piece storage with pieces on the heap and in a scratch backing that refuses or hands out null blocks: bytes match a `Vec`; while the owner is not live, block pieces read as zeros and no block is written; every block given back once |
| `page_map` | `mmu.rs` | every level-3 descriptor decoded independently: own unit, W^X, PXN, the model's permission; `range_ok` |
| `mmu` | `mmu.rs` | a process's whole tables (`build` over a `PageMap`) walked as the MMU walks them from `TCR_EL1`: EL0 reaches only its own units with the model's permission, never the core or a device; everything else faults. `plan_units`, `get` |
| `fdt` | `fdt.rs` | the device-tree reader on any bytes and on trees built around the nodes the core reads, against a reader from the devicetree specification: `walk`, `ram_end`, `reserved`, `initrd`, `root_compatible` |
| `elf` | `elf.rs` | the program image check against one from the ELF-64 specification and the loader's rules: the same plan or the same refusal; `plan_ok` at run time |
| `lms` | `lms.rs`, `sha256.rs` | HSS/LMS verification against one written from RFC 8554 (`src/rfc8554.rs`, on `sha2`): valid signatures from `hbs-lms` (every LM-OTS type, heights 5 and 10, one to three levels, the RFC's test cases) broken a field or bit at a time, cut, lengthened, swapped between keys, anywhere in their buffers |
| `bundle` | `bundle.rs` | `admit` against `admissible` read plainly, with real signatures over headers at and past every limit: the same answer for the same reason, the same manifest |
| `sha256` | `sha256.rs` | any message in any pieces has `sha2`'s digest |
| `chunks` | `chunks.rs` | who owns each 2 MiB chunk against a plain map, over all 2^21 chunks: claim, claim_any, release_owner, may_map; a chunk is wiped exactly when it changes hands and is not known clean, and a refused wipe changes nothing |
| `frames` | `frames.rs` | who owns each 4 KiB frame of a page pool against a plain map: alloc, alloc_zeroed, free, reclaim, owner_of by several owners and by nobody; a frame is wiped exactly when it is handed out zeroed, a refused wipe hands nothing out, and the boot check `apart_from` against a plain overlap test |
| `clones` | `clones.rs`, `mmu.rs` | up to four clones of a fuzzed template on one small pool: writes (`cow`), mprotects and ends of runs (`discard`), with refused fills and an empty pool; every descriptor maps an own page to its frame and every other page to the template's, read-only; each new page filled once; no frame used twice; a discarded clone owns nothing |
| `heap` | `heap.rs` | each container's reserve of core heap against a bump-and-count model per segment; `seg_addr`, `seg_of` |
| `envelope` | `envelope.rs` | who may load into whom and read whose logs, against the rule as ASSURANCE.md states it, on tables of any shape |
| `volume` | `volume.rs` | volume layout packed in order without overlap or refused; `half`, `room`; `decode` accepts exactly a header with the magic, a matching check (SHA-256 from `sha2`) and a payload that fits; `encode` round-trips |
| `edge` | `edge.rs` | the edge proxy's routing against a ClientHello parser written from RFC 8446, RFC 6066 and RFC 9849 and the rules as `edge.rs` states them: `client_hello`, `Rules::add`, `lookup`, `select`, `decide`, on hellos built from the input (then broken or cut short) and on any bytes; every strict prefix of a whole record waits for more |
| `h1` | `h1.rs`, `gateway.rs` | the shared gateway's heads against a reference written line by line from RFC 9112 and the rules as `h1.rs` states them: `parse_head` (the same answer and refusal code, end, tenant, body length, HEAD and `Connection: close`), `response_head` and `resp_field` (status, kept and dropped lines), on heads built from the input (then broken in one byte, cut short, or grown to `MAX_HEAD`) and on any bytes; every strict prefix of a whole head waits for more, and bytes after it change nothing |
| `gwconn` | `gateway.rs` (`Conn`) | one gateway connection driven as the relay drives it: pipelined requests for three tenants cut at random (now and then one the parser refuses), handlers that answer with their own token, forged framing headers and a forged second response, early, with 204 or 304, with a broken head or not at all, links that fail, stray bytes from other links, timeouts. Read back by a parser written from RFC 9112: one whole response per request in order, each with its own handler's token and exactly its body, or an error reply before any of it and then the end; each handler got exactly its request's bytes (a prefix if it answered first); a stray link's bytes reset the connection and send nothing |
| `vmem` | `vmem.rs`, `sys.rs` | brk, mmap, munmap, mprotect, madvise and mremap through the same glue the core uses (the verified page map and user-copy checks, the scratch region), against a model of Linux's semantics for anonymous private memory: the answer, every page's permission, which slots are held, the break and every byte the program can see; a failed call changes nothing |
| `abi` | `abi.rs`, `sys.rs` | every system-call structure decoder and encoder in a process whose pages have any permissions: the exact little-endian fields, only when the process could read (write) every byte itself, the documented errno for the first thing wrong; `load_segment`, `clear_user`; every byte the core touched was one the process may touch so |
| `netown` | `netown.rs` | socket slots, the UDP table (binds by number and ephemeral, closes, a dead process, delivery), port groups (membership, pick), TCP routing, tenants, the device call, against plain models; what an app may put on the wire against a frame reader written from the Ethernet, ARP, IPv4 and TCP layouts |
| `virtq` | `virtq.rs`, `hw.rs` | the split virtqueue against an echo device that finishes in any order and lies about any used element: every buffer back once with the length the device wrote, a full ring refused, interrupts asked for only when told; a lie is caught and the queue stops |
| `blk` | `blk.rs` | the virtio-blk driver against a disk model on PCI or virtio-mmio: initialisation ends in the first error §3.1.1's order meets, and takes `VIRTIO_BLK_F_FLUSH` exactly when offered; reads give back what was written, a flush reaches the disk only when it was offered, a read-only disk refuses writes, every request outside the disk or the rules is refused with its buffers, every status is the device's |
| `net` | `net.rs` | the virtio-net driver: every frame received is one that arrived, whole and once; the device sends exactly the frames given, in order; every buffer back once; a length that does not fit is named; a lying queue stops while the other goes on |
| `rng` | `rng.rs` | the virtio-rng driver: every byte given is one the device wrote, every buffer back once, a lying used ring stops the queue |
| `nvme` | `nvme.rs` | the NVMe driver against a controller model: initialisation in its spec's order (a controller left running or fatal, slow to get ready, a failed or misnamed admin command, a namespace it cannot use, no DMA memory), then reads and writes of any length and sector in and out of order: what is written is read back, every command back once with the status posted, a full queue or a busy tail slot refuses, a completion naming another command stops the queue |
| `ena` | `ena.rs` | the ENA driver against a card model: register reads direct or readless (slow, wrong, never answered), admin commands slow, failed, misnamed or doubled, any MTU and depth; then frames both ways: every frame received arrived, each sent is sent once and in order, every buffer back once, events counted |
| `pci` | `hw.rs` | virtio-pci and the PCI code under it, with up to four devices and an NVMe controller anywhere on bus 0, MSI-X or not, through a GICv2m frame or an ITS, from a device tree or ACPI: the nth device of a type is found, MSI-X exactly when it fits, each queue's interrupt is the one the device raises; with any configuration-space byte lying, or a reset that never finishes, no panic, no endless wait, and nothing touched outside configuration space, the device's part of the window, the GICv2m frame and DMA |
| `codezip` | `guest/linux/codezip` (deploy service, code loader), `vfs.rs` | a tenant's uploaded zip: `check` accepts exactly what a reader written from APPNOTE.TXT and the deploy rules accepts (stored or deflated, no comment, one disk, names `codezip` would also refuse for themselves), on zips built from the input and then broken (often in the end record) and on any bytes; an accepted zip unpacks, through the loader's own inflate, to the files it was built from, and the core's `Tree::parse` takes the records the loader makes of it; the deploy message and the manifest parse only their one spelling and round-trip |
| `firmware` | `hw.rs` | `PciHost` and `GicInfo` from QEMU's device trees and ACPI tables (MADT, MCFG, DSDT `_CRS`, IORT) changed in any way: no panic, everything below `PCI_LIMIT`, each device number's window inside the host's, unchanged tables give what the trees do; `its_lpi` and `its_event` invert each other

## Coverage

`coverage.sh` rebuilds the targets with LLVM source coverage, runs every
saved input once, and exports what each target reached; `merge_cov.py`
merges them (a line counts if any target reached it; llvm-cov given all the
binaries at once drops the counts of every function whose copies differ
between them) into llvm-cov JSON and prints lines reached per file of
`../src`. `../tools/fuzz_coverage.py` turns that (and the system-call
fuzzer's `FUZZ_EDGES` output) into a report of lines and functions reached
per file, and what changed since the last run:

    fuzz/coverage.sh /tmp/host.json
    MISSED=all fuzz/coverage.sh                # ... and every line not reached
    tools/fuzz_coverage.py --host /tmp/host.json --state /tmp/fuzz-state

The goal is every line of every module the deployed core links. A line no
input can reach is listed in `unreachable.txt` with the reason (a defensive
arm behind a check that already returned, a loop bound kept for the proof of
termination); the "reachable" column counts against the rest, and
`merge_cov.py` says when an entry no longer matches its line or was reached
after all.

The nightly CI run does both, keeps the corpora and the history between
nights, and puts the report in its job summary.
