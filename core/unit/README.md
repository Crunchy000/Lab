# Unit tests of the core's sources

Ordinary `cargo test` tests of the modules in `../src`, compiled for the host
exactly as the guest compiles them (plain rustc, ghost code erased), with no
QEMU and no Verus, and of four files of the unverified glue in `../guest`
that build here unchanged (volumes, entropy, network buffers, the file
system view). The whole suite runs in about a second.

    cd core/unit
    cargo test                    # every test
    cargo test -- --ignored       # the slow ones (nightly in CI)
    ./coverage.sh                 # lines of ../src and of that glue the host tests reach, per file
    ./coverage.sh --lines         # ... and every line no test reaches
    ./mutants.py                  # do the tests catch the bugs planted for the proofs?
    ./mutants.py --list           # planted bugs per file, and which files have tests

There is one file of tests per module, `src/tests/<module>.rs`. Each starts by
saying what is proven about the module (see `../ASSURANCE.md`) and what the
tests add. `src/tests/limits.rs` is the ledger of the core's limits.

## Why, when the code is proven

The proofs say what they say and no more. These tests are for what is left:

* **Code the proofs take at its word.** `pages.rs` (a file's bytes, and the
  scratch disk in a process's own memory) is trusted, not proven, and so are
  the `get_mut` of every table, the chunk wipe, the raw copies in `sys.rs` and
  all of `hw.rs`.
* **Specs weaker than the claim.** A proof shows the code meets its spec; a
  test with a reference written independently shows the spec says what the
  documentation says. `normalize` is proven to return a canonical path, and
  tested to return the *same* path a plain resolver does.
* **What nobody stated.** That a good request is granted at all (a proof of
  "every answer is safe" holds for a function that refuses everything),
  which error a refusal gives, that a refused request changes nothing
  visible, that a limit can be met exactly.
* **What lies between modules.** Each module is verified alone and the glue
  between them is not, so the limits are tested for how they must fit
  together (`limits.rs`).
* **Running it at all.** A proof about a function nobody ever ran is a proof
  about the spec. Every public function of a tested module is called here.

They are also the quickest way to read what a module promises: the test names
are the promises.

## How the tests are written

These rules are what keep the tests true while the design moves. A test that
breaks them will sooner or later fail for a change that broke nothing.

1. **Through the module's public functions only.** No test reaches into a
   table. A rewrite that keeps the contract keeps every test.
2. **A test is a sentence.** `an_ended_tasks_id_never_reaches_the_task_that_takes_its_slot`,
   `no_spelling_of_a_path_reaches_another_tenants_secret`. If a design change
   makes the sentence false, the test goes or is rewritten on purpose; if the
   sentence is still true and the test fails, the change has a bug.
3. **Limits by name, never by number.** `MAX_PORTS`, not `160`. A limit's
   value appears in `limits.rs` and nowhere else, so a changed limit fails
   one line there and nothing more.
4. **Nothing as large as a limit, and no guessing how limits relate.** A
   limit is met by asking for it, not by filling it: the longest file is
   tested with a file of holes and with requests one byte too long. What a
   request at a limit should get is worked out from the limits (see
   `longest_file` and `answer` in `tests/files.rs`), not assumed. `MAX_FILE`
   went from 8 MiB to 1 GiB in one PR; tests that filled a file to it, or
   assumed two files of that size fit a store, would have had to be thrown away.
5. **The reference is written here, plainly.** A `BTreeMap`, a `Vec`, the
   rule as the documentation states it, or a standard (POSIX path
   resolution). Never the Verus spec: it is erased, and it is what is being
   checked.
6. **Inside the function's `requires`.** Preconditions are the caller's duty
   (`../ASSURANCE.md`, Preconditions, says how the glue meets each). What a
   function does outside them, or in cases the glue never produces, is not
   pinned down.
7. **What no caller can rely on is left open.** Where `mmap` puts a mapping,
   which complaint an image with two faults gets, what a bit Linux does not
   define does: a test checks that the answer is one of the right ones (the
   place is free and legal; the complaint is one the image deserves) and
   does not pin down which. Each file lists at its top what it leaves open.
   A model that copied the code's choices would fail the first time a
   choice was made differently, and would say nothing when it was wrong.
8. **Random, and the same every time.** `support::cases(n, |r| ..)` runs
   seeds `0..n` and names the failing seed. No dependencies beyond `vstd`.
9. **Quick.** Anything over a second or so is `#[ignore]`d with its reason
   and runs nightly.

Each file has the same three kinds of test: examples that state a rule,
boundaries (each limit met exactly and passed by one, each refusal checked to
have changed nothing), and one test that drives the module with random calls
against a plain model and checks its invariants after every step.

### The machine under the modules

Two modules reach below themselves: `chunks.rs` wipes physical memory, and
`sys.rs` copies to and from the memory of the process the core is serving.
On the host both go to `src/machine.rs`, a memory of its own for each test
thread that remembers every wipe and every access. So a test can say what a
call touched as well as what it answered: a refused buffer must leave no
access at all. `sys.rs` reaches it through three functions compiled only for
these tests (`cfg(test)`, at the end of the file); every other host build
keeps the `unreachable!` it had, and the guest is the same binary as before.

The page tables are checked the same way from below: `tests/mmu.rs` has a
walker written from the Arm ARM (not from the proof's model of the walk)
that translates every page of the 4 GiB address space through the tables the
core builds. `tests/mmu_x86.rs` does the same for the x86-64 tables with a
walker written from the Intel SDM: every page below 4 GiB, every gigabyte of
the 48-bit address space above, and addresses that are not canonical.

The virtio drivers are checked from below too. `hw.rs`, the trusted layer
under them, sends every register access, every access to device memory and
every barrier to `src/device.rs` when it is compiled for these tests (the
same `cfg(test)` seam as `sys.rs`). That is a model of the machine: guest
RAM, QEMU's `virt` board's PCI host (bus 0's
configuration space, the memory window and the GICv2m frame, with QEMU's
virtio-pci layout around the same devices: `tests/pci.rs`), and a block device, a
network device, an entropy device and a device that takes any chain,
written from the virtio 1.2 specification, not from the drivers. The
devices do what the specification says a device does, and fault the driver
for anything it says a driver must not do: registers touched out of order
or at the wrong width, the initialisation sequence of §3.1.1 broken, a
queue set up wrongly, a chain that loops or puts a readable buffer after a
writable one, a write to anything the device holds, an index stored
without its barrier. A test can make a device misbehave as well: offer
other features or refuse them, take its time to reset, finish requests in
any order or at any time, report any length or status, or write the used
ring itself.

The glue that builds here runs on the same machine, and asks it for a few
things more. `src/arch.rs` is the guest's clock and console: the clock
moves only when it is read, and the devices act at each reading, as QEMU's
devices run beside a core that spins on the clock while it waits for them;
the console keeps every line the core prints, so a test can say what the
core told the operator. `device::load_base` puts a tar archive where QEMU's
loader puts the base file system. The block device keeps a journal of
every write it did, so a test can stop the machine after any write of a
save, or part way through one, and start it again on what is left.

### Frames from the standards

What comes off the network is checked against frames written from the
standards, never read back through the code under test: `src/wire.rs` writes
Ethernet, ARP, IPv4, ICMP, UDP and the start of TCP field by field, every
length and checksum computed unless a test sets it wrong on purpose, and
takes the core's answers apart the same way. `tests/edge.rs` does the same
for a TLS ClientHello (RFC 8446, its server name, RFC 6066, and ECH, RFC
9849). Where a standard prints an example it is used byte for byte: the
checksum of RFC 1071, the ClientHello of RFC 8448. Each length a sender can
lie about is made to lie, one at a time, and the frame must be refused.

### When a test fails after a change

Decide which it is. If the contract changed on purpose, change the test's
sentence and body together, and what `ASSURANCE.md` says. If a limit changed,
its line in `tests/limits.rs` fails and says so: change that line (the other
tests use the name and follow by themselves). Otherwise the change has a bug.

### Adding a module

Add its `#[path]` line to `src/lib.rs` if it is not there, write
`src/tests/<module>.rs` starting with what is proven and what the tests add,
then look at `./coverage.sh --lines` for the lines no test reaches and at
`./mutants.py <module>.rs` for the planted bugs no test catches.

## Do the tests check anything?

Coverage shows which lines ran, not whether anything looked at the result. So
the tests are also run against the bugs `../tests/mutants.py` plants for the
proofs: each bug is a one-line change to the sources, planted in a copy, and
some unit test must fail. `./mutants.py` does this for every module that has
tests here. A bug that makes a test run on without end, or take memory without
end, is caught too: the run is stopped once it has taken twenty times as long
as a run with no bug planted (and at least two minutes), or held twice the
memory (and at least 4 GiB). (One bug in the path normaliser loops, growing a
path forever; the first nightly run, before this check, lost its machine part
way through the list, most likely to it.) A bug that survives fails the run
unless it is listed in the script with the reason no test can see it (today:
nine that change only what the proofs see, so the compiled core is the same,
and one in the glue that another guard makes harmless: a save that wrote its
header first would still go to the half without the newest copy, and a torn
copy would still fail its digest).

Trusted code has no bugs in that list, because Verus could not reject them.
`./mutants.py` keeps its own list for it (`TRUSTED`: the copy inside one
piece in `pages.rs`, and `hw.rs`, the DMA allocator, the queue's memory and
the virtio registers) and plants those the same way: for that code these
tests are the only check there is. A third list, `UNSTATED`, holds bugs in
verified code that the proofs let through because no `ensures` says what
they break: a block driver that reports IOERR as UNSUPP, or never tells the
device of a request, verifies. A fourth, `GLUE`, holds bugs in the glue
that builds here: a save over the half holding the newest copy, entropy
bytes handed to two callers, a receive buffer never posted again, a
deleted file that comes back.

## What checks what

Everything in `../src` is verified by Verus except where marked trusted, and
the proofs have their own planted bugs (`./mutants.py --list` counts them per
file). The unit tests reach the modules one at a time; "not yet" below is
work still to do.

| Module | It decides | Host fuzz target | Unit tests |
|---|---|---|---|
| `policy.rs` | byte and entry budgets, the TCP port table, outgoing allow-lists, path normalisation, which secrets a tenant sees | `policy`, `paths`, `tables` | yes |
| `slots.rs` | handle tables | `slots`, `tables` | yes |
| `tasks.rs` | task ids (slot and generation), never reused | none | yes |
| `files.rs` | the overlay store and its limits | `files` | yes |
| `pages.rs` (trusted) | a file's bytes in 4 KiB pieces, on the heap or in the process's own memory (scratch disk) | `pages` (heap and scratch pieces), `files` | yes |
| `netown.rs` | who owns a socket, UDP ports, port groups, who gets a TCP frame and what an app may send | `netown` | yes |
| `threads.rs` | which thread runs on which core under which page tables, futex wake and requeue | `threads`, `tables` | yes |
| `chunks.rs` | who owns each 2 MiB of memory; wiped before it changes hands | `chunks` | yes |
| `heap.rs` | each container's reserve of core heap | `heap` | yes |
| `envelope.rs` | who may load a program into whom, who may read whose logs | `envelope` | yes |
| `mmu.rs` | page tables: own region, W^X, the core's memory out of reach | `mmu` (all three levels, walked), `page_map` | yes |
| `mmu_x86.rs` | the same policy for x86-64's four-level tables | `mmu_x86` | yes |
| `abi_x86.rs` | x86-64's Linux system calls as the aarch64 calls the core knows; x86-64's `stat` and `epoll_event` | `abi_x86` (the two structures also against the kernel running the tests) | yes |
| `vmem.rs` | `mmap`, `brk`, `mprotect`, `mremap`, `munmap`, `madvise` | `vmem` | yes |
| `elf.rs` | which program images load | `elf` | yes |
| `fdt.rs` | the RAM range, the firmware's reservations and the initrd, from the device tree | `fdt` | yes |
| `sys.rs`, `abi.rs` | copies to and from a process, decoding its arguments | `abi`, `vmem` (and the system-call fuzzer, in QEMU) | yes |
| `bundle.rs`, `lms.rs`, `sha256.rs` | signed bundles: admission, HSS/LMS, SHA-256 | `bundle`, `lms`, `sha256` | in `../tools/bundle` (where the signer is) |
| `egress.rs` | the frames an app hands the core to send | `egress` | yes |
| `udp.rs`, `ip.rs` | UDP, IPv4, ICMP, ARP, fragments | `udp`, `ip`, `reasm` | yes |
| `edge.rs` | where the edge proxy sends a TLS connection | `edge` | yes |
| `volume.rs` | where each persistent volume lies on the disk | `volume` | yes |
| `virtq.rs`, `blk.rs`, `net.rs`, `rng.rs` | the virtio drivers | `virtq`, `blk`, `net`, `rng` (also run against QEMU's devices by `../verify.sh --host` and the guests) | yes, against `src/device.rs` |
| `nvme.rs` | the NVMe driver (AWS Nitro disks) | `nvme` (also run against QEMU's NVMe controller by `../guest/nvme.sh`) | yes, against `src/device/nvme.rs` |
| `ena.rs` | the ENA driver (the AWS Nitro network card) | `ena` (QEMU has no ENA) | yes, against `src/device/ena.rs` |
| `hw.rs` (trusted) | device memory and registers over virtio-pci (BARs, capabilities, MSI-X) and virtio-mmio (`tests/mmio.rs`: discovery, PCI first, 32-bit registers); NVMe and ENA registers and queue memory; which interrupt controller and PCI host the device tree or the ACPI tables name (`GicInfo`, `PciHost`, `Acpi`: `tests/acpi.rs`, on QEMU's own tables from `acpi-tables.py`, and an AWS c7g.medium's, `src/acpi/aws-c7g-medium.acpi`) | `pci`, `firmware`, and every driver target (also run against QEMU's devices by `../verify.sh --host` and the guests) | yes, against `src/device.rs` |
| `../guest/vol.rs` (glue) | saving and loading each volume's copy, which half, what a crash leaves | none | yes, against `src/device.rs` |
| `../guest/entropy.rs` (glue) | `getrandom`'s bytes from the entropy device, how long a caller waits | none | yes, against `src/device.rs` |
| `../guest/phy.rs` (glue) | the network card's receive and transmit buffers, and the idle core's interrupt, on virtio-net or an ENA | none | yes, against `src/device.rs` and `src/device/ena.rs` |
| `../guest/vfs.rs` (glue) | the file system a process sees: the base archive, the overlay, which secrets, `/data` snapshots | none | yes |

The rest of the glue in `../guest` (system calls, sockets, the network
stack, the scheduler, the allocator) is unverified and does not build for
the host; it is tested in QEMU (`../guest/*.sh`) and by the system-call
fuzzer. `../ASSURANCE.md` lists those tests and what each shows. The four
files above build here because they ask the machine only for its devices,
a clock, a console and the base archive, which this crate plays.

## In CI

`.github/workflows/core-unit.yml`: on every pull request that touches
`core/`, the tests, the coverage table in the run's summary (a report, not a
gate), and a build of the host fuzz targets in `../fuzz` (they run nightly;
this keeps a changed interface from leaving one behind); nightly, the slow
tests, and the planted bugs in eight parts side by side (`PART=i/8
./mutants.py`: every eighth bug, from the i-th). Each bug runs its own
module's tests first and the whole suite only if they pass, so a bug its
module catches costs a rebuild and a second, not the suite's 45 s.
