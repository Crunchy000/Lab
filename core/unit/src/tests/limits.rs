//! The core's limits, in one place.
//!
//! A limit is part of what the core promises a tenant and part of what it
//! promises the tenant's neighbours: it is how much of the machine one
//! tenant can take. The first test is the ledger: every limit a tenant can
//! meet, what it is today and what it bounds. Changing a limit fails that
//! test until its line here is changed too, on purpose: the change is then
//! one visible line in review, next to the sentence that says what the
//! limit is for.
//!
//! The other tests are what the limits must be to each other. The modules
//! are verified one at a time and the glue between them is not, so a table
//! sized by one module's constant and indexed by another's is where a
//! change to one of them would go unnoticed.
//!
//! The limits themselves are tested where they are enforced (`files.rs`,
//! `policy.rs`, `threads.rs`, ...), each met exactly and passed by one,
//! and by name, never by number: no other test file repeats a value from
//! this one. Limits set by the glue rather than by these modules (socket
//! queues, per-container budgets, the command line) are in ASSURANCE.md
//! and tested in QEMU.

use crate::*;

const KIB: u128 = 1 << 10;
const MIB: u128 = 1 << 20;
const GIB: u128 = 1 << 30;

/// (the limit, what it is, what it is documented to be, what it bounds)
type Line = (&'static str, u128, u128, &'static str);

fn ledger() -> Vec<Line> {
    macro_rules! limit {
        ($name:path, $documented:expr, $meaning:expr) => {
            (stringify!($name), $name as u128, $documented, $meaning)
        };
    }
    vec![
        // ---- processes and their memory
        limit!(mmu::MAX_PROCS, 16, "processes on one machine"),
        limit!(mmu::APP_SIZE, 64 * MIB, "one unit of a process's memory"),
        limit!(mmu::MAX_UNITS, 14, "units one process may have (896 MiB)"),
        limit!(mmu::TOTAL_UNITS, 16366, "units a machine may have, from the core's memory up to 2^40 (1 TiB less 1.125 GiB); which are RAM the firmware says"),
        limit!(mmu::PA_LIMIT, 1 << 40, "physical addresses a unit may be at (the 40 bits TCR_EL1.IPS sets)"),
        limit!(chunks::CHUNK_BYTES, 2 * MIB, "memory changes hands, and is wiped, in chunks of this size"),
        limit!(chunks::MAX_CHUNKS, 1 << 21, "chunks a region may reach (4 TiB of physical memory)"),
        limit!(vmem::PAGE, 4 * KIB, "a page: the unit of mmap, mprotect and munmap"),
        limit!(vmem::MMAP_PAGES, 7680, "pages of mmap area in a process of one unit (30 MiB)"),
        limit!(elf::MAX_IMAGE, GIB, "the largest program image the loader's check will read"),
        limit!(elf::MAX_SEGS, 16, "loadable segments in one program"),
        limit!(heap::SEG, MIB, "a container's reserve of core heap, and the most one allocation may take from it"),
        limit!(heap::SEGS, 17, "reserves: one for each process and one for the core"),
        // ---- threads
        limit!(threads::PER_PROC, 16, "threads in one process"),
        limit!(threads::PROCS, 16, "processes the scheduler knows"),
        limit!(threads::MAX_THREADS, 256, "threads on one machine"),
        limit!(threads::MAX_CORES, 256, "cores the scheduler knows"),
        // ---- files
        limit!(files::MAX_ENTRIES, 128, "files and directories in one container's overlay"),
        limit!(files::SMALL_BYTES, 16 * MIB, "bytes in an overlay, unless the core asks for more (a scratch disk)"),
        limit!(files::SMALL_FILE, 8 * MIB, "the longest file in an overlay of up to SMALL_BYTES"),
        limit!(files::MAX_BYTES, GIB, "bytes in any overlay, whatever the core asks for"),
        limit!(files::MAX_FILE, GIB, "the longest file in any overlay"),
        limit!(pages::PIECE, 4 * KIB, "a file is held in pieces of this size; a piece of zeros takes no memory"),
        limit!(volume::MAX_VOLS, 32, "persistent volumes and raw regions on one disk"),
        limit!(volume::MAX_SECTORS, 1 << 40, "sectors of the largest disk the volume layout accepts (512 TiB)"),
        // ---- network
        limit!(policy::MAX_PORTS, 160, "TCP ports held at once on one machine"),
        limit!(policy::EPHEMERAL, 49152, "the first port the core picks by itself (RFC 6335); below it a port is asked for by number"),
        limit!(netown::MAX_GROUPS, 16, "port groups (lambda tasks whose copies share a port) on one machine"),
        limit!(net::FRAME_MAX, 1514, "the longest Ethernet frame sent or received (a 1500-byte MTU)"),
        limit!(egress::MAX_FRAME, 1514, "the longest frame an app may hand the core to send"),
        limit!(udp::MAX_PAYLOAD, 1472, "the longest UDP payload that goes out as one frame"),
        limit!(udp::MAX_UDP_PAYLOAD, 8184, "the longest UDP payload sent or received (as IP fragments)"),
        limit!(ip::MAX_IP_PAYLOAD, 8192, "the longest IP payload reassembled from fragments"),
        limit!(ip::FRAG_PAYLOAD, 1480, "payload bytes in each fragment the core sends"),
        limit!(netown::MAX_BIG, 8227, "the longest message with a whole UDP datagram an app hands the core to fragment"),
        // ---- the edge proxy's routing decision
        limit!(edge::MAX_PEEK, 16 * KIB + 5, "bytes of a connection looked at before it is routed (one TLS record)"),
        limit!(edge::MAX_NAME, 253, "the longest server name"),
        limit!(edge::MAX_RULES, 256, "routing rules"),
        // ---- signed bundles
        limit!(bundle::MAX_SIG, 32 * KIB, "the longest signature a bundle may carry"),
        limit!(bundle::MAX_PORTS, 16, "ports a bundle's manifest may ask for"),
        limit!(lms::MAX_LEVELS, 8, "levels of an HSS signature"),
    ]
}

#[test]
fn every_limit_is_what_the_ledger_says() {
    let changed: Vec<String> = ledger()
        .into_iter()
        .filter(|&(_, is, documented, _)| is != documented)
        .map(|(name, is, documented, meaning)| format!("  {name} is {is} ({is:#x}), the ledger says {documented} ({documented:#x}): {meaning}"))
        .collect();
    assert!(
        changed.is_empty(),
        "\n{}\nIf the change is meant, change the limit's line in core/unit/src/tests/limits.rs (and what ASSURANCE.md and README.md say about it).\n",
        changed.join("\n")
    );
}

/// Every table with a row for each process has one for each of them.
#[test]
fn every_process_has_its_row_in_every_table() {
    let procs = mmu::MAX_PROCS as usize;
    assert_eq!(threads::PROCS, procs, "the scheduler's tasks are the processes");
    assert_eq!(threads::MAX_THREADS, threads::PROCS * threads::PER_PROC, "every process can have all its threads at once");
    assert_eq!(heap::SEGS, procs + 1, "a reserve for each process, and the last for the core");
    assert_eq!(netown::MAX_GROUPS, procs, "a group is led by a process");
    assert_eq!(netown::GROUP_BASE as usize, procs, "a group's number in the port table is never a process's");
    assert!(volume::MAX_VOLS >= procs, "every process can have a volume");
}

/// Physical memory: units of process memory are made of whole chunks, and
/// all of them are in the chunk table.
#[test]
fn process_memory_is_whole_chunks_the_chunk_table_knows() {
    assert_eq!(mmu::APP_SIZE % chunks::CHUNK_BYTES, 0, "a unit is whole chunks");
    assert_eq!(mmu::APP_PHYS0 % chunks::CHUNK_BYTES, 0, "and starts on one");
    let end = mmu::APP_PHYS0 + mmu::TOTAL_UNITS * mmu::APP_SIZE;
    assert_eq!(end, mmu::PA_LIMIT, "the units end where the page tables' output addresses end (2^40)");
    assert!(end / chunks::CHUNK_BYTES <= chunks::MAX_CHUNKS as u64, "the last unit's chunks are in the table");
    assert!(mmu::MAX_UNITS <= mmu::TOTAL_UNITS);
}

/// The address space every process sees: core below, then the window, whose
/// first unit holds the program, the heap, the mmap area and the stack in
/// that order, with nothing overlapping.
#[test]
fn the_parts_of_a_process_window_follow_each_other() {
    assert!(mmu::CORE_START < mmu::CORE_END);
    assert_eq!(mmu::CORE_END, mmu::APP_START, "the window starts where the core ends");
    assert_eq!(mmu::APP_START + mmu::MAX_UNITS * mmu::APP_SIZE, mmu::APP_END, "the largest window ends at APP_END");

    let first_unit_end = mmu::APP_START + mmu::APP_SIZE;
    assert_eq!(elf::APP_END, first_unit_end, "a program lies in the first unit, which every process has");
    assert_eq!(vmem::HIGH_START, first_unit_end, "a larger process's extra mmap area starts with its second unit");

    assert!(mmu::APP_START < vmem::BRK_BASE_MIN, "room for the program below the heap");
    assert!(vmem::BRK_BASE_MIN < vmem::BRK_LIMIT);
    assert!(vmem::BRK_LIMIT <= vmem::MMAP_START, "the heap ends before the mmap area");
    assert!(vmem::MMAP_START < vmem::MMAP_LIMIT);
    assert!(vmem::MMAP_LIMIT < vmem::STACK_BOTTOM, "a gap mmap never fills, between the mmap area and the stack");
    assert!(
        vmem::MMAP_LIMIT < vmem::VDSO && vmem::VDSO + vmem::PAGE < vmem::STACK_BOTTOM,
        "the vDSO's page is inside the gap, with unmapped pages on either side of it"
    );
    assert!(vmem::STACK_BOTTOM < vmem::STACK_TOP);
    assert!(vmem::STACK_TOP < vmem::HIGH_START, "and a gap above the stack");

    for (name, a) in [
        ("BRK_BASE_MIN", vmem::BRK_BASE_MIN),
        ("BRK_LIMIT", vmem::BRK_LIMIT),
        ("MMAP_START", vmem::MMAP_START),
        ("MMAP_LIMIT", vmem::MMAP_LIMIT),
        ("STACK_BOTTOM", vmem::STACK_BOTTOM),
        ("VDSO", vmem::VDSO),
        ("STACK_TOP", vmem::STACK_TOP),
        ("HIGH_START", vmem::HIGH_START),
    ] {
        assert_eq!(a % vmem::PAGE, 0, "{name} is on a page boundary");
    }
    assert_eq!(vmem::MMAP_PAGES as u64 * vmem::PAGE, vmem::MMAP_LIMIT - vmem::MMAP_START, "MMAP_PAGES is the mmap area of a one-unit process");
    assert_eq!(vmem::LOW_SLOTS as u64 * vmem::PAGE, vmem::HIGH_START - vmem::MMAP_START, "LOW_SLOTS is everything from the mmap area to the end of the first unit");
}

/// The page tables of a unit hold exactly a unit.
#[test]
fn a_units_page_tables_hold_a_unit() {
    assert_eq!(mmu::UNIT_PAGES * vmem::PAGE, mmu::APP_SIZE);
    assert_eq!(mmu::UNIT_L3_TABLES * 512, mmu::UNIT_PAGES, "512 pages to a table");
    assert_eq!(mmu::UNIT_L3_BYTES, mmu::UNIT_L3_TABLES * vmem::PAGE, "a table is a page");
    assert_eq!(mmu::CORE_BLOCKS * (2 << 20), mmu::CORE_END - mmu::CORE_START, "the core's region in 2 MiB blocks");
    assert_eq!(mmu::APP_FIRST, mmu::CORE_BLOCKS, "the window's first block follows the core's last");
}

/// Sizes on the wire: what one layer hands the next always fits.
#[test]
fn every_layer_of_the_network_fits_the_next() {
    let frame = net::FRAME_MAX as usize;
    assert_eq!(udp::ETH_HDR + udp::IP_MIN + udp::UDP_HDR + udp::MAX_PAYLOAD, frame, "the longest unfragmented datagram is one full frame");
    assert_eq!(udp::ETH_HDR + udp::IP_MIN + ip::FRAG_PAYLOAD, frame, "a fragment is one full frame");
    assert_eq!(ip::FRAG_PAYLOAD % 8, 0, "fragment offsets count in 8-byte blocks");
    assert_eq!(ip::BLOCKS * 8, ip::MAX_IP_PAYLOAD, "a block for every 8 bytes that can be reassembled");
    assert_eq!(udp::UDP_HDR + udp::MAX_UDP_PAYLOAD, ip::MAX_IP_PAYLOAD, "the longest datagram is the longest reassembled payload");
    assert_eq!(netown::MAX_BIG, 1 + udp::ETH_HDR + udp::IP_MIN + ip::MAX_IP_PAYLOAD, "an app's whole datagram is at most what the core fragments and reassembles");
    assert_eq!(egress::MAX_FRAME, frame, "an app's frame is one the device takes");
    assert_eq!(net::RX_MIN, net::NET_HDR + net::FRAME_MAX, "a receive buffer holds the device's header and a full frame");
    assert_eq!(policy::EPHEMERAL, netown::EPHEMERAL, "TCP and UDP agree where the ephemeral ports start");
}

/// An overlay's limits make sense together: the small limits are inside the
/// large ones.
#[test]
fn the_small_overlay_limits_are_inside_the_large_ones() {
    assert!(files::SMALL_BYTES <= files::MAX_BYTES);
    assert!(files::SMALL_FILE <= files::MAX_FILE);
    assert!(files::MAX_FILE as u64 <= files::MAX_BYTES, "no file is longer than the most a store holds");
    assert!(files::SMALL_FILE as u64 <= files::SMALL_BYTES);
}
