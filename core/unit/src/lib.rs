//! Unit tests for the core: its verified and trusted modules (`../src`),
//! compiled for the host exactly as the guest compiles them (plain rustc,
//! ghost code erased), and checked through their public interfaces.
//!
//! The tests are in `tests/`, one file per module. Each says what the
//! module promises its callers, in the words of `../ASSURANCE.md` and
//! `../README.md`, and checks it against a reference written here: a table
//! of cases from the standard, a plain model, or every input when there are
//! few enough. None of them looks inside a module, so they hold for any
//! implementation that keeps the promise. `README.md` has the map of what
//! is covered by proofs, by fuzzing, by the tests under QEMU and by these.

extern crate alloc;

// ---------------------------------------------------- the core's sources --
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/abi.rs"]
pub mod abi;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/abi_x86.rs"]
pub mod abi_x86;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/blk.rs"]
pub mod blk;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/bundle.rs"]
pub mod bundle;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/chunks.rs"]
pub mod chunks;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/frames.rs"]
pub mod frames;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/clones.rs"]
pub mod clones;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/edge.rs"]
pub mod edge;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/elf.rs"]
pub mod elf;
#[path = "../../src/fdt.rs"]
pub mod fdt;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/envelope.rs"]
pub mod envelope;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/files.rs"]
pub mod files;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/heap.rs"]
pub mod heap;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/hw.rs"]
pub mod hw;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/ip.rs"]
pub mod ip;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/logauth.rs"]
pub mod logauth;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/lms.rs"]
pub mod lms;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/mmu.rs"]
pub mod mmu;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/mmu_x86.rs"]
pub mod mmu_x86;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/net.rs"]
pub mod net;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/egress.rs"]
pub mod egress;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/netown.rs"]
pub mod netown;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/nvme.rs"]
pub mod nvme;
#[path = "../../src/ena.rs"]
pub mod ena;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/pages.rs"]
pub mod pages;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/policy.rs"]
pub mod policy;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/codetree.rs"]
pub mod codetree;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/rng.rs"]
pub mod rng;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/sha256.rs"]
pub mod sha256;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/slots.rs"]
pub mod slots;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/nospec.rs"]
pub mod nospec;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/sys.rs"]
pub mod sys;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/tasks.rs"]
pub mod tasks;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/threads.rs"]
pub mod threads;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/udp.rs"]
pub mod udp;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/virtq.rs"]
pub mod virtq;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/vmem.rs"]
pub mod vmem;
#[allow(unused_imports, unused_variables, dead_code, unused_parens, unused_braces, deprecated)]
#[path = "../../src/volume.rs"]
pub mod volume;

// ------------------------------------- what the sources ask of this crate --

pub mod machine;

/// `chunks::Ram::zero` wipes a chunk of physical memory through this before
/// the chunk changes owner. In the core it is a `memset`; here it is the
/// test machine, which records each wipe and can refuse one.
pub fn zero_phys(pa: u64, len: u64) -> bool {
    machine::zero_phys(pa, len)
}

/// `clones::Fill::copy` fills a clone's new frame through this: the test
/// machine records each fill and can refuse one.
pub fn cow_fill(i: u64, g: u32) -> bool {
    machine::cow_fill(i, g)
}

/// The machine under the drivers, which `hw.rs`'s `Bus` reaches in these
/// tests (`cfg(test)`).
#[cfg(test)]
pub mod device;
/// What the guest's glue asks of the machine besides its devices: a clock
/// and a console.
#[cfg(test)]
pub mod arch;
#[cfg(test)]
mod support;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod wire;

// ---------------------------------------------------- the guest's glue --
// Unverified code from `../guest` that builds here unchanged, with this
// crate playing what it asks of the machine: the devices (`device`, through
// `hw.rs`'s `Bus`), the base archive (`device::load_base`), the clock and
// the console (`arch`).

#[cfg(test)]
#[allow(unused_imports, unused_variables, dead_code)]
#[path = "../../guest/entropy.rs"]
pub mod entropy;
#[cfg(test)]
#[allow(unused_imports, unused_variables, dead_code)]
#[path = "../../guest/phy.rs"]
pub mod phy;
#[cfg(test)]
#[allow(unused_imports, unused_variables, dead_code)]
#[path = "../../guest/vfs.rs"]
pub mod vfs;
#[cfg(test)]
#[allow(unused_imports, unused_variables, dead_code)]
#[path = "../../guest/tmp.rs"]
pub mod tmp;
#[cfg(test)]
#[allow(unused_imports, unused_variables, dead_code)]
#[path = "../../guest/vol.rs"]
pub mod vol;

/// What the core does while `vol.rs` waits for the disk (`core.rs`: look
/// at a card that cannot interrupt). No card waits here; instead, on its
/// third look in one wait, an NVMe controller that holds its I/O commands
/// (`hold_io`) does them: a request that takes its time.
#[cfg(test)]
pub fn disk_waiting(looked: &mut u64) {
    *looked += 1;
    if *looked == 3 {
        device::serve_nvme();
    }
}

/// The glue's console, `crate::println!` as in the guest: each line goes to
/// `arch::said`. It is defined after every module, so none of them picks
/// it up in place of the standard `println!`.
#[cfg(test)]
#[macro_export]
macro_rules! println {
    ($($t:tt)*) => {
        $crate::arch::say(::std::format!($($t)*))
    };
}
