//! The runtime of a capability task written in Rust (Cargo.toml).
//!
//! A program is `#![no_std] #![no_main]`, names its `main` with
//! [`entry!`], and uses what is here: [`rt`] (heap, console, clocks,
//! arguments, environment), [`exec`] (tasks woken by what they wait on),
//! [`net`] (its own TCP: `tcp=own`, `net_open`), [`link`] (a link to a
//! listener: `link=NAME`). Every system call it makes is one of the
//! capability ABI's (`capabi`).

#![no_std]

extern crate alloc;

#[macro_use]
pub mod rt;
pub mod exec;
pub mod link;
pub mod net;

/// The program's start and its panic: `caprt::entry!("name", main);`
/// The core enters at `_start` with the stack set up and nothing else (no
/// constructors, no thread-local storage); `main` returning ends the task
/// with 0, a panic with 101 after saying why on the console.
#[macro_export]
macro_rules! entry {
    ($name:literal, $main:path) => {
        #[cfg(target_arch = "aarch64")]
        core::arch::global_asm!(".globl _start", "_start:", "bl cap_start", "1: b 1b");
        #[cfg(target_arch = "x86_64")]
        core::arch::global_asm!(".globl _start", "_start:", "and rsp, -16", "call cap_start", "ud2");

        #[no_mangle]
        extern "C" fn cap_start() -> ! {
            $main();
            capabi::proc_exit(0)
        }

        #[panic_handler]
        fn panic(info: &core::panic::PanicInfo) -> ! {
            $crate::rt::print(alloc::format!("{}: panic: {}\n", $name, info.message()).as_bytes());
            capabi::proc_exit(101)
        }
    };
}
