// A bad release: it starts, says so, and panics. The core restarts it, and
// after three such runs puts the previous program back (deploy rollback).
#![no_std]
#![no_main]

extern crate alloc;

#[macro_use]
extern crate caprt;

caprt::entry!("job-bad", main);

fn main() {
    let name = caprt::rt::args().get(1).cloned().unwrap_or_default();
    say!("job bad ({name}): starting");
    panic!("job bad ({name}): this release is broken");
}
