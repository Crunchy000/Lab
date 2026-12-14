#![no_std]
#![no_main]

extern crate alloc;

#[macro_use]
extern crate caprt;

caprt::entry!("job-v2", main);

include!("../job.rs");

fn main() {
    run("v2");
}
