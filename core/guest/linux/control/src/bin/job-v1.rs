#![no_std]
#![no_main]

extern crate alloc;

#[macro_use]
extern crate caprt;

caprt::entry!("job-v1", main);

include!("../job.rs");

fn main() {
    run("v1");
}
