//! picoserve HTTP server inside the VM, on the verified virtio-net driver,
//! as one bare-metal program (no isolation: see `core.rs` for that).
//!
//!   verified:   virtq.rs (rings) + net.rs (virtio-net) + hw.rs specs
//!   unverified: phy.rs (smoltcp Device), server.rs (executor, timer,
//!               picoserve socket), smoltcp's TCP/IP, picoserve's HTTP

#![no_std]
#![no_main]
#![allow(unused_imports, unused_variables, dead_code)]

extern crate alloc;

#[path = "../src/hw.rs"]
pub mod hw;
#[path = "../src/net.rs"]
pub mod net;
#[path = "../src/ena.rs"]
pub mod ena;
#[path = "../src/ip.rs"]
pub mod ip;
#[path = "../src/udp.rs"]
pub mod udp;
#[path = "../src/virtq.rs"]
pub mod virtq;

#[cfg_attr(target_arch = "aarch64", path = "arch/aarch64.rs")]
#[cfg_attr(target_arch = "x86_64", path = "arch/x86_64.rs")]
mod arch;
#[macro_use]
mod rt;
mod phy;
mod phy_smoltcp;
mod server;

#[no_mangle]
extern "C" fn guest_main() -> ! {
    println!("guest: picoserve on the verified virtio-net driver, running inside the VM");
    let clock = arch::timer_init();
    println!("ok    clock: {clock}");
    let bus = unsafe { hw::Bus::guest() };
    let mut alloc = hw::DmaAlloc::guest_ram();
    let (dev, what) = match phy::VirtioNet::new(bus, &mut alloc) {
        Ok(d) => d,
        Err(phy::Err::NoDevice) => panic!("no virtio-net device"),
        Err(phy::Err::Init(_)) => panic!("virtio-net init failed"),
        Err(phy::Err::EnaInit(_)) => panic!("ENA init failed"),
        Err(phy::Err::OutOfDmaMemory) => panic!("out of DMA memory"),
    };
    println!("ok    device up: {what} network device, MAC {}", smoltcp::wire::EthernetAddress(dev.mac()));
    server::serve(dev)
}
