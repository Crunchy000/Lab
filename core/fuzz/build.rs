//! The drivers' targets run on the unit tests' model machine: `cfg(model)`
//! gives `../src/hw.rs` the `Bus` that reaches it (`src/lib.rs`, `device`)
//! in place of QEMU's qtest socket.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(model)");
    println!("cargo::rustc-cfg=model");
}
