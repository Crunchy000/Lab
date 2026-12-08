// The core's ELF, built into the loader: CORE_ELF, or the guest's release
// build.
fn main() {
    let elf = std::env::var("CORE_ELF").unwrap_or_else(|_| "../guest/target/aarch64-unknown-none/release/core".into());
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("core.elf");
    std::fs::copy(&elf, &out).unwrap_or_else(|e| panic!("CORE_ELF {elf}: {e}"));
    println!("cargo:rerun-if-env-changed=CORE_ELF");
    println!("cargo:rerun-if-changed={elf}");
}
