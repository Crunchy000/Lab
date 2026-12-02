// Embed the shell ELF that build.sh builds first (app/, aarch64).
fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let elf = std::env::var("WSH_ELF")
        .unwrap_or_else(|_| format!("{dir}/app/target/aarch64-unknown-none-softfloat/release/wsh"));
    let out = std::env::var("OUT_DIR").unwrap();
    std::fs::copy(&elf, format!("{out}/wsh.elf"))
        .unwrap_or_else(|e| panic!("{elf}: {e} (run ./build.sh, which builds app/ first)"));
    println!("cargo:rerun-if-changed={elf}");
    println!("cargo:rerun-if-env-changed=WSH_ELF");
}
