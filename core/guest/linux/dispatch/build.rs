// Link wasi-libc built native (../wasilibc/build.sh): its start file and
// its C library, for the target's architecture.
fn main() {
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let here = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = here.join("../wasilibc").join(if arch == "aarch64" { "out".to_string() } else { format!("out-{arch}") });
    let lib = out.join(format!("sysroot/lib/{arch}-unknown-none-elf"));
    for f in ["crt1.o", "libc.a"] {
        let p = lib.join(f);
        assert!(p.exists(), "{} is missing: run ../wasilibc/build.sh", p.display());
        println!("cargo:rustc-link-arg={}", p.display());
        println!("cargo:rerun-if-changed={}", p.display());
    }
}
