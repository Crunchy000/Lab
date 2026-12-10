// The core's ELF, built into the loader: CORE_ELF, or the guest's release
// build. The programs it runs, optionally: STAGE_IMG (a stage image,
// images/mkstage.py), else none. BOOT_LIMIT: the most boots (default 0, no
// limit).
fn main() {
    let elf = std::env::var("CORE_ELF").unwrap_or_else(|_| "../guest/target/aarch64-unknown-none/release/core".into());
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    std::fs::copy(&elf, out.join("core.elf")).unwrap_or_else(|e| panic!("CORE_ELF {elf}: {e}"));
    match std::env::var("STAGE_IMG") {
        Ok(s) if !s.is_empty() => {
            // Padded to a multiple of 8: the loader copies 8 bytes at a time.
            let mut b = std::fs::read(&s).unwrap_or_else(|e| panic!("STAGE_IMG {s}: {e}"));
            b.resize(b.len().div_ceil(8) * 8, 0);
            std::fs::write(out.join("stage.img"), b).unwrap();
            println!("cargo:rerun-if-changed={s}");
        }
        _ => std::fs::write(out.join("stage.img"), b"").unwrap(),
    }
    let limit = std::env::var("BOOT_LIMIT").unwrap_or_else(|_| "0".into());
    limit.parse::<u32>().unwrap_or_else(|_| panic!("BOOT_LIMIT={limit} is not a number"));
    println!("cargo:rustc-env=BOOT_LIMIT={limit}");
    println!("cargo:rerun-if-env-changed=CORE_ELF");
    println!("cargo:rerun-if-env-changed=STAGE_IMG");
    println!("cargo:rerun-if-env-changed=BOOT_LIMIT");
    println!("cargo:rerun-if-changed={elf}");
}
