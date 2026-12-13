// Link wasi-libc built native (../wasilibc/build.sh), and embed the
// handler module: JSRT_APP (a path), else test/app.js.
fn main() {
    let here = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let lib = here.join("../wasilibc/out/sysroot/lib/aarch64-unknown-none-elf");
    for f in ["crt1.o", "libc.a"] {
        let p = lib.join(f);
        assert!(p.exists(), "{} is missing: run ../wasilibc/build.sh", p.display());
        println!("cargo:rustc-link-arg={}", p.display());
        println!("cargo:rerun-if-changed={}", p.display());
    }
    println!("cargo:rerun-if-env-changed=JSRT_APP");
    let app = match std::env::var("JSRT_APP") {
        Ok(p) if !p.is_empty() => std::path::PathBuf::from(p),
        _ => here.join("test/app.js"),
    };
    println!("cargo:rerun-if-changed={}", app.display());
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    std::fs::copy(&app, out.join("app.js")).unwrap_or_else(|e| panic!("{}: {e}", app.display()));
}
