// SQLite's amalgamation (sqlite/, fetched by build.sh), compiled the same
// way for the core and for the host's tests: no OS layer (the VFS is
// src/vfs.rs), one thread, no WAL (no shared memory: the journal is kept in
// memory), no extensions loaded, no local time. For the core it is built
// with clang against wasi-libc's headers only; the few C functions it calls
// are src/libc.rs.
fn main() {
    let here = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let src = here.join("sqlite/sqlite3.c");
    assert!(src.exists(), "{} is missing: run ./build.sh", src.display());
    println!("cargo:rerun-if-changed={}", src.display());
    println!("cargo:rerun-if-changed=build.rs");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap();
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let mut b = cc::Build::new();
    b.file(&src).opt_level(2).warnings(false);
    for d in [
        "SQLITE_OS_OTHER=1",
        "SQLITE_THREADSAFE=0",
        "SQLITE_OMIT_WAL",
        "SQLITE_OMIT_LOAD_EXTENSION",
        "SQLITE_OMIT_LOCALTIME",
        "SQLITE_OMIT_SHARED_CACHE",
        "SQLITE_OMIT_DEPRECATED",
        "SQLITE_DEFAULT_MEMSTATUS=0",
        "SQLITE_DQS=0",
        "SQLITE_TEMP_STORE=3",
        "SQLITE_DEFAULT_FOREIGN_KEYS=1",
        "SQLITE_MAX_ATTACHED=0",
        "SQLITE_DEFAULT_LOCKING_MODE=1",
        "SQLITE_USE_ALLOCA=0",
    ] {
        match d.split_once('=') {
            Some((k, v)) => b.define(k, v),
            None => b.define(d, None),
        };
    }
    if os == "none" {
        let out = if arch == "aarch64" { "../wasilibc/out".to_string() } else { format!("../wasilibc/out-{arch}") };
        let inc = here.join(out).join("sysroot/include");
        assert!(inc.join("string.h").exists(), "{} is missing: run ../wasilibc/build.sh", inc.display());
        b.compiler("clang")
            .target(&format!("{arch}-unknown-none-elf"))
            .flag(&format!("--target={arch}-unknown-none-elf"))
            .flag("-ffreestanding")
            .flag("-fno-pic")
            .flag("-fno-stack-protector")
            .flag("-fno-math-errno")
            .flag("-D__wasi__")
            .flag("-isystem")
            .flag(inc.to_str().unwrap());
        // aarch64 only for now: x86_64-unknown-none is a soft-float
        // target, and SQLite computes with doubles.
        assert!(arch == "aarch64", "the db task is built for aarch64 only");
        b.flag("-mno-outline-atomics");
    }
    b.compile("sqlite3");
}
