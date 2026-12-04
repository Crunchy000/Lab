fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    for bin in ["guest", "httpd", "core"] {
        println!("cargo:rustc-link-arg-bin={bin}=-T{dir}/link-{arch}.ld");
    }
    println!("cargo:rustc-link-arg-bin=app=-T{dir}/link-app.ld");
    println!("cargo:rerun-if-changed=link-app.ld");
    println!("cargo:rerun-if-changed=link-{arch}.ld");
    println!("cargo:rerun-if-changed=../src");
    println!("cargo:rerun-if-changed=arch");

    // The release key the core pins (guest/core.rs, RELEASE_KEY): the path
    // of an ML-DSA-87 public key (2592 bytes, `bundle keygen` writes it), or
    // unset for a core that runs no signed bundles.
    println!("cargo:rerun-if-env-changed=CORE_RELEASE_KEY");
    let key = match std::env::var("CORE_RELEASE_KEY") {
        Ok(path) => {
            println!("cargo:rerun-if-changed={path}");
            let bytes = std::fs::read(&path).expect("CORE_RELEASE_KEY: cannot read the key file");
            assert!(bytes.len() == 2592, "CORE_RELEASE_KEY must name a 2592-byte ML-DSA-87 public key");
            let list: Vec<String> = bytes.iter().map(|b| b.to_string()).collect();
            format!("Some([{}])", list.join(","))
        }
        Err(_) => String::from("None"),
    };
    let out = std::env::var("OUT_DIR").unwrap();
    std::fs::write(format!("{out}/release_key.rs"), key).unwrap();
}
