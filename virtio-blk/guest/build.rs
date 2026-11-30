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
}
