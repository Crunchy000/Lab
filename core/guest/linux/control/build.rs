// The tenant's public key (HSS/LMS, 60 bytes) is built into its control
// task from the file TENANT_KEY names (`bundle keygen` writes one). The
// control task itself is the platform's to sign (a bundle, src/bundle.rs),
// so the key it holds is part of what the platform vouched for.
fn main() {
    println!("cargo:rerun-if-env-changed=TENANT_KEY");
    let key = match std::env::var("TENANT_KEY") {
        Ok(path) => {
            println!("cargo:rerun-if-changed={path}");
            let bytes = std::fs::read(&path).expect("TENANT_KEY: cannot read the key file");
            assert!(bytes.len() == 60, "TENANT_KEY must name a 60-byte HSS/LMS public key");
            let list: Vec<String> = bytes.iter().map(|b| b.to_string()).collect();
            format!("Some([{}])", list.join(","))
        }
        Err(_) => String::from("None"),
    };
    let out = std::env::var("OUT_DIR").unwrap();
    std::fs::write(format!("{out}/tenant_key.rs"), key).unwrap();
}
