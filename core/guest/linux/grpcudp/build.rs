// The example service (proto/echo.proto), used by the tests and examples.
// protoc comes from protoc-bin-vendored, so nothing needs installing.
fn main() {
    std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path().expect("vendored protoc"));
    // No tonic::transport (HTTP/2 over TCP) helpers: the channel is ours.
    tonic_prost_build::configure()
        .build_transport(false)
        .compile_protos(&["proto/echo.proto"], &["proto"])
        .expect("compile proto/echo.proto");
    println!("cargo:rerun-if-changed=proto/echo.proto");
}
