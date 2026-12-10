// The replication service (proto/replica.proto) for transport=grpc.
// protoc comes from protoc-bin-vendored, so nothing needs installing.
fn main() {
    std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path().expect("vendored protoc"));
    // No tonic::transport (HTTP/2 over TCP): the channel is grpcudp's.
    tonic_prost_build::configure().build_transport(false).compile_protos(&["proto/replica.proto"], &["proto"]).expect("compile proto/replica.proto");
    println!("cargo:rerun-if-changed=proto/replica.proto");
}
