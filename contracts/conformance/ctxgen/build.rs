fn main() -> Result<(), Box<dyn std::error::Error>> {
    // ctxgen/ -> conformance/ -> contracts/ ; the protos live under contracts/proto.
    let proto_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join("proto"))
        .expect("contracts/proto is two levels up from ctxgen/");

    let common = proto_root.join("sessionlayer/controlplane/v1/common.proto");
    let authz = proto_root.join("sessionlayer/controlplane/v1/authz.proto");
    for p in [&common, &authz] {
        println!("cargo:rerun-if-changed={}", p.display());
    }

    prost_build::compile_protos(&[common, authz], &[proto_root])?;
    Ok(())
}
