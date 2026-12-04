//! Clients for the two services the generator calls, compiled from the server's own protos.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = "../../shared/proto";
    println!("cargo:rerun-if-changed={root}");
    let files: Vec<String> = [
        "core/identity.proto",
        "core/crypto.proto",
        "core/pagination.proto",
        "core/envelope.proto",
        "messaging/content.proto",
        "messaging/e2ee.proto",
        "messaging/mls.proto",
        "messaging/sticker_pack.proto",
        "signaling/presence.proto",
        "signaling/webrtc.proto",
        "services/auth_service.proto",
        "services/messaging_service.proto",
    ]
    .iter()
    .map(|f| format!("{root}/{f}"))
    .collect();
    tonic_prost_build::configure()
        .build_server(false)
        .compile_protos(&files, &[root.to_string()])?;
    Ok(())
}
