// Search: only wire messages, since the host enforces access without linking
// the search engine. Vault use: messages and the server, since the host is the
// service.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let search = "../proto/nexus/search/v1/search.proto";
    let vault_use = "../proto/nexus/vault/v1/use.proto";
    println!("cargo:rerun-if-changed={search}");
    println!("cargo:rerun-if-changed={vault_use}");
    if std::env::var_os("PROTOC").is_none() {
        std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?);
    }
    tonic_prost_build::configure()
        .build_server(false)
        .build_client(false)
        .compile_protos(&[search], &["../proto"])?;
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(false)
        .compile_protos(&[vault_use], &["../proto"])?;
    Ok(())
}
