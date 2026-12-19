use nexus_search_plugin::search_proto::search_service_client::SearchServiceClient;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};

pub fn signed_plugin(root: &Path) -> PathBuf {
    static LIBRARY: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    let library = LIBRARY.get_or_init(|| {
        super::plugins::build_library(
            Path::new(env!("CARGO_MANIFEST_DIR")),
            "nexus-search-plugin",
            "nexus_search_plugin",
        )
    });
    super::plugins::stage(root, library).0
}

pub async fn mtls_client(
    port: u16,
    ca: &[u8],
    cert: &[u8],
    key: &[u8],
) -> SearchServiceClient<Channel> {
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca))
        .identity(Identity::from_pem(cert, key))
        .domain_name("localhost");
    let channel = Endpoint::from_shared(format!("https://127.0.0.1:{port}"))
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(10))
        .connect()
        .await
        .unwrap();
    SearchServiceClient::new(channel)
}
