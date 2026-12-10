//! Transport primitives — TLS / pool / addressing / TOFU trust store /
//! `PeerBlobClient` trait. Lowest shared utilities in the workspace
//! dep graph: pure-Rust, zero peer-crate deps. Consumed by every
//! peer crate that speaks raft or VFS gRPC (raft itself, transport,
//! and the kernel rlib through the peer-client slot).
//!
//! Lives under `lib` per §6 — `lib` is the tier-neutral implementation
//! crate, mirror of `src/nexus/lib/`.

mod agent_credential;
pub mod authorship;
mod channel;
mod config;
mod credential_channel;
mod crl;
mod error;
mod federated_tls;
mod foreign_ca;
pub mod node_credential;
mod peer;
mod peer_blob_client;
mod peer_verifier;
mod pool;
mod replica_credential;
mod runtime_credential;
mod secret_file;
mod server_limits;
mod shared_tls;
mod shared_tls_server;
mod tls_incoming;
mod tofu;

pub use agent_credential::{AgentCredential, LoadedCredential, CREDENTIAL_MANIFEST};
pub use channel::{
    create_channel, create_node_channel, create_owner_channel, create_peer_channel,
    ensure_crypto_provider,
};
pub use config::{ClientConfig, TlsConfig};
pub use credential_channel::CredentialChannel;
pub use crl::{
    ca_spki_sha256, canonical_certificate_serial, verify_signed_crl, VerifiedCrl,
    CRL_MAXIMUM_AGE_SECS,
};
pub use error::{Result, TransportError};
pub use federated_tls::{
    federated_mtls_incoming, federated_tls_incoming, reloadable_tls_incoming, server_config,
    FederatedClientCertVerifier, ReloadableServerIdentity,
};
pub use foreign_ca::{first_certificate_der, CaFingerprint, ForeignCaAnchor, ForeignCaScope};
pub use node_credential::{
    current_local_node_certificate, local_node_identity, node_identity_from_x509,
    node_identity_uri, parse_node_identity_uri, LocalNodeCertificate,
};
pub use peer::{hostname_to_node_id, NodeAddress, PeerAddress};
pub use peer_blob_client::{NoopPeerBlobClient, PeerBlobClient, PeerBlobResult};
pub use pool::ConnectionPool;
pub use replica_credential::{replica_identity_uri, replica_node_id_from_x509};
pub use runtime_credential::{
    user_runtime_name_from_x509, user_runtime_server_name, USER_RUNTIME_MAX_VALIDITY_SECS,
};
pub use secret_file::{create_secret, protect_secret, write_secret};
pub use server_limits::apply_server_limits;
pub use shared_tls::{SharedTlsConfig, TlsPolicy, TlsSnapshot};
pub use shared_tls_server::{shared_mtls_incoming, shared_tls_incoming, SharedTlsListener};
pub use tofu::{cert_fingerprint, TofuError, TofuResult, TofuTrustStore, TrustedZone};
