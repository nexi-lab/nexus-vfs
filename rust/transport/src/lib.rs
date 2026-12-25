//! `transport` — network surface tier.
//!
//! Hosts NexusFS's external network surface, both directions:
//!
//! * In-bound (server side): VFS gRPC server on port 2028, IPC
//!   envelope helpers.
//! * Out-bound (driver-side clients): peer-blob fetch client
//!   implementing `lib::transport_primitives::PeerBlobClient`,
//!   federation peer client (`PyFederationClient`) for discover/join
//!   flows.
//!
//! Module layout:
//!
//! ```text
//! transport/
//!   grpc.rs         — Rust-native VFS gRPC server (in-bound, pure Rust)
//!   ipc.rs          — IPC message envelope helpers
//!   peer_blob.rs    — peer-blob fetch client (out-bound)
//!   federation.rs   — federation peer client (out-bound)
//!   python/
//!     mod.rs        — register() + install_transport_wiring
//! ```
//!
//! Direction: `transport -> {kernel, lib, raft, services}`. Transport
//! names raft's wire-format proto stubs directly through the federation
//! client (same shape as a Postgres client crate referencing libpq);
//! raft does not import transport, so no cycle. The VFS gRPC client
//! (`RpcTransport`) lives in the kernel crate where the kernel-internal
//! `RemoteMetaStore` / `RemotePipeBackend` / `RemoteStreamBackend`
//! wrappers wrap it directly — re-exported here under
//! [`vfs::RpcTransport`] for the canonical out-bound name.

/// `AuthProvider` trait, the `AuthCredentials` it resolves (token +
/// mTLS peer), and the single-node-dev `NoAuth` impl. Consumed by
/// `transport::grpc::VfsServiceImpl`.
pub mod auth;
/// Generic `Call` RPC dispatcher — JSON in, kernel syscall, JSON out.
pub mod call_dispatch;
#[cfg(feature = "experimental-domain-join")]
pub mod collaboration_access;
#[cfg(feature = "experimental-domain-join")]
pub mod collaboration_authority;
#[cfg(feature = "experimental-domain-join")]
pub mod collaboration_identity;
/// Federation peer client — discover/join RPCs for cross-zone membership.
pub mod federation;
/// VFS gRPC server (in-bound). Always compiled.
pub mod grpc;
mod grpc_conditional_content;
mod grpc_deadline;
#[cfg(test)]
mod grpc_metadata_access_tests;
mod grpc_native;
#[cfg(test)]
mod grpc_native_permissions_tests;
mod grpc_path_access;
#[cfg(test)]
mod grpc_path_access_tests;
pub mod grpc_plugin_access;
/// Plugin-as-gRPC-service proxy — routes cdylib plugin services onto
/// the same tonic `Routes` as the built-in VFS server.  See module
/// docs for the dispatch contract.
pub mod grpc_plugin_proxy;
pub mod grpc_search_access;
pub mod peer_blob;
mod peer_channels;
/// Recover the caller's identity from the mTLS client certificate that
/// rustls has already verified against the cluster CA. Feeds
/// `AuthCredentials::peer`.
pub mod peer_identity;
/// Complete VFS forwarding to the runtime selected by authenticated ownership.
pub mod runtime_gateway;
/// User-runtime confinement and original-agent delegation over a verified gateway.
pub mod runtime_scope;
#[cfg(test)]
mod test_peer;
/// Post-transport substrate observability.  Dual of
/// [`peer_blob`]: peer_blob does cross-node blob fetches,
/// transport_observer classifies which substrate path each fetch
/// actually took (Tailscale direct vs DERP relay vs unknown) and
/// warns operators when their bytes traverse a third-party relay.
pub mod transport_observer;
/// The owner's grants for the Vault of a confined user runtime.
pub mod vault_grants;
/// The use of the Vault's secrets by the agents of a confined user runtime.
pub mod vault_use;
pub mod zone_runtime;

/// Out-bound VFS gRPC client. Re-exported from `kernel::rpc_transport`
/// where the type is declared (kernel-internal `RemoteMetaStore`
/// wrappers wrap the same struct).
pub mod vfs {
    pub use kernel::rpc_transport::{RpcTransport, TlsConfig as VfsTlsConfig};
}

// Re-export low-level primitive types under the transport crate's
// namespace so existing call sites keep working.
pub use lib::transport_primitives::{
    create_channel, hostname_to_node_id, ClientConfig, NodeAddress, PeerAddress, TlsConfig,
    TransportError,
};
pub type Result<T> = lib::transport_primitives::Result<T>;
