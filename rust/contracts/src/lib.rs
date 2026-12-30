//! Shared contracts (traits + types) for Nexus Rust crates.
//! Aligned with Python ``src/nexus/contracts/``.
//!
//! Submodules mirror Python's file layout so a reader jumping between
//! the two trees sees the same names in the same places. Re-exports at
//! the crate root keep consumers' ``use contracts::X`` paths stable.

pub mod agent_context;
pub mod agent_pid;
pub mod constants;
pub mod credential_intent;
pub mod crl_control;
pub mod file_range;
pub mod home_zone;
pub mod local_host;
pub mod lock_state;
pub mod metadata_visibility;
pub mod mount;
pub mod node_identity;
pub mod operation_context;
pub mod operation_id;
pub mod replica_binding;
pub mod replica_credential;
mod rpc_error_code {
    include!(concat!(env!("OUT_DIR"), "/rpc_error_code.rs"));
}
pub mod runtime_status;
pub mod rust_service;
pub mod versioned_content;
pub mod zone_id;
pub mod zone_path;
pub mod zone_wire_path;
pub use agent_context::{resolve_agent_owner, resolve_agent_zone, AgentContextError};
pub use agent_pid::{decode_agent_pid, encode_agent_pid};
pub use constants::{
    env, is_managed_content_path, is_system_path, recommended_worker_threads,
    AUTH_KEYS_PATH_PREFIX, BLAKE3_EMPTY, CONTROL_NS_AUTH, CONTROL_NS_FOREIGN_CA,
    CONTROL_NS_SESSION_MINT_ALLOW, CONTROL_NS_ZONE_OPS, CONTROL_NS_ZONE_REGISTRY, CONTROL_ZONE_ID,
    LOCKS_PATH_PREFIX, MANAGED_CONTENT_ROOT, MAX_GRPC_MESSAGE_BYTES, MIN_SERVER_RUNTIME_WORKERS,
    RESERVED_ZONE_IDS, ROOT_ZONE_ID, SESSIONS_BASE, SHARE_REGISTRY_PREFIX, SYSTEM_PATH_PREFIX,
    USER_RUNTIME_MAX_VALIDITY_SECS, VFS_ROOT, ZONES_PATH_PREFIX,
};
pub use credential_intent::{AgentCertificateIntent, SignedAgentCertificate};
pub use file_range::FileRange;
pub use home_zone::{home_path, home_zone_id, home_zone_owner, HOME_BASE};
pub use lock_state::{HolderInfo, LockAcquireResult, LockEntry, LockInfo, LockState, Locks};
pub use operation_context::OperationContext;
pub use operation_id::{validate_operation_id, OperationIdError};
pub use rpc_error_code::RpcErrorCode;
pub use rust_service::{RustCallError, RustService};
pub use versioned_content::{VersionToken, WriteOutcome};
pub use zone_id::{validate_zone_id, validate_zone_id_for, ZoneIdError, ZoneIdUse};
pub use zone_path::{validate_zone_path, ZonePathError};
pub use zone_wire_path::{
    validate_zone_path as validate_zone_wire_path, ZonePathError as ZoneWirePathError,
};
