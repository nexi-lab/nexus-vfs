//! `kernel::hal::auth_key_store::AuthKeyStore` impl backed by a Raft
//! `ZoneConsensus` — the driver half of the §3.B.3 Control-Plane HAL
//! surface.
//!
//! The host binary installs this into the kernel's slot
//! (`Kernel::set_auth_key_store`) at boot. Both consumers then reach the
//! replicated records through that one seam without naming a raft type:
//! the kernel synthesises `/__sys__/auth/keys/` over it, and the
//! services-tier API-key provider — barred from raft by the
//! `services ⊥ raft` invariant (`docs/KERNEL-ARCHITECTURE.html` § 6.1) —
//! resolves credentials through it.
//!
//! Same shape as [`crate::zone_meta_store::ZoneMetaStore`]: writes go
//! through `propose` (Raft consensus, majority ACK) so a revocation is
//! durable and reaches every replica; reads hit the locally-applied
//! state machine directly, with no consensus round-trip, which is what
//! makes the provider's per-credential lookup cheap enough to sit behind
//! a cache miss.
//!
//! Unlike `ZoneMetaStore` there is **no path translation and no zone
//! scoping of the key space**: a `key_hash` is a global identity, not a
//! VFS path.
//!
//! This is a typed thin wrapper over [`crate::control_state_store::ControlStateStore`]
//! (namespace [`contracts::CONTROL_NS_AUTH`]) — the propose + read-your-writes +
//! read boilerplate lives there once, shared with the cross-org foreign-CA anchor
//! registry (`CONTROL_NS_FOREIGN_CA`). Construct against the **control zone's**
//! consensus so the whole cluster shares one auth namespace (the control zone is
//! replicated to every member; per-node `root` would give each node its own key
//! space).

use std::sync::Arc;

use kernel::hal::auth_key_store::{AuthKeyStore, AuthKeyStoreError};

use crate::control_state_store::ControlStateStore;
use crate::prelude::{FullStateMachine, ZoneConsensus};

/// Raft-backed `AuthKeyStore` — the `CONTROL_NS_AUTH` view of the control store.
pub struct RaftAuthKeyStore {
    inner: ControlStateStore,
}

impl RaftAuthKeyStore {
    /// Construct from the control zone's running `ZoneConsensus` + its runtime.
    pub fn new(node: ZoneConsensus<FullStateMachine>, runtime: tokio::runtime::Handle) -> Self {
        Self {
            inner: ControlStateStore::new(node, runtime, contracts::CONTROL_NS_AUTH),
        }
    }

    /// Return an `Arc<dyn AuthKeyStore>` ready to inject into the auth
    /// provider at the composition root.
    pub fn new_arc(
        node: ZoneConsensus<FullStateMachine>,
        runtime: tokio::runtime::Handle,
    ) -> Arc<dyn AuthKeyStore> {
        Arc::new(Self::new(node, runtime))
    }
}

// Pure delegation to the shared layer, `#[inline]` so the wrapper is zero-cost;
// the only work here is mapping the store's `String` error into the HAL type.
impl AuthKeyStore for RaftAuthKeyStore {
    #[inline]
    fn get(&self, key_hash: &str) -> Result<Option<Vec<u8>>, AuthKeyStoreError> {
        self.inner.get(key_hash).map_err(AuthKeyStoreError::Backend)
    }

    fn get_linearizable(&self, key_hash: &str) -> Result<Option<Vec<u8>>, AuthKeyStoreError> {
        self.inner
            .read_barrier()
            .map_err(AuthKeyStoreError::Backend)?;
        self.get(key_hash)
    }

    #[inline]
    fn put(&self, key_hash: &str, record: &[u8]) -> Result<(), AuthKeyStoreError> {
        // AuthKeyStore::put is an upsert (rotation replaces a record in place);
        // the CAS `put_if_absent` is reserved for callers enforcing name
        // uniqueness (agent mint).
        self.inner
            .put(key_hash, record)
            .map_err(AuthKeyStoreError::Backend)
    }

    #[inline]
    fn put_if_absent(&self, key_hash: &str, record: &[u8]) -> Result<bool, AuthKeyStoreError> {
        // The real, log-ordered CAS (overrides the trait's get-then-put default):
        // the state machine rejects a duplicate at apply, so two nodes minting
        // one agent name can never both win.
        self.inner
            .put_if_absent(key_hash, record)
            .map_err(AuthKeyStoreError::Backend)
    }

    fn put_if_absent_atomic(
        &self,
        key_hash: &str,
        record: &[u8],
    ) -> Result<bool, AuthKeyStoreError> {
        self.put_if_absent(key_hash, record)
    }

    #[inline]
    fn delete(&self, key_hash: &str) -> Result<bool, AuthKeyStoreError> {
        self.inner
            .delete(key_hash)
            .map_err(AuthKeyStoreError::Backend)
    }

    #[inline]
    fn list(&self) -> Result<Vec<(String, Vec<u8>)>, AuthKeyStoreError> {
        self.inner.list().map_err(AuthKeyStoreError::Backend)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raft::ZoneRaftRegistry;
    use kernel::meta_store::MetaStore;
    use tempfile::TempDir;

    /// Full lifecycle against a live 1-voter zone, exercised from inside
    /// a multi-thread tokio runtime — the shape every real caller has
    /// (the gRPC handler thread is a runtime worker), which is what the
    /// `block_in_place` bridge exists to survive.
    ///
    /// Covers mint → resolve → upsert → enumerate → revoke, and asserts
    /// the revoked key stops resolving. A provider that fails closed on
    /// `Ok(None)` therefore rejects a revoked token.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn record_roundtrips_through_consensus() {
        let tmp = TempDir::new().unwrap();
        let registry = ZoneRaftRegistry::new(tmp.path().to_path_buf(), 1);
        let runtime = tokio::runtime::Handle::current();
        let node = registry
            .create_zone("root", &runtime)
            .expect("create test zone");
        node.campaign().await.expect("campaign test zone");
        let store = RaftAuthKeyStore::new(node, runtime);

        // Absent key: a normal `None`, not an error — the provider must
        // be able to tell "no such key" from "could not tell".
        assert_eq!(store.get("deadbeef").expect("get absent"), None);

        store.put("hash-a", b"record-a").expect("put a");
        assert_eq!(
            store.get("hash-a").expect("get a").as_deref(),
            Some(&b"record-a"[..])
        );

        // Upsert: same hash, new grants (e.g. a zone added to the key).
        store.put("hash-a", b"record-a-v2").expect("upsert a");
        assert_eq!(
            store.get("hash-a").expect("get a v2").as_deref(),
            Some(&b"record-a-v2"[..])
        );

        store.put("hash-b", b"record-b").expect("put b");
        let mut listed = store.list().expect("list");
        listed.sort_by(|l, r| l.0.cmp(&r.0));
        assert_eq!(
            listed,
            vec![
                ("hash-a".to_string(), b"record-a-v2".to_vec()),
                ("hash-b".to_string(), b"record-b".to_vec()),
            ]
        );

        // Revoke: reports it removed something, and the key stops
        // resolving. Revoking again is idempotent and reports nothing
        // was there.
        assert!(store.delete("hash-a").expect("revoke a"));
        assert_eq!(store.get("hash-a").expect("get a after revoke"), None);
        assert!(!store.delete("hash-a").expect("re-revoke a"));
        assert_eq!(store.list().expect("list after revoke").len(), 1);

        registry.shutdown().released().await;
    }

    /// Records are a kernel-internal primitive, not files: they live in
    /// `TREE_AUTH_KEYS`, so nothing that walks the file-metadata tree can
    /// reach them. Here that is pinned at the *store* boundary — a
    /// `ZoneMetaStore` over the same consensus cannot see a record under
    /// any plausible path spelling. Its root listing must contain exactly the
    /// original directory after an auth record is written.
    ///
    /// (`state_machine.rs` pins the same invariant one layer down, at the
    /// tree boundary. Both matter: this is the layer an attacker actually
    /// has a handle to.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn records_are_unreachable_through_the_file_metadata_store() {
        let tmp = TempDir::new().unwrap();
        let registry = ZoneRaftRegistry::new(tmp.path().to_path_buf(), 1);
        let runtime = tokio::runtime::Handle::current();
        let node = registry
            .create_zone("root", &runtime)
            .expect("create test zone");
        node.campaign().await.expect("campaign test zone");

        let auth = RaftAuthKeyStore::new(node.clone(), runtime.clone());
        node.read_linearizable(|_| ()).await.expect("confirm root");
        let files = crate::zone_meta_store::ZoneMetaStore::new(node, runtime, "/".to_string());
        let root = files.get("/").expect("read root").expect("founded root");
        assert_eq!(root.entry_type, kernel::meta_store::DT_DIR);
        assert_eq!(root.path, "/");

        auth.put("hash-a", b"record-a").expect("put a");
        for spelling in [
            "hash-a",
            "/hash-a",
            "/__sys__/auth/keys/hash-a",
            "/sm_control_state/hash-a",
        ] {
            assert!(
                files.get(spelling).expect("metastore get").is_none(),
                "auth record leaked into the file-metadata tree at {spelling}"
            );
        }
        assert_eq!(
            files.list("/").expect("metastore list"),
            vec![root],
            "a control-store write must preserve the entire file-metadata listing"
        );

        registry.shutdown().released().await;
    }
}
