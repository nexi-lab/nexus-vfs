//! `MetaStore` ABC — §3 metadata pillar.
//!
//! Rust mirror of Python `MetastoreABC` (one of the Three Storage
//! Pillars in `KERNEL-ARCHITECTURE.html` §3). Provides ordered key-value
//! storage for file metadata (inodes, config, topology).
//!
//! The `abc/` directory holds the strict §3 invariant set (3 trait
//! files, period). The concrete impl `LocalMetaStore` (redb-backed)
//! lives in `crate::core::meta_store`. Remote / raft impls live in
//! their respective parallel crates (`raft::meta_store`).
//!
//! Naming note: the Rust trait is `MetaStore`, for visual symmetry
//! with `ObjectStore` / `CacheStore`.

mod file_attributes;
pub use file_attributes::FileAttributeUpdate;

// ── Dirent-type constants ────────────────────────────────────────────
//
// Values for [`FileMetadata::entry_type`] — mirrors the entry_type
// field in `proto/nexus/core/metadata.proto`. Pure constants, no
// logic; live next to `FileMetadata` because every `entry_type` value
// is one of these. `pub` so external Rust callers (`nexus-cluster`,
// integration tests, federation crate) can spell the named constants
// in `Kernel::sys_setattr` arguments instead of carrying integer
// literals around.

pub const DT_REG: u8 = 0;
pub const DT_DIR: u8 = 1;
pub const DT_MOUNT: u8 = 2;
pub const DT_PIPE: u8 = 3;
pub const DT_STREAM: u8 = 4;
pub const DT_EXTERNAL_STORAGE: u8 = 5;
pub const DT_LINK: u8 = 6;

/// Metadata record for a single file/directory.
///
/// Mirrors the Python `FileMetadata` fields needed by the Rust kernel.
///
/// Schema notes:
/// - `path` is the authoritative file identifier. Read-side backend dispatch
///   uses it (minus the local mount prefix) — there is no separate
///   `physical_path` because for path-addressed backends it is just
///   `path - mount_prefix`, and for content-addressed backends `content_id` is
///   the key.
/// - `last_writer_address` records `host:port` of the node that performed
///   the most recent write (overwritten on every successful write). Shared
///   zones use it to route content fetches. The node-local root retains
///   this history even when its listener changes. There is no per-record `backend_name`:
///   each node picks its backend from its own mount table.
///
/// `PartialEq` is for the cross-encoding guard in
/// `core::meta_store::tests::every_field_survives_the_binary_encoding`: a
/// field-by-field comparison would itself be a list to forget to extend, so
/// the test compares whole values.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct FileMetadata {
    pub path: String,
    pub size: u64,
    pub content_id: Option<String>,
    /// Monotonic per-file content generation. Existing migrated records and
    /// non-content metadata entries use 0.
    pub gen: u64,
    pub version: u32,
    pub entry_type: u8,
    pub zone_id: Option<String>,
    pub mime_type: Option<String>,
    /// Creation timestamp (Unix epoch milliseconds). Populated by
    /// ``kernel::sys_write`` on first write; subsequent overwrites preserve
    /// it via the dcache snapshot.
    pub created_at_ms: Option<i64>,
    /// Last modification timestamp (Unix epoch milliseconds). Updated on
    /// every write.
    pub modified_at_ms: Option<i64>,
    /// `host:port` of the node that performed the most recent write
    /// (overwritten on every successful write). Set by the kernel from
    /// its self-published address. Higher layers (federation) interpret
    /// it; the kernel only stores and forwards. `None` on single-node
    /// deployments without a published address.
    pub last_writer_address: Option<String>,
    /// For `entry_type == DT_MOUNT (2)`: the zone this mount points
    /// to.  Federation's `mount_apply_cb` reads this on every replicated
    /// SetMetadata to wire cross-zone routing on followers — it must
    /// round-trip through the metastore proto, so we carry it on the
    /// kernel struct rather than reconstructing it from a sibling
    /// channel.  `None` for non-DT_MOUNT entries.
    pub target_zone_id: Option<String>,
    /// For `entry_type == DT_MOUNT (2)`: which subtree OF `target_zone_id`
    /// this mount exposes. `None` or `"/"` means the whole zone, which is
    /// what every mount meant before this existed.
    ///
    /// Carried on the kernel struct for the same reason as
    /// `target_zone_id`: re-wiring on restart reads the DT_MOUNT record, so
    /// a subtree held only by the composition root would be right on a
    /// founder's first boot and silently `"/"` on its next — which is the
    /// aliasing it exists to prevent (nexi-lab/nexus-vfs#361, where
    /// `/agents`, `/conversations` and `/sessions` all mounted one zone and
    /// `readdir /agents` answered with conversation ids).
    pub target_subtree: Option<String>,
    /// For `entry_type == DT_LINK (6)`: absolute or workspace-relative
    /// VFS path the link resolves to.  `Some` only when entry_type is
    /// DT_LINK.  The syscall that selected the route follows it one hop,
    /// with self-loop rejection at `sys_setattr` write time.  See
    /// `KERNEL-ARCHITECTURE.html` "DT_LINK — Path-Internal Symlink".
    pub link_target: Option<String>,
    /// User/agent identity that owns this file. Set by the application
    /// layer via ``sys_setattr``. The kernel stores and forwards but does
    /// not enforce ownership — that is the permission layer's concern.
    pub owner_id: Option<String>,
}

/// Namespace observation after a point lookup missed in the local projection.
pub enum StatLookup {
    Entry(Box<FileMetadata>),
    Directory,
    Missing,
}

/// A name missing from the local projection can belong to the committed namespace
/// or to a set of registered, independently observed filesystems.
pub enum SharedStatLookup {
    Namespace(StatLookup),
    Native(NativeReadSources),
}

impl From<StatLookup> for SharedStatLookup {
    fn from(lookup: StatLookup) -> Self {
        Self::Namespace(lookup)
    }
}

pub use contracts::metadata_visibility::MetadataVisibility;

/// One authenticated retry identity. Only new, explicitly versioned tickets
/// carry a lower bound. An existing opaque id has no trustworthy age.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamRequest {
    pub digest: [u8; 32],
    pub observed_tail: Option<u64>,
}

/// Outcome at the stream's serialization point. A replay must not trigger
/// another notification, post-write hook, mtime update or seal.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct StreamAppend {
    pub offset: u64,
    pub replayed: bool,
}

impl StreamAppend {
    pub fn fresh(offset: u64) -> Self {
        Self {
            offset,
            replayed: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct VisibilityError {
    pub reason: MetadataVisibility,
    pub message: String,
}

/// Error type for `MetaStore` operations.
#[derive(Debug)]
pub enum MetaStoreError {
    Visibility(VisibilityError),
    /// The authority could not provide a current read.
    Unavailable(String),
    /// Key not found.
    NotFound(String),
    /// Underlying I/O failure or a refused proposal. The operation defines
    /// the effect of this error (see [`MetaStore::append_stream_entry`]).
    IOError(String),
    /// The requested mutation did not commit.
    NotCommitted(String),
    /// A replicated write was sent and no answer came back: it may have
    /// committed, so a retry may apply it twice. A caller that must not
    /// duplicate the write reads the state back before retrying.
    OutcomeUnknown(String),
    /// The original outcome is unknown and the same request cannot be retried.
    StreamReceiptExpired,
}

impl MetaStoreError {
    /// Whether this answer to [`MetaStore::put`] says that the store holds
    /// none of the write.
    ///
    /// A caller that changed other state ahead of the write may put that
    /// state back only when this is true. [`Self::OutcomeUnknown`] and
    /// [`Self::Visibility`] both leave open that the write is stored. It
    /// holds for the stores a path-addressed file commits through, as `put`
    /// requires of them. It does not hold for an operation a store carries
    /// out in several steps, such as the default [`MetaStore::rename_path`],
    /// nor for `RemoteMetaStore`, which reports a lost answer as `IOError`.
    pub fn nothing_stored(&self) -> bool {
        match self {
            Self::IOError(_) | Self::Unavailable(_) | Self::NotFound(_) | Self::NotCommitted(_) => {
                true
            }
            Self::OutcomeUnknown(_) | Self::Visibility(_) | Self::StreamReceiptExpired => false,
        }
    }
}

/// An error that carries its own message.
///
/// It had only `Debug`, so every site that wanted to report one either printed
/// `IOError("…")` at an operator or hand-wrote a sentence around it — and it could
/// not be boxed as `dyn Error` or lifted with `?` into an `anyhow` chain. Naming the
/// store in the text rather than at each call site is what keeps those sentences from
/// drifting apart.
impl std::fmt::Display for MetaStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Visibility(error) => f.write_str(&error.message),
            Self::Unavailable(message) => f.write_str(message),
            Self::NotFound(key) => write!(f, "metastore key not found: {key}"),
            Self::IOError(msg) => write!(f, "metastore I/O error: {msg}"),
            Self::NotCommitted(message) => f.write_str(message),
            Self::StreamReceiptExpired => f.write_str("stream receipt expired, outcome unknown"),
            Self::OutcomeUnknown(msg) => {
                write!(
                    f,
                    "metastore write outcome unknown, it may have committed: {msg}"
                )
            }
        }
    }
}

impl std::error::Error for MetaStoreError {}

/// Retirement of one native filesystem installation in this process.
pub struct NativeMountLifetime {
    retired: std::sync::atomic::AtomicBool,
}

impl NativeMountLifetime {
    pub(crate) fn new() -> Self {
        Self {
            retired: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub fn is_retired(&self) -> bool {
        self.retired.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn retire(&self) {
        self.retired
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

/// Identity of an attached native filesystem returned by its committed selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeMountReceipt {
    pub installation: [u8; 16],
    pub revision: std::num::NonZeroU64,
}

/// The namespace may merge native directory entries. A native file lookup also
/// needs proof that neither a stored entry nor an implicit directory owns the key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeLookup {
    Directory,
    File,
}

/// Installations registered at one native root in the same committed view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeSources {
    pub root: String,
    pub members: std::collections::BTreeMap<u64, NativeMountReceipt>,
}

/// A visible lookup projected into its data zone by the mount that owns the mapping.
pub struct NativeReadSources {
    pub local_member: u64,
    pub zone_path: String,
    pub selected: NativeSources,
}

/// One installation's conditional registration, retried with the same identity.
pub trait NativeMountRegistration: Send + Sync {
    /// Return the committed selection, or None while source selection is unavailable.
    fn confirm(
        &self,
        source: &NativeMountLifetime,
    ) -> Result<Option<NativeMountReceipt>, MetaStoreError>;
}

/// Result of a `put_if_version` optimistic-concurrency check.
///
/// Naming note: "CAS" in the kernel already means **Content-Addressed
/// Storage** (see `cas_engine.rs`) — the blob pillar. This struct is
/// the unrelated *compare-and-swap* primitive used by the metastore's
/// version guard on `put`, so it is spelled out in full to avoid
/// collision with the CAS blob namespace.
#[derive(Debug, Clone, Copy)]
pub struct PutIfVersionResult {
    /// True if the write was applied.
    pub success: bool,
    /// Version currently in the store after this call (new version on
    /// success, existing version on conflict).
    pub current_version: u32,
}

/// `(path, optional value)` pairs used by bulk auxiliary-metadata reads
/// and bulk content-id lookups. Values are UTF-8 strings — every real
/// caller stores text (`parsed_text`, `parser_name`, JSON-encoded
/// blobs), so the kernel boundary stays string-typed and avoids
/// per-row byte-buffer allocation.
pub type PathValueStr = (String, Option<String>);
pub type PathEtag = (String, Option<String>);

/// One page of a paginated list scan.
#[derive(Debug, Default, Clone)]
pub struct PaginatedList {
    pub items: Vec<FileMetadata>,
    pub next_cursor: Option<String>,
    pub has_more: bool,
    pub total_count: usize,
}

/// MetaStore pillar — kernel metadata contract.
///
/// Rust equivalent of Python `MetastoreABC`.
/// Local impls (redb) implement directly; remote impls go through
/// existing gRPC network boundaries.
///
/// 5 abstract methods matching the Python ABC:
///   - get, put, delete, list, exists
///
/// **Key contract**: callers always pass full global paths —
/// including the mount-point prefix. Impls that store zone-relative
/// internally (``ZoneMetaStore``) translate at their boundary so
/// federation-layer concerns never leak up. Returned ``FileMetadata.path``
/// values are likewise full paths.
pub trait MetaStore: Send + Sync {
    /// Apply only the supplied fields. Return the previous entry type, or None for a create.
    fn set_file_attributes(
        &self,
        defaults: FileMetadata,
        update: &FileAttributeUpdate,
    ) -> Result<Option<u8>, MetaStoreError> {
        update.apply_to_store(self, defaults)
    }

    /// Qualified owner admission, record mutation and permanent retirement.
    fn as_guarded_records(
        &self,
    ) -> Option<&dyn crate::extensions::guarded_records::GuardedRecords> {
        None
    }

    /// Storage-owned conversion to a conditional-only write policy.
    fn as_record_protection(
        &self,
    ) -> Option<&dyn crate::extensions::record_protection::RecordProtection> {
        None
    }

    /// A paired snapshot/replacement extension selected by the owning store.
    fn as_conditional_metadata(
        &self,
    ) -> Option<&dyn crate::extensions::conditional_metadata::ConditionalMetadata> {
        None
    }

    /// Get metadata for a path. Returns None if not found.
    fn get(&self, path: &str) -> Result<Option<FileMetadata>, MetaStoreError>;

    /// Put metadata at a path (insert or update).
    ///
    /// The kernel changes a path-addressed file ahead of this call and puts
    /// it back when [`MetaStoreError::nothing_stored`] holds for the error.
    /// A store behind such files returns one of those errors only when it
    /// knows the row was not stored, and [`MetaStoreError::OutcomeUnknown`]
    /// when it cannot tell.
    fn put(&self, path: &str, metadata: FileMetadata) -> Result<(), MetaStoreError>;

    /// Resolve one visible path through this mount to the data zone's native installations.
    fn native_read_sources(
        &self,
        _path: &str,
        _lookup: NativeLookup,
    ) -> Result<Option<NativeReadSources>, MetaStoreError> {
        Ok(None)
    }

    /// Distributed stores register the installed root with its owning zone.
    fn native_mount_registration(
        self: std::sync::Arc<Self>,
        _path: &str,
    ) -> Option<Box<dyn NativeMountRegistration>> {
        None
    }

    /// Delete metadata at a path. Returns true if it existed.
    fn delete(&self, path: &str) -> Result<bool, MetaStoreError>;

    /// List all metadata entries under a prefix.
    fn list(&self, prefix: &str) -> Result<Vec<FileMetadata>, MetaStoreError>;

    /// Check if a path exists in the metastore.
    fn exists(&self, path: &str) -> Result<bool, MetaStoreError>;

    /// Batch put: store multiple metadata records.
    /// Default impl loops single puts. Override for single-transaction batch.
    /// An error says nothing about the rows ahead of the one that failed:
    /// this default has stored them.
    fn put_batch(&self, items: &[(String, FileMetadata)]) -> Result<(), MetaStoreError> {
        for (path, meta) in items {
            self.put(path, meta.clone())?;
        }
        Ok(())
    }

    /// Batch get: retrieve metadata for multiple paths.
    /// Default impl loops single gets.
    fn get_batch(&self, paths: &[String]) -> Result<Vec<Option<FileMetadata>>, MetaStoreError> {
        let mut results = Vec::with_capacity(paths.len());
        for path in paths {
            results.push(self.get(path)?);
        }
        Ok(results)
    }

    /// Resolve local misses before reporting absence, in input order. A replicated
    /// store confirms them against one applied, quorum-ordered view.
    fn resolve_stat_misses(&self, paths: &[&str]) -> Result<Vec<StatLookup>, MetaStoreError> {
        paths
            .iter()
            .map(|path| {
                Ok(if self.is_implicit_directory(path)? {
                    StatLookup::Directory
                } else {
                    StatLookup::Missing
                })
            })
            .collect()
    }

    /// Resolve namespace and file ownership for a group. A distributed store
    /// reads both from the same quorum-confirmed state machine view.
    fn resolve_shared_stat_misses(
        &self,
        paths: &[&str],
    ) -> Result<Vec<SharedStatLookup>, MetaStoreError> {
        self.resolve_stat_misses(paths)
            .map(|rows| rows.into_iter().map(SharedStatLookup::Namespace).collect())
    }

    /// Batch delete: remove metadata for multiple paths.
    /// Returns number of entries that existed and were deleted.
    /// Default impl loops single deletes. Override for single-transaction batch.
    fn delete_batch(&self, paths: &[String]) -> Result<usize, MetaStoreError> {
        let mut count = 0;
        for path in paths {
            if self.delete(path)? {
                count += 1;
            }
        }
        Ok(count)
    }

    /// Compare-and-swap put: write only if current stored version equals
    /// `expected_version`. Returns a `PutIfVersionResult` whose `current_version`
    /// field reflects the state after this call (caller can use the
    /// mismatch case to rebuild a retry).
    ///
    /// # Atomicity
    ///
    /// **Default impl is NOT atomic** (get → compare → put). Concurrent
    /// writers may interleave causing lost updates. Implementations SHOULD
    /// override this with a single transaction:
    /// - `LocalMetaStore`: overrides with a redb write txn (atomic).
    /// - `ZoneMetaStore` and `RemoteMetaStore` use this default.
    ///
    /// A present version-zero row compares equal to an absent row here.
    fn put_if_version(
        &self,
        metadata: FileMetadata,
        expected_version: u32,
    ) -> Result<PutIfVersionResult, MetaStoreError> {
        let path = metadata.path.clone();
        let current = self.get(&path)?;
        let current_ver = current.as_ref().map(|m| m.version).unwrap_or(0);
        if current_ver != expected_version {
            return Ok(PutIfVersionResult {
                success: false,
                current_version: current_ver,
            });
        }
        let new_ver = metadata.version;
        self.put(&path, metadata)?;
        Ok(PutIfVersionResult {
            success: true,
            current_version: new_ver,
        })
    }

    /// Rename a path (and optionally all children, if the path is a
    /// directory with entries under `old_path + "/"`).
    ///
    /// Default impl: rewrites `old_path` entry and every entry under
    /// `old_path + "/"` prefix via get → put(new_key) → delete(old_key).
    /// Not atomic under concurrent writers — callers that need
    /// atomicity override (redb uses a single write txn).
    ///
    /// `is_pas`: pass `true` for path-addressed backends (local://, GDrive, etc.)
    /// so implementations update `content_id` to the new path; pass `false` for
    /// content-addressed backends (CAS) where `content_id` is a hash and must
    /// not be rewritten.
    fn rename_path(
        &self,
        old_path: &str,
        new_path: &str,
        is_pas: bool,
    ) -> Result<(), MetaStoreError> {
        rename_metadata_path(self, old_path, new_path, is_pas)
    }

    /// Store an auxiliary key/value blob attached to a path (e.g.
    /// `parsed_text`, tags, observer state). Separate namespace from the
    /// `FileMetadata` struct fields.
    ///
    /// Default impl returns an error — each concrete impl must provide
    /// its own storage (DashMap sidecar, second redb table, raft
    /// command).
    fn set_file_metadata(
        &self,
        path: &str,
        key: &str,
        value: String,
    ) -> Result<(), MetaStoreError> {
        let _ = (path, key, value);
        Err(MetaStoreError::IOError(
            "set_file_metadata not implemented for this metastore".into(),
        ))
    }

    /// Read an auxiliary key/value blob. Default impl returns `Ok(None)`.
    fn get_file_metadata(&self, path: &str, key: &str) -> Result<Option<String>, MetaStoreError> {
        let _ = (path, key);
        Ok(None)
    }

    /// Bulk read a single auxiliary key across multiple paths. Default
    /// impl loops `get_file_metadata`.
    fn get_file_metadata_bulk(
        &self,
        paths: &[String],
        key: &str,
    ) -> Result<Vec<PathValueStr>, MetaStoreError> {
        let mut out = Vec::with_capacity(paths.len());
        for p in paths {
            out.push((p.clone(), self.get_file_metadata(p, key)?));
        }
        Ok(out)
    }

    /// Return true if `path` has any children under `path + "/"`.
    fn is_implicit_directory(&self, path: &str) -> Result<bool, MetaStoreError> {
        let prefix = format!("{}/", path.trim_end_matches('/'));
        let children = self.list(&prefix)?;
        Ok(!children.is_empty())
    }

    /// Paginated list. Default impl materializes `list(prefix)` and
    /// slices. Override for backends where streaming matters.
    fn list_paginated(
        &self,
        prefix: &str,
        recursive: bool,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<PaginatedList, MetaStoreError> {
        let mut all = self.list(prefix)?;
        if !recursive {
            let depth = prefix.trim_end_matches('/').matches('/').count() + 1;
            all.retain(|m| m.path.trim_end_matches('/').matches('/').count() == depth);
        }
        let start: usize = cursor.and_then(|c| c.parse().ok()).unwrap_or(0);
        let end = (start + limit).min(all.len());
        let items = all[start..end].to_vec();
        let has_more = end < all.len();
        let next_cursor = if has_more {
            Some(end.to_string())
        } else {
            None
        };
        Ok(PaginatedList {
            items,
            next_cursor,
            has_more,
            total_count: all.len(),
        })
    }

    /// Bulk fetch content IDs (etags) for many paths. Default impl
    /// loops `get` and returns the content_id from each record.
    fn batch_get_content_ids(&self, paths: &[String]) -> Result<Vec<PathEtag>, MetaStoreError> {
        let mut out = Vec::with_capacity(paths.len());
        for p in paths {
            let content_id = self.get(p)?.and_then(|m| m.content_id);
            out.push((p.clone(), content_id));
        }
        Ok(out)
    }

    /// Opaque identity for "stores backed by the SAME underlying state".
    ///
    /// Two ``Arc<dyn MetaStore>`` can correspond to different VFS mount
    /// points yet share the same physical storage — the canonical case
    /// is a single federation zone surfaced under ``/corp`` AND
    /// ``/family/work`` (crosslink). Each crosslink gets its own
    /// ``ZoneMetaStore`` (different ``mount_point``), so ``Arc::ptr_eq``
    /// does not suffice to find every mount that shares the same zone.
    ///
    /// Return ``Some(usize)`` with a stable integer key for all
    /// metastores that share physical storage (``Arc::as_ptr`` of the
    /// shared handle works well — integer comparison, no lifetime
    /// entanglement). Return ``None`` when the metastore is standalone
    /// (``LocalMetaStore``) — the default.
    ///
    /// Used by ``VFSRouter::mount_points_for_coherence_key`` to fan
    /// out apply-side dcache invalidation across crosslinks.
    fn coherence_key(&self) -> Option<usize> {
        None
    }

    /// Append `data` to the stream identified by `stream_prefix`, returning the
    /// offset the entry was assigned.
    ///
    /// **Optional capability** — only `ZoneMetaStore` implements this; other
    /// impls return `Err` and callers fall back to in-memory stream/pipe
    /// backends. Used by `WalStreamCore` / `WalPipeCore` (the durable DT_STREAM
    /// / DT_PIPE backends).
    ///
    /// The caller passes only the stream PREFIX (``__wal_stream__/<id>/`` or
    /// ``__wal_pipe__/<id>/``, kept distinct so stream and pipe entries never
    /// collide). The offset is assigned by the backend at its serialization
    /// point (``ZoneMetaStore`` → the raft apply), NOT by the caller — so a
    /// total order holds across concurrent writers and no two writers collide.
    ///
    /// Failure contract: `OutcomeUnknown` when the entry may have been
    /// appended (the proposal was sent and not answered, or it committed and
    /// the answer is unusable); `IOError` only when nothing was proposed — a
    /// refusal, or a forward that never connected — so nothing was appended and
    /// a retry is safe.
    fn append_stream_entry(&self, stream_prefix: &str, data: &[u8]) -> Result<u64, MetaStoreError> {
        let _ = (stream_prefix, data);
        Err(MetaStoreError::IOError(
            "append_stream_entry: not supported by this metastore (use a distributed impl, e.g. ZoneMetaStore)".to_string(),
        ))
    }

    /// Commit the request identity and the frame in the same transaction.
    /// Never fall back to an unkeyed append on an older store.
    fn append_stream_once(
        &self,
        _stream_prefix: &str,
        _request: StreamRequest,
        _data: &[u8],
    ) -> Result<StreamAppend, MetaStoreError> {
        Err(MetaStoreError::NotCommitted(
            "store does not support idempotent stream appends".into(),
        ))
    }

    /// Look up a durable append receipt at an applied read barrier. Absence
    /// alone cannot rule out an outstanding append still in flight.
    fn stream_append_offset(
        &self,
        _stream_prefix: &str,
        _request: [u8; 32],
    ) -> Result<Option<u64>, MetaStoreError> {
        Err(MetaStoreError::NotCommitted(
            "store lacks durable append receipts".into(),
        ))
    }

    /// Check every cursor and its retained bounds under the same read barrier.
    /// Return one result per prefix in order. Only an empty unread interval
    /// yields a position. No hint grants authority to acknowledge a frame.
    fn stream_idle_positions(
        &self,
        _prefixes: &[&str],
        _lease: &crate::kernel::stream_delivery::StreamLease,
    ) -> Result<Vec<Option<u64>>, MetaStoreError> {
        Err(MetaStoreError::NotCommitted(
            "store lacks durable stream readiness".into(),
        ))
    }

    /// Read the authenticated cursor or acknowledge exactly its next frame.
    /// The expected offset doubles as the consumer revision on an append-only WAL.
    fn stream_progress(
        &self,
        _stream_prefix: &str,
        _lease: &crate::kernel::stream_delivery::StreamLease,
        _expected: Option<u64>,
    ) -> Result<u64, MetaStoreError> {
        Err(MetaStoreError::NotCommitted(
            "store lacks durable stream cursors".into(),
        ))
    }

    /// Read a raw byte entry at `key` from the metastore's
    /// stream-entries side table.  Counterpart to
    /// [`Self::append_stream_entry`].  ``Ok(None)`` means the entry
    /// has not been written yet (cursor ahead of writer); ``Err``
    /// surfaces I/O / state-machine failures.
    fn get_stream_entry(&self, key: &str) -> Result<Option<Vec<u8>>, MetaStoreError> {
        let _ = key;
        Err(MetaStoreError::IOError(
            "get_stream_entry: not supported by this metastore (use a distributed impl, e.g. ZoneMetaStore)".to_string(),
        ))
    }

    /// The stream's current next-offset cursor (``0`` if nothing written yet) —
    /// i.e. how many entries the stream holds.
    ///
    /// Correct across ALL writers: the backend assigns offsets at its
    /// serialization point, so the cursor reflects every replicated append, not
    /// just this node's. Backs `WalStreamCore::tail` (seek-to-end + capacity
    /// hints). Default ``0`` — a metastore with no stream state has an empty
    /// stream, which is a valid answer, not an error.
    fn stream_tail(&self, stream_prefix: &str) -> Result<u64, MetaStoreError> {
        let _ = stream_prefix;
        Ok(0)
    }

    /// Seal a contiguous ``[base, end)`` seq range of the stream into an
    /// immutable cold segment (Kafka tiered-storage roll). The segment BYTES
    /// must already be in the content pillar — `content_id` is the id that store
    /// returned and `origin` the writer's advertise address (the `ReadBlob`
    /// fetch hint for replicas that lack it locally). This call records the
    /// segment index entry, deletes the sealed hot entries, and advances the
    /// stream's cold-tier floor, atomically at the store's serialization point.
    ///
    /// **Optional capability** — SC by design (an ordered log needs one
    /// sequencer; ``ZoneMetaStore`` → the raft apply). Other impls return `Err`
    /// and the WAL backend simply never seals (bounded-in-raft, as before).
    fn seal_stream_segment(
        &self,
        stream_prefix: &str,
        base: u64,
        end: u64,
        content_id: &str,
        origin: &str,
        size: u64,
    ) -> Result<(), MetaStoreError> {
        let _ = (stream_prefix, base, end, content_id, origin, size);
        Err(MetaStoreError::IOError(
            "seal_stream_segment: not supported by this metastore (use a distributed impl, e.g. ZoneMetaStore)".to_string(),
        ))
    }

    /// The stream's cold-tier floor (`earliest_hot`) — the lowest seq still in
    /// the hot side-table. ``0`` until the first seal. A reader that misses
    /// [`Self::get_stream_entry`] and finds ``seq < floor`` knows the seq was
    /// spilled to a cold segment (vs. not written yet) and resolves it through
    /// [`Self::find_stream_segment`]. Default ``0`` — a store with no cold tier
    /// keeps every entry hot.
    fn stream_floor(&self, stream_prefix: &str) -> Result<u64, MetaStoreError> {
        let _ = stream_prefix;
        Ok(0)
    }

    /// Find the sealed cold segment covering `seq` (``base <= seq < end``), or
    /// ``None`` if no segment holds it. Backs the WAL backend's transparent
    /// cold read. Default ``None`` — no cold tier.
    fn find_stream_segment(
        &self,
        stream_prefix: &str,
        seq: u64,
    ) -> Result<Option<StreamSegment>, MetaStoreError> {
        let _ = (stream_prefix, seq);
        Ok(None)
    }

    /// The stream's `earliest` readable seq — the retention floor advanced by
    /// [`Self::trim_stream_segments`]. ``0`` (default) until the first trim. A
    /// WAL read below it is truncated (Kafka OffsetOutOfRange).
    fn stream_earliest(&self, stream_prefix: &str) -> Result<u64, MetaStoreError> {
        let _ = stream_prefix;
        Ok(0)
    }

    /// Every cold segment of a stream, ordered by base — the trimmer's view for
    /// summing cold bytes, choosing a trim boundary, and collecting dropped
    /// blobs' refs. Default empty — no cold tier.
    fn list_stream_segments(
        &self,
        stream_prefix: &str,
    ) -> Result<Vec<StreamSegment>, MetaStoreError> {
        let _ = stream_prefix;
        Ok(Vec::new())
    }

    /// Trim the cold tier: drop every sealed segment fully below `up_to_seq` and
    /// advance `earliest` to it (Kafka log retention). `trimmed` carries each
    /// dropped segment's ``(origin, content_id)`` so the trim-GC observer can
    /// delete the blobs on their origin nodes. SC (proposed), like the seal;
    /// other impls return not-supported so a non-federated WAL backend never
    /// trims (keep-forever, as before).
    fn trim_stream_segments(
        &self,
        stream_prefix: &str,
        up_to_seq: u64,
        trimmed: Vec<(String, String)>,
    ) -> Result<(), MetaStoreError> {
        let _ = (stream_prefix, up_to_seq, trimmed);
        Err(MetaStoreError::IOError(
            "trim_stream_segments: not supported by this metastore (use a distributed impl, e.g. ZoneMetaStore)".to_string(),
        ))
    }
}

/// One cold-segment index record surfaced to the WAL backend: a contiguous
/// ``[base, end)`` seq range whose bytes live in the content pillar under
/// `content_id`, written by the node at `origin`. `base` (needed to locate a
/// frame inside the blob as ``seq - base``) comes from the index key; the rest
/// from its value. Kernel-tier mirror of the raft SM's on-disk segment record.
///
/// # Why the index is METADATA and not a manifest object
///
/// The obvious alternative is a manifest blob in the ObjectStore listing a
/// stream's segments, the way some log stores publish one. It was rejected on
/// two counts. It puts metadata into the CONTENT pillar, which is the boundary
/// leak the two-pillar split exists to prevent; and it creates a second SSOT
/// for stream metadata, when the metastore already holds the inodes, the CAS
/// index and the hot entries.
///
/// A segment index is structurally the same thing as the CAS index
/// (`content_id` → location) that already lives there, so it belongs beside it
/// as a side-table. The boundedness worry that motivates a manifest does not
/// apply here: large segments mean the index grows slowly, trimming drops index
/// entries together with their segments, and a small metadata table is exactly
/// what a raft snapshot can carry bounded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamSegment {
    /// First seq in the segment.
    pub base: u64,
    /// One past the last seq in the segment.
    pub end: u64,
    /// Content-store id of the sealed blob.
    pub content_id: String,
    /// Advertise address of the node that wrote the blob (`ReadBlob` origin).
    pub origin: String,
    /// Segment blob size in bytes.
    pub size: u64,
}

/// Update `content_id` in a PAS `FileMetadata` entry after a rename.
///
/// PAS (path-addressed storage) backends store `content_id` equal to the
/// backend-relative path (e.g. `"file.txt"` or `"sub/file.txt"`).  After a
/// rename, `content_id` must be updated to the new path or `sys_read` will
/// attempt to read from the old (now non-existent) location.
///
/// Only call this when `route.is_cas == false` — for CAS backends `content_id`
/// is a hash and must not be overwritten with a path string.
pub fn pas_update_content_id(meta: &mut FileMetadata, old_vfs: &str, new_vfs: &str) {
    if let Some(cid) = meta.content_id.as_deref() {
        if let Some(updated) = renamed_pas_content_id(cid, old_vfs, new_vfs) {
            meta.content_id = Some(updated);
        }
    }
}

/// The backend-relative content path selected by a PAS rename.
/// `None` keeps an opaque connector identifier or a different mount's identifier.
pub fn renamed_pas_content_id(cid: &str, old_vfs: &str, new_vfs: &str) -> Option<String> {
    let pas_suffix = format!("/{cid}");
    if old_vfs.ends_with(pas_suffix.as_str()) || old_vfs == cid {
        let prefix_len = old_vfs.len() - cid.len();
        let mount_prefix = &old_vfs[..prefix_len];
        if new_vfs.starts_with(mount_prefix) {
            return Some(new_vfs[prefix_len..].to_string());
        }
    }
    None
}

/// Execute the portable rename contract using a store's basic metadata methods.
/// Stores with a transactional rename select their own implementation.
pub fn rename_metadata_path<S: MetaStore + ?Sized>(
    store: &S,
    old_path: &str,
    new_path: &str,
    is_pas: bool,
) -> Result<(), MetaStoreError> {
    if old_path == new_path {
        return Ok(());
    }
    if let Some(mut meta) = store.get(old_path)? {
        meta.path = new_path.to_string();
        if is_pas {
            pas_update_content_id(&mut meta, old_path, new_path);
        }
        store.put(new_path, meta)?;
        store.delete(old_path)?;
    }
    let old_prefix = format!("{}/", old_path.trim_end_matches('/'));
    let new_prefix = format!("{}/", new_path.trim_end_matches('/'));
    for mut child in store.list(&old_prefix)? {
        let Some(suffix) = child.path.strip_prefix(&old_prefix) else {
            continue;
        };
        let new_child = format!("{new_prefix}{suffix}");
        let old_child = child.path.clone();
        child.path = new_child.clone();
        if is_pas {
            pas_update_content_id(&mut child, &old_child, &new_child);
        }
        store.put(&new_child, child)?;
        store.delete(&old_child)?;
    }
    Ok(())
}
