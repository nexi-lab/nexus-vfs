//! ObjectStore pillar — Rust kernel `file_operations` contract.
//!
//! Rust equivalent of Python `ObjectStoreABC` (one of the Four Storage Pillars).
//! Each impl composes an addressing strategy with a transport:
//!
//!   `CasLocalBackend` = CAS addressing + LocalCASTransport
//!
//! Naming convention per `backend-architecture.md`: `<Addressing><Transport>Backend`.
//!
//! Concrete impls (`CasLocalBackend`, `PathLocalBackend`,
//! `LocalConnectorBackend`, plus the connector-feature ones) sit in
//! `_backend_impls.rs`.

use std::io;

/// Error type for ObjectStore operations.
#[derive(Debug)]
#[allow(dead_code)]
pub enum StorageError {
    /// Content not found.
    NotFound(String),
    /// Underlying I/O error.
    IOError(io::Error),
    /// Operation not supported by this backend.
    NotSupported(&'static str),
}

// `From<CASError> for StorageError` lives in `kernel/src/cas_engine.rs`
// (next to `CASError`) — both types stay kernel-local so the orphan
// rule is satisfied; the conversion lives with its canonical
// `CASError` site.

/// Result of a write operation (equivalent to Python `WriteResult`).
///
/// - `content_id`: Primary addressing key (opaque).
///   CAS backends: SHA-256 hex digest.
///   PAS backends: blob path or version ID.
/// - `version`: OCC token for conflict detection.
///   CAS: same as content_id (hash is immutable).
///   PAS: cloud version_id or content hash.
/// - `size`: Content size in bytes.
#[allow(dead_code)]
#[derive(Debug)]
pub struct WriteResult {
    pub content_id: String,
    pub version: String,
    pub size: u64,
}

/// A byte interval and the logical size of its source at read time.
pub struct ContentRead {
    pub bytes: Vec<u8>,
    pub size: u64,
}

/// Backend-side metadata snapshot for a single path.
///
/// Returned by [`ObjectStore::stat`] so the kernel's `sys_stat` can
/// surface backend-owned entries (LocalConnector-mounted host fs)
/// without paying the cost of reading the file's bytes just to learn
/// its size.  The shape is intentionally minimal — kernel `StatResult`
/// fields the backend cannot meaningfully populate (zone_id, lock,
/// link_target, mtime, …) stay synthesised at the kernel layer.
#[derive(Debug, Clone, Copy)]
pub struct BackendStat {
    /// Content size in bytes.  Directories report 0.
    pub size: u64,
    /// True for directories, false for regular files.
    pub is_dir: bool,
}

/// Live attributes of a file held by reference on the local filesystem.
/// These are observations, not metastore updates or replicated generations.
#[derive(Debug, Clone, Copy)]
pub struct ReferenceMetadata {
    pub size: u64,
    pub is_dir: bool,
    pub mode: u32,
    pub modified_at_ms: Option<i64>,
}

impl From<std::fs::Metadata> for ReferenceMetadata {
    fn from(metadata: std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            metadata.permissions().mode() & 0o777
        };
        #[cfg(not(unix))]
        let mode = if metadata.is_dir() {
            0o755
        } else if metadata.permissions().readonly() {
            0o444
        } else {
            0o644
        };
        Self {
            size: if metadata.is_dir() {
                4096
            } else {
                metadata.len()
            },
            is_dir: metadata.is_dir(),
            mode,
            modified_at_ms: metadata
                .modified()
                .ok()
                .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                .and_then(|duration| i64::try_from(duration.as_millis()).ok()),
        }
    }
}

pub struct FilePublication {
    pub previous: Option<crate::meta_store::FileMetadata>,
    pub selected: crate::meta_store::FileMetadata,
}

/// The source image returned by the atomic move is absent for an implicit directory.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub enum RenameOutcome<T> {
    Moved(Option<T>),
    Missing,
    DestinationConflict,
}

/// A committed namespace observation and its referenced bytes stay valid together.
pub trait FileReadView: Send + Sync {
    fn metadata(
        &self,
        path: &str,
    ) -> Result<Option<crate::meta_store::FileMetadata>, crate::meta_store::MetaStoreError>;
    fn list(
        &self,
        prefix: &str,
    ) -> Result<Vec<crate::meta_store::FileMetadata>, crate::meta_store::MetaStoreError>;
    fn is_implicit_directory(&self, path: &str) -> Result<bool, crate::meta_store::MetaStoreError>;
    fn content(
        &self,
        path: &str,
        id: &str,
        range: contracts::FileRange,
    ) -> Result<Vec<u8>, StorageError>;
}

pub trait FilePublisher: Send + Sync {
    fn rename(
        &self,
        from: &str,
        to: &str,
    ) -> Result<RenameOutcome<crate::meta_store::FileMetadata>, crate::meta_store::MetaStoreError>;
    /// Whether writes on this mount must publish a replicated version.
    fn selected(&self) -> Result<bool, crate::meta_store::MetaStoreError>;
    fn namespace(&self) -> &dyn crate::meta_store::MetaStore;
    /// The confirmed file view, or None while the native backend serves this mount.
    fn read_view(
        &self,
    ) -> Result<Option<std::sync::Arc<dyn FileReadView>>, crate::meta_store::MetaStoreError>;

    fn replace(
        &self,
        attributes: crate::meta_store::FileMetadata,
        data: &[u8],
        offset: u64,
    ) -> Result<FilePublication, crate::meta_store::MetaStoreError>;

    fn unlink(
        &self,
        path: &str,
    ) -> Result<Option<crate::meta_store::FileMetadata>, crate::meta_store::MetaStoreError>;
}

/// ObjectStore pillar — kernel `file_operations` contract.
///
/// Rust equivalent of Python `ObjectStoreABC` (one of the Four Storage Pillars).
/// CAS/PAS agnostic: `content_id` is an opaque key whose semantics are
/// backend-defined (hash for CAS, blob path for PAS).
///
/// 6 abstract methods matching the Python ABC:
///   - write_content, read_content, delete_content, get_content_size
///   - mkdir, rmdir
///
/// Streaming (write_stream, stream_content, stream_range) and batch
/// (batch_read/write/delete) variants are not on the Rust kernel
/// hot path and can be added later as the call sites materialize.
#[allow(dead_code)]
pub trait ObjectStore: Send + Sync {
    fn file_publisher(&self) -> Option<&dyn FilePublisher> {
        None
    }

    /// Backend identifier (e.g. "local", "gcs", "s3").
    fn name(&self) -> &str;

    /// Downcast to `&CASEngine` for CAS-specific operations. Default
    /// returns `None` for non-CAS backends (PAS, external connectors).
    /// Only `CasLocalBackend` overrides. Used by the `Kernel::cas_*`
    /// surface so callers can reach the CAS API without every backend
    /// carrying CAS-shaped noise.
    #[allow(private_interfaces)]
    fn as_cas(&self) -> Option<&crate::core::cas::engine::CASEngine> {
        None
    }

    /// Downcast to a streaming-capable LLM backend. Default returns `None`.
    /// `OpenAIBackend` and `AnthropicBackend` override: an ObjectStore that
    /// returns `Some` implements the full SSE → DT_STREAM →
    /// `CASEngine::write_content_tracked` pipeline.
    ///
    /// Nothing consumes this yet. Earlier docs named a
    /// `Kernel::llm_start_streaming` syscall as the consumer; no such syscall
    /// exists, and the agreed design does not add one — a write to the mount
    /// is what will drive a completion.
    ///
    /// Trait declaration lives at `crate::extensions::llm_streaming` —
    /// an ObjectStore extension trait, distinct from §3.B Control-Plane
    /// HAL traits in `crate::hal/`. Concrete connector impls live in
    /// `backends::transports::api::ai::*`.
    fn as_llm_streaming(
        &self,
    ) -> Option<&dyn crate::extensions::llm_streaming::LlmStreamingBackend> {
        None
    }

    /// Write content to storage and return a `WriteResult`.
    ///
    /// - `content_id`: Target address for the content.
    ///   CAS backends: when `offset == 0`, ignored (new hash = hash of content);
    ///   when `offset > 0`, the OLD content hash the partial write is applied
    ///   against (required so CAS CDC can read+splice).
    ///   PAS backends: blob path where content will be stored.
    /// - `ctx`: Operation context (carries backend_path, auth, TTL).
    /// - `offset`: POSIX `pwrite(2)` semantics.
    ///
    ///   `offset == 0` is a full-file write (truncate + write).
    ///
    ///   `offset > 0` splices `content` starting at `offset`, preserving
    ///   bytes before `offset` and after `offset + content.len()`. When
    ///   `offset > current_size`, the gap is zero-filled (POSIX sparse-
    ///   file semantics).
    ///
    ///   Every backend that accepts `offset > 0` MUST honor this contract;
    ///   backends whose transport does not support seekable / range writes
    ///   (cloud object stores like S3, GCS — their PUT replaces the entire
    ///   object) MUST return `Err(StorageError::NotSupported)` on
    ///   `offset > 0` rather than silently falling back to read-splice-
    ///   write (that fallback would violate the caller's cost expectation
    ///   of pwrite — O(content.len()) would become O(full_blob) network
    ///   I/O).
    fn write_content(
        &self,
        content: &[u8],
        content_id: &str,
        ctx: &crate::kernel::OperationContext,
        offset: u64,
    ) -> Result<WriteResult, StorageError>;

    /// Read content by opaque identifier.
    ///
    /// `content_id`: backend-defined opaque key.  CAS backends interpret
    /// it as a content hash; PAS / connector backends interpret it as a
    /// backend-relative path or backend-specific resource handle. The
    /// kernel does not interpret it — caller passes through whatever
    /// `FileMetadata.content_id` carried.
    /// `ctx`: operation credential for backends that need identity/auth.
    /// CAS backends typically ignore `ctx`.
    fn read_content(
        &self,
        content_id: &str,
        ctx: &crate::kernel::OperationContext,
    ) -> Result<Vec<u8>, StorageError>;

    /// Bounded reads must be satisfied by the source without loading the entire object.
    fn read_content_range(
        &self,
        content_id: &str,
        ctx: &crate::kernel::OperationContext,
        range: contracts::FileRange,
    ) -> Result<ContentRead, StorageError> {
        if range != contracts::FileRange::WHOLE {
            return Err(StorageError::NotSupported("bounded file read"));
        }
        let bytes = self.read_content(content_id, ctx)?;
        Ok(ContentRead {
            size: bytes.len() as u64,
            bytes,
        })
    }

    /// Delete content by identifier.
    fn delete_content(&self, content_id: &str) -> Result<(), StorageError> {
        let _ = content_id;
        Err(StorageError::NotSupported("delete_content"))
    }

    /// Get content size in bytes.
    fn get_content_size(&self, content_id: &str) -> Result<u64, StorageError> {
        let _ = content_id;
        Err(StorageError::NotSupported("get_content_size"))
    }

    /// Create a directory.
    fn mkdir(&self, path: &str, parents: bool, exist_ok: bool) -> Result<(), StorageError> {
        let _ = (path, parents, exist_ok);
        Err(StorageError::NotSupported("mkdir"))
    }

    /// Remove a directory.
    fn rmdir(&self, path: &str, recursive: bool) -> Result<(), StorageError> {
        let _ = (path, recursive);
        Err(StorageError::NotSupported("rmdir"))
    }

    /// Delete a file by path (PAS backends — reference-mode).
    ///
    /// CAS backends return `NotSupported` (content-addressed blobs are GC'd).
    /// PAS backends delete the physical file at the given path.
    fn delete_file(&self, path: &str) -> Result<(), StorageError> {
        let _ = path;
        Err(StorageError::NotSupported("delete_file"))
    }

    /// Rename/move a file or directory (PAS backends — reference-mode).
    ///
    /// CAS backends return `NotSupported` (paths are virtual, not physical).
    /// PAS backends rename the physical file on the host filesystem.
    fn rename(&self, old_path: &str, new_path: &str) -> Result<(), StorageError> {
        let _ = (old_path, new_path);
        Err(StorageError::NotSupported("rename"))
    }

    /// Server-side copy (PAS backends — reference-mode).
    ///
    /// Copies the physical file at `src_path` to `dst_path` within the same
    /// backend storage. CAS backends return `NotSupported` — CAS copy is
    /// metadata-only (content is deduplicated by hash), handled at the kernel
    /// layer without touching the backend.
    ///
    /// Returns `WriteResult` with the destination's content_id and size.
    fn copy_file(&self, src_path: &str, dst_path: &str) -> Result<WriteResult, StorageError> {
        let _ = (src_path, dst_path);
        Err(StorageError::NotSupported("copy_file"))
    }

    /// List direct children of a directory path.
    ///
    /// Returns entry names (not full paths). Each entry is a plain filename;
    /// directories are suffixed with `/` so callers can distinguish files
    /// from directories without a follow-up stat.
    ///
    /// Default returns `NotSupported` for backends that don't have a
    /// directory concept (CAS, remote). Filesystem backends (PathLocal,
    /// LocalConnector) use `std::fs::read_dir`; API connectors (HN, CLI, X)
    /// synthesize listings from their virtual namespace.
    fn list_dir(&self, path: &str) -> Result<Vec<String>, StorageError> {
        let _ = path;
        Err(StorageError::NotSupported("list_dir"))
    }

    /// Point-lookup metadata for a backend-owned path.
    ///
    /// Sister of [`Self::list_dir`] — where `list_dir` enumerates a
    /// directory's children, `stat` answers a single (size, is_dir)
    /// question about one path.  Used by the kernel's `sys_stat`
    /// backend fallback so backend-owned files (LocalConnector-mounted
    /// host fs entries) become statable without reading their bytes
    /// to measure the size.
    ///
    /// Default returns `NotSupported`.  Filesystem backends override
    /// via `std::fs::metadata`; API connectors synthesise from their
    /// virtual namespace.  Driver plugins delegate through the
    /// `nexus_driver_stat` ABI symbol.
    fn stat(&self, path: &str) -> Result<BackendStat, StorageError> {
        let _ = path;
        Err(StorageError::NotSupported("stat"))
    }

    /// Resolve a content_id to a physical filesystem path for pread/pwrite.
    ///
    /// Only path-addressed local backends (PathLocal, LocalConnector) return
    /// `Some(path)` — CAS and remote backends return `None` (default).
    /// Used by the FileDescriptorTable to register pre-opened fds.
    fn resolve_physical_path(&self, content_id: &str) -> Option<std::path::PathBuf> {
        let _ = content_id;
        None
    }

    /// Whether this store supplies live file attributes for path references
    /// through `reference_metadata` or basic `stat`.
    fn supports_reference_metadata(&self) -> bool {
        self.resolve_physical_path("").is_some()
    }

    /// Revalidate a local reference without changing its durable metadata.
    ///
    /// The default observes the path used by the descriptor cache. Filesystem
    /// drivers can supply the observation through their own mount. Other
    /// backends return `None`. A failed path lookup establishes absence only
    /// when the mounted filesystem can still reach its root.
    fn reference_metadata(&self, path: &str) -> Option<io::Result<ReferenceMetadata>> {
        self.resolve_physical_path(path)
            .map(|physical| std::fs::metadata(physical).map(ReferenceMetadata::from))
    }

    /// Change native permission bits on a reference-backed local file.
    /// Other storage types must refuse, rather than store a mode disconnected
    /// from the executable that native commands actually open.
    fn set_file_mode(&self, path: &str, mode: u32) -> Result<(), StorageError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let physical = self
                .resolve_physical_path(path)
                .ok_or(StorageError::NotSupported("set_file_mode"))?;
            let root = self
                .resolve_physical_path("")
                .ok_or(StorageError::NotSupported("set_file_mode"))?
                .canonicalize()
                .map_err(StorageError::IOError)?;
            let metadata = std::fs::symlink_metadata(&physical).map_err(StorageError::IOError)?;
            let resolved = physical.canonicalize().map_err(StorageError::IOError)?;
            if metadata.is_symlink()
                || !resolved.starts_with(root)
                || !(metadata.is_file() || metadata.is_dir())
            {
                return Err(StorageError::IOError(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "native permissions require a file within the backend root",
                )));
            }
            std::fs::set_permissions(resolved, std::fs::Permissions::from_mode(mode))
                .map_err(StorageError::IOError)
        }
        #[cfg(not(unix))]
        {
            let _ = (path, mode);
            Err(StorageError::NotSupported("set_file_mode"))
        }
    }
}
