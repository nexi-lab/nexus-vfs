//! Live file and directory observations from the filesystem captured by a mount.
use super::{KernelError, StatResult};
use crate::abc::object_store::{BackendStat, ObjectStore, ReferenceMetadata, StorageError};
use crate::meta_store::{FileMetadata, DT_DIR, DT_REG};
use crate::vfs_router::RouteResult;
use std::io::ErrorKind;

pub(super) fn failure(path: &str, error: StorageError) -> KernelError {
    match error {
        StorageError::IOError(e) if e.kind() == ErrorKind::PermissionDenied => {
            KernelError::PermissionDenied(format!("lookup {path}: {e}"))
        }
        e => KernelError::BackendError(format!("lookup {path}: {e:?}")),
    }
}

pub(super) enum FileAttributes {
    Basic(BackendStat),
    Full(ReferenceMetadata),
}

impl FileAttributes {
    pub(super) fn basic(&self) -> BackendStat {
        match self {
            Self::Basic(stat) => BackendStat {
                size: if stat.is_dir { 4096 } else { stat.size },
                is_dir: stat.is_dir,
            },
            Self::Full(stat) => BackendStat {
                size: stat.size,
                is_dir: stat.is_dir,
            },
        }
    }

    pub(super) fn apply(self, stat: &mut StatResult) {
        let observed = self.basic();
        stat.size = observed.size;
        stat.is_directory = observed.is_dir;
        stat.entry_type = if observed.is_dir { DT_DIR } else { DT_REG };
        if observed.is_dir {
            stat.mime_type = "inode/directory".to_owned();
        }
        if let Self::Full(attrs) = self {
            stat.mode = attrs.mode;
            stat.modified_at_ms = attrs.modified_at_ms;
        }
    }
}

/// Observe a local inode whose stored reference matches the key on this captured filesystem.
pub(super) fn file_attributes(
    route: &RouteResult,
    key: &str,
    entry: &FileMetadata,
    local_origin: bool,
) -> Option<Result<FileAttributes, StorageError>> {
    if !local_origin
        || route.is_cas
        || entry.entry_type != DT_REG
        || entry.content_id.as_deref() != Some(key)
    {
        return None;
    }
    let source = route.namespace_backend()?;
    if let Some(result) = source.reference_metadata(key) {
        return Some(
            result
                .map(FileAttributes::Full)
                .map_err(StorageError::IOError),
        );
    }
    if !source.supports_reference_metadata() {
        return None;
    }
    match source.stat(key) {
        Err(StorageError::NotSupported(_)) => None,
        result => Some(result.map(FileAttributes::Basic)),
    }
}

pub(super) fn is_missing(error: &StorageError) -> bool {
    matches!(error, StorageError::NotFound(_))
        || matches!(error, StorageError::IOError(e) if e.kind() == ErrorKind::NotFound)
}

/// Object-only stores have no directory root. Hierarchical stores must be
/// able to reach theirs before a failed child lookup can establish absence.
fn check_root(backend: &dyn ObjectStore, root: &str) -> Result<(), StorageError> {
    match backend.stat(root) {
        Ok(root) if root.is_dir => Ok(()),
        Ok(_) => Err(StorageError::IOError(ErrorKind::NotADirectory.into())),
        Err(stat @ (StorageError::NotSupported(_) | StorageError::NotFound(_))) => {
            // A virtual filesystem may only stat leaves. If it cannot list
            // the root either, keep any concrete failure from stat.
            match backend.list_dir(root) {
                Err(StorageError::NotSupported(_)) => Err(stat),
                result => result.map(drop),
            }
        }
        Err(e) => Err(e),
    }
}

fn root_failure(path: &str, cause: StorageError) -> KernelError {
    failure(
        &format!("at {path} could not reach the mounted directory root"),
        cause,
    )
}

pub(super) fn missing<T>(
    source: Option<&dyn ObjectStore>,
    path: &str,
) -> Result<Option<T>, KernelError> {
    if let Some(source) = source {
        match check_root(source, "") {
            Ok(()) | Err(StorageError::NotSupported(_)) => {}
            Err(e) => return Err(root_failure(path, e)),
        }
    }
    Ok(None)
}

pub(super) fn optional<T>(
    source: Option<&dyn ObjectStore>,
    path: &str,
    result: Option<Result<T, StorageError>>,
) -> Result<Option<T>, KernelError> {
    match result {
        Some(Ok(value)) => Ok(Some(value)),
        None | Some(Err(StorageError::NotSupported(_))) => Ok(None),
        Some(Err(e)) if is_missing(&e) => missing(source, path),
        Some(Err(e)) => Err(failure(path, e)),
    }
}

pub(super) enum DirectoryChildren {
    Present(Vec<String>),
    Missing,
    Unsupported,
}

pub(super) fn children(
    backend: &dyn ObjectStore,
    key: &str,
    path: &str,
    selected_root: Option<&str>,
) -> Result<DirectoryChildren, KernelError> {
    let root = selected_root.unwrap_or("");
    let problem = match backend.list_dir(key) {
        // A driver can return [] for a metadata-only directory listing.
        // Establish existence independently before issuing a disk observation.
        Ok(names) if names.is_empty() && selected_root.is_some() => match backend.stat(key) {
            Ok(stat) if stat.is_dir => return Ok(DirectoryChildren::Present(names)),
            Ok(_) => return Err(KernelError::InvalidPath(format!("not a directory: {path}"))),
            Err(e) => e,
        },
        Ok(names) => return Ok(DirectoryChildren::Present(names)),
        Err(e) => e,
    };
    if matches!(problem, StorageError::NotSupported(_)) {
        return Ok(DirectoryChildren::Unsupported);
    }
    let missing = is_missing(&problem);
    let non_directory =
        matches!(&problem, StorageError::IOError(e) if e.kind() == ErrorKind::NotADirectory);
    if key == root || !(missing || non_directory) {
        return Err(failure(path, problem));
    }
    if selected_root.is_some() {
        match backend.stat(root) {
            Ok(stat) if stat.is_dir => {}
            Ok(_) => {
                return Err(root_failure(
                    path,
                    StorageError::IOError(ErrorKind::NotADirectory.into()),
                ))
            }
            Err(StorageError::NotSupported(_)) => return Ok(DirectoryChildren::Unsupported),
            Err(e) => return Err(root_failure(path, e)),
        }
    } else {
        check_root(backend, root).map_err(|e| root_failure(path, e))?;
    }
    if missing {
        Ok(DirectoryChildren::Missing)
    } else {
        Err(KernelError::InvalidPath(format!("not a directory: {path}")))
    }
}
