//! Classify negative lookups against the filesystem captured by a mounted route.
use super::KernelError;
use crate::abc::object_store::{ObjectStore, StorageError};
use std::io::ErrorKind;

fn failure(path: &str, error: StorageError) -> KernelError {
    match error {
        StorageError::IOError(e) if e.kind() == ErrorKind::PermissionDenied => {
            KernelError::PermissionDenied(format!("lookup {path}: {e}"))
        }
        e => KernelError::BackendError(format!("lookup {path}: {e:?}")),
    }
}

/// Object-only stores have no directory root. Hierarchical stores must be
/// able to reach theirs before a failed child lookup can establish absence.
fn check_root(backend: &dyn ObjectStore) -> Result<(), StorageError> {
    match backend.stat("") {
        Ok(root) if root.is_dir => Ok(()),
        Ok(_) => Err(StorageError::IOError(ErrorKind::NotADirectory.into())),
        Err(stat @ (StorageError::NotSupported(_) | StorageError::NotFound(_))) => {
            // A virtual filesystem may only stat leaves. If it cannot list
            // the root either, keep any concrete failure from stat.
            match backend.list_dir("") {
                Err(StorageError::NotSupported(_)) => Err(stat),
                result => result.map(drop),
            }
        }
        Err(e) => Err(e),
    }
}

pub(super) fn missing<T>(
    source: Option<&dyn ObjectStore>,
    path: &str,
) -> Result<Option<T>, KernelError> {
    if let Some(source) = source {
        match check_root(source) {
            Ok(()) | Err(StorageError::NotSupported(_)) => {}
            Err(e) => return Err(failure(path, e)),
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
        Some(Err(StorageError::NotFound(_))) => missing(source, path),
        Some(Err(StorageError::IOError(e))) if e.kind() == ErrorKind::NotFound => {
            missing(source, path)
        }
        Some(Err(e)) => Err(failure(path, e)),
    }
}

pub(super) fn children(
    backend: &dyn ObjectStore,
    key: &str,
    path: &str,
) -> Result<Vec<String>, KernelError> {
    let child_kind = match backend.list_dir(key) {
        Ok(names) => return Ok(names),
        Err(StorageError::NotSupported(_)) => return Ok(Vec::new()),
        Err(StorageError::NotFound(_)) if !key.is_empty() => ErrorKind::NotFound,
        Err(StorageError::IOError(e))
            if !key.is_empty() && e.kind() == ErrorKind::NotADirectory =>
        {
            ErrorKind::NotADirectory
        }
        Err(e) => return Err(failure(path, e)),
    };
    check_root(backend).map_err(|e| failure(path, e))?;
    if child_kind == ErrorKind::NotFound {
        Ok(Vec::new())
    } else {
        Err(KernelError::InvalidPath(format!("not a directory: {path}")))
    }
}
