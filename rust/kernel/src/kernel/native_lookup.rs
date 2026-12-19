//! Live file and directory observations from the filesystem captured by a mount.
use super::{validate_path_fast, Kernel, KernelError, OperationContext, StatResult};
use crate::abc::meta_store::{NativeLookup, NativeMountReceipt};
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

    pub(super) fn into_stat(self, path: &str, zone: &str) -> StatResult {
        let mut stat = StatResult::from(FileMetadata {
            path: path.into(),
            zone_id: Some(zone.into()),
            entry_type: if self.basic().is_dir { DT_DIR } else { DT_REG },
            ..Default::default()
        });
        self.apply(&mut stat);
        stat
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

fn stat_root(backend: &dyn ObjectStore, root: &str) -> Result<(), StorageError> {
    if backend.stat(root)?.is_dir {
        Ok(())
    } else {
        Err(StorageError::IOError(ErrorKind::NotADirectory.into()))
    }
}

/// Object-only stores have no directory root. Hierarchical stores must be
/// able to reach theirs before a failed child lookup can establish absence.
fn check_root(backend: &dyn ObjectStore, root: &str) -> Result<(), StorageError> {
    match stat_root(backend, root) {
        Ok(()) => Ok(()),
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
        match stat_root(backend, root) {
            Ok(()) => {}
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

/// A request to a specific installed filesystem within a data zone.
#[derive(Clone, Copy)]
pub struct NativeSourcePath<'a> {
    pub zone: &'a str,
    pub key: &'a str,
    pub relative: &'a str,
    pub receipt: NativeMountReceipt,
}

impl Kernel {
    /// Resolve the committed disk and check the original agent on this member's projection.
    pub(super) fn selected_native_route(
        &self,
        source: NativeSourcePath<'_>,
        ctx: &OperationContext,
        lookup: NativeLookup,
    ) -> Result<(String, RouteResult, OperationContext), KernelError> {
        let NativeSourcePath {
            zone,
            key,
            relative,
            receipt: expected,
        } = source;
        validate_path_fast(key)?;
        for projection in self.vfs_router.zone_routes(zone, key) {
            let projection =
                projection.map_err(|e| KernelError::from_metastore(&e, e.to_string()))?;
            let route = &projection.route;
            if !route
                .observer
                .confirmed_path(&route.backend_path)
                .is_some_and(|p| p.relative == relative && p.receipt == expected)
            {
                continue;
            }
            let mut local = ctx.clone();
            local.zone_id = projection.lookup_zone;
            self.check_metadata_permission_at(
                &projection.visible,
                Some(route),
                crate::Permission::Read,
                &local,
            )?;
            let current = route
                .metastore
                .as_deref()
                .map(|m| m.native_read_sources(&projection.visible, lookup))
                .transpose()
                .map_err(|e| KernelError::from_metastore(&e, e.to_string()))?
                .flatten();
            if !current.is_some_and(|s| {
                s.zone_path == key && s.selected.members.get(&s.local_member) == Some(&expected)
            }) {
                return Err(KernelError::WouldBlock(
                    "native source selection changed".into(),
                ));
            }
            return Ok((projection.visible, projection.route, local));
        }
        Err(KernelError::WouldBlock(
            "selected native installation is unavailable".into(),
        ))
    }

    /// Inspect only the selected installation. Missing requires a reachable disk root.
    pub fn stat_selected_native_file(
        &self,
        source: NativeSourcePath<'_>,
        ctx: &OperationContext,
    ) -> Result<Option<StatResult>, KernelError> {
        let (_, route, local) = self.selected_native_route(source, ctx, NativeLookup::File)?;
        Self::observe_native_file(source, &route, &local, |backend, path, _| {
            let attrs = match backend.reference_metadata(path) {
                Some(result) => result
                    .map(FileAttributes::Full)
                    .map_err(StorageError::IOError),
                None => backend.stat(path).map(FileAttributes::Basic),
            }?;
            Ok(attrs.into_stat(source.key, source.zone))
        })
    }

    pub fn read_selected_native_file(
        &self,
        source: NativeSourcePath<'_>,
        ctx: &OperationContext,
        offset: u64,
        length: u32,
    ) -> Result<Option<crate::abc::object_store::ContentRead>, KernelError> {
        self.read_selected_range(source, ctx, offset, length, None)
    }

    pub(super) fn read_selected_range(
        &self,
        source: NativeSourcePath<'_>,
        ctx: &OperationContext,
        offset: u64,
        length: u32,
        admitted_path: Option<&str>,
    ) -> Result<Option<crate::abc::object_store::ContentRead>, KernelError> {
        let range = contracts::FileRange {
            offset,
            length: Some(u64::from(length)),
        };
        let (visible, route, local) =
            self.selected_native_route(source, ctx, NativeLookup::File)?;
        if admitted_path != Some(visible.as_str()) || ctx.zone_id != local.zone_id {
            self.dispatch_read_hook(&visible, &local)?;
        }
        self.check_unscoped_content_io(&visible, &route)?;
        let observed =
            Self::observe_native_file(source, &route, &local, |backend, path, caller| {
                backend.read_content_range(path, caller, range)
            })?;
        if let Some(read) = &observed {
            let span = range.within(read.size);
            if read.bytes.len() as u64 != span.end - span.start {
                return Err(KernelError::WouldBlock(
                    "file changed during the selected read".into(),
                ));
            }
        }
        Ok(observed)
    }

    fn observe_native_file<T>(
        source: NativeSourcePath<'_>,
        route: &RouteResult,
        local: &OperationContext,
        observe: impl FnOnce(&dyn ObjectStore, &str, &OperationContext) -> Result<T, StorageError>,
    ) -> Result<Option<T>, KernelError> {
        let selection = route
            .observer
            .confirmed_path(&route.backend_path)
            .filter(|s| s.receipt == source.receipt && s.relative == source.relative)
            .ok_or_else(|| KernelError::WouldBlock("native installation changed".into()))?;
        let backend = route
            .namespace_backend()
            .ok_or_else(|| KernelError::WouldBlock("native disk unavailable".into()))?;
        let key = source.key;
        let result = match observe(backend, &route.backend_path, local) {
            Ok(value) => Some(value),
            Err(e) if is_missing(&e) => {
                stat_root(backend, selection.backend_root).map_err(|error| match &error {
                    StorageError::IOError(e) if e.kind() == ErrorKind::PermissionDenied => {
                        failure(key, error)
                    }
                    _ => KernelError::WouldBlock(format!(
                        "cannot confirm the selected disk root for {key}: {error:?}"
                    )),
                })?;
                None
            }
            Err(e) => return Err(failure(key, e)),
        };
        if route.observer.confirmed_revision() != Some(source.receipt.revision) {
            return Err(KernelError::WouldBlock(
                "native installation changed".into(),
            ));
        }
        Ok(result)
    }
}
