//! Stream identity is the owning zone and its path, independent of mount spelling.

use crate::core::vfs_router::RouteResult;
use crate::meta_store::DT_STREAM;

use super::{validate_path_fast, Kernel, KernelError, OperationContext};
use crate::Permission;

pub(crate) struct StreamAddress {
    pub zone: String,
    pub path: String,
}

struct ResolvedIoPath {
    path: String,
    address: StreamAddress,
    route: Option<RouteResult>,
    store: std::sync::Arc<dyn crate::meta_store::MetaStore>,
    entry_type: Option<u8>,
}

/// An authorized I/O target, including the path of a not-yet-created entry.
/// Entry classification carries no content bytes or content identifiers.
#[derive(Debug, Clone)]
pub struct IoTarget {
    pub path: String,
    pub entry_type: Option<u8>,
}

impl StreamAddress {
    pub fn from_route(path: &str, zone: &str, route: Option<&RouteResult>) -> Self {
        match route {
            Some(route) => Self {
                zone: route.zone_id.clone(),
                path: route.logical_path(path).into_owned(),
            },
            None => Self {
                zone: zone.to_owned(),
                path: path.to_owned(),
            },
        }
    }

    /// An in-memory registry key, never a VFS path or persisted WAL key.
    /// Root retains plain paths for local IPC producers. NUL is forbidden in
    /// user paths, so a non-root zone cannot collide with a root stream.
    pub fn key(&self) -> String {
        if self.zone == contracts::ROOT_ZONE_ID {
            self.path.clone()
        } else {
            format!("{}\0{}", self.zone, self.path)
        }
    }

    pub fn from_key(key: &str) -> Self {
        let (zone, path) = key
            .split_once('\0')
            .unwrap_or((contracts::ROOT_ZONE_ID, key));
        Self {
            zone: zone.to_owned(),
            path: path.to_owned(),
        }
    }
}

impl Kernel {
    pub(super) fn stream_address(
        &self,
        path: &str,
        zone: &str,
    ) -> Result<StreamAddress, KernelError> {
        let route = self.select_route(path, zone)?;
        Ok(StreamAddress::from_route(path, zone, route.as_ref()))
    }

    /// Enforce ownership in the caller's captured store before generic I/O.
    /// The coordinator's zone store may differ after mount replacement; its
    /// absence of an owner cannot authorize this mounted path.
    pub(super) fn unscoped_stream_address(
        &self,
        path: &str,
        zone: &str,
    ) -> Result<StreamAddress, KernelError> {
        let inode = self.inode_target(path, zone)?;
        if let Some(route) = inode.route.as_ref() {
            self.check_unscoped_content_io(path, route)?;
        }
        Ok(inode.address)
    }

    /// Resolve links using the existing one-hop contract. The caller's gate
    /// runs on every link spelling and on the backing path in its owning zone.
    pub(super) fn resolve_stream_address(
        &self,
        path: &str,
        ctx: &OperationContext,
        gate: impl FnMut(&str, Option<&RouteResult>, &OperationContext) -> Result<(), KernelError>,
    ) -> Result<StreamAddress, KernelError> {
        Ok(self.resolve_stream_target(path, ctx, gate)?.address)
    }

    /// Generic stream operations and durable consumers must respect the
    /// same record owner, including when a backend is already materialized.
    fn resolve_stream_target(
        &self,
        path: &str,
        ctx: &OperationContext,
        gate: impl FnMut(&str, Option<&RouteResult>, &OperationContext) -> Result<(), KernelError>,
    ) -> Result<ResolvedIoPath, KernelError> {
        let resolved = self.resolve_io_path(path, ctx, gate)?;
        if let Some(route) = resolved.route.as_ref() {
            self.check_unscoped_content_io(&resolved.path, route)?;
        }
        Ok(resolved)
    }

    /// A retained backend can outlive the directory entry. Never let such a
    /// handle authorize a new read or advance a deleted or retyped target.
    pub(super) fn resolve_consumer_address(
        &self,
        path: &str,
        ctx: &OperationContext,
    ) -> Result<StreamAddress, KernelError> {
        let resolved = self.resolve_stream_target(path, ctx, |name, route, ctx| {
            self.check_captured_permission(name, route, Permission::Read, ctx)
        })?;
        // Only a stored stream inode can own a durable cursor. A second
        // path lookup could classify a different installation after a remount.
        let stored = resolved
            .entry_type
            .ok_or_else(|| KernelError::FileNotFound(resolved.path.clone()))?;
        if stored != DT_STREAM
            || self.io_entry_type(
                &resolved.path,
                &ctx.zone_id,
                resolved.route,
                Some(stored),
                resolved.store.as_ref(),
            )? != Some(DT_STREAM)
        {
            return Err(KernelError::NotCommitted(
                "consumer requires a stream".into(),
            ));
        }
        Ok(resolved.address)
    }

    /// Inspect the target of an I/O operation without reading its contents.
    /// The operation's permission is checked on every link spelling and on
    /// the target in its owning zone, using the same resolution as stream I/O.
    pub fn inspect_target(
        &self,
        path: &str,
        permission: Permission,
        ctx: &OperationContext,
    ) -> Result<IoTarget, KernelError> {
        let resolved = self.resolve_io_path(path, ctx, |path, route, ctx| {
            self.check_captured_permission(path, route, permission, ctx)
        })?;
        let entry_type = self.io_entry_type(
            &resolved.path,
            &ctx.zone_id,
            resolved.route,
            resolved.entry_type,
            resolved.store.as_ref(),
        )?;
        Ok(IoTarget {
            path: resolved.path,
            entry_type,
        })
    }

    fn resolve_io_path(
        &self,
        path: &str,
        ctx: &OperationContext,
        mut gate: impl FnMut(&str, Option<&RouteResult>, &OperationContext) -> Result<(), KernelError>,
    ) -> Result<ResolvedIoPath, KernelError> {
        let mut path = path.to_owned();
        for hops in 0..=1 {
            validate_path_fast(&path)?;
            let declared = self.vfs_router.mount_namespace.get().is_some();
            let inode = self.inode_target(&path, &ctx.zone_id)?;
            gate(&path, inode.route.as_ref(), ctx)?;
            // Use the selected volume for its complete visible suffix, as
            // sys_read does. Standalone mounts can span several namespaces.
            let ancestor_route = inode.route.as_ref().filter(|_| declared);
            let directory_link =
                self.routed_directory_link_target(&path, &ctx.zone_id, ancestor_route)?;
            let (target, entry_type) = match directory_link {
                Some(target) => (Some(target), None),
                None => match inode.get()? {
                    Some(entry) => (
                        Self::dt_link_target(&path, &entry)?.map(str::to_owned),
                        Some(entry.entry_type),
                    ),
                    None => (None, None),
                },
            };
            if let Some(target) = target {
                if hops == 1 {
                    return Err(KernelError::PermissionDenied(format!(
                        "DT_LINK chain rejected (ELOOP) at {path}"
                    )));
                }
                path = target;
                continue;
            }
            let super::InodeTarget {
                address,
                route,
                store,
                ..
            } = inode;
            if address.path != path || address.zone != ctx.zone_id {
                let mut target_ctx = ctx.clone();
                target_ctx.zone_id = address.zone.clone();
                gate(&address.path, route.as_ref(), &target_ctx)?;
            }
            return Ok(ResolvedIoPath {
                path,
                address,
                route,
                store,
                entry_type,
            });
        }
        unreachable!("link hop limit returns above")
    }

    pub(super) fn materialize_stream(
        &self,
        key: &str,
    ) -> Result<Option<std::sync::Arc<dyn crate::stream::StreamBackend>>, String> {
        let address = StreamAddress::from_key(key);
        for candidate in self.vfs_router.zone_routes(&address.zone, &address.path) {
            let candidate = candidate.map_err(|e| e.to_string())?;
            let path = candidate.visible;
            let route = candidate.route;
            // Admission belongs to the mounted inode's captured store. The
            // coordinator can resolve another store for the same zone/key.
            // Capture the fallback too, before inspecting either policy or inode.
            let route = self.capture_metastore_route(route);
            if route.metastore.is_none() {
                continue;
            }
            let meta = Self::with_captured_metastore_route(&route, |ms| ms.get(&path))
                .transpose()
                .map_err(|e| e.to_string())?
                .flatten();
            if let Some(meta) = meta.filter(|meta| meta.entry_type == DT_STREAM) {
                return self
                    .wal_backend_for(&address, meta.size, &path, Some(&route))
                    .map_err(|e| format!("{e:?}"));
            }
        }
        Ok(None)
    }
}
