//! Authenticated directory observations from one selected filesystem installation.
use super::*;

impl Kernel {
    /// Serve one captured local level. Collected entries also include visible VFS metadata.
    pub fn peer_directory(
        &self,
        path: &str,
        relative_path: &str,
        ctx: &OperationContext,
    ) -> Result<PeerDirectory, KernelError> {
        validate_path_fast(path)?;
        let route = self
            .vfs_router
            .try_route(path, &ctx.zone_id)
            .map_err(|e| KernelError::from_metastore(&e, e.to_string()))?;
        self.check_metadata_permission_at(path, route.as_ref(), crate::Permission::Read, ctx)?;
        let route =
            route.ok_or_else(|| KernelError::WouldBlock("no native directory mount".into()))?;
        self.scan_peer_directory(path, relative_path, ctx, &route)
    }

    fn scan_peer_directory(
        &self,
        path: &str,
        relative_path: &str,
        ctx: &OperationContext,
        route: &RouteResult,
    ) -> Result<PeerDirectory, KernelError> {
        let native = OnceCell::new();
        let mut entries = Entries::new();
        let mut error = None;
        let scan = DirectoryScan::Peer(Some(PeerRequest {
            ctx,
            relative_path,
            native: &native,
        }));
        self.scan_mount_into(
            route,
            path,
            scan,
            &mut entries,
            &BTreeSet::new(),
            &mut error,
        );
        if let Some(error) = error {
            return Err(error);
        }
        Ok(PeerDirectory {
            entries: entries.into_iter().filter_map(|(path, (kind, owner))| {
                visible_owner(owner.as_deref(), &ctx.zone_id, ctx.is_admin).then_some((path, kind))
            }).collect(),
            native: native.into_inner().ok_or_else(|| KernelError::WouldBlock(
                format!("no confirmed native directory observation for {path} at the requested export path")
            ))?,
        })
    }

    /// Open the named installation using a validated local projection of the zone key.
    /// Returns direct child components so the caller can project them under its own mount.
    pub fn selected_native_directory(
        &self,
        zone: &str,
        key: &str,
        relative: &str,
        expected: crate::abc::meta_store::NativeMountReceipt,
        ctx: &OperationContext,
    ) -> Result<PeerDirectory, KernelError> {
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
                .map(|m| m.native_read_sources(&projection.visible))
                .transpose()
                .map_err(|e| KernelError::from_metastore(&e, e.to_string()))?
                .flatten();
            if !current.is_some_and(|s| {
                s.zone_path == key && s.selected.members.get(&s.local_member) == Some(&expected)
            }) {
                return Err(KernelError::WouldBlock(
                    "native directory selection changed".into(),
                ));
            }
            return self.local_native_directory(
                &projection.visible,
                relative,
                expected,
                &local,
                route,
            );
        }
        Err(KernelError::WouldBlock(
            "selected native installation is unavailable".into(),
        ))
    }

    /// Read an ingress or projected route whose parent permission has been checked.
    pub fn local_native_directory(
        &self,
        path: &str,
        relative: &str,
        expected: crate::abc::meta_store::NativeMountReceipt,
        ctx: &OperationContext,
        route: &RouteResult,
    ) -> Result<PeerDirectory, KernelError> {
        self.check_metadata_permission_at(path, Some(route), crate::Permission::Read, ctx)?;
        let mut directory = self.scan_peer_directory(path, relative, ctx, route)?;
        if directory.native.receipt != expected {
            return Err(KernelError::WouldBlock(
                "native directory installation changed".into(),
            ));
        }
        let parent = path.trim_end_matches('/');
        for (path, _) in &mut directory.entries {
            let name = path
                .strip_prefix(parent)
                .and_then(|s| s.strip_prefix('/'))
                .filter(|s| !s.is_empty() && !s.contains('/'))
                .ok_or_else(|| KernelError::InvalidPath("expected a direct native child".into()))?;
            *path = name.to_owned();
        }
        Ok(directory)
    }

    /// Rebase the confirmed source replies under the original authorized mount.
    pub(super) fn merge_native_directories(
        &self,
        path: &str,
        route: &RouteResult,
        ctx: &OperationContext,
        directories: Vec<PeerDirectory>,
    ) -> Result<Vec<(String, u8)>, KernelError> {
        let mut merged = BTreeMap::new();
        let mut present = false;
        for directory in directories {
            present |= directory.native.present;
            for (name, kind) in directory.entries {
                if name.is_empty() || name.contains('/') {
                    return Err(KernelError::InvalidPath(
                        "invalid native child component".into(),
                    ));
                }
                let child = format!("{}/{}", path.trim_end_matches('/'), name);
                contracts::validate_zone_path(&child)
                    .map_err(|e| KernelError::InvalidPath(e.to_string()))?;
                match self.peer_child_read(&child, route, ctx) {
                    Err(KernelError::PermissionDenied(_)) => continue,
                    result => result?,
                }
                if merged
                    .insert(child, kind)
                    .is_some_and(|previous| previous != kind)
                {
                    return Err(KernelError::WouldBlock(
                        "native directory sources disagree on entry type".into(),
                    ));
                }
            }
        }
        if !present && merged.is_empty() {
            let store = route.metastore.as_deref().ok_or_else(|| {
                KernelError::WouldBlock("native directory namespace unavailable".into())
            })?;
            let row = store
                .get(path)
                .map_err(|e| KernelError::from_metastore(&e, e.to_string()))?;
            match row {
                Some(row)
                    if matches!(
                        row.entry_type,
                        DT_DIR | DT_MOUNT | crate::meta_store::DT_EXTERNAL_STORAGE
                    ) => {}
                Some(_) => {
                    return Err(KernelError::InvalidPath(format!("not a directory: {path}")))
                }
                None if !store
                    .is_implicit_directory(path)
                    .map_err(|e| KernelError::from_metastore(&e, e.to_string()))? =>
                {
                    return Err(KernelError::FileNotFound(path.to_owned()))
                }
                None => {}
            }
        }
        Ok(merged.into_iter().collect())
    }

    pub(super) fn peer_child_read(
        &self,
        path: &str,
        parent: &RouteResult,
        ctx: &OperationContext,
    ) -> Result<(), KernelError> {
        let child = self
            .vfs_router
            .try_route(path, &ctx.zone_id)
            .map_err(|e| KernelError::from_metastore(&e, e.to_string()))?
            .ok_or_else(|| {
                KernelError::WouldBlock("directory mount changed during listing".into())
            })?;
        if child.zone_id != parent.zone_id
            && extract_zone_from_canonical(&child.mount_point).1 != path
        {
            // A new parent binding must not use grants from its replacement to disclose old names.
            self.check_metadata_permission_at(path, Some(parent), crate::Permission::Read, ctx)?;
        }
        self.check_metadata_permission_at(path, Some(&child), crate::Permission::Read, ctx)
    }
}
