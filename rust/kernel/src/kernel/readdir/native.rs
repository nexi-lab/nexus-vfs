//! Authenticated directory observations from one selected filesystem installation.
use super::*;
use std::collections::btree_map::Entry;

impl Kernel {
    /// Walk the captured disk once, stopping at namespace records that shadow it.
    /// The caller has already read the durable namespace with one prefix scan.
    pub(super) fn scan_native_directory(
        &self,
        route: &RouteResult,
        backend: &dyn crate::abc::object_store::ObjectStore,
        path: &str,
        scan: DirectoryScan<'_>,
        boundaries: &BTreeSet<String>,
        seen: &mut Entries,
    ) -> Result<(), KernelError> {
        use native_lookup::DirectoryChildren;
        let selected = match scan {
            DirectoryScan::Peer(Some(peer)) => route
                .observer
                .confirmed_path(&route.backend_path)
                .filter(|source| source.relative == peer.relative_path)
                .map(|source| (source, peer.native)),
            _ => None,
        };
        let root = selected.as_ref().map(|(source, _)| source.backend_root);
        let mut pending = vec![(route.backend_path.clone(), path.to_owned())];
        while let Some((key, parent)) = pending.pop() {
            let children = native_lookup::children(backend, &key, &parent, root)?;
            if let Some((source, slot)) = &selected {
                if !matches!(children, DirectoryChildren::Unsupported)
                    && route.observer.confirmed_revision() == Some(source.receipt.revision)
                {
                    let _ = slot.set(NativeDirectoryObservation {
                        receipt: source.receipt,
                        present: matches!(children, DirectoryChildren::Present(_)),
                    });
                }
            }
            let DirectoryChildren::Present(names) = children else {
                continue;
            };
            for name in names {
                let directory = name.ends_with('/');
                let name = name.strip_suffix('/').unwrap_or(&name);
                if name.is_empty() || matches!(name, "." | "..") || name.contains('/') {
                    return Err(KernelError::InvalidPath(format!(
                        "invalid directory entry under {parent}"
                    )));
                }
                let child = format!("{}/{name}", parent.trim_end_matches('/'));
                let kind = if directory { DT_DIR } else { DT_REG };
                let traverse = scan.options().recursive
                    && directory
                    && !boundaries.contains(&child)
                    && seen.get(&child).is_none_or(|(ty, _)| *ty == DT_DIR);
                if traverse {
                    contracts::validate_zone_path(&child)
                        .map_err(|e| KernelError::InvalidPath(e.to_string()))?;
                    if let DirectoryScan::Authorized(_, ctx) = scan {
                        match self.peer_child_read(&child, route, ctx) {
                            Err(KernelError::PermissionDenied(_)) => continue,
                            result => result?,
                        }
                    }
                    let child_key = if key.is_empty() {
                        name.to_owned()
                    } else {
                        format!("{key}/{name}")
                    };
                    pending.push((child_key, child.clone()));
                }
                seen.entry(child)
                    .or_insert_with(|| (kind, Some(route.zone_id.clone())));
            }
        }
        Ok(())
    }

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
        source: super::super::NativeSourcePath<'_>,
        ctx: &OperationContext,
    ) -> Result<PeerDirectory, KernelError> {
        let (visible, route, local) = self.selected_native_route(
            source,
            ctx,
            crate::abc::meta_store::NativeLookup::Directory,
        )?;
        self.local_native_directory(&visible, source.relative, source.receipt, &local, &route)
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
                match merged.entry(child) {
                    Entry::Vacant(entry) => {
                        entry.insert(kind);
                    }
                    Entry::Occupied(entry) if *entry.get() != kind => {
                        return Err(KernelError::AmbiguousPath(entry.key().clone()));
                    }
                    Entry::Occupied(_) => {}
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
