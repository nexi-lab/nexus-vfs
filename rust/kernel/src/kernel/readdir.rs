//! Directory enumeration over mounted namespace owners.
use super::native_lookup;
use super::syscall::ReaddirOpts;
use super::{validate_path_fast, Kernel, KernelError, OperationContext};
use crate::meta_store::{DT_DIR, DT_MOUNT, DT_REG};
use crate::vfs_router::{extract_zone_from_canonical, BackendRole, RouteResult};
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};

type Entries = BTreeMap<String, (u8, Option<String>)>;

fn below_boundary(path: &str, boundaries: &BTreeSet<String>) -> bool {
    if boundaries.is_empty() {
        return false;
    }
    let mut remaining = path;
    while let Some((parent, _)) = remaining.rsplit_once('/') {
        if boundaries.contains(parent) {
            return true;
        }
        remaining = parent;
    }
    false
}

fn record_error(slot: &mut Option<KernelError>, error: KernelError) {
    tracing::warn!(?error, "directory scan incomplete");
    slot.get_or_insert(error);
}

/// One native directory observed during a peer's authorized one-level listing.
pub struct NativeDirectoryObservation {
    pub receipt: crate::abc::meta_store::NativeMountReceipt,
    pub present: bool,
}

pub struct PeerDirectory {
    pub entries: Vec<(String, u8)>,
    pub native: NativeDirectoryObservation,
}

#[derive(Clone, Copy)]
pub(super) struct PeerRequest<'a> {
    ctx: &'a OperationContext,
    relative_path: &'a str,
    native: &'a OnceCell<NativeDirectoryObservation>,
}

#[derive(Clone, Copy)]
pub(super) enum DirectoryScan<'a> {
    Client(ReaddirOpts),
    Peer(Option<PeerRequest<'a>>),
}

impl DirectoryScan<'_> {
    fn options(self) -> ReaddirOpts {
        match self {
            Self::Client(opts) => opts,
            Self::Peer(_) => ReaddirOpts::default(),
        }
    }
}

type Source = (bool, String, String);
enum Step {
    Scan(String),
    Leave(Source),
}

impl Kernel {
    /// Serve one captured local level. Collected entries also include visible VFS metadata.
    pub fn peer_directory(
        &self,
        path: &str,
        relative_path: &str,
        ctx: &OperationContext,
    ) -> Result<PeerDirectory, KernelError> {
        let native = OnceCell::new();
        let entries = self.try_directory_entries(
            path,
            &ctx.zone_id,
            ctx.is_admin,
            DirectoryScan::Peer(Some(PeerRequest {
                ctx,
                relative_path,
                native: &native,
            })),
        )?;
        Ok(PeerDirectory {
            entries,
            native: native.into_inner().ok_or_else(|| KernelError::WouldBlock(
                format!("no confirmed native directory observation for {path} at the requested export path")
            ))?,
        })
    }

    fn peer_child_read(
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

    /// The directories a row at `path` implies, as segments relative to a listing
    /// rooted at `global_prefix`: under `/agents/`, a row at
    /// `/agents/deep/conversations/x` implies `deep`, and recursively also
    /// `deep/conversations`.
    ///
    /// # Why a listing derives these instead of reading them
    ///
    /// A write plants the LEAF's row only, so `/a/b/c` leaves `b` with no row of its
    /// own — while `b` still STATS as a directory, because `sys_stat` resolves a
    /// path rather than consulting its parent's listing. Filtering the prefix scan
    /// to rows at exactly one level therefore answered "is this a directory" and "is
    /// it listed in its parent" differently, and nothing could reconcile the second:
    /// `sys_setattr(DT_DIR)` on an entry that already resolves is a no-op, so the
    /// caller that noticed had no move. Live, that made an agent whose subtree was
    /// first touched deep — a peer writing `/agents/<name>/conversations/<peer>` —
    /// permanently absent from `readdir /agents` on that node while `stat` found it
    /// from either machine, so two nodes listed two different sets.
    ///
    /// Derived rather than planted on write, deliberately: membership becomes a
    /// FUNCTION of the rows that exist instead of a second stored fact that can
    /// disagree with them, the write path stays one row per write, nothing has to be
    /// backfilled for the rows already on disk, and a read path adds no raft
    /// traffic. The rows are in hand — the caller's scan returned them — so the cost
    /// is a segment walk over rows deeper than the listing.
    ///
    /// Segments are BORROWED from `path` so a caller can compare before it
    /// allocates. A recursive listing wants every level, because it reports a
    /// subtree and a subtree with holes is the same defect one level down; a
    /// single-level listing wants only the first, which is the only one that is a
    /// child of that listing.
    pub(super) fn implied_relative_dirs<'p>(
        global_prefix: &str,
        path: &'p str,
        recursive: bool,
    ) -> impl Iterator<Item = &'p str> {
        // `get`, not a slice: a caller that asks about a path shorter than the
        // prefix gets an empty iterator rather than a panic on a char boundary.
        let rest = path.get(global_prefix.len()..).unwrap_or_default();
        let levels = if recursive { usize::MAX } else { 1 };
        rest.match_indices('/')
            .map(move |(off, _)| &rest[..off])
            .take(levels)
    }

    fn scan_mount_into(
        &self,
        route: &RouteResult,
        scan_root: &str,
        scan: DirectoryScan<'_>,
        seen: &mut Entries,
        native: &BTreeSet<String>,
        error: &mut Option<KernelError>,
    ) -> BTreeSet<String> {
        let recursive = scan.options().recursive;
        let global_prefix = if scan_root == contracts::VFS_ROOT {
            contracts::VFS_ROOT.to_string()
        } else {
            format!("{}/", scan_root)
        };
        let parent_for_join = if scan_root == contracts::VFS_ROOT {
            ""
        } else {
            scan_root.trim_end_matches('/')
        };

        let mut boundaries = BTreeSet::new();
        if recursive {
            boundaries.extend(
                native
                    .range(global_prefix.clone()..)
                    .take_while(|p| p.starts_with(&global_prefix))
                    .cloned(),
            );
        }
        let view = match super::file_mount::open_read_view(route) {
            Ok(view) => view,
            Err(e) => {
                record_error(error, e);
                return BTreeSet::new();
            }
        };
        let native_route = view.is_none().then_some(route);
        let remote_zone = native_route.and_then(RouteResult::remote_filesystem_zone);
        if remote_zone.is_some() && matches!(scan, DirectoryScan::Peer(_)) {
            record_error(
                error,
                KernelError::Federation(format!(
                    "this member has no filesystem attached at {scan_root}"
                )),
            );
            return BTreeSet::new();
        }
        let rows = match &view {
            Some(view) => Some(view.list(&global_prefix)),
            None => self.with_metastore_route(route, |ms| ms.list(&global_prefix)),
        };
        let rows = match rows {
            Some(Err(e)) => {
                record_error(
                    error,
                    KernelError::from_metastore(&e, format!("list {global_prefix}: {e}")),
                );
                None
            }
            Some(Ok(rows)) => Some(rows),
            None => None,
        };
        if let Some(rows) = rows {
            boundaries.extend(
                rows.iter()
                    .filter(|row| {
                        row.entry_type == DT_MOUNT
                            && row.path.starts_with(&global_prefix)
                            && row.path != scan_root
                            && row.path != global_prefix
                    })
                    .map(|row| row.path.clone()),
            );
            let mut backend_key = route.backend_path.clone();
            if !backend_key.is_empty() {
                backend_key.push('/');
            }
            let key_prefix = backend_key.len();
            let parent_depth = global_prefix.matches('/').count();
            let local_address = self.self_address.read().clone();
            let has_local_references = native_route
                .and_then(|r| r.namespace_backend())
                .is_some_and(|backend| backend.supports_reference_metadata());
            // Directories that exist because something below them does — see
            // [`implied_relative_dirs`] for why a listing derives them instead of
            // reading rows that a write never planted.
            let mut implied: Vec<(String, Option<String>)> = Vec::new();
            let mut last_implied = String::new();
            for meta in rows {
                if !meta.path.starts_with(&global_prefix) || below_boundary(&meta.path, &boundaries)
                {
                    continue;
                }
                // Names, rows and their native types belong to this captured mount.
                // Routing a row again could select a replacement disk mid-enumeration.
                let entry_type = if has_local_references && meta.entry_type == DT_REG {
                    backend_key.truncate(key_prefix);
                    backend_key.push_str(&meta.path[global_prefix.len()..]);
                    let local_origin = super::syscall_impl::has_local_content_origin(
                        &meta,
                        local_address.as_deref(),
                    );
                    match native_lookup::file_attributes(route, &backend_key, &meta, local_origin) {
                        Some(Ok(attrs)) if attrs.basic().is_dir => DT_DIR,
                        Some(Ok(_)) | None => meta.entry_type,
                        Some(Err(cause)) if native_lookup::is_missing(&cause) => continue,
                        Some(Err(cause)) => {
                            record_error(error, native_lookup::failure(&meta.path, cause));
                            continue;
                        }
                    }
                } else {
                    meta.entry_type
                };
                let depth = meta.path.matches('/').count();
                if depth > parent_depth {
                    for rel in Self::implied_relative_dirs(&global_prefix, &meta.path, recursive) {
                        // `list` hands back sorted paths, so every row under one
                        // subtree arrives contiguously, and comparing the BORROWED
                        // segment first makes a whole subtree cost one allocation
                        // instead of one per row. Purely a saving: out-of-order rows
                        // yield duplicates, which the `or_insert` below absorbs.
                        if rel == last_implied {
                            continue;
                        }
                        last_implied.clear();
                        last_implied.push_str(rel);
                        implied.push((format!("{global_prefix}{rel}"), meta.zone_id.clone()));
                    }
                }
                // Single-level keeps direct children only (same depth as the
                // prefix + 1 segment); recursive keeps the whole subtree the
                // one prefix scan already returned — that is the round-trip
                // collapse (one server-side scan vs O(dirs) client calls).
                if !recursive && depth != parent_depth {
                    continue;
                }
                seen.entry(meta.path).or_insert((entry_type, meta.zone_id));
            }
            // After the stored rows, never before: a real entry is authoritative
            // about its own type, and a derived one must not mask it just because
            // a deeper row happened to be scanned first.
            for (path, zone_id) in implied {
                seen.entry(path).or_insert((DT_DIR, zone_id));
            }
        }

        // List external names immediately and seed missing rows on opted-in mounts.
        if let Some(backend) = native_route.and_then(|r| r.namespace_backend()) {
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
            let children = native_lookup::children(backend, &route.backend_path, scan_root, root);
            let (backend_entries, present) = match children {
                Ok(DirectoryChildren::Present(names)) => (names, Some(true)),
                Ok(DirectoryChildren::Missing) => (Vec::new(), Some(false)),
                Ok(DirectoryChildren::Unsupported) => (Vec::new(), None),
                Err(cause) => {
                    record_error(error, cause);
                    (Vec::new(), None)
                }
            };
            if let (Some((source, slot)), Some(present)) = (selected, present) {
                if route.observer.confirmed_revision() == Some(source.receipt.revision) {
                    let _ = slot.set(NativeDirectoryObservation {
                        receipt: source.receipt,
                        present,
                    });
                }
            }
            let armed = route.observer.is_armed();
            for name in backend_entries {
                let is_dir = name.ends_with('/');
                let clean = name.trim_end_matches('/');
                if clean.is_empty() {
                    continue;
                }
                let etype = if is_dir { DT_DIR } else { DT_REG };
                let child_path = format!("{}/{}", parent_for_join, clean);
                // Was this child already carried by the metastore pass? If
                // so it is seeded — skip the seed entirely (no stat/propose).
                let already_in_metastore = seen.contains_key(&child_path);
                seen.entry(child_path.clone())
                    .or_insert((etype, Some(route.zone_id.clone())));
                if armed && !already_in_metastore {
                    let backend_rel = if route.backend_path.is_empty() {
                        clean.to_string()
                    } else {
                        format!("{}/{}", route.backend_path.trim_end_matches('/'), clean)
                    };
                    let _ = route.observer.observe(backend, &backend_rel, is_dir);
                }
            }
        } else if let Some(zone) = remote_zone {
            let entries = match self
                .distributed_coordinator()
                .peer_list_dir(self, zone, scan_root)
            {
                Ok(entries) => entries,
                Err(cause) => {
                    record_error(error, cause);
                    Vec::new()
                }
            };
            for (peer_path, etype) in entries {
                // Peer returns absolute peer paths; rebase to the
                // local global namespace by stripping the peer's
                // mount root and re-prepending `parent_for_join`.
                let basename = peer_path.rsplit('/').next().unwrap_or(&peer_path);
                if basename.is_empty() {
                    continue;
                }
                let child_path = format!("{}/{}", parent_for_join, basename);
                seen.entry(child_path)
                    .or_insert((etype, Some(route.zone_id.clone())));
            }
        }
        if let DirectoryScan::Peer(Some(peer)) = scan {
            seen.retain(|path, _| {
                let permission = self.peer_child_read(path, route, peer.ctx);
                match permission {
                    Ok(()) => true,
                    Err(KernelError::PermissionDenied(_)) => false,
                    Err(cause) => {
                        record_error(error, cause);
                        false
                    }
                }
            });
        }
        if !recursive {
            return BTreeSet::new();
        }
        let mut nearest = BTreeSet::new();
        for child in &boundaries {
            if !below_boundary(child, &boundaries) {
                nearest.insert(child.clone());
            }
        }
        nearest
    }

    pub(super) fn try_directory_entries(
        &self,
        path: &str,
        zone: &str,
        is_admin: bool,
        scan: DirectoryScan<'_>,
    ) -> Result<Vec<(String, u8)>, KernelError> {
        let mut error = None;
        let entries = self.directory_entries(path, zone, is_admin, scan, &mut error);
        error.map_or(Ok(entries), Err)
    }

    pub(super) fn directory_entries(
        &self,
        path: &str,
        zone: &str,
        is_admin: bool,
        scan: DirectoryScan<'_>,
        error: &mut Option<KernelError>,
    ) -> Vec<(String, u8)> {
        let opts = scan.options();
        if let Err(e) = validate_path_fast(path) {
            record_error(error, e);
            return Vec::new();
        }
        let root = path.trim_end_matches('/');
        let root = if root.is_empty() { "/" } else { root };
        let native = if opts.recursive {
            self.vfs_router
                .child_mounts_under(root, zone)
                .into_iter()
                .collect()
        } else {
            BTreeSet::new()
        };
        let mut result = Entries::new();
        let mut active = BTreeSet::new();
        let mut pending = vec![Step::Scan(root.to_owned())];
        while let Some(step) = pending.pop() {
            let surface = match step {
                Step::Leave(id) => {
                    active.remove(&id);
                    continue;
                }
                Step::Scan(path) => path,
            };
            let route = match self.vfs_router.try_route(&surface, zone) {
                Ok(route) => route,
                Err(e) => {
                    record_error(error, KernelError::from_metastore(&e, e.to_string()));
                    continue;
                }
            };
            if let DirectoryScan::Peer(Some(peer)) = scan {
                if let Err(cause) = self.check_metadata_permission_at(
                    &surface,
                    route.as_ref(),
                    crate::Permission::Read,
                    peer.ctx,
                ) {
                    record_error(error, cause);
                    continue;
                }
            }
            let Some(route) = route else { continue };
            if surface != root && extract_zone_from_canonical(&route.mount_point).1 != surface {
                let e = crate::meta_store::MetaStoreError::Unavailable(format!(
                    "mount at {surface} is unavailable"
                ));
                record_error(error, KernelError::from_metastore(&e, e.to_string()));
                continue;
            }
            if opts.recursive {
                let federated = route.backend_role == BackendRole::ContentStorage;
                let owner = if federated {
                    &route.zone_id
                } else {
                    &route.mount_point
                };
                let id = (federated, owner.clone(), route.backend_path.clone());
                if !active.insert(id.clone()) {
                    record_error(
                        error,
                        KernelError::InvalidPath(format!("mount cycle at {surface}")),
                    );
                    continue;
                }
                pending.push(Step::Leave(id));
            }
            let children =
                self.scan_mount_into(&route, &surface, scan, &mut result, &native, error);
            pending.extend(children.into_iter().rev().map(Step::Scan));
        }
        result
            .into_iter()
            .filter(|(_, (_, owner))| {
                let owner = owner.as_deref().unwrap_or(contracts::ROOT_ZONE_ID);
                is_admin
                    || zone == contracts::ROOT_ZONE_ID
                    || owner == contracts::ROOT_ZONE_ID
                    || owner == zone
            })
            .map(|(path, (kind, _))| (path, kind))
            .take(opts.limit.unwrap_or(usize::MAX))
            .collect()
    }
}
