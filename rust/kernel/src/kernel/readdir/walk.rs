//! Mount traversal shared by local syscalls and authorized cluster directory reads.
use super::*;
use crate::abc::meta_store::NativeReadSources;
use std::{future::Future, sync::Arc};

pub struct SelectedDirectory {
    pub path: String,
    pub route: RouteResult,
}

pub(super) struct DirectoryWalk {
    root: String,
    options: ReaddirOpts,
    boundaries: BTreeSet<String>,
    pending: Vec<Step>,
    active: BTreeSet<Source>,
    entries: Entries,
}

impl DirectoryWalk {
    pub(super) fn new(
        kernel: &Kernel,
        path: &str,
        zone: &str,
        options: ReaddirOpts,
    ) -> Result<Self, KernelError> {
        validate_path_fast(path)?;
        let path = path.trim_end_matches('/');
        let root = if path.is_empty() { "/" } else { path };
        let boundaries = if options.recursive {
            kernel
                .vfs_router
                .child_mounts_under(root, zone)
                .into_iter()
                .collect()
        } else {
            BTreeSet::new()
        };
        Ok(Self {
            root: root.to_owned(),
            options,
            boundaries,
            entries: Entries::new(),
            active: BTreeSet::new(),
            pending: vec![Step::Scan {
                path: root.to_owned(),
                mount_boundary: false,
            }],
        })
    }

    pub(super) fn next(
        &mut self,
        kernel: &Kernel,
        zone: &str,
    ) -> Option<Result<(String, RouteResult), KernelError>> {
        while let Some(step) = self.pending.pop() {
            let (path, mount_boundary) = match step {
                Step::Leave(source) => {
                    self.active.remove(&source);
                    continue;
                }
                Step::Scan {
                    path,
                    mount_boundary,
                } => (path, mount_boundary),
            };
            let route = match kernel.vfs_router.try_route(&path, zone) {
                Ok(Some(route)) => route,
                Ok(None) => continue,
                Err(e) => return Some(Err(KernelError::from_metastore(&e, e.to_string()))),
            };
            if mount_boundary && extract_zone_from_canonical(&route.mount_point).1 != path {
                let e = crate::meta_store::MetaStoreError::Unavailable(format!(
                    "mount at {path} is unavailable"
                ));
                return Some(Err(KernelError::from_metastore(&e, e.to_string())));
            }
            if self.options.recursive {
                let federated = route.backend_role == BackendRole::ContentStorage;
                let id = if let Some(key) = &route.driver_zone_path {
                    (
                        true,
                        route.zone_id.clone(),
                        key.trim_start_matches('/').to_owned(),
                    )
                } else if federated {
                    (true, route.zone_id.clone(), route.backend_path.clone())
                } else {
                    (false, route.mount_point.clone(), route.backend_path.clone())
                };
                if !self.active.insert(id.clone()) {
                    return Some(Err(KernelError::InvalidPath(format!(
                        "mount cycle at {path}"
                    ))));
                }
                self.pending.push(Step::Leave(id));
            }
            return Some(Ok((path, route)));
        }
        None
    }

    pub(super) fn scan_local(
        &mut self,
        kernel: &Kernel,
        path: &str,
        route: &RouteResult,
        scan: DirectoryScan<'_>,
        error: &mut Option<KernelError>,
    ) {
        let children = kernel.scan_mount_into(
            route,
            path,
            scan,
            &mut self.entries,
            &self.boundaries,
            error,
        );
        self.pending
            .extend(children.into_iter().rev().map(|path| Step::Scan {
                path,
                mount_boundary: true,
            }));
    }

    pub(super) fn visible(
        self,
        zone: &str,
        is_admin: bool,
    ) -> impl Iterator<Item = (String, u8)> + '_ {
        self.entries
            .into_iter()
            .filter(move |(_, (_, owner))| visible_owner(owner.as_deref(), zone, is_admin))
            .map(|(path, (kind, _))| (path, kind))
    }
}

struct AuthorizedWalk {
    walk: DirectoryWalk,
    ctx: OperationContext,
    native_root_seen: bool,
}

enum Progress {
    Complete(Vec<(String, u8)>),
    Selected(
        Box<AuthorizedWalk>,
        Arc<SelectedDirectory>,
        NativeReadSources,
    ),
}

impl AuthorizedWalk {
    fn accept(
        &mut self,
        kernel: &Kernel,
        level: &SelectedDirectory,
        replies: Vec<PeerDirectory>,
    ) -> Result<(), KernelError> {
        let entries =
            kernel.merge_native_directories(&level.path, &level.route, &self.ctx, replies)?;
        self.native_root_seen |= self.walk.root == level.path;
        for (path, kind) in entries.into_iter().rev() {
            if self.walk.options.recursive
                && matches!(
                    kind,
                    DT_DIR | DT_MOUNT | crate::meta_store::DT_EXTERNAL_STORAGE
                )
            {
                self.walk.pending.push(Step::Scan {
                    path: path.clone(),
                    mount_boundary: kind == DT_MOUNT,
                });
            }
            self.walk
                .entries
                .insert(path, (kind, Some(level.route.zone_id.clone())));
        }
        Ok(())
    }

    fn advance(mut self, kernel: &Kernel) -> Result<Progress, KernelError> {
        while let Some(next) = self.walk.next(kernel, &self.ctx.zone_id) {
            let (path, route) = next?;
            match kernel.check_metadata_permission_at(
                &path,
                Some(&route),
                crate::Permission::Read,
                &self.ctx,
            ) {
                Err(KernelError::PermissionDenied(_)) if path != self.walk.root => continue,
                other => other?,
            }
            let selected = route
                .metastore
                .as_deref()
                .map(|ms| {
                    ms.native_read_sources(&path, crate::abc::meta_store::NativeLookup::Directory)
                })
                .transpose()
                .map_err(|e| KernelError::from_metastore(&e, e.to_string()))?
                .flatten();
            if let Some(sources) = selected {
                return Ok(Progress::Selected(
                    Box::new(self),
                    Arc::new(SelectedDirectory { path, route }),
                    sources,
                ));
            }
            let mut error = None;
            let scan = DirectoryScan::Authorized(self.walk.options, &self.ctx);
            self.walk
                .scan_local(kernel, &path, &route, scan, &mut error);
            if let Some(error) = error {
                return Err(error);
            }
        }
        let root = self.walk.root.clone();
        let limit = self.walk.options.limit.unwrap_or(usize::MAX);
        let mut visible = self
            .walk
            .visible(&self.ctx.zone_id, self.ctx.is_admin)
            .peekable();
        if visible.peek().is_none() && !self.native_root_seen {
            kernel.check_empty_directory(&root, &self.ctx.zone_id)?;
        }
        let entries = visible
            .filter_map(|(path, kind)| {
                match kernel.check_metadata_permission(&path, crate::Permission::Read, &self.ctx) {
                    Ok(()) => Some(Ok((path, kind))),
                    Err(KernelError::PermissionDenied(_)) => None,
                    Err(cause) => Some(Err(cause)),
                }
            })
            .take(limit)
            .collect::<Result<_, _>>()?;
        Ok(Progress::Complete(entries))
    }
}

impl Kernel {
    /// Run local filesystem and catalog operations on a blocking worker.
    /// Release that worker while waiting for observations from other members.
    pub async fn read_shared_directory<F, Fut>(
        self: &Arc<Self>,
        path: String,
        options: ReaddirOpts,
        ctx: OperationContext,
        observe: F,
    ) -> Result<Vec<(String, u8)>, KernelError>
    where
        F: Fn(Arc<SelectedDirectory>, NativeReadSources) -> Fut,
        Fut: Future<Output = Result<Vec<PeerDirectory>, KernelError>>,
    {
        let kernel = self.clone();
        let worker_error =
            |error: tokio::task::JoinError| KernelError::WouldBlock(error.to_string());
        let mut progress = tokio::task::spawn_blocking(move || {
            kernel.check_metadata_permission(&path, crate::Permission::Read, &ctx)?;
            let walk = DirectoryWalk::new(&kernel, &path, &ctx.zone_id, options)?;
            AuthorizedWalk {
                walk,
                ctx,
                native_root_seen: false,
            }
            .advance(&kernel)
        })
        .await
        .map_err(worker_error)??;
        loop {
            match progress {
                Progress::Complete(entries) => return Ok(entries),
                Progress::Selected(mut walk, level, sources) => {
                    let observations = observe(level.clone(), sources).await?;
                    let kernel = self.clone();
                    progress = tokio::task::spawn_blocking(move || {
                        walk.accept(&kernel, &level, observations)?;
                        walk.advance(&kernel)
                    })
                    .await
                    .map_err(worker_error)??;
                }
            }
        }
    }
}
