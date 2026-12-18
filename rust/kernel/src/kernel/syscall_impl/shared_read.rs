//! Resolve registered file sources within the authorized point or batch read.
use super::*;
use crate::abc::meta_store::{NativeReadSources, SharedStatLookup, StatLookup};
use std::{collections::BTreeMap, num::NonZeroU64};

/// A file read can finish on the authorized mount or require a live registered disk.
pub enum PreparedRead {
    Ready(SysReadResult),
    Mounted {
        selected: RemoteMountPath,
        origin: MountedReadOrigin,
    },
    Native {
        zone: String,
        sources: NativeReadSources,
        origin: NativeReadOrigin,
    },
}

/// An absolute link resumes at the caller's namespace, with its original link budget.
pub enum MountedFileRead {
    File(SysReadResult),
    Link(String),
    Native(PreparedRead),
}

/// The ingress kernel already admitted this spelling for the original caller.
pub struct NativeReadOrigin {
    kernel: Arc<Kernel>,
    path: String,
    caller: Arc<OperationContext>,
}

/// The remaining link budget and caller survive a change of storage node.
pub struct MountedReadOrigin {
    origin: NativeReadOrigin,
    cursor: ReadCursor,
}

impl MountedReadOrigin {
    pub fn post_hook_needed(&self) -> bool {
        self.origin.post_hook_needed()
    }

    /// Run ingress hooks and follow any directory link above the selected mount.
    /// The transport has confirmed the terminal owner and checked the original spelling.
    pub fn admitted_link(
        &self,
        selected: &RemoteMountPath,
    ) -> Result<Option<PreparedRead>, KernelError> {
        let origin = &self.origin;
        origin
            .kernel
            .dispatch_read_hook(&origin.path, &origin.caller)?;
        let Some(link) = origin
            .kernel
            .directory_link_target(&selected.surface, &origin.caller.zone_id)?
        else {
            return Ok(None);
        };
        let target = if selected.relative.is_empty() {
            link
        } else {
            format!("{}/{}", link.trim_end_matches('/'), selected.relative)
        };
        self.follow(&target).map(Some)
    }

    pub fn follow(&self, path: &str) -> Result<PreparedRead, KernelError> {
        let origin = &self.origin;
        let cursor = self.cursor.follow(&origin.path, &origin.kernel)?;
        origin.kernel.read_path(
            path,
            &origin.caller,
            cursor,
            Some(
                &origin
                    .kernel
                    .registered_read_selector(&origin.caller, cursor.mode),
            ),
        )
    }
}

impl NativeReadOrigin {
    pub fn read_local(
        &self,
        source: super::super::NativeSourcePath<'_>,
        offset: u64,
        length: u32,
    ) -> Result<Option<crate::abc::object_store::ContentRead>, KernelError> {
        self.kernel
            .read_selected_range(source, &self.caller, offset, length, Some(&self.path))
    }

    pub fn post_hook_needed(&self) -> bool {
        self.kernel.read_hook_count.load(Ordering::Relaxed) > 0
    }
}

impl From<SysReadResult> for PreparedRead {
    fn from(read: SysReadResult) -> Self {
        Self::Ready(read)
    }
}

impl Kernel {
    pub fn read_mounted_file(
        self: &Arc<Self>,
        file: super::super::PublishedFileRoute,
        ctx: &OperationContext,
        range: contracts::FileRange,
        budget: usize,
    ) -> Result<MountedFileRead, KernelError> {
        let path = file.authorized_path(self, ctx)?;
        let super::super::PublishedFileRoute {
            route,
            selection,
            subtree,
            identity,
        } = file;
        self.dispatch_read_hook(&path, ctx)?;
        let surface = selection.surface.trim_end_matches('/');
        let link = Self::first_directory_link(&path, surface.len(), Some(&route), |ancestor| {
            let relative = &ancestor[surface.len() + 1..];
            let parent = RemoteMountPath {
                relative: relative.into(),
                ..selection.clone()
            };
            let route = self.published_file_route(&parent, &subtree, identity)?;
            read_metadata(route.metastore.as_deref(), ancestor)
        })?;
        if let Some(target) = link {
            return Ok(MountedFileRead::Link(target));
        }
        self.check_unscoped_content_io(&path, &route)?;
        let mount = ReadMount {
            declared_namespace: true,
            view: open_read_view(&route)?,
            route,
        };
        let mut entry = mount.metadata(&path)?;
        if entry.is_none() && mount.view.is_none() {
            let store = mount.route.metastore.as_ref().expect("mounted metadata");
            match super::super::stat::one_lookup(
                store
                    .resolve_shared_stat_misses(&[&path])
                    .map_err(|e| KernelError::from_metastore(&e, e.to_string()))?,
            )? {
                SharedStatLookup::Native(sources) => {
                    let select = self.registered_read_selector(ctx, ReadMode::Single);
                    let source = ReadSource::Native(mount.route.zone_id, sources);
                    return Ok(MountedFileRead::Native(select(&path, source)?));
                }
                SharedStatLookup::Namespace(StatLookup::Entry(row)) => entry = Some(*row),
                SharedStatLookup::Namespace(StatLookup::Directory) => {
                    return Err(KernelError::InvalidPath(format!(
                        "cannot read directory {path}"
                    )))
                }
                SharedStatLookup::Namespace(StatLookup::Missing) => {}
            }
        }
        if let Some(row) = &entry {
            if let Some(target) = Self::dt_link_target(&path, row)? {
                return Ok(MountedFileRead::Link(target.into()));
            }
            if row.entry_type != DT_REG {
                return Err(KernelError::InvalidPath(format!(
                    "expected a regular file at {path}"
                )));
            }
            let span = range.within(row.size);
            if span.end - span.start > budget as u64 {
                return Err(KernelError::IOError(
                    "file range exceeds the response limit".into(),
                ));
            }
        }
        let read = self.read_file_contents(
            &path,
            ctx,
            ReadCursor {
                hops: 0,
                timeout_ms: 0,
                range,
                mode: ReadMode::Single,
            },
            &mount,
            entry,
            |_| {
                Err(KernelError::WouldBlock(
                    "the recorded byte host must confirm the selected physical volume".into(),
                ))
            },
        )?;
        if read.data.as_ref().is_some_and(|b| b.len() > budget) {
            return Err(KernelError::IOError(
                "file range exceeds the response limit".into(),
            ));
        }
        Ok(MountedFileRead::File(read))
    }

    fn registered_read_selector<'a>(
        self: &'a Arc<Self>,
        ctx: &'a OperationContext,
        mode: ReadMode,
    ) -> impl Fn(&str, ReadSource) -> Result<PreparedRead, KernelError> + 'a {
        let caller = std::sync::OnceLock::new();
        move |path, mut selection| {
            if let ReadMode::Device(id) = mode {
                match &mut selection {
                    ReadSource::Native(_, sources) => {
                        sources
                            .selected
                            .members
                            .retain(|member, _| *member == id.get());
                        if sources.selected.members.is_empty() {
                            return Err(KernelError::InvalidPath(format!(
                                "device {id} has no registered source for {path}"
                            )));
                        }
                    }
                    // The members of the mounted zone hold its registrations.
                    ReadSource::Mounted(mount, _) => {
                        self.check_published_read(path, &mount.target_zone, ctx)?;
                        return Err(KernelError::InvalidPath(format!(
                            "{path} is behind a published mount; a device read needs an endpoint that holds the mounted zone"
                        )));
                    }
                }
            }
            let origin = NativeReadOrigin {
                kernel: self.clone(),
                path: path.into(),
                caller: Arc::clone(caller.get_or_init(|| Arc::new(ctx.clone()))),
            };
            Ok(match selection {
                ReadSource::Native(zone, sources) => PreparedRead::Native {
                    zone,
                    sources,
                    origin,
                },
                ReadSource::Mounted(selected, cursor) => PreparedRead::Mounted {
                    selected,
                    origin: MountedReadOrigin { origin, cursor },
                },
            })
        }
    }

    /// Resolve links and content gates with the caller before selecting a remote disk.
    pub fn prepare_shared_read(
        self: &Arc<Self>,
        path: &str,
        ctx: &OperationContext,
        timeout_ms: u64,
        range: contracts::FileRange,
    ) -> Result<PreparedRead, KernelError> {
        self.prepare_registered_read(path, ctx, timeout_ms, range, ReadMode::Single)
    }

    fn prepare_registered_read(
        self: &Arc<Self>,
        path: &str,
        ctx: &OperationContext,
        timeout_ms: u64,
        range: contracts::FileRange,
        mode: ReadMode,
    ) -> Result<PreparedRead, KernelError> {
        self.read_path(
            path,
            ctx,
            ReadCursor {
                hops: 1,
                timeout_ms,
                range,
                mode,
            },
            Some(&self.registered_read_selector(ctx, mode)),
        )
    }

    pub fn prepare_shared_batch_reads(
        self: &Arc<Self>,
        requests: &[super::super::ReadRequest],
        ctx: &OperationContext,
    ) -> Vec<Result<PreparedRead, KernelError>> {
        self.prepare_registered_reads(requests, ctx, ReadMode::Batch)
    }

    /// Admit the caller's paths and retain only the installations registered by this device.
    pub fn prepare_device_reads(
        self: &Arc<Self>,
        requests: &[super::super::ReadRequest],
        ctx: &OperationContext,
        device: NonZeroU64,
    ) -> Vec<Result<PreparedRead, KernelError>> {
        self.prepare_registered_reads(requests, ctx, ReadMode::Device(device))
    }

    fn prepare_registered_reads(
        self: &Arc<Self>,
        requests: &[super::super::ReadRequest],
        ctx: &OperationContext,
        mode: ReadMode,
    ) -> Vec<Result<PreparedRead, KernelError>> {
        if let [req] = requests {
            let single = if mode == ReadMode::Batch {
                ReadMode::Single
            } else {
                mode
            };
            return vec![self.prepare_registered_read(
                &req.path,
                ctx,
                req.timeout_ms,
                req.range(),
                single,
            )];
        }
        self.sys_read_batch_impl(
            requests,
            ctx,
            Some(&self.registered_read_selector(ctx, mode)),
            mode,
        )
    }

    pub(super) fn prepare_registered_batch_misses<T: From<SysReadResult>>(
        &self,
        requests: &[super::super::ReadRequest],
        ctx: &OperationContext,
        resolved: &mut [Option<ResolvedRead>],
        results: &mut [Option<Result<T, KernelError>>],
        select: SelectSource<'_, T>,
        mode: ReadMode,
    ) {
        let mut groups = BTreeMap::<usize, Vec<usize>>::new();
        for i in 0..requests.len() {
            let Some(r) = &resolved[i] else { continue };
            if r.entry
                .as_ref()
                .is_some_and(|m| m.entry_type != crate::meta_store::DT_LINK)
            {
                continue;
            }
            let req = &requests[i];
            let link = self
                .routed_directory_link_target(&req.path, &ctx.zone_id, r.mount.ancestor_route())
                .and_then(|directory| {
                    if directory.is_some() {
                        return Ok(directory);
                    }
                    Ok(r.entry
                        .as_ref()
                        .map(|row| Self::dt_link_target(&req.path, row))
                        .transpose()?
                        .flatten()
                        .map(str::to_owned))
                });
            match link {
                Ok(None) => {}
                Ok(Some(target)) => {
                    results[i] = Some(self.read_shared_batch_link(req, ctx, &target, select, mode));
                    resolved[i] = None;
                    continue;
                }
                Err(error) => {
                    results[i] = Some(Err(error));
                    resolved[i] = None;
                    continue;
                }
            }
            if r.mount.view.is_none() {
                if let Some(store) = &r.mount.route.metastore {
                    groups
                        .entry(Arc::as_ptr(store).cast::<()>() as usize)
                        .or_default()
                        .push(i);
                }
            }
        }
        for indices in groups.into_values() {
            let first = resolved[indices[0]].as_ref().expect("grouped read");
            let store = first.mount.route.metastore.as_ref().expect("grouped store");
            let paths: Vec<_> = indices.iter().map(|i| requests[*i].path.as_str()).collect();
            let lookup = store
                .resolve_shared_stat_misses(&paths)
                .map_err(|err| KernelError::from_metastore(&err, err.to_string()))
                .and_then(|rows| {
                    if rows.len() != indices.len() {
                        return Err(KernelError::WouldBlock("incomplete source lookup".into()));
                    }
                    Ok(rows)
                });
            let rows = match lookup {
                Ok(rows) => rows,
                Err(error) => {
                    for i in indices {
                        results[i] = Some(Err(error.clone()));
                        resolved[i] = None;
                    }
                    continue;
                }
            };
            for (i, observation) in indices.into_iter().zip(rows) {
                let req = &requests[i];
                let r = resolved[i].as_mut().expect("grouped read");
                let route = &r.mount.route;
                let result = match observation {
                    SharedStatLookup::Native(sources) => self
                        .check_metadata_permission_at(&req.path, Some(route), Permission::Read, ctx)
                        .and_then(|()| {
                            select(
                                &req.path,
                                ReadSource::Native(route.zone_id.clone(), sources),
                            )
                        }),
                    SharedStatLookup::Namespace(StatLookup::Directory) => Err(
                        KernelError::InvalidPath(format!("cannot read directory {}", req.path)),
                    ),
                    SharedStatLookup::Namespace(StatLookup::Entry(entry)) => {
                        match Self::dt_link_target(&req.path, &entry) {
                            Ok(Some(target)) => {
                                self.read_shared_batch_link(req, ctx, target, select, mode)
                            }
                            Ok(None) => {
                                r.entry = Some(*entry);
                                continue;
                            }
                            Err(error) => Err(error),
                        }
                    }
                    SharedStatLookup::Namespace(StatLookup::Missing) => continue,
                };
                results[i] = Some(result);
                resolved[i] = None;
            }
        }
    }

    fn read_shared_batch_link<T: From<SysReadResult>>(
        &self,
        req: &super::super::ReadRequest,
        ctx: &OperationContext,
        target: &str,
        select: SelectSource<'_, T>,
        mode: ReadMode,
    ) -> Result<T, KernelError> {
        let cursor = ReadCursor {
            hops: 1,
            timeout_ms: req.timeout_ms,
            range: req.range(),
            mode,
        };
        self.read_path(target, ctx, cursor.follow(&req.path, self)?, Some(select))
    }
}
