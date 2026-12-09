//! Metadata observation for point and grouped Stat calls.
use super::file_mount::{open_read_view, BatchFileViews};
use super::native_lookup::{file_attributes, FileAttributes};
use super::syscall_impl::has_local_content_origin;
use super::{validate_path_fast, Kernel, KernelError, StatResult};
use crate::abc::meta_store::{
    FileMetadata, MetaStore, MetaStoreError, NativeReadSources, SharedStatLookup, StatLookup,
    DT_DIR, DT_MOUNT, DT_STREAM,
};
use crate::vfs_router::RouteResult;
use std::io;

fn observe_io<T>(observation: io::Result<T>) -> Result<Option<T>, KernelError> {
    match observation {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            Err(KernelError::PermissionDenied(e.to_string()))
        }
        Err(e) => Err(KernelError::BackendError(e.to_string())),
    }
}
fn store_error(e: MetaStoreError) -> KernelError {
    KernelError::from_metastore(&e, e.to_string())
}

/// An ordinary Stat either has an authoritative answer or needs live observations
/// from the installations selected by the owning zone.
pub enum PreparedStat {
    Observed(Option<StatResult>),
    Native {
        zone: String,
        sources: NativeReadSources,
    },
}

impl From<Option<StatResult>> for PreparedStat {
    fn from(stat: Option<StatResult>) -> Self {
        Self::Observed(stat)
    }
}

impl Kernel {
    /// Compatibility view for callers that can only represent an optional observation.
    pub fn sys_stat(&self, path: &str, zone: &str) -> Option<StatResult> {
        self.try_stat(path, zone).ok().flatten()
    }

    fn stat_target(&self, path: &str, zone: &str) -> Result<StatTarget, KernelError> {
        validate_path_fast(path)?;
        if self.trie.lookup(path).is_some() {
            return Ok(StatTarget::Observed(None));
        }
        if let Some(stat) = self.zones_view_stat(path) {
            return Ok(StatTarget::Observed(Some(stat)));
        }
        let Some(route) = self.vfs_router.try_route(path, zone).map_err(store_error)? else {
            return self.unmounted_stat(path).map(StatTarget::Observed);
        };
        let route = self.capture_metastore_route(route);
        if route.is_mount_point(path) {
            return Ok(StatTarget::Observed(Some(directory(
                path, &route, DT_MOUNT,
            ))));
        }
        Ok(StatTarget::Mount(route))
    }

    pub fn try_stat(&self, path: &str, zone: &str) -> Result<Option<StatResult>, KernelError> {
        self.observe_stat(path, zone, namespace_stats, |p, route, lookup| {
            self.finish_stat(p, zone, route, lookup, true)
        })
    }

    /// A peer probe observes this host without forwarding to another peer.
    pub fn stat_for_peer(&self, path: &str, zone: &str) -> Result<Option<StatResult>, KernelError> {
        self.observe_stat(path, zone, namespace_stats, |p, route, lookup| {
            self.finish_stat(p, zone, route, lookup, false)
        })
    }

    fn observe_stat<L: From<StatLookup>, T: From<Option<StatResult>>>(
        &self,
        path: &str,
        zone: &str,
        lookup_misses: impl Fn(&dyn MetaStore, &[&str]) -> Result<Vec<L>, MetaStoreError>,
        finish: impl Fn(&str, RouteResult, L) -> Result<T, KernelError>,
    ) -> Result<T, KernelError> {
        let route = match self.stat_target(path, zone)? {
            StatTarget::Observed(result) => return Ok(result.into()),
            StatTarget::Mount(route) => route,
        };
        if let Some(view) = open_read_view(&route)? {
            return self
                .stat_in_file_view(path, zone, route, view.as_ref())
                .map(T::from);
        }
        let lookup = if let Some(store) = route.metastore.as_ref() {
            if let Some(entry) = store.get(path).map_err(store_error)? {
                return self
                    .stat_from_metadata(path, zone, route, entry)
                    .map(T::from);
            }
            one_lookup(lookup_misses(store.as_ref(), &[path]).map_err(store_error)?)?
        } else {
            StatLookup::Missing.into()
        };
        finish(path, route, lookup)
    }

    pub fn try_stat_batch(
        &self,
        paths: &[String],
        zone: &str,
    ) -> Result<Vec<Option<StatResult>>, KernelError> {
        self.observe_stat_batch(paths, zone, namespace_stats, |p, route, lookup| {
            self.finish_stat(p, zone, route, lookup, true)
        })
    }

    /// Preserve the ordinary mount and inode fast paths. Only a namespace miss
    /// can require a confirmed selection and work on another member.
    pub fn prepare_shared_stats(
        &self,
        paths: &[String],
        ctx: &super::OperationContext,
    ) -> Result<Vec<PreparedStat>, KernelError> {
        let finish = |path: &str, route: RouteResult, lookup| match lookup {
            SharedStatLookup::Native(sources) => {
                self.check_metadata_permission_at(
                    path,
                    Some(&route),
                    crate::Permission::Read,
                    ctx,
                )?;
                Ok(PreparedStat::Native {
                    zone: route.zone_id,
                    sources,
                })
            }
            SharedStatLookup::Namespace(lookup) => self
                .finish_stat(path, &ctx.zone_id, route, lookup, true)
                .map(PreparedStat::Observed),
        };
        let misses =
            |store: &dyn MetaStore, paths: &[&str]| store.resolve_shared_stat_misses(paths);
        if let [path] = paths {
            return self
                .observe_stat(path, &ctx.zone_id, misses, finish)
                .map(|s| vec![s]);
        }
        self.observe_stat_batch(paths, &ctx.zone_id, misses, finish)
    }

    fn observe_stat_batch<L: From<StatLookup>, T: From<Option<StatResult>>>(
        &self,
        paths: &[String],
        zone: &str,
        lookup_misses: impl Fn(&dyn MetaStore, &[&str]) -> Result<Vec<L>, MetaStoreError>,
        finish: impl Fn(&str, RouteResult, L) -> Result<T, KernelError>,
    ) -> Result<Vec<T>, KernelError> {
        use std::borrow::Cow;
        use std::collections::BTreeMap;
        let mut results: Vec<_> = (0..paths.len()).map(|_| T::from(None)).collect();
        let mut groups = BTreeMap::new();
        let mut views = BatchFileViews::default();
        for (index, path) in paths.iter().enumerate() {
            match self.stat_target(path, zone)? {
                StatTarget::Observed(result) => results[index] = result.into(),
                StatTarget::Mount(route) => {
                    if let Some(view) = views.get(&route)? {
                        results[index] = self
                            .stat_in_file_view(path, zone, route, view.as_ref())?
                            .into();
                        continue;
                    }
                    let Some(store) = route.metastore.clone() else {
                        results[index] = finish(path, route, StatLookup::Missing.into())?;
                        continue;
                    };
                    let group = groups
                        .entry(std::sync::Arc::as_ptr(&store) as *const () as usize)
                        .or_insert_with(|| (store, Vec::new()));
                    group.1.push((index, route));
                }
            }
        }
        for (_, (store, group)) in groups {
            let keys = if group.len() == paths.len() {
                Cow::Borrowed(paths)
            } else {
                Cow::Owned(group.iter().map(|(i, _)| paths[*i].clone()).collect())
            };
            let rows = store.get_batch(&keys).map_err(store_error)?;
            if rows.len() != group.len() {
                return Err(incomplete());
            }
            let mut misses = Vec::new();
            for ((i, route), row) in group.into_iter().zip(rows) {
                match row {
                    Some(entry) => {
                        results[i] = self
                            .stat_from_metadata(&paths[i], zone, route, entry)?
                            .into()
                    }
                    None => misses.push((i, route)),
                }
            }
            if misses.is_empty() {
                continue;
            }
            let keys: Vec<_> = misses.iter().map(|(i, _)| paths[*i].as_str()).collect();
            let observations = lookup_misses(store.as_ref(), &keys).map_err(store_error)?;
            if observations.len() != misses.len() {
                return Err(incomplete());
            }
            for ((i, route), lookup) in misses.into_iter().zip(observations) {
                results[i] = finish(&paths[i], route, lookup)?;
            }
        }
        Ok(results)
    }

    fn stat_in_file_view(
        &self,
        path: &str,
        zone: &str,
        route: RouteResult,
        view: &dyn crate::abc::object_store::FileReadView,
    ) -> Result<Option<StatResult>, KernelError> {
        if let Some(entry) = view.metadata(path).map_err(store_error)? {
            return Ok(Some(self.stored_stat(path, zone, &route, entry)));
        }
        let has_children = view.is_implicit_directory(path).map_err(store_error)?;
        Ok(has_children.then(|| directory(path, &route, DT_DIR)))
    }

    fn unmounted_stat(&self, path: &str) -> Result<Option<StatResult>, KernelError> {
        let store = self.metastore.read().clone();
        let Some(store) = store else { return Ok(None) };
        if let Some(entry) = store.get(path).map_err(store_error)? {
            return Ok(Some(entry.into()));
        }
        Ok(match resolve_miss(store.as_ref(), path)? {
            StatLookup::Entry(entry) => Some((*entry).into()),
            // Outside the mount table only explicit global records are addressable.
            StatLookup::Directory | StatLookup::Missing => None,
        })
    }

    fn finish_stat(
        &self,
        path: &str,
        zone: &str,
        route: RouteResult,
        lookup: StatLookup,
        fan_out: bool,
    ) -> Result<Option<StatResult>, KernelError> {
        if let StatLookup::Entry(entry) = lookup {
            return self.stat_from_metadata(path, zone, route, *entry);
        }
        let source = route.namespace_backend();
        let reference = source.and_then(|b| b.reference_metadata(&route.backend_path));
        let checked_reference = reference.is_some();
        if let Some(result) = reference {
            if let Some(attrs) = observe_io(result)? {
                return Ok(Some(
                    FileAttributes::Full(attrs).into_stat(path, &route.zone_id),
                ));
            }
        }
        if matches!(lookup, StatLookup::Directory) {
            return Ok(Some(directory(path, &route, DT_DIR)));
        }
        let local = if checked_reference {
            super::native_lookup::missing(source, path)?
        } else {
            super::native_lookup::optional(
                source,
                path,
                source.map(|b| b.stat(&route.backend_path)),
            )?
        };
        let attrs = match local {
            Some(v) => Some(v),
            None if fan_out => route.via_federation_stat(self, path)?,
            None => None,
        };
        Ok(attrs.map(|attrs| FileAttributes::Basic(attrs).into_stat(path, &route.zone_id)))
    }
    /// Resolve live stat fields from an already-read inode for point and batch reads.
    fn stat_from_metadata(
        &self,
        path: &str,
        zone_id: &str,
        route: crate::vfs_router::RouteResult,
        entry: FileMetadata,
    ) -> Result<Option<StatResult>, KernelError> {
        // A replicated inode can name another node's bytes. That node's
        // durable metadata remains authoritative over this node's filesystem.
        let local_origin = has_local_content_origin(&entry, self.self_address.read().as_deref());
        if let Some(observation) =
            file_attributes(&route, &route.backend_path, &entry, local_origin)
        {
            let Some(attrs) =
                super::native_lookup::optional(route.namespace_backend(), path, Some(observation))?
            else {
                return Ok(None);
            };
            let mut stat = StatResult::from(entry);
            stat.lock = self.advisory_lock_info(path, zone_id, Some(&route));
            attrs.apply(&mut stat);
            return Ok(Some(stat));
        }
        // Virtual directory inodes may exist without a native directory. When
        // there is one, report its real permissions without persisting a copy.
        if entry.entry_type == DT_DIR && local_origin {
            if let Some(metadata) = route
                .namespace_backend()
                .and_then(|b| b.reference_metadata(&route.backend_path))
                .map(observe_io)
                .transpose()?
                .flatten()
                .filter(|m| m.is_dir)
            {
                let mut stat = StatResult::from(entry);
                stat.lock = self.advisory_lock_info(path, zone_id, Some(&route));
                FileAttributes::Full(metadata).apply(&mut stat);
                return Ok(Some(stat));
            }
        }

        Ok(Some(self.stored_stat(path, zone_id, &route, entry)))
    }

    /// Project the selected inode without consulting another filesystem.
    fn stored_stat(
        &self,
        path: &str,
        zone_id: &str,
        route: &RouteResult,
        entry: FileMetadata,
    ) -> StatResult {
        let mut stat = StatResult::from(entry);
        if stat.path != path {
            stat.path = path.to_owned();
        }
        stat.lock = self.advisory_lock_info(path, zone_id, Some(route));
        if stat.entry_type == DT_STREAM {
            let key = super::StreamAddress::from_route(path, zone_id, Some(route)).key();
            if let Some(tail) = self.stream_manager.tail(&key) {
                stat.size = tail as u64;
            }
            stat.modified_at_ms = self
                .stream_manager
                .last_append_ms(&key)
                .or(stat.modified_at_ms);
        }
        stat
    }
}

enum StatTarget {
    Observed(Option<StatResult>),
    Mount(RouteResult),
}

fn directory(path: &str, route: &RouteResult, kind: u8) -> StatResult {
    StatResult::from(FileMetadata {
        path: path.into(),
        zone_id: Some(route.zone_id.clone()),
        entry_type: kind,
        version: u32::from(kind == DT_MOUNT),
        ..Default::default()
    })
}
pub(super) fn resolve_miss(store: &dyn MetaStore, path: &str) -> Result<StatLookup, KernelError> {
    one_lookup(namespace_stats(store, &[path]).map_err(store_error)?)
}

fn namespace_stats(
    store: &dyn MetaStore,
    paths: &[&str],
) -> Result<Vec<StatLookup>, MetaStoreError> {
    store.resolve_stat_misses(paths)
}

pub(super) fn one_lookup<T>(mut results: Vec<T>) -> Result<T, KernelError> {
    if results.len() != 1 {
        return Err(incomplete());
    }
    results.pop().ok_or_else(incomplete)
}

fn incomplete() -> KernelError {
    KernelError::IOError("incomplete metastore Stat response".into())
}
