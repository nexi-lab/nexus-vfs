//! Local-only serving of content already admitted by the peer transport.

use crate::core::stream::wal::wal_stream_prefix;
use crate::federation::ColdSegmentAddress;
use crate::meta_store::{DT_REG, DT_STREAM};
use crate::vfs_router::RouteResult;

use super::{Kernel, OperationContext};

const UNAVAILABLE: &str = "zone content is unavailable";

/// Only an explicitly mounted path-addressed filesystem can supply a native name.
fn exposes_native_names(route: &RouteResult) -> bool {
    !route.is_cas
        && route
            .namespace_backend()
            .is_some_and(|backend| backend.file_publisher().is_none())
}

/// A published version binds the directory row and its bytes to one quorum read.
fn published_file(route: &RouteResult, path: &str) -> Result<Option<Vec<u8>>, String> {
    let Some(view) = super::file_mount::open_read_view(route).map_err(|error| error.to_string())?
    else {
        return Ok(None);
    };
    let row = view
        .metadata(path)
        .map_err(|error| error.to_string())?
        .filter(|row| row.entry_type == DT_REG)
        .ok_or(UNAVAILABLE)?;
    let object = row
        .content_id
        .as_deref()
        .filter(|id| !id.is_empty())
        .ok_or(UNAVAILABLE)?;
    view.content(path, object)
        .map(Some)
        .map_err(|_| UNAVAILABLE.to_owned())
}

impl Kernel {
    /// A path in a native filesystem identifies bytes only on its recorded host.
    pub(super) fn needs_recorded_byte_host(
        &self,
        route: &RouteResult,
        row: &crate::meta_store::FileMetadata,
    ) -> bool {
        row.entry_type == DT_REG
            && !route.is_cas
            && row.last_writer_address.is_some()
            && !super::syscall_impl::has_local_content_origin(
                row,
                self.self_address.read().as_deref(),
            )
    }

    /// Resolve a global peer request against one local mount. A metadata
    /// failure is returned to the peer before trying another content source.
    pub fn read_local_path_content(
        &self,
        path: &str,
        ctx: &OperationContext,
    ) -> Result<Option<Vec<u8>>, String> {
        let Some(route) = self.vfs_router.route(path, contracts::ROOT_ZONE_ID) else {
            return Ok(None);
        };
        let route = self.capture_metastore_route(route);
        self.check_unscoped_content_io(path, &route)
            .map_err(|error| error.to_string())?;
        if let Some(bytes) = published_file(&route, path)? {
            return Ok(Some(bytes));
        }
        let store = route.metastore.as_deref();
        let row = store
            .map(|store| store.get(path))
            .transpose()
            .map_err(|error| error.to_string())?
            .flatten();

        if row
            .as_ref()
            .is_some_and(|row| self.needs_recorded_byte_host(&route, row))
        {
            return Err(UNAVAILABLE.into());
        }
        if row.is_none() && !exposes_native_names(&route) {
            return Ok(None);
        }

        let (backend, object) = if let Some(backend) = route.backend.as_ref() {
            let object = match row
                .as_ref()
                .and_then(|row| row.content_id.as_deref())
                .filter(|id| !id.is_empty())
            {
                Some(id) => id,
                None if route.is_cas => return Ok(None),
                None => &route.backend_path,
            };
            (backend.clone(), object)
        } else if route.target_zone_id.is_some() {
            let Some(cache) = self.federation_cache_arc() else {
                return Ok(None);
            };
            (cache, path)
        } else {
            return Ok(None);
        };
        let Some(bytes) = super::native_lookup::optional(
            route.namespace_backend(),
            path,
            Some(backend.read_content(object, ctx)),
        )
        .map_err(|error| error.to_string())?
        else {
            return Ok(None);
        };
        if row.is_none() && ctx.propagates_cross_node() {
            if let Some(store) = store {
                self.observe_backend_content_in_store(
                    path,
                    bytes.len() as u64,
                    object.to_owned(),
                    &route,
                    ctx,
                    store,
                );
            }
        }
        Ok(Some(bytes))
    }

    /// Serve one zone's logical file or indexed cold segment from a captured
    /// metadata/backend pair. This never fans out, follows a link, contacts a
    /// peer, or discovers an object by a cluster-wide hash. Transport admission
    /// must establish the requesting node's data-zone authority first.
    pub fn read_local_zone_content(&self, zone: &str, content: &str) -> Result<Vec<u8>, String> {
        contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, zone)
            .map_err(|_| UNAVAILABLE)?;
        let segment_read = ColdSegmentAddress::parse_read(zone, content)?;
        let segment = segment_read.as_ref().map(|read| &read.address);
        let path = segment.map_or(content, |address| address.stream_path);
        contracts::validate_zone_path(path).map_err(|_| UNAVAILABLE)?;

        let candidate = self
            .vfs_router
            .zone_routes(zone, path)
            .next()
            .transpose()
            .map_err(|_| UNAVAILABLE)?
            .ok_or(UNAVAILABLE)?;
        let visible = candidate.visible;
        let route = candidate.route;
        // A different zone cannot borrow the root's global metadata slot.
        if route.metastore.is_none() && zone != contracts::ROOT_ZONE_ID {
            return Err(UNAVAILABLE.into());
        }
        let route = self.capture_metastore_route(route);
        self.check_unscoped_content_io(&visible, &route)
            .map_err(|error| error.to_string())?;
        if segment.is_none() {
            if let Some(bytes) = published_file(&route, &visible)? {
                return Ok(bytes);
            }
        }
        let store = route.metastore.as_ref().ok_or(UNAVAILABLE)?;
        let metadata = store.get(&visible).map_err(|_| UNAVAILABLE)?;
        if segment.is_none()
            && metadata
                .as_ref()
                .is_some_and(|row| self.needs_recorded_byte_host(&route, row))
        {
            return Err(UNAVAILABLE.into());
        }
        let ctx = OperationContext::new("system", zone, true, None, true);

        let mut local_origin = metadata
            .as_ref()
            .and_then(|entry| entry.last_writer_address.clone());
        let object = if let Some(segment) = segment {
            if metadata
                .as_ref()
                .is_none_or(|entry| entry.entry_type != DT_STREAM)
            {
                return Err(UNAVAILABLE.into());
            }
            let entry = store
                .find_stream_segment(&wal_stream_prefix(path), segment.base)
                .map_err(|_| UNAVAILABLE)?
                .filter(|entry| {
                    entry.base == segment.base
                        && segment_read
                            .as_ref()
                            .is_some_and(|read| read.matches_content_id(&entry.content_id))
                })
                .ok_or(UNAVAILABLE)?;
            local_origin = Some(entry.origin);
            entry.content_id
        } else {
            match metadata.as_ref() {
                Some(entry) if entry.entry_type == DT_REG => entry
                    .content_id
                    .clone()
                    .filter(|id| !id.is_empty())
                    .ok_or(UNAVAILABLE)?,
                Some(_) => return Err(UNAVAILABLE.into()),
                None if exposes_native_names(&route) => route.backend_path.clone(),
                None => return Err(UNAVAILABLE.into()),
            }
        };
        let backend = route
            .backend
            .clone()
            .or_else(|| {
                route.target_zone_id.as_ref()?;
                // The placeholder's local writer uses the federation cache;
                // another writer's cache is never a local content authority.
                let writer = local_origin.as_deref()?;
                let own = self.self_address.read();
                (own.as_deref() == Some(writer))
                    .then(|| self.federation_cache_arc())
                    .flatten()
            })
            .ok_or(UNAVAILABLE)?;
        let bytes = backend
            .read_content(&object, &ctx)
            .map_err(|_| UNAVAILABLE)?;
        if segment.is_none() && metadata.is_none() {
            let mut observed = ctx;
            observed.propagates_cross_node = true;
            self.observe_backend_content_in_store(
                &visible,
                bytes.len() as u64,
                object,
                &route,
                &observed,
                store.as_ref(),
            );
        }
        Ok(bytes)
    }
}
