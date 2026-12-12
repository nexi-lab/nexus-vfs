use super::KernelError;
use crate::abc::object_store::{FilePublisher, FileReadView};
use crate::vfs_router::RouteResult;
use std::collections::HashMap;
use std::sync::Arc;

fn paired_publisher(route: &RouteResult) -> Result<Option<&dyn FilePublisher>, KernelError> {
    let publisher = route.file_publication.as_deref().or_else(|| {
        route
            .backend
            .as_ref()
            .and_then(|backend| backend.file_publisher())
    });
    if let Some(files) = publisher {
        if !route
            .metastore
            .as_deref()
            .is_some_and(|store| std::ptr::addr_eq(store, files.namespace()))
        {
            return Err(KernelError::WouldBlock("file mount is changing".into()));
        }
    }
    Ok(publisher)
}

pub(super) fn file_publisher(
    route: &RouteResult,
) -> Result<Option<&dyn FilePublisher>, KernelError> {
    match paired_publisher(route)? {
        Some(files) => files
            .selected()
            .map(|active| active.then_some(files))
            .map_err(|e| KernelError::from_metastore(&e, e.to_string())),
        None => Ok(None),
    }
}

fn read_view(publisher: &dyn FilePublisher) -> Result<Option<Arc<dyn FileReadView>>, KernelError> {
    publisher
        .read_view()
        .map_err(|error| KernelError::from_metastore(&error, error.to_string()))
}

pub(super) fn open_read_view(
    route: &RouteResult,
) -> Result<Option<Arc<dyn FileReadView>>, KernelError> {
    Ok(open_file_mount(route)?.map(|mount| mount.view))
}

pub(super) struct OpenFileMount<'a> {
    pub publisher: &'a dyn FilePublisher,
    pub view: Arc<dyn FileReadView>,
}

pub(super) fn open_file_mount(
    route: &RouteResult,
) -> Result<Option<OpenFileMount<'_>>, KernelError> {
    let Some(publisher) = paired_publisher(route)? else {
        return Ok(None);
    };
    Ok(read_view(publisher)?.map(|view| OpenFileMount { publisher, view }))
}

type HeldView = (
    RouteResult,
    Result<Option<Arc<dyn FileReadView>>, KernelError>,
);

#[derive(Default)]
pub(super) struct BatchFileViews {
    views: HashMap<(usize, usize), HeldView>,
}

impl BatchFileViews {
    pub(super) fn get(
        &mut self,
        route: &RouteResult,
    ) -> Result<Option<Arc<dyn FileReadView>>, KernelError> {
        let Some(publisher) = paired_publisher(route)? else {
            return Ok(None);
        };
        let key = (
            std::ptr::from_ref(publisher.namespace()).cast::<()>() as usize,
            std::ptr::from_ref(publisher).cast::<()>() as usize,
        );
        // Keep both owners alive until the batch ends, including a failed barrier.
        let (_, view) = self
            .views
            .entry(key)
            .or_insert_with(|| (route.clone(), read_view(publisher)));
        view.clone()
    }
}

/// The local part of a published path ends at storage or at another physical mount.
pub enum PublishedFileLocation {
    Local(PublishedFileRoute),
    Remote(PublishedFileRelay),
}

pub struct PublishedFileRelay {
    pub next: crate::vfs_router::RemoteMountPath,
    pub(super) incoming: crate::vfs_router::RemoteMountPath,
    pub(super) subtree: String,
    pub(super) identity: usize,
}

/// The captured terminal route for a confirmed physical publication.
pub struct PublishedFileRoute {
    pub(super) selection: crate::vfs_router::RemoteMountPath,
    pub(super) route: RouteResult,
    pub(super) subtree: String,
    pub(super) identity: usize,
}

impl PublishedFileRoute {
    pub fn owner_zone(&self) -> &str {
        &self.route.zone_id
    }

    pub fn authorized_path(
        &self,
        kernel: &super::Kernel,
        ctx: &super::OperationContext,
    ) -> Result<String, KernelError> {
        let path = self.visible_path();
        kernel.check_metadata_permission_at(
            &path,
            Some(&self.route),
            crate::Permission::Read,
            ctx,
        )?;
        Ok(path)
    }

    pub fn visible_path(&self) -> String {
        self.selection.visible_path()
    }
}

impl super::Kernel {
    pub(super) fn locate_file_path(
        &self,
        path: &str,
        zone: &str,
    ) -> Result<crate::vfs_router::PathLocation, KernelError> {
        let location = self
            .vfs_router
            .locate_path(path, zone)
            .map_err(|e| KernelError::from_metastore(&e, e.to_string()))?;
        if matches!(location, crate::vfs_router::PathLocation::Remote(_)) {
            // The forwarded spelling must be exactly the one the ingress admitted.
            contracts::validate_zone_path(path)
                .map_err(|e| KernelError::InvalidPath(e.to_string()))?;
        }
        Ok(location)
    }

    pub fn open_published_file(
        &self,
        selection: crate::vfs_router::RemoteMountPath,
        subtree: String,
        identity: usize,
    ) -> Result<PublishedFileLocation, KernelError> {
        match self.resume_published_path(&selection, &subtree, identity)? {
            crate::vfs_router::PathLocation::Remote(next) => {
                Ok(PublishedFileLocation::Remote(PublishedFileRelay {
                    next,
                    incoming: selection,
                    subtree,
                    identity,
                }))
            }
            crate::vfs_router::PathLocation::Local(Some(route)) if route.metastore.is_some() => {
                Ok(PublishedFileLocation::Local(PublishedFileRoute {
                    selection,
                    subtree,
                    identity,
                    route,
                }))
            }
            _ => Err(KernelError::WouldBlock(
                "published storage route unavailable".into(),
            )),
        }
    }

    fn resume_published_path(
        &self,
        selected: &crate::vfs_router::RemoteMountPath,
        subtree: &str,
        identity: usize,
    ) -> Result<crate::vfs_router::PathLocation, KernelError> {
        self.vfs_router
            .resume_mount_path(selected, subtree, identity)
            .map_err(|e| KernelError::from_metastore(&e, e.to_string()))
    }

    pub(super) fn published_file_route(
        &self,
        selected: &crate::vfs_router::RemoteMountPath,
        subtree: &str,
        identity: usize,
    ) -> Result<RouteResult, KernelError> {
        match self.resume_published_path(selected, subtree, identity)? {
            crate::vfs_router::PathLocation::Local(Some(route)) if route.metastore.is_some() => {
                Ok(route)
            }
            _ => Err(KernelError::WouldBlock(
                "published route requires another storage member".into(),
            )),
        }
    }
}
