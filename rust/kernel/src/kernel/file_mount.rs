use super::KernelError;
use crate::abc::object_store::{FilePublisher, FileReadView};
use crate::vfs_router::RouteResult;
use std::collections::HashMap;
use std::sync::Arc;

pub(super) fn file_publisher(
    route: &RouteResult,
) -> Result<Option<&dyn FilePublisher>, KernelError> {
    let publisher = route
        .backend
        .as_ref()
        .and_then(|backend| backend.file_publisher());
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

fn read_view(publisher: &dyn FilePublisher) -> Result<Arc<dyn FileReadView>, KernelError> {
    publisher
        .read_view()
        .map_err(|error| KernelError::from_metastore(&error, error.to_string()))
}

pub(super) fn open_read_view(
    route: &RouteResult,
) -> Result<Option<Arc<dyn FileReadView>>, KernelError> {
    file_publisher(route)?.map(read_view).transpose()
}

type HeldView = (RouteResult, Result<Arc<dyn FileReadView>, KernelError>);

#[derive(Default)]
pub(super) struct BatchFileViews {
    views: HashMap<(usize, usize), HeldView>,
}

impl BatchFileViews {
    pub(super) fn get(
        &mut self,
        route: &RouteResult,
    ) -> Result<Option<Arc<dyn FileReadView>>, KernelError> {
        let Some(publisher) = file_publisher(route)? else {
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
        view.clone().map(Some)
    }
}
