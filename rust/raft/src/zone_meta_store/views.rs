use super::{FullStateMachine, MetaStoreError, ZoneBinding, ZoneConsensus, ZoneMetaStore};
use crate::raft::ZoneRaftRegistry;
use lru::LruCache;
use parking_lot::Mutex;
use std::num::NonZeroUsize;
use std::sync::Arc;
use tokio::runtime::Handle;

type Views = LruCache<(String, String), Arc<super::files::ReplicatedFiles>>;

pub(super) struct MountedViews {
    pub(super) node: Arc<ZoneConsensus<FullStateMachine>>,
    views: Mutex<Views>,
}

impl MountedViews {
    fn new(node: &ZoneConsensus<FullStateMachine>) -> Self {
        // Bound retained alias adapters independently of the number of mount declarations.
        Self {
            node: Arc::new(node.clone()),
            views: Mutex::new(LruCache::new(NonZeroUsize::new(32).unwrap())),
        }
    }
}

pub(crate) fn resident_storage(
    registry: &ZoneRaftRegistry,
    runtime: &Handle,
    zone: &str,
    surface: &str,
    subtree: &str,
) -> Result<kernel::vfs_router::MountedStorage, MetaStoreError> {
    let views = registry
        .resident_resource(zone, MountedViews::new)
        .ok_or_else(|| MetaStoreError::Unavailable(format!("zone {zone} is unavailable")))?;
    let files = views.get(runtime, surface, subtree);
    let metadata = files.0.clone();
    let publisher = views
        .node
        .file_reader_prepared()
        .then_some(files as Arc<dyn kernel::abc::object_store::FilePublisher>);
    Ok(kernel::vfs_router::MountedStorage {
        metadata,
        publisher,
    })
}

impl MountedViews {
    fn get(
        self: &Arc<Self>,
        runtime: &Handle,
        surface: &str,
        subtree: &str,
    ) -> Arc<super::files::ReplicatedFiles> {
        let key = (surface.to_owned(), subtree.to_owned());
        let mut views = self.views.lock();
        if let Some(view) = views.get(&key) {
            return view.clone();
        }
        let view = Arc::new(ZoneMetaStore::bound(
            &self.node,
            ZoneBinding::Resident(Arc::downgrade(self)),
            runtime.clone(),
            key.0.clone(),
            key.1.clone(),
        ));
        let view = Arc::new(super::files::ReplicatedFiles(view));
        let evicted = views.push(key, view.clone());
        drop(views);
        drop(evicted);
        view
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel::meta_store::MetaStore;
    fn resident_view(
        registry: &ZoneRaftRegistry,
        runtime: &Handle,
        zone: &str,
        surface: &str,
        subtree: &str,
    ) -> Result<Arc<dyn MetaStore>, MetaStoreError> {
        resident_storage(registry, runtime, zone, surface, subtree).map(|s| s.metadata)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn views_share_only_a_live_group_and_release_on_retirement() {
        let tmp = tempfile::tempdir().unwrap();
        let runtime = Handle::current();
        let registry = Arc::new(ZoneRaftRegistry::new(tmp.path().to_owned(), 1));
        let name = "library";
        registry.create_zone(name, &runtime).unwrap();
        let mut jobs = Vec::new();
        for _ in 0..16 {
            let reg = registry.clone();
            let rt = runtime.clone();
            jobs.push(std::thread::spawn(move || {
                resident_view(&reg, &rt, "library", "/manual", "/").unwrap()
            }));
        }
        let held: Vec<_> = jobs.into_iter().map(|job| job.join().unwrap()).collect();
        assert!(held.iter().all(|view| Arc::ptr_eq(view, &held[0])));
        let weak = Arc::downgrade(&held[0]);
        drop(held);
        assert!(weak.upgrade().is_some());
        let sibling = resident_view(&registry, &runtime, name, "/manual", "/editions").unwrap();
        assert!(!Arc::ptr_eq(&weak.upgrade().unwrap(), &sibling));
        drop(sibling);
        for index in 0..40 {
            let _ =
                resident_view(&registry, &runtime, name, &format!("/book-{index}"), "/").unwrap();
        }
        assert!(weak.upgrade().is_none());
        let last =
            Arc::downgrade(&resident_view(&registry, &runtime, name, "/latest", "/").unwrap());
        assert!(last.upgrade().is_some());
        let retained = resident_view(&registry, &runtime, name, "/captured", "/").unwrap();
        registry.remove_zone(name).await.unwrap();
        assert!(last.upgrade().is_none());
        assert!(!tmp.path().join(name).exists());
        assert!(resident_view(&registry, &runtime, name, "/latest", "/").is_err());
        registry.create_zone(name, &runtime).unwrap();
        let fresh = resident_view(&registry, &runtime, name, "/latest", "/").unwrap();
        assert!(fresh.get("/latest/title").unwrap().is_none());
        assert!(matches!(
            retained.get("/captured/title"),
            Err(MetaStoreError::Unavailable(_))
        ));
        drop(fresh);
        registry.shutdown().released().await;
    }
}
