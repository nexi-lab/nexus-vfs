use super::{FullStateMachine, MetaStoreError, ZoneBinding, ZoneConsensus, ZoneMetaStore};
use lru::LruCache;
use parking_lot::Mutex;
use std::num::NonZeroUsize;
use std::sync::{Arc, OnceLock, Weak};
use tokio::runtime::Handle;

type Views = LruCache<(String, String), Arc<super::files::ReplicatedFiles>>;

/// One registry entry owns both the applied declarations and the alias views.
/// A captured image can outlive retirement without keeping its Raft group open.
pub(crate) struct ResidentMountDeclarations {
    pub(crate) image: Arc<kernel::vfs_router::MountDeclarations>,
    views: Arc<MountedViews>,
}

pub(crate) struct MountRouteRead {
    image: Weak<kernel::vfs_router::MountDeclarations>,
    view: crate::raft::NamespaceView,
    /// The view was read at a quorum-confirmed point: the walk entered the
    /// group through a grant.
    confirmed: bool,
}

impl ResidentMountDeclarations {
    pub(crate) fn new(
        node: &ZoneConsensus<FullStateMachine>,
        projection: &Arc<kernel::vfs_router::MountProjection>,
        runtime: &Handle,
    ) -> Self {
        let views = Arc::new(MountedViews::new(node));
        let selected = Arc::downgrade(&views);
        let runtime = runtime.clone();
        let image = kernel::vfs_router::MountDeclarations::for_store(
            projection.clone(),
            Some(node.coherence_id()),
            Box::new(move |surface, subtree| {
                let views = MountedViews::acquire(&selected)?;
                Ok(views.storage(&runtime, surface, subtree))
            }),
        );
        Self {
            image: Arc::new(image),
            views,
        }
    }

    pub(crate) fn belongs_to(&self, node: &ZoneConsensus<FullStateMachine>) -> bool {
        self.views.node.coherence_id() == node.coherence_id()
    }

    pub(crate) fn ensure_image(&self, runtime: &Handle) -> Result<(), MetaStoreError> {
        if !self.image.has_image() {
            lib::rt::block_on_via(
                runtime,
                self.views
                    .node
                    .with_state_machine(|sm| sm.recover_mount_image(|| !self.image.has_image())),
            )
            .map_err(|e| {
                MetaStoreError::Unavailable(format!("mount declarations unavailable: {e}"))
            })?;
        }
        Ok(())
    }

    pub(crate) fn through(
        &self,
        previous: &mut Option<MountRouteRead>,
        source: &kernel::vfs_router::MountSource<'_>,
        zone: &str,
        target: Option<&Self>,
        runtime: &Handle,
    ) -> Result<kernel::vfs_router::ZoneImage, MetaStoreError> {
        use crate::raft::MountSourceRead;
        use kernel::vfs_router::{MountBinding, ZoneImage};
        if !std::ptr::eq(source.image, self.image.as_ref()) {
            return Err(MetaStoreError::Unavailable(
                "mount parent was replaced".into(),
            ));
        }
        let observe = async {
            let select = |view: &crate::raft::NamespaceView| {
                view.routed_slot(source.zone, source.path, Some((zone, source.subtree)))
            };
            let node = &self.views.node;
            let (slot, confirmed) = match previous.take() {
                Some(read) if std::ptr::eq(read.image.as_ptr(), source.image) => {
                    (select(&read.view)?, read.confirmed)
                }
                Some(_) => {
                    return Err(super::RaftError::InvalidState(
                        "mount parent was replaced".into(),
                    ))
                }
                None => {
                    let applied = node
                        .with_state_machine(|sm| select(&sm.namespace_view()?))
                        .await?;
                    (applied, false)
                }
            };
            // A selection without a grant is a mount in the released format. It
            // stands where this replica has applied, which is where the released
            // daemon routes it. A grant is selected at a quorum-confirmed point.
            let slot = match slot {
                Some(_) if !confirmed => {
                    node.confirmed_read(|sm| select(&sm.namespace_view()?))
                        .await?
                }
                slot => slot,
            };
            if let Some(target) = target {
                match target
                    .views
                    .node
                    .route_mount_source(source.zone, zone, slot.as_ref(), |sm| sm.namespace_view())
                    .await?
                {
                    MountSourceRead::Local(view) => {
                        *previous = Some(MountRouteRead {
                            image: Arc::downgrade(&target.image),
                            view,
                            confirmed: slot.is_some(),
                        });
                        return Ok(ZoneImage::Ready(target.image.clone()));
                    }
                    MountSourceRead::Unconfirmed => {
                        return Err(super::RaftError::InvalidState(format!(
                            "target '{zone}' cannot confirm the published mount '{}:{}'",
                            source.zone, source.path
                        )))
                    }
                    MountSourceRead::DifferentVolume => {}
                }
            }
            Ok(match slot {
                Some(slot) => ZoneImage::Remote(MountBinding {
                    parent_id: slot.parent,
                    generation: slot.generation,
                    target_id: slot.target.target,
                }),
                None => ZoneImage::Unhosted,
            })
        };
        lib::rt::block_on_via(runtime, observe).map_err(|error| match error {
            super::RaftError::ReadBarrierTimeout => {
                super::read_barrier_timeout("mount route read barrier timed out")
            }
            super::RaftError::Storage(_) => MetaStoreError::IOError(error.to_string()),
            _ => super::metadata_error(&error, error.to_string(), MetaStoreError::Unavailable),
        })
    }
}

impl Drop for ResidentMountDeclarations {
    fn drop(&mut self) {
        self.image.retired();
    }
}

pub(super) struct MountedViews {
    pub(super) node: Arc<ZoneConsensus<FullStateMachine>>,
    views: OnceLock<Mutex<Views>>,
}

impl MountedViews {
    pub(super) fn acquire(selected: &Weak<Self>) -> Result<Arc<Self>, MetaStoreError> {
        selected.upgrade().ok_or_else(|| {
            MetaStoreError::Unavailable("the mounted zone instance has retired".into())
        })
    }

    fn new(node: &ZoneConsensus<FullStateMachine>) -> Self {
        // Bound retained alias adapters independently of the number of mount declarations.
        Self {
            node: Arc::new(node.clone()),
            views: OnceLock::new(),
        }
    }

    fn storage(
        self: &Arc<Self>,
        runtime: &Handle,
        surface: &str,
        subtree: &str,
    ) -> kernel::vfs_router::MountedStorage {
        let files = self.get(runtime, surface, subtree);
        let metadata = files.0.clone();
        let publisher = self
            .node
            .file_reader_prepared()
            .then_some(files as Arc<dyn kernel::abc::object_store::FilePublisher>);
        kernel::vfs_router::MountedStorage {
            metadata,
            publisher,
        }
    }
    fn get(
        self: &Arc<Self>,
        runtime: &Handle,
        surface: &str,
        subtree: &str,
    ) -> Arc<super::files::ReplicatedFiles> {
        let key = (surface.to_owned(), subtree.to_owned());
        let mut views = self
            .views
            .get_or_init(|| Mutex::new(LruCache::new(NonZeroUsize::new(32).unwrap())))
            .lock();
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
    use crate::raft::ZoneRaftRegistry;
    use kernel::meta_store::MetaStore;
    fn resident_view(
        registry: &ZoneRaftRegistry,
        runtime: &Handle,
        zone: &str,
        surface: &str,
        subtree: &str,
    ) -> Result<Arc<dyn MetaStore>, MetaStoreError> {
        let resident = registry
            .resident_resource(zone, |node| {
                ResidentMountDeclarations::new(node, &Default::default(), runtime)
            })
            .ok_or_else(|| MetaStoreError::Unavailable(format!("zone {zone} is unavailable")))?;
        Ok(resident.views.storage(runtime, surface, subtree).metadata)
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
