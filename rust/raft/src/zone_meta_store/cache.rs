//! Cache fills are conditional on no apply notification crossing their read.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use super::{KernelFileMetadata, MetaStoreError};

struct State {
    image: u64,
    generation: Option<u64>,
    entries: HashMap<String, KernelFileMetadata>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            image: 0,
            generation: Some(0),
            entries: HashMap::new(),
        }
    }
}

impl State {
    fn advance_generation(&mut self) -> bool {
        self.generation = self
            .generation
            .and_then(|generation| generation.checked_add(1));
        if self.generation.is_none() {
            self.entries.clear();
            false
        } else {
            true
        }
    }
}

#[derive(Default)]
pub(super) struct MetadataCache {
    state: parking_lot::RwLock<State>,
}

impl MetadataCache {
    pub(super) fn get_or_load(
        &self,
        path: &str,
        image_clock: &AtomicU64,
        load: impl FnOnce() -> Result<Option<KernelFileMetadata>, MetaStoreError>,
    ) -> Result<Option<KernelFileMetadata>, MetaStoreError> {
        let (image, generation) = loop {
            let state = self.state.read();
            let image = image_clock.load(Ordering::Acquire);
            if image == u64::MAX {
                drop(state);
                return load();
            }
            if state.image == image {
                if let Some(value) = state.entries.get(path) {
                    return Ok(Some(value.clone()));
                }
                break (image, state.generation);
            }
            drop(state);
            let mut state = self.state.write();
            let current = image_clock.load(Ordering::Acquire);
            if state.image != current {
                state.image = current;
                let retired = std::mem::take(&mut state.entries);
                drop(state);
                drop(retired);
            }
        };
        // Actor I/O runs outside the cache lock: apply notifications can keep
        // serving the actor while this read waits for its queued snapshot.
        let value = load()?;
        if let Some(value) = &value {
            self.fill_if_current(path, image, generation, value);
        }
        Ok(value)
    }

    #[inline(never)]
    fn fill_if_current(
        &self,
        path: &str,
        image: u64,
        generation: Option<u64>,
        value: &KernelFileMetadata,
    ) {
        let mut state = self.state.write();
        if generation.is_some() && state.generation == generation && state.image == image {
            state.entries.insert(path.into(), value.clone());
        }
    }

    pub(super) fn invalidate(&self, path: &str) {
        let mut state = self.state.write();
        if state.advance_generation() {
            state.entries.remove(path);
        }
    }

    pub(super) fn invalidate_where(&self, affected: impl Fn(&str) -> bool) {
        let mut state = self.state.write();
        if state.advance_generation() {
            state.entries.retain(|path, _| !affected(path));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{mpsc, Arc};
    use std::time::Duration;

    #[test]
    fn dropped_mount_releases_its_cache_while_the_zone_actor_stays_live() {
        let directory = tempfile::tempdir().unwrap();
        let manager = crate::ZoneManager::isolated(directory.path().to_str().unwrap()).unwrap();
        let zone = manager.create_zone("root").unwrap();
        let observers = zone.consensus_node().apply_observers_slot().unwrap();
        let baseline = observers.read().len();
        for index in 0..64 {
            let store = super::super::ZoneMetaStore::new(
                zone.consensus_node().clone(),
                manager.runtime_handle(),
                format!("/view-{index}"),
            );
            assert_eq!(observers.read().len(), baseline + 1);
            let cache = Arc::downgrade(&store.cache);
            drop(store);
            assert!(
                cache.upgrade().is_none(),
                "the live actor must release the retired mount's cache"
            );
            assert_eq!(observers.read().len(), baseline);
        }
        manager.shutdown();
    }

    #[test]
    fn deferred_mount_shares_one_subscription_across_concurrent_first_reads() {
        let directory = tempfile::tempdir().unwrap();
        let manager = crate::ZoneManager::isolated(directory.path().to_str().unwrap()).unwrap();
        let zone = manager.create_zone("root").unwrap();
        let observers = zone.consensus_node().apply_observers_slot().unwrap();
        let baseline = observers.read().len();
        let store = super::super::ZoneMetaStore::deferred_arc(
            manager.registry(),
            "root",
            manager.runtime_handle(),
            "/view".into(),
            "/".into(),
        );
        assert_eq!(observers.read().len(), baseline);
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let readers: Vec<_> = (0..8)
            .map(|_| {
                let store = store.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    assert!(store.get("/view/missing").unwrap().is_none());
                })
            })
            .collect();
        for reader in readers {
            reader.join().unwrap();
        }
        assert_eq!(observers.read().len(), baseline + 1);
        drop(store);
        assert_eq!(observers.read().len(), baseline);
        manager.shutdown();
    }

    #[test]
    fn late_reads_cannot_refill_an_invalidated_image() {
        enum Change {
            Row,
            Subtree,
            Snapshot,
        }
        for change in [Change::Row, Change::Subtree, Change::Snapshot] {
            let image_clock = Arc::new(AtomicU64::new(0));
            let cache = Arc::new(MetadataCache::default());
            let image = |value: &str| KernelFileMetadata {
                content_id: Some(value.into()),
                ..Default::default()
            };
            cache
                .get_or_load("/neighbor", &image_clock, || Ok(Some(image("unaffected"))))
                .unwrap();
            let (observed_tx, observed_rx) = mpsc::channel();
            let (resume_tx, resume_rx) = mpsc::channel();
            let reading = Arc::clone(&cache);
            let old_clock = Arc::clone(&image_clock);
            let old_read = std::thread::spawn(move || {
                reading
                    .get_or_load("/source", &old_clock, || {
                        let old = image("old");
                        observed_tx.send(()).unwrap();
                        resume_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        Ok(Some(old))
                    })
                    .unwrap()
            });
            observed_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            match change {
                Change::Row => cache.invalidate("/source"),
                Change::Subtree => {
                    cache.invalidate_where(|path| path == "/source" || path.starts_with("/source/"))
                }
                Change::Snapshot => image_clock.store(1, Ordering::Release),
            }
            cache
                .get_or_load("/source", &image_clock, || Ok(Some(image("new"))))
                .unwrap();
            resume_tx.send(()).unwrap();
            assert_eq!(
                old_read.join().unwrap().unwrap().content_id.as_deref(),
                Some("old")
            );
            let current = cache
                .get_or_load("/source", &image_clock, || {
                    panic!("new image must remain cached")
                })
                .unwrap()
                .unwrap();
            assert_eq!(current.content_id.as_deref(), Some("new"));
            let neighbor = cache
                .get_or_load("/neighbor", &image_clock, || {
                    assert!(
                        matches!(change, Change::Snapshot),
                        "ordinary changes preserve the neighbor"
                    );
                    Ok(None)
                })
                .unwrap();
            if matches!(change, Change::Snapshot) {
                assert!(neighbor.is_none());
            } else {
                assert_eq!(neighbor.unwrap().content_id.as_deref(), Some("unaffected"));
            }
        }
    }
}
