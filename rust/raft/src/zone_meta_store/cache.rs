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

enum CacheRead<T> {
    Hit(T),
    Load(Option<(u64, u64)>),
}

impl MetadataCache {
    fn probe<T>(
        &self,
        image_clock: &AtomicU64,
        lookup: impl Fn(&HashMap<String, KernelFileMetadata>) -> Option<T>,
    ) -> CacheRead<T> {
        loop {
            let state = self.state.read();
            let image = image_clock.load(Ordering::Acquire);
            if image == u64::MAX {
                return CacheRead::Load(None);
            }
            if state.image == image {
                return match lookup(&state.entries) {
                    Some(value) => CacheRead::Hit(value),
                    None => CacheRead::Load(state.generation.map(|generation| (image, generation))),
                };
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
        }
    }

    pub(super) fn get_or_load(
        &self,
        path: &str,
        image_clock: &AtomicU64,
        load: impl FnOnce() -> Result<Option<KernelFileMetadata>, MetaStoreError>,
    ) -> Result<Option<KernelFileMetadata>, MetaStoreError> {
        let stamp = match self.probe(image_clock, |entries| entries.get(path).cloned()) {
            CacheRead::Hit(row) => return Ok(Some(row)),
            CacheRead::Load(stamp) => stamp,
        };
        let value = load()?;
        if let Some(row) = &value {
            self.fill(stamp, std::iter::once((path, row)));
        }
        Ok(value)
    }

    pub(super) fn get_batch_or_load<'a>(
        &self,
        keys: impl ExactSizeIterator<Item = &'a str> + Clone,
        image_clock: &AtomicU64,
        load: impl FnOnce() -> Result<Vec<Option<KernelFileMetadata>>, MetaStoreError>,
    ) -> Result<Vec<Option<KernelFileMetadata>>, MetaStoreError> {
        let stamp = match self.probe(image_clock, |entries| {
            keys.clone()
                .map(|path| entries.get(path).map(|row| Some(row.clone())))
                .collect()
        }) {
            CacheRead::Hit(rows) => return Ok(rows),
            CacheRead::Load(stamp) => stamp,
        };
        let rows = load()?;
        if rows.len() != keys.len() {
            return Err(MetaStoreError::IOError("incomplete metadata batch".into()));
        }
        self.fill(
            stamp,
            keys.zip(&rows)
                .filter_map(|(key, row)| row.as_ref().map(|row| (key, row))),
        );
        Ok(rows)
    }

    #[inline(never)]
    fn fill<'a>(
        &self,
        stamp: Option<(u64, u64)>,
        rows: impl Iterator<Item = (&'a str, &'a KernelFileMetadata)>,
    ) {
        let Some((image, generation)) = stamp else {
            return;
        };
        let mut state = self.state.write();
        if state.generation == Some(generation) && state.image == image {
            for (path, row) in rows {
                state.entries.insert(path.into(), row.clone());
            }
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
    fn applied_changes_evict_every_spelling_of_the_mounted_root() {
        use super::super::{MetaStore, ZoneMetaStore};
        let directory = tempfile::tempdir().unwrap();
        let manager = crate::ZoneManager::isolated(directory.path().to_str().unwrap()).unwrap();
        let zone = manager.create_zone("root").unwrap();
        manager
            .runtime_handle()
            .block_on(zone.consensus_node().campaign())
            .unwrap();
        let reader = ZoneMetaStore::new_with_subtree(
            zone.consensus_node().clone(),
            manager.runtime_handle(),
            "/library".into(),
            "/shelf".into(),
        );
        let writer = ZoneMetaStore::new_with_subtree(
            zone.consensus_node().clone(),
            manager.runtime_handle(),
            "/current".into(),
            "/shelf".into(),
        );
        let save = |version| {
            writer
                .put(
                    "/current",
                    KernelFileMetadata {
                        path: "/current".into(),
                        entry_type: kernel::meta_store::DT_DIR,
                        version,
                        ..Default::default()
                    },
                )
                .unwrap()
        };
        save(1);
        let spellings = ["/library/".to_owned(), "/library".to_owned()];
        let revisions = || {
            reader
                .get_batch(&spellings)
                .unwrap()
                .into_iter()
                .map(|row| row.map(|meta| meta.version))
                .collect::<Vec<_>>()
        };
        assert_eq!(revisions(), vec![Some(1), Some(1)]);
        save(2);
        assert_eq!(reader.get("/library/").unwrap().unwrap().version, 2);
        assert_eq!(revisions(), vec![Some(2), Some(2)]);
        writer.delete("/current").unwrap();
        assert_eq!(revisions(), vec![None, None]);
        manager.shutdown();
    }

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
    fn delayed_batch_cannot_fill_a_newer_image_or_cache_a_missing_path() {
        let cache = Arc::new(MetadataCache::default());
        let clock = Arc::new(AtomicU64::new(0));
        let keys = ["/a", "/b", "/a"];
        let old_rows = vec![
            Some(KernelFileMetadata {
                size: 11,
                ..Default::default()
            }),
            None,
            Some(KernelFileMetadata {
                size: 11,
                ..Default::default()
            }),
        ];
        let new_rows: Vec<_> = [27, 13, 27]
            .map(|size| {
                Some(KernelFileMetadata {
                    size,
                    ..Default::default()
                })
            })
            .into();
        let (started, ready) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        std::thread::scope(|scope| {
            let old = scope.spawn(|| {
                cache
                    .get_batch_or_load(keys.into_iter(), &clock, move || {
                        started.send(()).unwrap();
                        paused.recv_timeout(Duration::from_secs(5)).unwrap();
                        Ok(old_rows)
                    })
                    .unwrap()
            });
            ready.recv_timeout(Duration::from_secs(5)).unwrap();
            clock.store(1, Ordering::Release);
            cache
                .get_batch_or_load(keys.into_iter(), &clock, || Ok(new_rows.clone()))
                .unwrap();
            resume.send(()).unwrap();
            assert!(old.join().unwrap()[1].is_none());
        });
        let result = cache
            .get_batch_or_load(keys.into_iter(), &clock, || {
                panic!("new image should be cached")
            })
            .unwrap();
        assert_eq!(
            result
                .iter()
                .map(|r| r.as_ref().unwrap().size)
                .collect::<Vec<_>>(),
            [27, 13, 27]
        );
        cache.invalidate("/b");
        let mut missing = new_rows.clone();
        missing[1] = None;
        assert!(cache
            .get_batch_or_load(keys.into_iter(), &clock, || Ok(missing))
            .unwrap()[1]
            .is_none());
        assert_eq!(
            cache
                .get_batch_or_load(keys.into_iter(), &clock, || Ok(new_rows))
                .unwrap()[1]
                .as_ref()
                .unwrap()
                .size,
            13
        );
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
