//! Published routes observed on one stopped parent replica.
use super::{identity_key, Parent};
use crate::raft::state_machine::inspection::{inspect_namespace, LocalReadPoint};
use crate::raft::state_machine::{mount_rows, TREE_CONTROL_STATE};
use crate::raft::{RaftError, Result, ZonePersistence};
use crate::zone_manager::DT_MOUNT;
use serde::Serialize;
use uuid::Uuid;

#[derive(Serialize)]
pub struct PublishedMounts {
    #[serde(flatten)]
    point: LocalReadPoint,
    parent_id: Option<String>,
    published_mounts: Vec<PublishedMount>,
}

#[derive(Serialize)]
struct PublishedMount {
    path: String,
    target_zone: String,
    target_subtree: String,
    metadata_blake3: String,
    grant: Option<PublishedGrant>,
}

#[derive(Serialize)]
struct PublishedGrant {
    generation: u64,
    target_id: String,
    publication_id: Option<String>,
    release_pending: bool,
}

fn id(bytes: [u8; 16]) -> String {
    Uuid::from_bytes(bytes).to_string()
}

/// Observe the namespace at this replica's durable commit. Another replica
/// can have a later commit.
pub fn inspect_published_mounts(replica: &ZonePersistence) -> Result<PublishedMounts> {
    inspect_namespace(replica, |point, view| {
        let zone = point.zone.as_str();
        let rows = view
            .transaction()
            .open_table(redb::TableDefinition::new(TREE_CONTROL_STATE))
            .map_err(mount_rows::failed)?;
        let parent: Option<Parent> = mount_rows::read(&rows, &identity_key())?;
        if parent.as_ref().is_some_and(|p| p.zone != zone) {
            return Err(RaftError::Storage(format!(
                "stored parent identity differs from '{zone}'"
            )));
        }
        let mut mounts = Vec::new();
        view.visit_entries(zone, |path, bytes, row| {
            if row.entry_type != DT_MOUNT {
                return Ok(());
            }
            let grant = view
                .published_slot(zone, path, &row.target_zone_id, bytes)?
                .map(|slot| PublishedGrant {
                    generation: slot.generation,
                    target_id: id(slot.target.target),
                    publication_id: slot.target.publication.map(id),
                    release_pending: slot.pending,
                });
            mounts.push(PublishedMount {
                path: path.into(),
                target_zone: row.target_zone_id,
                target_subtree: crate::zone_meta_store::subtree_or_whole_zone(&row.target_subtree),
                metadata_blake3: blake3::hash(bytes).to_hex().to_string(),
                grant,
            });
            Ok(())
        })?;
        Ok(PublishedMounts {
            point,
            parent_id: parent.map(|p| id(p.id)),
            published_mounts: mounts,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raft::{Command, CommandResult, FullStateMachine, RaftStorage, StateMachine};
    use crate::storage::RedbStore;
    use raft::eraftpb::{Entry, HardState};

    #[test]
    fn inventory_uses_the_local_commit_and_refuses_bad_indices_and_rows() {
        let home = tempfile::tempdir().unwrap();
        let mut group = ZonePersistence::create(home.path(), "parent").unwrap();
        group.commit();
        let log = RaftStorage::open(group.raft_path()).unwrap();
        let pending = Command::SetMetadata {
            key: "/pending".into(),
            value: crate::zone_manager::encode_mount_metadata("/pending", "parent", "other", "/"),
        };
        let mut entries: Vec<_> = (1..=3)
            .map(|index| Entry {
                index,
                term: 1,
                ..Default::default()
            })
            .collect();
        entries[2].data = Command::frame_log_data(3, &bincode::serialize(&pending).unwrap()).into();
        log.append(&entries).unwrap();
        log.set_hard_state(&HardState {
            term: 1,
            commit: 1,
            ..Default::default()
        })
        .unwrap();
        drop(log);
        let apply = |index: u64, key: &str, value: Vec<u8>| {
            let store = RedbStore::open(group.sm_path()).unwrap();
            let mut sm = FullStateMachine::new(&store).unwrap();
            assert!(matches!(
                sm.apply(
                    index,
                    &Command::SetMetadata {
                        key: key.into(),
                        value
                    }
                )
                .unwrap(),
                CommandResult::Success
            ));
        };
        let image =
            crate::zone_manager::encode_mount_metadata("/alias", "parent", "books", "/editions");
        apply(1, "/alias", image.clone());
        let observed = inspect_published_mounts(&group).unwrap();
        assert_eq!(
            (
                observed.point.local_applied_index,
                observed.point.local_commit_index,
                observed.point.local_last_log_index
            ),
            (1, 1, 3)
        );
        assert_eq!(observed.published_mounts.len(), 1);
        assert_eq!(observed.published_mounts[0].target_subtree, "/editions");
        assert_eq!(
            observed.published_mounts[0].metadata_blake3,
            blake3::hash(&image).to_hex().as_str()
        );
        let log = RaftStorage::open(group.raft_path()).unwrap();
        log.set_hard_state(&HardState {
            term: 1,
            commit: 2,
            ..Default::default()
        })
        .unwrap();
        drop(log);
        let err = inspect_published_mounts(&group).err().unwrap();
        assert!(
            err.to_string().contains("applied 1, local commit 2"),
            "{err}"
        );
        apply(2, "/broken", vec![0xff]);
        let err = inspect_published_mounts(&group).err().unwrap();
        assert!(err.to_string().contains("parent:/broken"), "{err}");
        let log = RaftStorage::open(group.raft_path()).unwrap();
        log.set_hard_state(&HardState {
            term: 1,
            commit: 4,
            ..Default::default()
        })
        .unwrap();
        drop(log);
        let err = inspect_published_mounts(&group).err().unwrap();
        assert!(err.to_string().contains("inconsistent indices"), "{err}");
    }
}
