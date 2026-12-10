//! Published routes observed on one stopped parent replica.
use super::{identity_key, NamespaceView, Parent};
use crate::raft::state_machine::{mount_rows, storage_admission, TREE_CONTROL_STATE};
use crate::raft::zone_persistence::ColdRead;
use crate::raft::{RaftError, RaftStorage, Result, ZonePersistence};
use crate::transport::proto::nexus::core::DirEntryType;
use crate::zone_manager::{decode_file_metadata, DT_MOUNT};
use serde::Serialize;
use uuid::Uuid;

#[derive(Serialize)]
pub struct PublishedMounts {
    zone: String,
    parent_id: Option<String>,
    local_applied_index: u64,
    local_commit_index: u64,
    local_last_log_index: u64,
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
    let zone = replica
        .zone_path()
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| RaftError::Storage("invalid parent zone directory name".into()))?;
    ColdRead::Audit.read(&replica.sm_path(), |txn| {
        // Holding the state-machine file lock across the log read pins the
        // namespace throughout inspection of both files.
        let disk = RaftStorage::inspect(&replica.raft_path())?;
        let view = NamespaceView::open(txn)?;
        let applied = view.applied_index()?;
        let commit = disk.state.hard_state.commit;
        if applied > commit || commit > disk.last_index {
            return Err(RaftError::Storage(format!(
                "inconsistent indices for '{zone}': applied {applied}, commit {commit}, last log {}",
                disk.last_index
            )));
        }
        if applied < commit {
            return Err(RaftError::InvalidState(format!(
                "'{zone}' has committed entries awaiting application (applied {applied}, local commit {commit}). \
                 Recover this replica through normal startup and retry the inspection after shutdown"
            )));
        }
        let rows = view
            .transaction()
            .open_table(redb::TableDefinition::new(TREE_CONTROL_STATE))
            .map_err(mount_rows::failed)?;
        let marker = rows.get(storage_admission::requirement_key().as_slice()).map_err(mount_rows::failed)?;
        storage_admission::StorageFormat::decode(marker.as_ref().map(|row| row.value()))?;
        let parent: Option<Parent> = mount_rows::read(&rows, &identity_key())?;
        if parent.as_ref().is_some_and(|p| p.zone != zone) {
            return Err(RaftError::Storage(format!(
                "stored parent identity differs from '{zone}'"
            )));
        }
        let mut mounts = Vec::new();
        view.visit_subtree("", |path, bytes| {
            let row = decode_file_metadata(bytes)
                .map_err(|e| RaftError::Storage(format!("decode '{zone}:{path}': {e}")))?;
            DirEntryType::try_from(row.entry_type).map_err(|_| RaftError::Storage(format!(
                "unknown entry type {} at '{zone}:{path}'", row.entry_type
            )))?;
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
            zone: zone.into(),
            parent_id: parent.map(|p| id(p.id)),
            local_applied_index: applied,
            local_commit_index: commit,
            local_last_log_index: disk.last_index,
            published_mounts: mounts,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raft::{Command, CommandResult, FullStateMachine, StateMachine};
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
                observed.local_applied_index,
                observed.local_commit_index,
                observed.local_last_log_index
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
