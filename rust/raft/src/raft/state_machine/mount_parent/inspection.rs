//! Published routes observed on one stopped parent replica.
use super::{identity_key, Parent};
use crate::raft::state_machine::{inspection, mount_references, mount_rows, volume_identity};
use crate::raft::{RaftError, Result, ZonePersistence};
use crate::zone_manager::DT_MOUNT;
use serde::Serialize;
use uuid::Uuid;

pub use inspection::replica::ReplicaImage as VerifiedMountReplica;

#[derive(Serialize)]
pub struct PublishedMounts {
    #[serde(flatten)]
    position: inspection::Position,
    parent_id: Option<String>,
    volume: Option<PhysicalVolume>,
    published_mounts: Vec<PublishedMount>,
}

#[derive(Serialize)]
struct PhysicalVolume {
    id: Uuid,
    retired: bool,
}

#[derive(Serialize)]
struct PublishedMount {
    path: String,
    target_zone: String,
    target_subtree: String,
    driver_declaration: bool,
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
    inspection::with_namespace(replica, published_mounts)
}

fn published_mounts(
    position: inspection::Position,
    view: &crate::raft::state_machine::namespace_view::NamespaceView,
    rows: &redb::ReadOnlyTable<&'static [u8], &'static [u8]>,
) -> Result<PublishedMounts> {
    let zone = position.zone.as_str();
    position.require_local_commit()?;
    let parent: Option<Parent> = mount_rows::read(rows, &identity_key())?;
    if parent.as_ref().is_some_and(|p| p.zone != zone) {
        return Err(RaftError::Storage(format!(
            "stored parent identity differs from '{zone}'"
        )));
    }
    let original = mount_rows::read::<[u8; 32]>(rows, &super::original_backup_key())?;
    if original.is_some() && parent.is_none() {
        return Err(RaftError::Storage(format!(
            "original mount backup without a parent in '{zone}'"
        )));
    }
    let mut mounts = Vec::new();
    inspection::visit_entries(zone, view, |path, bytes, row| {
        if row.entry_type != DT_MOUNT {
            return Ok(());
        }
        // Adoption owns only the selected paths. A sibling from the same
        // original parent can still have its routing row and no reservation.
        let selected = if original.is_some()
            && mount_rows::read::<u64>(rows, &super::slot_key(path))?.is_none()
        {
            None
        } else {
            view.published_slot(zone, path, &row.target_zone_id, bytes)?
        };
        let grant = selected.map(|slot| PublishedGrant {
            generation: slot.generation,
            target_id: id(slot.target.target),
            publication_id: slot.target.publication.map(id),
            release_pending: slot.pending.is_some(),
        });
        let route =
            kernel::vfs_router::AppliedMount::from_row(row.target_zone_id, row.target_subtree);
        let driver_declaration = route.is_driver_in(zone);
        let target = route.into_target();
        mounts.push(PublishedMount {
            path: path.into(),
            target_zone: target.zone,
            target_subtree: target.subtree,
            driver_declaration,
            metadata_blake3: blake3::hash(bytes).to_hex().to_string(),
            grant,
        });
        Ok(())
    })?;
    Ok(PublishedMounts {
        position,
        parent_id: parent.map(|parent| id(parent.id)),
        volume: volume_identity::physical_state_in(rows)?.map(|(id, open)| PhysicalVolume {
            id: Uuid::from_bytes(id),
            retired: !open,
        }),
        published_mounts: mounts,
    })
}

/// Independent observations of the stopped groups named by the custodian.
#[derive(Serialize)]
pub struct OriginalMountBackup {
    parent: PublishedMounts,
    target: OriginalMountTarget,
}

#[derive(Serialize)]
pub struct OriginalMountTarget {
    #[serde(flatten)]
    position: inspection::Position,
    pub physical_target: Option<Uuid>,
    reference_count: i64,
    #[serde(skip)]
    original_reference_count: i64,
}

impl OriginalMountBackup {
    pub fn require_recorded_references(&self) -> Result<()> {
        let routes = self.parent.published_mounts.len();
        if i64::try_from(routes).map_or(true, |count| count > self.target.original_reference_count)
        {
            return Err(RaftError::InvalidState(format!(
                "backup includes {routes} original routes from '{}' to '{}', but the target records {} mount references",
                self.parent.position.zone, self.target.position.zone, self.target.original_reference_count
            )));
        }
        Ok(())
    }
}

/// Authenticate the selected routes independently of the target's historical scalar count.
pub fn read_original_mount_backup(
    parent: &VerifiedMountReplica,
    target: &VerifiedMountReplica,
    paths: &std::collections::BTreeSet<String>,
) -> Result<OriginalMountBackup> {
    let target = target.original_mount_target()?;
    let parent = parent.original_mounts_to(&target.position.zone, paths)?;
    Ok(OriginalMountBackup { parent, target })
}

impl VerifiedMountReplica {
    /// Inspect the target at the committed position of this original image.
    pub fn original_mount_target(&self) -> Result<OriginalMountTarget> {
        self.inspect(|position, view, rows| {
            position.require_local_commit()?;
            if position.local_commit_index == 0 {
                return Err(RaftError::InvalidState(
                    "target has no committed history".into(),
                ));
            }
            let physical = volume_identity::physical_state_in(rows)?;
            if physical.is_some_and(|(_, open)| !open) {
                return Err(RaftError::InvalidState("the target was retired".into()));
            }
            Ok(OriginalMountTarget {
                position,
                physical_target: physical.map(|(target, _)| target).map(Uuid::from_bytes),
                reference_count: mount_references::link_count_in(view.transaction(), rows)?,
                original_reference_count: mount_references::original_link_count_in(
                    view.transaction(),
                )?,
            })
        })
    }

    /// Verify each selected original route in this parent at its committed position.
    pub fn original_mounts_to(
        &self,
        target_zone: &str,
        paths: &std::collections::BTreeSet<String>,
    ) -> Result<PublishedMounts> {
        let mut parent = self.inspect(published_mounts)?;
        if parent.parent_id.is_some() {
            return Err(RaftError::InvalidState(
                "parent namespace already established: use the original parent backup".into(),
            ));
        }
        parent
            .published_mounts
            .retain(|mount| paths.contains(&mount.path));
        if paths.is_empty() || paths.len() != parent.published_mounts.len() {
            return Err(RaftError::InvalidState(
                "original mount missing from the parent backup".into(),
            ));
        }
        for mount in &parent.published_mounts {
            if mount.driver_declaration || mount.grant.is_some() || mount.target_zone != target_zone
            {
                return Err(RaftError::InvalidState(format!(
                    "mount '{}' is not an unenrolled route to '{}'",
                    mount.path, target_zone
                )));
            }
        }
        Ok(parent)
    }
}

/// Verify the stopped target recorded enough references for these original routes.
pub fn inspect_original_mount_backup(
    parent: &VerifiedMountReplica,
    target: &VerifiedMountReplica,
    paths: &std::collections::BTreeSet<String>,
) -> Result<impl Serialize> {
    let pair = read_original_mount_backup(parent, target, paths)?;
    pair.require_recorded_references()?;
    Ok(pair)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raft::{Command, CommandResult, FullStateMachine, StateMachine};
    use crate::raft::{LogWrite, RaftConfig, RaftStorage, ZoneConsensus, ZoneConsensusDriver};
    use crate::storage::RedbStore;
    use raft::eraftpb::{Entry, HardState, Snapshot};
    use std::time::Duration;

    /// A stopped parent whose log holds `commands` from index 1, with what
    /// the tests below do to it between inspections.
    struct Stopped {
        _home: tempfile::TempDir,
        group: ZonePersistence,
    }

    impl Stopped {
        fn with_log(commands: &[&Command]) -> Self {
            let home = tempfile::tempdir().unwrap();
            let mut group = ZonePersistence::create(home.path(), "parent").unwrap();
            group.commit();
            let entries: Vec<_> = (1..)
                .zip(commands)
                .map(|(index, command)| Entry {
                    index,
                    term: 1,
                    data: Command::frame_log_data(index, &bincode::serialize(command).unwrap())
                        .into(),
                    ..Default::default()
                })
                .collect();
            let log = RaftStorage::open(group.raft_path()).unwrap();
            log.write(LogWrite::entries(&entries)).unwrap();
            Self { _home: home, group }
        }

        fn log(&self) -> RaftStorage {
            RaftStorage::open(self.group.raft_path()).unwrap()
        }

        fn commit(&self, index: u64) {
            self.log()
                .write(LogWrite::hard_state(&HardState {
                    term: 1,
                    commit: index,
                    ..Default::default()
                }))
                .unwrap();
        }

        /// Commit an entry that carries `data` where a command's bytes go.
        fn commit_data(&self, index: u64, data: &[u8]) {
            let entry = Entry {
                index,
                term: 1,
                data: data.to_vec().into(),
                ..Default::default()
            };
            self.log().write(LogWrite::entries(&[entry])).unwrap();
            self.commit(index);
        }

        fn store(&self, index: u64, command: &Command) {
            let store = RedbStore::open(self.group.sm_path()).unwrap();
            let mut sm = FullStateMachine::new(&store).unwrap();
            assert!(matches!(
                sm.apply(index, command).unwrap(),
                CommandResult::Success
            ));
        }

        /// The inventory's `(applied, commit)` and its number of mounts.
        fn inventory(&self) -> (u64, u64, usize) {
            let observed = inspect_published_mounts(&self.group).unwrap();
            (
                observed.position.local_applied_index,
                observed.position.local_commit_index,
                observed.published_mounts.len(),
            )
        }

        /// The inventory's refusal, and the applied index the file records
        /// report for the same image.
        fn awaited(&self) -> (String, u64) {
            let refusal = inspect_published_mounts(&self.group).err().unwrap();
            let source = inspection::visit_file_records(&self.group, |_| Ok(())).unwrap();
            let source = serde_json::to_value(source).unwrap();
            (
                refusal.to_string(),
                source["local_applied_index"].as_u64().unwrap(),
            )
        }
    }

    fn mount(path: &str) -> Command {
        Command::SetMetadata {
            key: path.into(),
            value: crate::zone_manager::encode_mount_metadata(path, "parent", "books", "/editions"),
        }
    }

    fn lock() -> Command {
        Command::AcquireLock {
            path: "/locked".into(),
            lock_id: "holder".into(),
            max_holders: 1,
            ttl_secs: 60,
            holder_info: String::new(),
            now_secs: 0,
        }
    }

    #[test]
    fn lock_commands_after_the_stored_index_leave_the_image_at_its_commit() {
        let (first, second, lock) = (mount("/first"), mount("/second"), lock());
        let stopped = Stopped::with_log(&[&first, &lock, &lock, &second, &lock]);
        stopped.store(1, &first);
        for commit in 1..=3 {
            stopped.commit(commit);
            assert_eq!(stopped.inventory(), (commit, commit, 1));
        }
        // The second mount is awaited behind the locks before it, and under
        // the lock after it.
        for commit in 4..=5 {
            stopped.commit(commit);
            let (refusal, applied) = stopped.awaited();
            assert!(
                refusal.contains(&format!("applied 1, local commit {commit}")),
                "{refusal}"
            );
            assert_eq!(applied, 1);
        }
        stopped.store(4, &second);
        assert_eq!(stopped.inventory(), (5, 5, 2));
        let source = inspection::visit_file_records(&stopped.group, |_| Ok(())).unwrap();
        let source = serde_json::to_value(source).unwrap();
        assert_eq!(source["local_applied_index"], 5);
        assert_eq!(source["local_commit_index"], 5);
        // A term's empty entry is awaited, and so is an entry whose command
        // this reader cannot decode: the store holds both once applied.
        let mut stored = 4;
        for (index, data) in [(6, vec![]), (7, vec![0xff; 12])] {
            stopped.commit_data(index, &data);
            let (refusal, applied) = stopped.awaited();
            assert!(
                refusal.contains(&format!("applied {stored}, local commit {index}")),
                "{refusal}"
            );
            assert_eq!(applied, stored);
            stopped.store(index, &Command::Noop);
            assert_eq!(stopped.inventory(), (index, index, 2));
            stored = index;
        }
    }

    #[test]
    fn lock_commands_the_log_no_longer_retains_are_awaited() {
        let (first, lock) = (mount("/first"), lock());
        let stopped = Stopped::with_log(&[&first, &lock, &lock]);
        stopped.store(1, &first);
        let mut cut = Snapshot::default();
        cut.mut_metadata().index = 2;
        cut.mut_metadata().term = 1;
        cut.mut_metadata().mut_conf_state().voters = vec![1];
        stopped.log().compact(&cut, 3).unwrap();
        stopped.commit(3);
        // Entry 2 is gone from the log, so nothing here shows it was a lock.
        let (refusal, applied) = stopped.awaited();
        assert!(refusal.contains("applied 1, local commit 3"), "{refusal}");
        assert_eq!(applied, 1);
        // A start restores the store from the snapshot, to the snapshot's index.
        stopped.store(2, &Command::Noop);
        assert_eq!(stopped.inventory(), (3, 3, 1));
    }

    type Voter = (
        ZoneConsensus<FullStateMachine>,
        ZoneConsensusDriver<FullStateMachine>,
    );

    /// The zone's only voter over the replica's own log and store.
    fn voter(group: &ZonePersistence) -> Voter {
        let storage = RaftStorage::open(group.raft_path()).unwrap();
        let store = RedbStore::open(group.sm_path()).unwrap();
        let config = RaftConfig {
            id: 1,
            ..Default::default()
        };
        ZoneConsensus::new(
            config,
            storage,
            FullStateMachine::new(&store).unwrap(),
            None,
        )
        .unwrap()
    }

    async fn drive(driver: &mut ZoneConsensusDriver<FullStateMachine>, done: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(60), async {
            while !done() {
                driver.process_messages();
                driver.advance().await.unwrap();
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_log_cut_at_a_lock_command_is_awaited_until_a_start_restores_the_store() {
        let home = tempfile::tempdir().unwrap();
        let mut group = ZonePersistence::create(home.path(), "parent").unwrap();
        group.commit();
        {
            let (node, mut driver) = voter(&group);
            driver.set_snapshot_threshold(4);
            drive(&mut driver, || {
                node.is_leader() && node.applied_index() == node.last_index()
            })
            .await;
            let caller = node.clone();
            let requests = tokio::spawn(async move {
                caller.propose(mount("/alias")).await.unwrap();
                for holder in 0..8 {
                    let lock = Command::AcquireLock {
                        path: format!("/locked-{holder}"),
                        lock_id: "holder".into(),
                        max_holders: 1,
                        ttl_secs: 60,
                        holder_info: String::new(),
                        now_secs: 0,
                    };
                    caller.propose(lock).await.unwrap();
                }
            });
            drive(&mut driver, || requests.is_finished()).await;
            requests.await.unwrap();
        }
        // The voter cut its log at a lock command: the entries after the
        // store's index are no longer there to be read.
        let refusal = inspect_published_mounts(&group).err().unwrap().to_string();
        assert!(refusal.contains("awaiting application"), "{refusal}");
        let source = inspection::visit_file_records(&group, |_| Ok(())).unwrap();
        let source = serde_json::to_value(source).unwrap();
        let log = RaftStorage::inspect(&group.raft_path()).unwrap();
        let commit = log.state.hard_state.commit;
        assert!(
            source["local_applied_index"].as_u64().unwrap() + 1 < log.first_index
                && log.first_index <= commit,
            "{source} first {}",
            log.first_index
        );
        // A start restores the store from the snapshot of the cut, to the
        // entry before the log's first. This one ends before its first
        // round, so it adds no entry: the lock commands the log retains are
        // all that follows.
        drop(voter(&group));
        let observed = inspect_published_mounts(&group).unwrap();
        assert_eq!(
            (
                observed.position.local_applied_index,
                observed.position.local_commit_index,
                observed.position.local_last_log_index
            ),
            (commit, commit, log.last_index)
        );
        assert_eq!(observed.published_mounts.len(), 1);
    }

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
        log.write(LogWrite::entries(&entries)).unwrap();
        log.write(LogWrite::hard_state(&HardState {
            term: 1,
            commit: 1,
            ..Default::default()
        }))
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
                observed.position.local_applied_index,
                observed.position.local_commit_index,
                observed.position.local_last_log_index
            ),
            (1, 1, 3)
        );
        assert_eq!(observed.published_mounts.len(), 1);
        assert_eq!(observed.published_mounts[0].target_subtree, "/editions");
        assert!(!observed.published_mounts[0].driver_declaration);
        assert_eq!(
            observed.published_mounts[0].metadata_blake3,
            blake3::hash(&image).to_hex().as_str()
        );
        let log = RaftStorage::open(group.raft_path()).unwrap();
        log.write(LogWrite::hard_state(&HardState {
            term: 1,
            commit: 2,
            ..Default::default()
        }))
        .unwrap();
        drop(log);
        let err = inspect_published_mounts(&group).err().unwrap();
        assert!(
            err.to_string().contains("applied 1, local commit 2"),
            "{err}"
        );
        let source = inspection::visit_file_records(&group, |_| Ok(())).unwrap();
        let source = serde_json::to_value(source).unwrap();
        assert_eq!(source["local_applied_index"], 1);
        assert_eq!(source["local_commit_index"], 2);
        let refusal = crate::raft::verify_file_backup(&group, None, Default::default())
            .err()
            .unwrap();
        assert!(
            refusal.to_string().contains("applied 1, local commit 2"),
            "{refusal}"
        );
        apply(2, "/broken", vec![0xff]);
        let err = inspect_published_mounts(&group).err().unwrap();
        assert!(err.to_string().contains("parent:/broken"), "{err}");
        let log = RaftStorage::open(group.raft_path()).unwrap();
        log.write(LogWrite::hard_state(&HardState {
            term: 1,
            commit: 4,
            ..Default::default()
        }))
        .unwrap();
        drop(log);
        let err = inspect_published_mounts(&group).err().unwrap();
        assert!(err.to_string().contains("inconsistent indices"), "{err}");
    }
}
