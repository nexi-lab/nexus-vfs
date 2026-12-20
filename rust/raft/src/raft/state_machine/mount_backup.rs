//! Admission of original mount replicas from a custodian's stopped backup.
use super::mount_references::{target_state_in, Receipt};
use crate::raft::{
    FullStateMachine, RaftError, RaftStorage, Result, ZoneConsensus, ZonePersistence,
};
use crate::storage::RedbStore;
use redb::{backends::FileBackend, ReadableDatabase, StorageBackend};
use sha2::{Digest, Sha256};
use std::{fs::OpenOptions, path::Path};
use uuid::Uuid;

/// Digests of the exact log and state files from the same stopped backup cut.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MountBackup {
    pub raft_sha256: [u8; 32],
    pub state_sha256: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::raft) enum BackupRole {
    Parent,
    Target,
}

/// Exact custodian images must have a fully applied cut. A verified working
/// replica can have a committed suffix from an interrupted Raft application.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::raft) enum BackupImage {
    Original(MountBackup),
    Working(MountBackup),
}

mod parent;
mod staging;
pub use parent::{MountEnrollment, VerifiedMountParent};
pub use staging::{require_outside_backup, stage_original_mounts, PreparedMountReplica};

impl MountBackup {
    pub fn commitment(&self, zone: &str) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"nexus.mount-target.backup.v1\0")
            .chain_update(zone.as_bytes())
            .chain_update(self.raft_sha256)
            .chain_update(self.state_sha256)
            .finalize()
            .into()
    }
}

impl BackupImage {
    pub(in crate::raft) fn open_stores(
        self,
        replica: &ZonePersistence,
        zone: &str,
        node_id: u64,
        role: BackupRole,
    ) -> Result<(RaftStorage, RedbStore)> {
        replica.require_retained_backup()?;
        let history = RaftStorage::database_path(&replica.raft_path());
        let state_path = replica.sm_path();
        // Both hashes must match before redb can repair either file. The same locked
        // backends then pass into the running group without a reopen by pathname.
        let (Self::Original(bytes) | Self::Working(bytes)) = self;
        let log = verified_backend(&history, &bytes.raft_sha256)?;
        let state = verified_backend(&state_path, &bytes.state_sha256)?;
        let log = RedbStore::from_locked_backend(&history, log).map_err(storage)?;
        let state = RedbStore::from_locked_backend(&state_path, state).map_err(storage)?;
        let stopped =
            super::inspection::StoppedLog::read(&log.raw().begin_read().map_err(storage)?)?;
        if !stopped.disk().state.conf_state.voters.contains(&node_id) {
            return Err(RaftError::InvalidState(
                "original mount recovery requires a voter of the retained group".into(),
            ));
        }
        super::inspection::namespace_at(
            zone,
            state.raw().begin_read().map_err(storage)?,
            &stopped,
            |position, _, rows| {
                if matches!(self, Self::Original(_)) {
                    position.require_local_commit()?;
                }
                let lifecycle = target_state_in(rows)?;
                if position.local_commit_index == 0
                    || match role {
                        BackupRole::Target => lifecycle.is_some(),
                        BackupRole::Parent => lifecycle.is_some_and(|(_, open)| !open),
                    }
                {
                    return Err(RaftError::InvalidState(
                        "expected retained committed history suitable for mount enrollment".into(),
                    ));
                }
                Ok(())
            },
        )?;
        Ok((RaftStorage::new(log)?, state))
    }
}

fn storage(error: impl std::fmt::Display) -> RaftError {
    RaftError::Storage(format!("open original mount stores: {error}"))
}

fn verified_backend(path: &Path, expected: &[u8; 32]) -> Result<FileBackend> {
    let fail = |err: std::io::Error| storage(format!("{}: {err}", path.display()));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(fail)?;
    if !file.metadata().map_err(fail)?.is_file() {
        return Err(storage(format!(
            "expected a regular database file at {}",
            path.display()
        )));
    }
    // redb allows filesystems that report locking as unsupported. Require a working
    // exclusive lock on this file before redb takes its own lock and we read any bytes.
    file.try_lock()
        .map_err(|e| storage(format!("lock {}: {e}", path.display())))?;
    file.unlock().map_err(fail)?;
    let backend =
        FileBackend::new(file).map_err(|e| storage(format!("lock {}: {e}", path.display())))?;
    let len = backend.len().map_err(fail)?;
    if len == 0 {
        return Err(storage(format!("empty database at {}", path.display())));
    }
    let mut sha = Sha256::new();
    let mut buffer = vec![0; 128 * 1024];
    let mut offset = 0;
    while offset < len {
        let count = (len - offset).min(buffer.len() as u64) as usize;
        backend.read(offset, &mut buffer[..count]).map_err(fail)?;
        sha.update(&buffer[..count]);
        offset += count as u64;
    }
    if <[u8; 32]>::from(sha.finalize()) != *expected {
        return Err(storage(format!(
            "{} differs from its backup SHA-256",
            path.display()
        )));
    }
    Ok(backend)
}

/// Holds the live replica opened from the verified original files.
pub struct VerifiedMountTarget {
    node: ZoneConsensus<FullStateMachine>,
    backup: [u8; 32],
}

impl VerifiedMountTarget {
    pub(in crate::raft) fn new(node: ZoneConsensus<FullStateMachine>, backup: [u8; 32]) -> Self {
        Self { node, backup }
    }

    /// Register the physical target through the existing group with its original membership.
    pub async fn enroll(&self, target: Uuid) -> Result<Receipt> {
        if target.is_nil() {
            return Err(RaftError::Config(
                "an original target needs a nonzero identity".into(),
            ));
        }
        self.node
            .enroll_original_target(*target.as_bytes(), self.backup)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raft::{
        mount_references::{Decision, Operation},
        Command, ZoneRaftRegistry,
    };
    use std::time::Duration;

    async fn elect(node: &ZoneConsensus<FullStateMachine>) {
        let node = node.clone();
        assert!(
            tokio::task::spawn_blocking(move || node.wait_for_leader(Duration::from_secs(10)))
                .await
                .unwrap()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn original_target_enrollment_uses_the_verified_voter_and_survives_restart() {
        exercise_original_target(crate::raft::NewZone::Plain).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn identified_backup_refuses_another_id_before_selecting_readers() {
        exercise_original_target(crate::raft::NewZone::Identified).await;
    }

    async fn exercise_original_target(origin: crate::raft::NewZone) {
        let home = tempfile::tempdir().unwrap();
        let root = home.path();
        let registry = || {
            let registry = ZoneRaftRegistry::new(root.into(), 7);
            registry.allow_storage_upgrade();
            registry
        };
        let zone = contracts::ROOT_ZONE_ID;
        let rt = tokio::runtime::Handle::current();
        let previous = registry();
        let member = previous.create_zone_with(zone, &rt, origin).unwrap();
        elect(&member).await;
        member
            .propose(Command::SetMetadata {
                key: "/historical".into(),
                value: b"original content".to_vec(),
            })
            .await
            .unwrap();
        drop(member);
        previous.shutdown().released().await;
        drop(previous);
        let disk = ZonePersistence::open(root, zone).unwrap();
        let log = RaftStorage::database_path(&disk.raft_path());
        let hash = |path: &Path| <[u8; 32]>::from(Sha256::digest(std::fs::read(path).unwrap()));
        let backup = MountBackup {
            raft_sha256: hash(&log),
            state_sha256: hash(&disk.sm_path()),
        };
        let current = registry();
        for wrong in [
            MountBackup {
                raft_sha256: [0; 32],
                ..backup
            },
            MountBackup {
                state_sha256: [0; 32],
                ..backup
            },
        ] {
            assert!(current
                .open_verified_mount_target(zone, wrong, &rt)
                .is_err());
            assert!(current.get_node(zone).is_none());
            assert_eq!(hash(&log), backup.raft_sha256);
            assert_eq!(hash(&disk.sm_path()), backup.state_sha256);
        }
        let source = super::super::inspection::replica::ReplicaImage::read(
            &disk,
            backup.raft_sha256,
            backup.state_sha256,
        )
        .unwrap();
        let founding = source.original_mount_target().unwrap().physical_target;
        assert_eq!(
            founding.is_some(),
            origin == crate::raft::NewZone::Identified
        );
        let target = founding.unwrap_or_else(Uuid::now_v7);
        let original = Operation::EnrollOriginal {
            target: *target.as_bytes(),
            backup: backup.commitment(zone),
        };
        let verified = current
            .open_verified_mount_target(zone, backup, &rt)
            .unwrap();
        let live = current.get_node(zone).unwrap();
        elect(&live).await;
        assert!(current
            .open_verified_mount_target(zone, backup, &rt)
            .is_err());
        assert!(live.commit_mount_reference(original).await.is_err());
        if founding.is_some() {
            let before = live.last_index();
            let request = Operation::Found {
                target: *target.as_bytes(),
            };
            let outcome = live.commit_mount_reference(request).await;
            assert!(
                outcome.is_err(),
                "a founding UUID cannot certify an empty mount ledger: {outcome:?}"
            );
            assert_eq!(live.last_index(), before);
            assert!(!live.mount_reference_reader_prepared());
            let wrong = verified.enroll(Uuid::now_v7()).await.unwrap_err();
            assert!(
                wrong
                    .to_string()
                    .contains("original target identity differs"),
                "{wrong}"
            );
            assert_eq!(live.last_index(), before);
            assert!(!live.mount_reference_reader_prepared());
        }
        let receipt = verified.enroll(target).await.unwrap();
        assert_eq!(receipt.operation, original);
        assert_eq!(receipt.decision, Decision::Accepted);
        assert_eq!(verified.enroll(target).await.unwrap(), receipt);
        drop(verified);
        drop(live);
        current.shutdown().released().await;
        drop(current);

        let restarted = registry();
        let live = restarted.open_persisted_zone(zone, &rt).unwrap();
        elect(&live).await;
        assert_eq!(
            live.read_mount_reference_receipt(original).await.unwrap(),
            Some(receipt)
        );
        assert_eq!(
            live.read_linearizable(|sm| sm.get_metadata("/historical"))
                .await
                .unwrap()
                .unwrap(),
            Some(b"original content".to_vec())
        );
        let close = Operation::Retire {
            target: *target.as_bytes(),
            operation: [3; 16],
        };
        assert_eq!(
            live.commit_mount_reference(close).await.unwrap().decision,
            Decision::OriginalReferencesUnresolved
        );
        drop(live);
        restarted.shutdown().released().await;
    }
}
