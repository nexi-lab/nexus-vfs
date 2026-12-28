use super::{Command, CommandResult, FullStateMachine, GuardedRecordMutation, SnapshotView};
use crate::raft::Result;
use crate::transport::proto::nexus::core::FileMetadata;
use kernel::vfs_router::AppliedMount;
use prost::Message;
use std::collections::BTreeMap;
use std::sync::Arc;

pub(crate) enum MountUpdate<'a> {
    Image(BTreeMap<String, AppliedMount>),
    Row {
        path: &'a str,
        target: Option<AppliedMount>,
    },
}

pub(crate) type MountSink = Arc<dyn Fn(MountUpdate<'_>) + Send + Sync>;

pub(super) fn is_declaration(row: &FileMetadata) -> bool {
    row.entry_type == i32::from(kernel::meta_store::DT_MOUNT) && !row.target_zone_id.is_empty()
}

pub(super) fn decode(
    value: &[u8],
) -> std::result::Result<Option<AppliedMount>, prost::DecodeError> {
    let row = FileMetadata::decode(value)?;
    Ok(
        is_declaration(&row)
            .then(|| AppliedMount::from_row(row.target_zone_id, row.target_subtree)),
    )
}

/// The path and bytes actually written by a successful metadata mutation.
fn applied_row<'a>(
    command: &'a Command,
    result: &'a CommandResult,
) -> Option<(&'a str, Option<&'a [u8]>)> {
    match (command, result) {
        (Command::ParentMount(_), CommandResult::ParentMount(outcome)) => outcome.applied_row(),

        (Command::SetMetadata { key, value }, CommandResult::Success)
        | (
            Command::CasSetMetadata { key, value, .. } | Command::CreateMetadata { key, value },
            CommandResult::CasResult { success: true, .. },
        ) => Some((key, Some(value))),
        (Command::DeleteMetadata { key }, CommandResult::Success)
        | (Command::AdjustCounter { key, .. }, CommandResult::Value(_)) => Some((key, None)),
        (
            Command::WriteVersionedMetadata { key, .. }
            | Command::RetireRecordGuard { key, .. }
            | Command::GuardedRecord {
                mutation: GuardedRecordMutation::ReplaceMetadata { key, .. },
                ..
            },
            CommandResult::ConditionalMetadata {
                committed: true,
                current,
            },
        ) => Some((key, current.value.as_deref())),
        // A successful RenameMetadata only moves file, directory and link rows.
        _ => None,
    }
}

impl super::AppliedEntry<'_> {
    /// Share the projection's success checks. A committed refusal, deletion
    /// or unrelated command cannot announce a published child.
    pub(crate) fn published_metadata_key(&self) -> Option<&str> {
        match applied_row(self.command, self.result) {
            Some((path, Some(_))) if path.starts_with('/') => Some(path),
            _ => None,
        }
    }
}

pub(super) fn publish_row(sink: &MountSink, command: &Command, result: &CommandResult) {
    if let Some((path, value)) = applied_row(command, result) {
        if path.starts_with('/') {
            let target = value.and_then(|row| decode(row).ok().flatten());
            notify(sink, MountUpdate::Row { path, target });
        }
    }
}

pub(super) fn notify(sink: &MountSink, update: MountUpdate<'_>) {
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sink(update))).is_err() {
        tracing::error!("mount observer panicked during publication");
    }
}

impl FullStateMachine {
    pub(crate) fn install_mount_sink(&self, sink: MountSink) -> Result<()> {
        let mut installed = self.mount_sink.write();
        let sink = installed.insert(sink);
        sink(MountUpdate::Image(self.mount_declarations()?));
        Ok(())
    }

    /// Ordinary readers share the state machine's read guard. Serialize their
    /// initial scans with observer installation and recheck after taking the lock.
    pub(crate) fn recover_mount_image(&self, needs_image: impl FnOnce() -> bool) -> Result<()> {
        let installed = self.mount_sink.write();
        if needs_image() {
            let sink = installed.as_ref().ok_or_else(|| {
                crate::raft::RaftError::InvalidState("mount observer is not installed".into())
            })?;
            sink(MountUpdate::Image(self.mount_declarations()?));
        }
        Ok(())
    }

    pub(super) fn mount_declarations(&self) -> Result<BTreeMap<String, AppliedMount>> {
        let mut found = BTreeMap::new();
        self.metadata.for_each_prefix(b"/", |key, value| {
            if let (Ok(key), Ok(Some(decl))) = (std::str::from_utf8(key), decode(value)) {
                found.insert(key.to_owned(), decl);
            }
            Ok(true)
        })?;
        Ok(found)
    }

    pub(super) fn snapshot_mounts(snapshot: &SnapshotView<'_>) -> BTreeMap<String, AppliedMount> {
        snapshot
            .metadata
            .iter()
            .filter(|(key, _)| key.starts_with('/'))
            .filter_map(|(key, bytes)| decode(bytes).ok().flatten().map(|decl| (key.clone(), decl)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raft::StateMachine;
    use crate::storage::RedbStore;

    #[test]
    fn conditional_and_batched_changes_match_the_installed_mount_image() {
        let db = RedbStore::open_temporary().unwrap();
        let mut sm = FullStateMachine::new(&db).unwrap();
        let observed = Arc::new(parking_lot::Mutex::new(BTreeMap::new()));
        let view = Arc::clone(&observed);
        sm.install_mount_sink(Arc::new(move |change| {
            let mut rows = view.lock();
            match change {
                MountUpdate::Image(image) => *rows = image,
                MountUpdate::Row {
                    path,
                    target: Some(decl),
                } => {
                    rows.insert(path.to_owned(), decl);
                }
                MountUpdate::Row { path, target: None } => {
                    rows.remove(path);
                }
            }
        }))
        .unwrap();
        let path = format!("{}/handbook", contracts::MANAGED_CONTENT_ROOT);
        let mount = FileMetadata {
            entry_type: i32::from(kernel::meta_store::DT_MOUNT),
            target_zone_id: "chapters".into(),
            ..Default::default()
        }
        .encode_to_vec();
        let ordinary = FileMetadata {
            size: 14,
            ..Default::default()
        }
        .encode_to_vec();
        let verified = |sm: &FullStateMachine, present: bool| {
            let durable = sm.mount_declarations().unwrap();
            assert_eq!(durable.contains_key(&path), present);
            assert_eq!(*observed.lock(), durable);
        };
        let conditional = |expected_version, value: Vec<u8>| Command::CasSetMetadata {
            key: path.clone(),
            expected_version,
            value,
        };
        let result = sm.apply(1, &conditional(0, mount.clone())).unwrap();
        assert!(matches!(
            result,
            CommandResult::CasResult { success: true, .. }
        ));
        verified(&sm, true);
        let result = sm.apply(2, &conditional(42, ordinary.clone())).unwrap();
        assert!(matches!(
            result,
            CommandResult::CasResult { success: false, .. }
        ));
        verified(&sm, true);
        let saved = sm.snapshot().unwrap();
        sm.apply_membership(3, &[Command::DeleteMetadata { key: path.clone() }])
            .unwrap();
        verified(&sm, false);
        sm.restore_snapshot(&saved).unwrap();
        verified(&sm, true);
        sm.apply(4, &conditional(0, ordinary)).unwrap();
        verified(&sm, false);

        // A fresh managed row has no version. The first replacement acquires one.
        let other = format!("{}/appendix", contracts::MANAGED_CONTENT_ROOT);
        let replace = Command::WriteVersionedMetadata {
            key: other.clone(),
            value: mount,
            expected: None,
            incarnation: [4; 16],
        };
        let outcome = sm.apply(5, &replace).unwrap();
        assert!(matches!(
            outcome,
            CommandResult::ConditionalMetadata {
                committed: true,
                ..
            }
        ));
        verified(&sm, false);
        assert!(observed.lock().contains_key(&other));
        let outcome = sm.apply(6, &replace).unwrap();
        assert!(matches!(
            outcome,
            CommandResult::ConditionalMetadata {
                committed: false,
                ..
            }
        ));
        verified(&sm, false);
    }
}
