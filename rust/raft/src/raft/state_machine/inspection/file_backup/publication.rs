//! Match a verified archive to its physical volume and current namespace.
use super::{verify_heads, BackupPages, VerifiedBackupFile};
use crate::raft::{
    mount_backup::MountBackup,
    mount_references::{Decision, Operation as MountOperation},
    state_machine::inspection::replica::ReplicaImage,
    FullStateMachine, RaftError, Result, ZonePersistence,
};
use std::{collections::BTreeMap, fs::File};
use uuid::Uuid;

pub struct FileBackupPublication {
    pub(in crate::raft) zone: String,
    source: MountBackup,
    physical_target: Option<Uuid>,
    manifest: [u8; 32],
    pub(in crate::raft) files: BTreeMap<String, VerifiedBackupFile>,
}

impl FileBackupPublication {
    pub fn prepare(
        replica: &ZonePersistence,
        physical_target: Option<Uuid>,
        files: BTreeMap<String, VerifiedBackupFile>,
    ) -> Result<Self> {
        let image = ReplicaImage::capture(replica, None)?;
        let (_, manifest) = verify_heads(physical_target, &files, |visit| {
            image.inspect(|position, view, rows| {
                super::super::regular_heads_at(position, view, rows, visit)
            })
        })?;
        Ok(Self {
            zone: image.zone().into(),
            source: image.backup(),
            physical_target,
            manifest,
            files,
        })
    }

    pub fn manifest_digest(&self) -> [u8; 32] {
        self.manifest
    }

    pub(in crate::raft) fn selection(
        &self,
        sm: &FullStateMachine,
        target: Uuid,
    ) -> Result<Option<Uuid>> {
        if sm.mount_target_for_declaration()? != Some((*target.as_bytes(), true)) {
            return Err(RaftError::InvalidState(
                "working volume has a different or retired physical target".into(),
            ));
        }
        if let Some(original) = self.physical_target {
            if original != target {
                return Err(RaftError::InvalidState(
                    "backup identifies a different physical target".into(),
                ));
            }
        } else {
            let enrollment = MountOperation::EnrollOriginal {
                target: *target.as_bytes(),
                backup: self.source.commitment(&self.zone),
            };
            if !sm
                .retained_mount_receipt(enrollment)?
                .is_some_and(|receipt| receipt.decision == Decision::Accepted)
            {
                return Err(RaftError::InvalidState(
                    "no committed target enrollment for these original backup databases".into(),
                ));
            }
        }
        match sm.file_publication_selection()? {
            Some(selection) if selection.manifest == self.manifest => {
                Ok(Some(Uuid::from_bytes(selection.lineage)))
            }
            Some(_) => Err(RaftError::InvalidState(
                "volume already publishes a different file manifest".into(),
            )),
            None => Ok(None),
        }
    }

    pub(in crate::raft) fn working_heads(
        &self,
        view: crate::raft::state_machine::namespace_view::NamespaceView,
    ) -> Result<BTreeMap<String, Vec<u8>>> {
        let table = view
            .transaction()
            .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
                crate::raft::state_machine::file_format::TABLE,
            ))
            .map_err(super::super::failed)?;
        if crate::raft::file_versions::has_attachment(&table)? {
            return Err(RaftError::InvalidState(
                "native exports are still attached".into(),
            ));
        }
        let mut heads = BTreeMap::new();
        super::super::visit_entries(&self.zone, &view, |path, bytes, row| {
            if row.entry_type == crate::zone_manager::DT_REG {
                if !self
                    .files
                    .get(path)
                    .is_some_and(|record| record.metadata == *blake3::hash(bytes).as_bytes())
                {
                    return Err(RaftError::InvalidState(format!(
                        "working file differs from backup at '{path}'"
                    )));
                }
                heads.insert(path.to_owned(), bytes.to_vec());
            }
            Ok(())
        })?;
        if heads.len() != self.files.len() {
            return Err(RaftError::InvalidState(
                "working file inventory differs from the backup".into(),
            ));
        }
        Ok(heads)
    }
}

impl VerifiedBackupFile {
    pub(in crate::raft) fn visit_pages(
        &self,
        file: File,
        mut submit: impl FnMut(u64, [u8; 32], Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        let failed =
            |error: std::io::Error| RaftError::Storage(format!("read verified backup: {error}"));
        let mut pages = BackupPages::open(file).map_err(failed)?;
        if pages.root != self.root || pages.size != self.size {
            return Err(RaftError::InvalidState(
                "backup body changed since verification".into(),
            ));
        }
        let mut bytes = Vec::new();
        while let Some((offset, next)) = pages.read_next(&mut bytes).map_err(failed)? {
            submit(offset, next, std::mem::take(&mut bytes))?;
        }
        Ok(())
    }
}
