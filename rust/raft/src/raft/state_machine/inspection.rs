//! Read-only inspection of an applied namespace on one stopped replica.
use super::{
    file_format, mount_parent::NamespaceView, mount_rows, storage_admission, TREE_CONTROL_STATE,
};
use crate::raft::{zone_persistence::ColdRead, RaftError, RaftStorage, Result, ZonePersistence};
use crate::transport::proto::nexus::core::{DirEntryType, FileMetadata};
use crate::zone_manager::{decode_file_metadata, DT_REG};
use redb::TableDefinition;
use serde::Serialize;

#[derive(Serialize)]
pub struct LocalReadPoint {
    pub zone: String,
    pub local_applied_index: u64,
    pub local_commit_index: u64,
    pub local_last_log_index: u64,
}

pub(super) fn inspect_namespace<T>(
    replica: &ZonePersistence,
    inspect: impl FnOnce(LocalReadPoint, &NamespaceView) -> Result<T>,
) -> Result<T> {
    let zone = replica
        .zone_path()
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| RaftError::Storage("invalid zone directory name".into()))?;
    ColdRead::Audit.read(&replica.sm_path(), |txn| {
        // Keep the state-machine lock while reading the companion log.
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
            .open_table(TableDefinition::<&[u8], &[u8]>::new(TREE_CONTROL_STATE))
            .map_err(mount_rows::failed)?;
        let marker = rows
            .get(storage_admission::requirement_key().as_slice())
            .map_err(mount_rows::failed)?;
        storage_admission::StorageFormat::decode(marker.as_ref().map(|row| row.value()))?;
        let point = LocalReadPoint {
            zone: zone.into(),
            local_applied_index: applied,
            local_commit_index: commit,
            local_last_log_index: disk.last_index,
        };
        inspect(point, &view)
    })
}

impl NamespaceView {
    pub(super) fn visit_entries(
        &self,
        zone: &str,
        mut visit: impl FnMut(&str, &[u8], FileMetadata) -> Result<()>,
    ) -> Result<()> {
        self.visit_subtree("", |path, bytes| {
            let row = decode_file_metadata(bytes)
                .map_err(|e| RaftError::Storage(format!("decode '{zone}:{path}': {e}")))?;
            DirEntryType::try_from(row.entry_type).map_err(|_| {
                RaftError::Storage(format!(
                    "unknown entry type {} at '{zone}:{path}'",
                    row.entry_type
                ))
            })?;
            visit(path, bytes, row)
        })
    }
}

#[derive(Serialize)]
pub struct ExternalFileHead {
    pub path: String,
    pub size: i64,
    pub last_writer_address: Option<String>,
}

/// Visit the opaque backend references of ordinary file heads. A selected
/// Raft publication has its own body namespace and yields only its lineage.
pub fn inspect_file_origins(
    replica: &ZonePersistence,
    mut external: impl FnMut(String, ExternalFileHead),
) -> Result<(LocalReadPoint, Option<uuid::Uuid>)> {
    inspect_namespace(replica, |point, view| {
        let publication = match view
            .transaction()
            .open_table(TableDefinition::<&[u8], &[u8]>::new(file_format::TABLE))
        {
            Ok(rows) => rows
                .get(file_format::ZONE_PUBLICATION)
                .map_err(mount_rows::failed)?
                .map(|row| file_format::FileActivation::decode(row.value()))
                .transpose()?
                .map(|active| uuid::Uuid::from_bytes(active.lineage)),
            Err(redb::TableError::TableDoesNotExist(_)) => None,
            Err(e) => return Err(mount_rows::failed(e)),
        };
        if publication.is_none() {
            view.visit_entries(&point.zone, |path, _, row| {
                if row.entry_type == DT_REG {
                    external(
                        row.content_id,
                        ExternalFileHead {
                            path: path.to_owned(),
                            size: row.size,
                            last_writer_address: (!row.last_writer_address.is_empty())
                                .then_some(row.last_writer_address),
                        },
                    );
                }
                Ok(())
            })?;
        }
        Ok((point, publication))
    })
}
