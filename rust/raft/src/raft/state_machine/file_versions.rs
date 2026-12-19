#[cfg(test)]
use super::file_format::TABLE;
use super::file_format::{failed, FILE_FORMAT, ZONE_PUBLICATION};
pub use super::file_format::{
    BodyRef, FileAttributePatch, ImportPage, NativeEntry, NativeExport, NativeSelection, Operation,
};
use super::{CommandResult, FullStateMachine};
use crate::raft::Result;
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

pub mod journal;
pub const PAGE: usize = 256 * 1024;
pub(super) mod body;
mod reclaim;
mod restore;

mod activation;
mod attributes;
pub(super) mod namespace;
pub use activation::ImportManifest;
mod import;
mod native_export;
pub(super) use native_export::has_attachment;
#[cfg(feature = "file-publication-test-support")]
pub use native_export::NativeExportState;

#[derive(Serialize, Deserialize)]
enum Object {
    Published {
        size: u64,
        stage: u64,
    },
    Importing {
        stage: u64,
        prefix: u64,
        size: u64,
        next_page_hash: [u8; 32],
    },
}

impl Object {
    fn encode(&self) -> Result<Vec<u8>> {
        bincode::serialize(self).map_err(failed)
    }
    fn decode(raw: &[u8]) -> Result<Self> {
        bincode::deserialize(raw).map_err(failed)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Receipt {
    pub previous: Option<Vec<u8>>,
    pub selected: Vec<u8>,
}

fn header(stage: u64) -> Vec<u8> {
    format!("v/{stage:016x}").into_bytes()
}
fn page(stage: u64, offset: u64) -> Vec<u8> {
    format!("p/{stage:016x}/{offset:016x}").into_bytes()
}
fn refuse(reason: &str) -> CommandResult {
    CommandResult::Error(reason.into())
}
fn encode_header(size: u64, reclaim_prefix: u64) -> [u8; 16] {
    let mut row = [0; 16];
    row[..8].copy_from_slice(&size.to_be_bytes());
    row[8..].copy_from_slice(&reclaim_prefix.to_be_bytes());
    row
}
fn decode_header(row: &[u8]) -> Result<(u64, u64)> {
    let value: &[u8; 16] = row.try_into().map_err(failed)?;
    Ok((
        u64::from_be_bytes(value[..8].try_into().unwrap()),
        u64::from_be_bytes(value[8..].try_into().unwrap()),
    ))
}
pub fn object_id(stage: u64, revision: u64) -> String {
    format!("file-version/{stage}/{revision}")
}
fn object(id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(2 + id.len());
    key.extend_from_slice(b"o/");
    key.extend_from_slice(id.as_bytes());
    key
}

fn available_id(rows: &redb::Table<'_, &[u8], &[u8]>, stage: u64, index: u64) -> Result<String> {
    let base = object_id(stage, index);
    let mut id = base.clone();
    let mut suffix = 0u64;
    while rows.get(object(&id).as_slice()).map_err(failed)?.is_some()
        || body::has_import(rows, &id)?
    {
        suffix = suffix
            .checked_add(1)
            .ok_or_else(|| failed("object ID exhausted"))?;
        id = format!("{base}~{suffix}");
    }
    Ok(id)
}

struct FileSelection {
    receipt: Receipt,
    previous_root: Option<body::Root>,
    selected_root: Option<body::Root>,
}

fn advance_file_version(
    selected: &mut crate::transport::proto::nexus::core::FileMetadata,
    previous: Option<&crate::transport::proto::nexus::core::FileMetadata>,
) -> std::result::Result<(), CommandResult> {
    selected.gen = previous
        .map_or(0, |m| m.gen)
        .checked_add(1)
        .ok_or_else(|| refuse("file generation exhausted"))?;
    selected.version = previous
        .map_or(0, |m| m.version as u32)
        .checked_add(1)
        .ok_or_else(|| refuse("file version exhausted"))? as i32;
    Ok(())
}

impl FullStateMachine {
    fn commit_file_selection(
        &self,
        txn: &redb::WriteTransaction,
        rows: &mut redb::Table<'_, &[u8], &[u8]>,
        index: u64,
        key: &str,
        selection: FileSelection,
        recorder: journal::Recorder<'_>,
    ) -> Result<CommandResult> {
        let FileSelection {
            receipt,
            previous_root,
            selected_root,
        } = selection;
        self.refresh_tracked_version(txn, key)?;
        txn.open_table(TableDefinition::<&[u8], &[u8]>::new(self.metadata.name()))
            .map_err(failed)?
            .insert(key.as_bytes(), receipt.selected.as_slice())
            .map_err(failed)?;
        if previous_root != selected_root {
            let binding = body::binding(key);
            if let Some(root) = selected_root {
                rows.insert(binding.as_slice(), root.as_slice())
                    .map_err(failed)?;
            } else {
                rows.remove(binding.as_slice()).map_err(failed)?;
            }
        }
        recorder.record(
            rows,
            index,
            receipt.previous.as_deref(),
            Some(&receipt.selected),
            (previous_root, selected_root),
        )?;
        Ok(CommandResult::Value(
            bincode::serialize(&receipt).map_err(failed)?,
        ))
    }

    pub(crate) fn raft_publication_active(&self) -> Result<bool> {
        Ok(self.file_versions.get(ZONE_PUBLICATION)?.is_some())
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn file_publication_lineage(&self) -> Result<Option<[u8; 16]>> {
        Ok(self
            .file_publication_selection()?
            .map(|selection| selection.lineage))
    }

    #[cfg(all(feature = "grpc", has_protos))]
    pub(in crate::raft::state_machine) fn file_publication_selection(
        &self,
    ) -> Result<Option<super::file_format::FileActivation>> {
        self.file_versions
            .get(ZONE_PUBLICATION)?
            .map(|row| super::file_format::FileActivation::decode(&row))
            .transpose()
    }

    #[cfg(test)]
    fn prepare_format_fixture(&self) {
        let txn = self.file_versions.raw_db().begin_write().unwrap();
        self.enable_file_format(&txn).unwrap();
        txn.commit().unwrap();
    }

    pub(super) fn enable_file_format(&self, txn: &redb::WriteTransaction) -> Result<CommandResult> {
        let mut table = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(
                self.file_versions.name(),
            ))
            .map_err(failed)?;
        table
            .insert(FILE_FORMAT, [1u8].as_slice())
            .map_err(failed)?;
        Ok(CommandResult::Success)
    }

    pub(super) fn apply_file_version(
        &self,
        txn: &redb::WriteTransaction,
        index: u64,
        op: &Operation,
    ) -> Result<CommandResult> {
        let def = TableDefinition::<&[u8], &[u8]>::new(self.file_versions.name());
        let mut rows = txn.open_table(def).map_err(failed)?;
        if rows
            .get(FILE_FORMAT)
            .map_err(failed)?
            .as_ref()
            .map(|r| r.value())
            != Some([1u8].as_slice())
        {
            return Err(failed("file command has no committed format declaration"));
        }
        let active = rows.get(ZONE_PUBLICATION).map_err(failed)?.is_some();
        match op {
            Operation::ActivatePublication(_) | Operation::ReclaimNative(_) => {}
            Operation::SelectNativeExport { .. } | Operation::ObserveNative { .. } if active => {
                return Ok(refuse(
                    "native discovery has closed for replicated publication",
                ));
            }
            Operation::SelectNativeExport { .. } | Operation::ObserveNative { .. } => {}
            Operation::ImportPage(_) if active => {
                return Ok(refuse("file import has already closed"))
            }
            Operation::ImportPage(_) => {}
            _ if !active => return Ok(refuse("replicated file publication is not active")),
            _ => {}
        }
        match op {
            Operation::ReclaimNative(export) => native_export::reclaim(&mut rows, index, export),
            Operation::ObserveNative {
                export,
                selected,
                path,
                entry,
            } => self.observe_native(txn, &mut rows, export, selected, path, entry),
            Operation::SelectNativeExport {
                export,
                expected_revision,
                request,
                attached,
            } => native_export::select(
                &mut rows,
                index,
                export,
                *expected_revision,
                *request,
                *attached,
            ),
            Operation::RestoreJournalBody(restore) => {
                self.restore_journal_body(txn, &mut rows, index, restore)
            }
            Operation::ReclaimStage {
                stage,
                observed_size,
            } => reclaim::unpublished(&mut rows, *stage, *observed_size),
            Operation::OpenParticipant(owner) => journal::open(&mut rows, owner),
            Operation::Rename { from, to, event } => self.move_namespace(
                txn,
                from,
                to,
                super::metadata_rename::RenameMode::Replicated {
                    journal: &mut rows,
                    index,
                    event,
                },
            ),
            Operation::CommitParticipant(owner) => journal::commit(&mut rows, owner),
            Operation::ActivatePublication(activation) => {
                self.activate_files(txn, &mut rows, activation)
            }
            Operation::Start(bytes) => {
                if bytes.len() > PAGE {
                    return Ok(refuse("extent exceeds page size"));
                }
                let key = header(index);
                if rows.get(key.as_slice()).map_err(failed)?.is_some() {
                    return Err(failed("reused stage ID"));
                }
                rows.insert(
                    key.as_slice(),
                    encode_header(bytes.len() as u64, 0).as_slice(),
                )
                .map_err(failed)?;
                if !bytes.is_empty() {
                    rows.insert(page(index, 0).as_slice(), bytes.as_slice())
                        .map_err(failed)?;
                }
                Ok(CommandResult::Value(index.to_be_bytes().to_vec()))
            }
            Operation::Extend {
                stage,
                offset,
                bytes,
            } => {
                let key = header(*stage);
                let current = rows
                    .get(key.as_slice())
                    .map_err(failed)?
                    .map(|v| decode_header(v.value()))
                    .transpose()?;
                if current != Some((*offset, 0))
                    || *offset == 0
                    || offset % PAGE as u64 != 0
                    || bytes.is_empty()
                    || bytes.len() > PAGE
                {
                    return Ok(refuse("extent does not extend this open version"));
                }
                let Some(end) = offset.checked_add(bytes.len() as u64) else {
                    return Ok(refuse("file too large"));
                };
                rows.insert(page(*stage, *offset).as_slice(), bytes.as_slice())
                    .map_err(failed)?;
                rows.insert(key.as_slice(), encode_header(end, 0).as_slice())
                    .map_err(failed)?;
                Ok(CommandResult::Success)
            }
            Operation::Publish {
                key,
                attributes,
                stage,
                size,
                expected,
                change,
            } => {
                let recorder =
                    match journal::admit(&rows, key, change, journal::FileChangeKind::Write)? {
                        Ok(recorder) => recorder,
                        Err(refused) => return Ok(refused),
                    };
                use crate::transport::proto::nexus::core::FileMetadata;
                use prost::Message;
                let mut selected = match FileMetadata::decode(attributes.as_slice()) {
                    Ok(m)
                        if m.entry_type == kernel::meta_store::DT_REG as i32
                            && key.starts_with('/')
                            && m.path == *key =>
                    {
                        m
                    }
                    _ => return Ok(refuse("invalid regular file attributes")),
                };
                if *size > i64::MAX as u64 {
                    return Ok(refuse("file too large"));
                }
                let vkey = header(*stage);
                let stored = rows
                    .get(vkey.as_slice())
                    .map_err(failed)?
                    .map(|v| decode_header(v.value()))
                    .transpose()?;
                if stored != Some((*size, 0)) {
                    return Ok(refuse("version incomplete or already published"));
                }
                let previous = self.metadata_in_txn(txn, key)?;
                if previous.is_none() && !self.can_place_entry(txn, key, false)? {
                    return Ok(refuse(
                        "regular file conflicts with the namespace hierarchy",
                    ));
                }
                let old = previous
                    .as_deref()
                    .map(FileMetadata::decode)
                    .transpose()
                    .map_err(failed)?;
                if old
                    .as_ref()
                    .is_some_and(|m| m.entry_type != kernel::meta_store::DT_REG as i32)
                {
                    return Ok(refuse("published target is not a regular file"));
                }
                let previous_root = body::bound(&rows, key)?;
                if expected.as_ref().is_some_and(|reference| {
                    old.as_ref().map(|meta| &meta.content_id) != Some(&reference.id)
                        || previous_root != reference.imported
                }) {
                    return Ok(refuse("file changed during partial write"));
                }
                if let Err(refused) = advance_file_version(&mut selected, old.as_ref()) {
                    return Ok(refused);
                }
                selected.size = *size as i64;
                selected.content_id = available_id(&rows, *stage, index)?;
                if let Some(m) = &old {
                    if !m.created_at.is_empty() {
                        selected.created_at.clone_from(&m.created_at);
                    }
                    selected.owner_id.clone_from(&m.owner_id);
                }
                rows.insert(
                    object(&selected.content_id).as_slice(),
                    Object::Published {
                        size: *size,
                        stage: *stage,
                    }
                    .encode()?
                    .as_slice(),
                )
                .map_err(failed)?;
                rows.remove(vkey.as_slice()).map_err(failed)?;
                let selected = match (&previous, &old) {
                    (Some(raw), Some(row)) => {
                        let mut tags = vec![4, 5, 8, 9, 16, 18];
                        if row.created_at.is_empty() {
                            tags.push(7);
                        }
                        super::metadata_image::replace_fields(
                            raw,
                            &selected.encode_to_vec(),
                            &tags,
                        )?
                    }
                    _ => selected.encode_to_vec(),
                };
                self.commit_file_selection(
                    txn,
                    &mut rows,
                    index,
                    key,
                    FileSelection {
                        receipt: Receipt { previous, selected },
                        previous_root,
                        selected_root: None,
                    },
                    recorder,
                )
            }
            Operation::Unlink { key, change } => {
                let recorder =
                    match journal::admit(&rows, key, change, journal::FileChangeKind::Unlink)? {
                        Ok(recorder) => recorder,
                        Err(refused) => return Ok(refused),
                    };
                use crate::transport::proto::nexus::core::FileMetadata;
                use prost::Message;
                let def = TableDefinition::<&[u8], &[u8]>::new(self.metadata.name());
                let mut metadata = txn.open_table(def).map_err(failed)?;
                let previous = metadata
                    .get(key.as_bytes())
                    .map_err(failed)?
                    .map(|row| row.value().to_vec());
                if let Some(raw) = &previous {
                    let row = FileMetadata::decode(raw.as_slice()).map_err(failed)?;
                    if row.entry_type != kernel::meta_store::DT_REG as i32 {
                        return Ok(refuse("published target is not a regular file"));
                    }
                    self.refresh_tracked_version(txn, key)?;
                    metadata.remove(key.as_bytes()).map_err(failed)?;
                    let previous_root = body::take_binding(&mut rows, key)?;
                    recorder.record(&mut rows, index, Some(raw), None, (previous_root, None))?;
                }
                Ok(CommandResult::Value(
                    bincode::serialize(&previous).map_err(failed)?,
                ))
            }
            Operation::SetAttributes(patch, change) => {
                self.set_file_attributes_in_txn(txn, &mut rows, index, patch, change)
            }
            Operation::ImportPage(input) => self.import_page(txn, &mut rows, index, input),
        }
    }

    pub(crate) fn selected_file_view(&self) -> Result<Option<FileView>> {
        let view = self.file_view()?;
        let active = view
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&view.table_name))
            .map_err(failed)?
            .get(ZONE_PUBLICATION)
            .map_err(failed)?
            .is_some();
        Ok(active.then_some(view))
    }

    pub(crate) fn file_view(&self) -> Result<FileView> {
        Ok(FileView {
            txn: self.file_versions.raw_db().begin_read().map_err(failed)?,
            table_name: self.file_versions.name().to_owned(),
            metadata: self.metadata.name().to_owned(),
        })
    }
}

pub struct FileView {
    txn: redb::ReadTransaction,
    table_name: String,
    metadata: String,
}

impl FileView {
    #[cfg(any(test, feature = "file-publication-test-support"))]
    pub fn journal_entries(&self, owner: &journal::Id) -> Result<Vec<journal::Entry>> {
        let rows = self
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.table_name))
            .map_err(failed)?;
        journal::entries(&rows, owner)
    }

    #[cfg(any(test, feature = "file-publication-test-support"))]
    pub fn objects_and_stages(&self) -> Result<(usize, usize, usize)> {
        let rows = self
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.table_name))
            .map_err(failed)?;
        let mut counts = (0, 0, 0);
        for row in rows.iter().map_err(failed)? {
            let (key, value) = row.map_err(failed)?;
            match key.value().first() {
                Some(b'h') => {}
                Some(b'i' | b'o') => match Object::decode(value.value())? {
                    Object::Published { .. } => counts.0 += 1,
                    Object::Importing { .. } => counts.1 += 1,
                },
                Some(b'v') => counts.1 += 1,
                Some(b'p') => counts.2 += 1,
                _ if matches!(key.value(), FILE_FORMAT | ZONE_PUBLICATION) => {}
                _ if key.value().starts_with(b"journal/")
                    || key.value().starts_with(b"native/") => {}
                _ => return Err(failed("unknown file row")),
            }
        }
        Ok(counts)
    }

    pub(crate) fn has_children(&self, path: &str) -> Result<bool> {
        super::has_metadata_children_in(&self.txn, &self.metadata, path)
    }

    pub(crate) fn list_metadata(&self, prefix: &str) -> Result<Vec<(String, Vec<u8>)>> {
        FullStateMachine::list_metadata_in(&self.txn, &self.metadata, prefix)
    }

    pub fn metadata(&self, path: &str) -> Result<Option<Vec<u8>>> {
        let rows = self
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.metadata))
            .map_err(failed)?;
        Ok(rows
            .get(path.as_bytes())
            .map_err(failed)?
            .map(|value| value.value().to_vec()))
    }
}

#[cfg(test)]
pub(super) mod journal_tests;
