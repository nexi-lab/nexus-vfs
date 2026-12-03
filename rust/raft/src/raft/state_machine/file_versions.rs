use super::{Command, CommandResult, FullStateMachine, GuardedRecordMutation};
use crate::raft::{RaftError, Result};
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};

pub(super) const TABLE: &str = "sm_file_versions";
pub(super) const FILE_FORMAT: &[u8] = b"format/file-reader-v1";
const ZONE_PUBLICATION: &[u8] = b"format/raft-publication-v1";
pub mod journal;
pub const PAGE: usize = 256 * 1024;
mod reclaim;

#[cfg(all(feature = "grpc", has_protos))]
mod activation;
#[cfg(all(feature = "grpc", has_protos))]
mod attributes;
#[cfg(all(feature = "grpc", has_protos))]
mod namespace;
#[cfg(all(feature = "grpc", has_protos))]
pub use activation::ImportManifest;
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) use activation::ManifestInspection;
#[cfg(all(feature = "grpc", has_protos))]
pub use import::imported_attributes;
#[cfg(all(feature = "grpc", has_protos))]
mod import;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImportPage {
    pub key: String,
    pub attributes: Vec<u8>,
    pub created_at_ms: Option<i64>,
    pub modified_at_ms: Option<i64>,
    pub source_root: [u8; 32],
    pub next_page_hash: [u8; 32],
    pub offset: u64,
    pub bytes: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
enum Object {
    Published {
        size: u64,
        stage: u64,
        source_root: Option<[u8; 32]>,
    },
    Importing {
        stage: u64,
        prefix: u64,
        size: u64,
        source_root: [u8; 32],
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
pub struct FileAttributePatch {
    pub key: String,
    pub defaults: Vec<u8>,
    pub update: kernel::abc::meta_store::FileAttributeUpdate,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Operation {
    Start(Vec<u8>),
    Extend {
        stage: u64,
        offset: u64,
        bytes: Vec<u8>,
    },
    Publish {
        key: String,
        attributes: Vec<u8>,
        stage: u64,
        size: u64,
        expected: Option<String>,
        change: journal::Change,
    },
    ImportPage(ImportPage),
    ActivatePublication([u8; 32]),
    SetAttributes(FileAttributePatch),
    Unlink {
        key: String,
        change: journal::Change,
    },
    OpenParticipant(journal::Id),
    CommitParticipant(journal::Id),
    Rename {
        from: String,
        to: String,
        event: journal::Id,
    },
    PatchAttributes(FileAttributePatch, journal::Change),
    ReclaimStage {
        stage: u64,
        observed_size: u64,
    },
}

impl Operation {
    pub(crate) fn metadata_key(&self) -> Option<&str> {
        match self {
            Self::SetAttributes(patch) | Self::PatchAttributes(patch, _) => Some(&patch.key),
            Self::Publish { key, .. } | Self::Unlink { key, .. } => Some(key),
            Self::ImportPage(page) => Some(&page.key),
            _ => None,
        }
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
fn failed(e: impl std::fmt::Display) -> RaftError {
    RaftError::Storage(format!("file version: {e}"))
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

#[cfg(all(feature = "grpc", has_protos))]
fn available_id(rows: &redb::Table<'_, &[u8], &[u8]>, stage: u64, index: u64) -> Result<String> {
    let base = object_id(stage, index);
    let mut id = base.clone();
    let mut suffix = 0u64;
    while rows.get(object(&id).as_slice()).map_err(failed)?.is_some() {
        suffix = suffix
            .checked_add(1)
            .ok_or_else(|| failed("object ID exhausted"))?;
        id = format!("{base}~{suffix}");
    }
    Ok(id)
}

impl Command {
    fn namespace_image_change(&self) -> Option<(&str, Option<&[u8]>)> {
        match self {
            Command::SetMetadata { key, value }
            | Command::CasSetMetadata { key, value, .. }
            | Command::WriteVersionedMetadata { key, value, .. }
            | Command::RetireRecordGuard { key, value, .. }
            | Command::GuardedRecord {
                mutation: GuardedRecordMutation::ReplaceMetadata { key, value, .. },
                ..
            } => Some((key, Some(value))),
            Command::DeleteMetadata { key } => Some((key, None)),
            _ => None,
        }
    }
}

impl FullStateMachine {
    pub(crate) fn raft_publication_active(&self) -> Result<bool> {
        Ok(self.file_versions.get(ZONE_PUBLICATION)?.is_some())
    }

    pub(super) fn requires_file_publisher(
        &self,
        txn: &redb::WriteTransaction,
        cmd: &Command,
    ) -> Result<bool> {
        let image = cmd
            .namespace_image_change()
            .filter(|(key, _)| key.starts_with('/'));
        let changes_address = matches!(cmd, Command::RenameMetadata { .. })
            || matches!(cmd,Command::AdjustCounter { key, .. } if key.starts_with('/'));
        if image.is_none() && !changes_address {
            return Ok(false);
        }
        let rows = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(
                self.file_versions.name(),
            ))
            .map_err(failed)?;
        if rows.get(ZONE_PUBLICATION).map_err(failed)?.is_none() {
            return Ok(false);
        }
        if changes_address {
            return Ok(true);
        }
        let (key, value) = image.expect("metadata image change selected");
        #[cfg(all(feature = "grpc", has_protos))]
        {
            use crate::transport::proto::nexus::core::FileMetadata;
            use prost::Message;
            let regular = |bytes: &[u8]| {
                FileMetadata::decode(bytes)
                    .map(|m| m.entry_type == kernel::meta_store::DT_REG as i32)
                    .unwrap_or(true)
            };
            if let Some(bytes) = value {
                let Ok(metadata) = FileMetadata::decode(bytes) else {
                    return Ok(true);
                };
                if metadata.entry_type == kernel::meta_store::DT_REG as i32
                    || !self.can_place_entry(
                        txn,
                        key,
                        namespace::can_have_children(metadata.entry_type),
                    )?
                {
                    return Ok(true);
                }
            }
            Ok(self
                .metadata_in_txn(txn, key)?
                .as_deref()
                .is_some_and(regular)
                || journal::overlaps_binding(&rows, key)?)
        }
        #[cfg(not(all(feature = "grpc", has_protos)))]
        {
            let _ = (key, value);
            Ok(true)
        }
    }

    #[cfg(test)]
    fn prepare_format_fixture(&self) {
        let txn = self.file_versions.raw_db().begin_write().unwrap();
        self.enable_file_format(&txn).unwrap();
        txn.commit().unwrap();
    }

    pub(super) fn read_file_format(&self) -> Result<bool> {
        let txn = self.file_versions.raw_db().begin_read().map_err(failed)?;
        let table = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(
                self.file_versions.name(),
            ))
            .map_err(failed)?;
        let record = table.get(FILE_FORMAT).map_err(failed)?;
        match record.as_ref().map(|row| row.value()) {
            Some([1]) => Ok(true),
            None if redb::ReadableTableMetadata::is_empty(&table).map_err(failed)? => Ok(false),
            _ => Err(failed("file data has no supported format declaration")),
        }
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
            Operation::ActivatePublication(_) => {}
            Operation::ImportPage(_) if active => {
                return Ok(refuse("file import has already closed"))
            }
            Operation::ImportPage(_) => {}
            _ if !active => return Ok(refuse("replicated file publication is not active")),
            _ => {}
        }
        let recorder = match op {
            Operation::Publish { key, change, .. } | Operation::Unlink { key, change } => {
                match journal::admit(&rows, key, Some(change))? {
                    Ok(recorder) => recorder,
                    Err(refused) => return Ok(refused),
                }
            }
            _ => None,
        };
        match op {
            Operation::ReclaimStage {
                stage,
                observed_size,
            } => reclaim::unpublished(&mut rows, *stage, *observed_size),
            Operation::OpenParticipant(owner) => journal::open(&mut rows, owner),
            Operation::Rename { from, to, event } => {
                #[cfg(all(feature = "grpc", has_protos))]
                {
                    self.move_namespace(
                        txn,
                        from,
                        to,
                        super::metadata_rename::RenameMode::Replicated {
                            journal: &mut rows,
                            index,
                            event,
                        },
                    )
                }
                #[cfg(not(all(feature = "grpc", has_protos)))]
                {
                    let _ = (from, to, event);
                    Ok(refuse("no file metadata codec"))
                }
            }
            Operation::CommitParticipant(owner) => journal::commit(&mut rows, owner),
            Operation::ActivatePublication(digest) => {
                #[cfg(all(feature = "grpc", has_protos))]
                {
                    self.activate_files(txn, &mut rows, digest)
                }
                #[cfg(not(all(feature = "grpc", has_protos)))]
                {
                    let _ = digest;
                    Ok(refuse("no file metadata codec"))
                }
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
                ..
            } => {
                #[cfg(not(all(feature = "grpc", has_protos)))]
                {
                    let _ = (key, attributes, stage, size, expected);
                    Ok(refuse("no file metadata codec"))
                }
                #[cfg(all(feature = "grpc", has_protos))]
                {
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
                    if expected
                        .as_ref()
                        .is_some_and(|id| old.as_ref().map(|m| &m.content_id) != Some(id))
                    {
                        return Ok(refuse("file changed during partial write"));
                    }
                    let Some(generation) = old.as_ref().map_or(0, |m| m.gen).checked_add(1) else {
                        return Ok(refuse("file generation exhausted"));
                    };
                    let previous_version = old.as_ref().map_or(0, |m| m.version as u32);
                    let Some(version) = previous_version.checked_add(1) else {
                        return Ok(refuse("file version exhausted"));
                    };
                    selected.gen = generation;
                    selected.version = version as i32;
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
                            source_root: None,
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
                    self.refresh_tracked_version(txn, key)?;
                    let mut metadata = txn
                        .open_table(TableDefinition::<&[u8], &[u8]>::new(self.metadata.name()))
                        .map_err(failed)?;
                    metadata
                        .insert(key.as_bytes(), selected.as_slice())
                        .map_err(failed)?;
                    if let Some(recorder) = recorder {
                        recorder.record(&mut rows, index, previous.as_deref(), Some(&selected))?;
                    }
                    Ok(CommandResult::Value(
                        bincode::serialize(&Receipt { previous, selected }).map_err(failed)?,
                    ))
                }
            }
            Operation::Unlink { key, .. } => {
                #[cfg(all(feature = "grpc", has_protos))]
                {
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
                        if let Some(recorder) = recorder {
                            recorder.record(&mut rows, index, Some(raw), None)?;
                        }
                    }
                    Ok(CommandResult::Value(
                        bincode::serialize(&previous).map_err(failed)?,
                    ))
                }
                #[cfg(not(all(feature = "grpc", has_protos)))]
                {
                    let _ = key;
                    Ok(refuse("no file metadata codec"))
                }
            }
            Operation::SetAttributes(patch) | Operation::PatchAttributes(patch, _) => {
                #[cfg(all(feature = "grpc", has_protos))]
                {
                    let change = match op {
                        Operation::PatchAttributes(_, change) => Some(change),
                        _ => None,
                    };
                    self.set_file_attributes_in_txn(txn, &mut rows, index, patch, change)
                }
                #[cfg(not(all(feature = "grpc", has_protos)))]
                {
                    let _ = patch;
                    Ok(refuse("no file metadata codec"))
                }
            }
            Operation::ImportPage(input) => {
                #[cfg(all(feature = "grpc", has_protos))]
                {
                    self.import_page(txn, &mut rows, index, input)
                }
                #[cfg(not(all(feature = "grpc", has_protos)))]
                {
                    let _ = input;
                    Ok(refuse("no file metadata codec"))
                }
            }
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

pub(crate) struct FileView {
    txn: redb::ReadTransaction,
    table_name: String,
    metadata: String,
}

impl FileView {
    pub(crate) fn journal_entries(&self, owner: &journal::Id) -> Result<Vec<journal::Entry>> {
        let rows = self
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.table_name))
            .map_err(failed)?;
        journal::entries(&rows, owner)
    }

    #[cfg(test)]
    pub(crate) fn objects_and_stages(&self) -> Result<(usize, usize, usize)> {
        let rows = self
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.table_name))
            .map_err(failed)?;
        let mut counts = (0, 0, 0);
        for row in rows.iter().map_err(failed)? {
            let (key, value) = row.map_err(failed)?;
            match key.value().first() {
                Some(b'o') => match Object::decode(value.value())? {
                    Object::Published { .. } => counts.0 += 1,
                    Object::Importing { .. } => counts.1 += 1,
                },
                Some(b'v') => counts.1 += 1,
                Some(b'p') => counts.2 += 1,
                _ if matches!(key.value(), FILE_FORMAT | ZONE_PUBLICATION) => {}
                _ if key.value().starts_with(b"journal/") => {}
                _ => return Err(failed("unknown file row")),
            }
        }
        Ok(counts)
    }

    #[cfg(test)]
    pub(crate) fn contains_object(&self, id: &str) -> Result<bool> {
        let rows = self
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.table_name))
            .map_err(failed)?;
        let descriptor = rows
            .get(object(id).as_slice())
            .map_err(failed)?
            .map(|v| Object::decode(v.value()))
            .transpose()?;
        Ok(matches!(descriptor, Some(Object::Published { .. })))
    }
    #[cfg(all(feature = "grpc", has_protos))]
    pub(crate) fn has_children(&self, path: &str) -> Result<bool> {
        super::has_metadata_children_in(&self.txn, &self.metadata, path)
    }

    pub(crate) fn list_metadata(&self, prefix: &str) -> Result<Vec<(String, Vec<u8>)>> {
        FullStateMachine::list_metadata_in(&self.txn, &self.metadata, prefix)
    }

    pub(crate) fn metadata(&self, path: &str) -> Result<Option<Vec<u8>>> {
        let rows = self
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.metadata))
            .map_err(failed)?;
        Ok(rows
            .get(path.as_bytes())
            .map_err(failed)?
            .map(|value| value.value().to_vec()))
    }

    pub(crate) fn file_body(&self, id: &str, offset: u64, length: Option<u64>) -> Result<Vec<u8>> {
        let rows = self
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.table_name))
            .map_err(failed)?;
        let descriptor = rows
            .get(object(id).as_slice())
            .map_err(failed)?
            .map(|row| Object::decode(row.value()))
            .transpose()?
            .ok_or_else(|| failed("version absent"))?;
        let Object::Published { size, stage, .. } = descriptor else {
            return Err(failed("import incomplete"));
        };
        let mut cursor = offset.min(size);
        let end = length.map_or(size, |len| cursor.saturating_add(len).min(size));
        let mut data = Vec::new();
        data.try_reserve_exact(usize::try_from(end - cursor).map_err(failed)?)
            .map_err(failed)?;
        while cursor < end {
            let start = cursor / PAGE as u64 * PAGE as u64;
            let value = rows
                .get(page(stage, start).as_slice())
                .map_err(failed)?
                .ok_or_else(|| failed("published extent absent"))?;
            let bytes = value.value();
            if bytes.len() as u64 != (size - start).min(PAGE as u64) {
                return Err(failed("invalid extent length"));
            }
            let skip = (cursor - start) as usize;
            let take = (end - cursor).min((bytes.len() - skip) as u64) as usize;
            data.extend_from_slice(&bytes[skip..skip + take]);
            cursor += take as u64;
        }
        Ok(data)
    }
}

#[cfg(all(test, feature = "grpc", has_protos))]
pub(super) mod journal_tests;
