//! Durable file command and format declarations shared by Raft readers.
use super::FullStateMachine;
use crate::raft::{RaftError, Result};
use redb::{ReadableDatabase, TableDefinition};
use serde::{Deserialize, Serialize};

pub(super) const TABLE: &str = "sm_file_versions";
pub(super) const FILE_FORMAT: &[u8] = b"format/file-reader-v7";
pub(super) const ZONE_PUBLICATION: &[u8] = b"format/raft-publication-v7";
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImportPage {
    pub key: String,
    #[serde(with = "serde_bytes")]
    pub attributes: Vec<u8>,
    pub created_at_ms: Option<i64>,
    pub modified_at_ms: Option<i64>,
    pub source_root: [u8; 32],
    pub next_page_hash: [u8; 32],
    pub offset: u64,
    #[serde(with = "serde_bytes")]
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BodyRef {
    pub id: String,
    pub imported: Option<[u8; 32]>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileAttributePatch {
    pub key: String,
    #[serde(with = "serde_bytes")]
    pub defaults: Vec<u8>,
    pub update: kernel::abc::meta_store::FileAttributeUpdate,
}

pub type Id = [u8; 16];

/// A committed change in one file namespace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalPosition {
    pub(super) lineage: Id,
    pub(super) slot: [u8; 16],
    pub(super) event: Id,
}

#[cfg(all(feature = "grpc", has_protos))]
impl JournalPosition {
    /// Whether two positions from the same history belong to one committed mutation.
    pub fn same_mutation(&self, other: &Self) -> bool {
        self.lineage == other.lineage && self.slot[..8] == other.slot[..8]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VersionSide {
    Before,
    After,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VersionImage {
    #[serde(with = "serde_bytes")]
    metadata: Vec<u8>,
    pub imported: Option<[u8; 32]>,
}

#[cfg(all(feature = "grpc", has_protos))]
impl VersionImage {
    pub(super) fn new(metadata: Vec<u8>, imported: Option<[u8; 32]>) -> Self {
        Self { metadata, imported }
    }

    pub(super) fn capture(metadata: Option<&[u8]>, imported: Option<[u8; 32]>) -> Option<Self> {
        metadata.map(|raw| Self::new(raw.to_vec(), imported))
    }
}

impl std::ops::Deref for VersionImage {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.metadata
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RestoreFile {
    pub(super) key: String,
    pub(super) participant: Id,
    pub(super) position: JournalPosition,
    pub(super) side: VersionSide,
    pub(super) expected: VersionImage,
    pub(super) modified_at_ms: i64,
    pub(super) change: Change,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Change {
    pub transaction: Option<Id>,
    pub event: Id,
}

#[cfg(all(feature = "grpc", has_protos))]
impl Change {
    pub fn proposed(transaction: Option<Id>) -> Self {
        Self {
            transaction,
            event: *uuid::Uuid::now_v7().as_bytes(),
        }
    }
}

/// One member's export at a canonical path within this data zone.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NativeExport {
    pub member: u64,
    pub root: String,
}

/// Facts reported by a native filesystem. The enclosing export identifies their source.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NativeEntry {
    Directory,
    File { backend_path: String, size: u64 },
}

/// The applied selection identifies one installation, even when its directory is reused.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NativeSelection {
    pub revision: u64,
    pub request: Id,
    pub attached: bool,
}

/// One committed activation identifies the file namespace across its replicas and backups.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FileActivation {
    pub(super) manifest: [u8; 32],
    pub(super) lineage: Id,
}

#[cfg(all(feature = "grpc", has_protos))]
impl FileActivation {
    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        bincode::deserialize(bytes).map_err(failed)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Operation {
    Start(#[serde(with = "serde_bytes")] Vec<u8>),
    Extend {
        stage: u64,
        offset: u64,
        #[serde(with = "serde_bytes")]
        bytes: Vec<u8>,
    },
    Publish {
        key: String,
        #[serde(with = "serde_bytes")]
        attributes: Vec<u8>,
        stage: u64,
        size: u64,
        expected: Option<BodyRef>,
        change: Change,
    },
    ImportPage(ImportPage),
    ActivatePublication(FileActivation),
    SetAttributes(FileAttributePatch, Change),
    Unlink {
        key: String,
        change: Change,
    },
    OpenParticipant(Id),
    CommitParticipant(Id),
    Rename {
        from: String,
        to: String,
        event: Id,
    },
    ReclaimStage {
        stage: u64,
        observed_size: u64,
    },
    RestoreJournalBody(Box<RestoreFile>),
    SelectNativeExport {
        export: NativeExport,
        expected_revision: u64,
        request: Id,
        attached: bool,
    },
    ReclaimNative(NativeExport),
    ObserveNative {
        export: NativeExport,
        selected: NativeSelection,
        path: String,
        entry: NativeEntry,
    },
}

impl Operation {
    #[cfg(all(feature = "grpc", has_protos))]
    pub fn activate_publication(manifest: [u8; 32]) -> Self {
        Self::ActivatePublication(FileActivation {
            manifest,
            lineage: *uuid::Uuid::now_v7().as_bytes(),
        })
    }

    #[cfg(feature = "consensus")]
    pub(crate) fn native_exporter(&self) -> Option<u64> {
        match self {
            Self::SelectNativeExport { export, .. } | Self::ObserveNative { export, .. } => {
                Some(export.member)
            }
            _ => None,
        }
    }

    pub(crate) fn metadata_key(&self) -> Option<&str> {
        match self {
            Self::SetAttributes(patch, _) => Some(&patch.key),
            Self::Publish { key, .. } | Self::Unlink { key, .. } => Some(key),
            Self::ImportPage(page) => Some(&page.key),
            Self::RestoreJournalBody(restore) => Some(&restore.key),
            _ => None,
        }
    }
}

pub(super) fn failed(e: impl std::fmt::Display) -> RaftError {
    RaftError::Storage(format!("file version: {e}"))
}
impl FullStateMachine {
    pub(super) fn read_file_format(&self) -> Result<bool> {
        let txn = self.file_versions.raw_db().begin_read().map_err(failed)?;
        let table = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(
                self.file_versions.name(),
            ))
            .map_err(failed)?;
        file_format_enabled_in(&table)
    }
}

pub(super) fn file_format_enabled_in(
    table: &impl redb::ReadableTable<&'static [u8], &'static [u8]>,
) -> Result<bool> {
    let record = table.get(FILE_FORMAT).map_err(failed)?;
    match record.as_ref().map(|row| row.value()) {
        Some([1]) => {
            require_file_codec()?;
            Ok(true)
        }
        None if redb::ReadableTableMetadata::is_empty(table).map_err(failed)? => Ok(false),
        _ => Err(failed("file data has no supported format declaration")),
    }
}

pub(in crate::raft) fn require_file_codec() -> Result<()> {
    if cfg!(all(feature = "grpc", has_protos)) {
        Ok(())
    } else {
        Err(unsupported_file_codec())
    }
}

pub(in crate::raft) fn unsupported_file_codec() -> RaftError {
    RaftError::Config("replicated files require the file metadata codec".into())
}
