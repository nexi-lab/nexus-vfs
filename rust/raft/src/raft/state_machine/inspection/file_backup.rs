//! Match independently verified backup bodies to the original versioned namespace.
use super::{visit_regular_heads, FileRecordSource, ZonePersistence};
use crate::raft::file_versions::ImportManifest;
use crate::raft::{RaftError, Result};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs::File, io};

mod pages;
use pages::BackupPages;

pub struct VerifiedBackupFile {
    metadata: [u8; 32],
    size: u64,
    pub(in crate::raft) root: [u8; 32],
}

impl VerifiedBackupFile {
    /// Bind the import page chain to the independent SHA-256 of the complete file.
    pub fn read(file: File, metadata: [u8; 32], expected_sha256: [u8; 32]) -> io::Result<Self> {
        let mut pages = BackupPages::open(file)?;
        let mut digest = Sha256::new();
        let mut bytes = Vec::new();
        while pages.read_next(&mut bytes)?.is_some() {
            digest.update(&bytes);
        }
        if <[u8; 32]>::from(digest.finalize()) != expected_sha256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "backup body differs from its expected SHA-256",
            ));
        }
        Ok(Self {
            metadata,
            size: pages.size,
            root: pages.root,
        })
    }
}

/// Compute the same manifest that Raft compares at publication, at one stopped
/// replica's durable commit. Returns only when every recorded regular head matches.
pub fn verify_file_backup(
    replica: &ZonePersistence,
    physical_target: Option<uuid::Uuid>,
    files: BTreeMap<String, VerifiedBackupFile>,
) -> Result<(FileRecordSource, [u8; 32])> {
    verify_heads(physical_target, &files, |visit| {
        visit_regular_heads(replica, visit)
    })
}

fn verify_heads(
    physical_target: Option<uuid::Uuid>,
    files: &BTreeMap<String, VerifiedBackupFile>,
    snapshot: impl FnOnce(&mut super::VisitHead<'_>) -> Result<FileRecordSource>,
) -> Result<(FileRecordSource, [u8; 32])> {
    let mut supplied = files.iter().peekable();
    let mut manifest = ImportManifest::default();
    let source = snapshot(&mut |path, bytes, row| {
        if let Some((extra, _)) = supplied.peek().filter(|(key, _)| key.as_str() < path) {
            return Err(RaftError::InvalidState(format!(
                "no recorded regular file for backup '{extra}'"
            )));
        }
        let (_, file) = supplied
            .next_if(|(key, _)| key.as_str() == path)
            .ok_or_else(|| RaftError::InvalidState(format!("missing backup for '{path}'")))?;
        if row.path != path
            || row.content_id.is_empty()
            || u64::try_from(row.size) != Ok(file.size)
            || blake3::hash(bytes).as_bytes() != &file.metadata
        {
            return Err(RaftError::InvalidState(format!(
                "backup does not match the recorded version of '{path}'"
            )));
        }
        manifest.add(path.as_bytes(), bytes, &file.root);
        Ok(())
    })?;
    source.position.require_local_commit()?;
    if source.publication.is_some()
        || source.physical_target != physical_target.map(|id| id.to_string())
    {
        return Err(RaftError::InvalidState(
            "source must be the original external file volume".into(),
        ));
    }
    if let Some((path, _)) = supplied.next() {
        return Err(RaftError::InvalidState(format!(
            "no recorded regular file for backup '{path}'"
        )));
    }
    Ok((source, manifest.digest()))
}

mod publication;
pub use publication::FileBackupPublication;
