//! Match independently verified backup bodies to the original versioned namespace.
use super::{visit_regular_heads, FileRecordSource, ZonePersistence};
use crate::raft::file_versions::{ImportManifest, ImportPage, PAGE};
use crate::raft::{RaftError, Result};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
};

pub struct VerifiedBackupFile {
    metadata: [u8; 32],
    size: u64,
    root: [u8; 32],
}

impl VerifiedBackupFile {
    /// Bind the import page chain to the independent SHA-256 of the complete file.
    pub fn read(mut file: File, metadata: [u8; 32], expected_sha256: [u8; 32]) -> io::Result<Self> {
        let info = file.metadata()?;
        if !info.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "backup source must be a regular file",
            ));
        }
        let size = info.len();
        file.rewind()?;
        let mut buffer = vec![0; size.min(PAGE as u64) as usize];
        let mut digest = Sha256::new();
        let mut earlier = Vec::new();
        let mut offset = 0;
        let mut root = loop {
            let len = (size - offset).min(PAGE as u64) as usize;
            let page = &mut buffer[..len];
            file.read_exact(page)?;
            digest.update(&*page);
            if offset + len as u64 == size {
                break ImportPage::commitment(offset, &[0; 32], page);
            }
            earlier.push(blake3::hash(page));
            offset += len as u64;
        };
        if file.read(&mut [0])? != 0 || <[u8; 32]>::from(digest.finalize()) != expected_sha256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "backup body differs from its expected SHA-256",
            ));
        }
        // The Raft commitment runs from the last page to the first. Recheck the
        // pages we reread so concurrent changes cannot substitute different bytes.
        for hash in earlier.into_iter().rev() {
            offset -= PAGE as u64;
            file.seek(SeekFrom::Start(offset))?;
            file.read_exact(&mut buffer)?;
            if blake3::hash(&buffer) != hash {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "backup body changed during verification",
                ));
            }
            root = ImportPage::commitment(offset, &root, &buffer);
        }
        Ok(Self {
            metadata,
            size,
            root,
        })
    }
}

/// Compute the same manifest that Raft compares at publication, at one stopped
/// replica's durable commit. Returns only when every recorded regular head matches.
pub fn verify_file_backup(
    replica: &ZonePersistence,
    physical_target: Option<uuid::Uuid>,
    mut files: BTreeMap<String, VerifiedBackupFile>,
) -> Result<(FileRecordSource, [u8; 32])> {
    let mut manifest = ImportManifest::default();
    let source = visit_regular_heads(replica, |path, bytes, row| {
        let file = files
            .remove(path)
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
    if let Some((path, _)) = files.first_key_value() {
        return Err(RaftError::InvalidState(format!(
            "no recorded regular file for backup '{path}'"
        )));
    }
    Ok((source, manifest.digest()))
}
