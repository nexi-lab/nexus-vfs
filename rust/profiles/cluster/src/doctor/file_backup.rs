use super::stopped_replica;
use anyhow::{ensure, Context, Result};
use nexus_raft::raft::{verify_file_backup as verify_records, VerifiedBackupFile};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs::File,
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    zone: String,
    physical_target: Option<uuid::Uuid>,
    files: Vec<BackupFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupFile {
    path: String,
    file: PathBuf,
    metadata_blake3: String,
    body_sha256: String,
}

fn digest(hex_value: &str) -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(hex_value, &mut bytes)
        .context("expected a 64-digit hexadecimal digest")?;
    Ok(bytes)
}

pub(crate) fn verify_file_backup(data_dir: &Path, zone: &str, manifest: &Path) -> Result<()> {
    let replica = stopped_replica(data_dir, zone)?;
    let manifest = manifest
        .canonicalize()
        .with_context(|| format!("locate {}", manifest.display()))?;
    let directory = manifest
        .parent()
        .context("backup manifest has no parent directory")?;
    let input: Manifest = serde_json::from_reader(std::io::BufReader::new(File::open(&manifest)?))
        .with_context(|| format!("read {}", manifest.display()))?;
    ensure!(
        input.zone == zone,
        "backup identifies zone '{}', expected '{zone}'",
        input.zone
    );
    let mut files = BTreeMap::new();
    for row in input.files {
        ensure!(
            !files.contains_key(&row.path),
            "duplicate backup for '{}'",
            row.path
        );
        ensure!(
            row.file.is_relative(),
            "backup source for '{}' must be relative to the manifest",
            row.path
        );
        let source = directory
            .join(&row.file)
            .canonicalize()
            .with_context(|| format!("locate backup for '{}'", row.path))?;
        ensure!(
            source.starts_with(directory) && source.is_file(),
            "backup for '{}' must be a regular file under the manifest directory",
            row.path
        );
        let body =
            File::open(&source).with_context(|| format!("open backup for '{}'", row.path))?;
        let record = VerifiedBackupFile::read(
            body,
            digest(&row.metadata_blake3)?,
            digest(&row.body_sha256)?,
        )
        .with_context(|| format!("verify backup for '{}'", row.path))?;
        files.insert(row.path, record);
    }
    let count = files.len();
    let (source, manifest) = verify_records(&replica, input.physical_target, files)?;
    let mut out = std::io::stdout().lock();
    serde_json::to_writer(
        &mut out,
        &serde_json::json!({
            "source": source,
            "verified_regular_files": count,
            "manifest_sha256": hex::encode(manifest),
        }),
    )?;
    writeln!(out)?;
    Ok(())
}
