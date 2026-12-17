use crate::{doctor::stopped_replica, replica_recovery, CommonArgs};
use anyhow::{ensure, Context, Result};
use nexus_raft::raft::{
    verify_file_backup as verify_records, FileBackupPublication, VerifiedBackupFile,
};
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

struct Backup {
    zone: String,
    physical_target: Option<uuid::Uuid>,
    files: BTreeMap<String, VerifiedBackupFile>,
    directory: PathBuf,
    sources: BTreeMap<String, PathBuf>,
}

fn open_body(directory: &Path, file: &Path) -> std::io::Result<File> {
    let source = directory.join(file).canonicalize()?;
    if !file.is_relative() || !source.starts_with(directory) || !source.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "backup source must be a regular file under the manifest directory",
        ));
    }
    File::open(source)
}

fn read_backup(manifest: &Path) -> Result<Backup> {
    let manifest = manifest
        .canonicalize()
        .with_context(|| format!("locate {}", manifest.display()))?;
    let directory = manifest
        .parent()
        .context("backup manifest has no parent directory")?;
    let input: Manifest = serde_json::from_reader(std::io::BufReader::new(File::open(&manifest)?))
        .with_context(|| format!("read {}", manifest.display()))?;
    contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, &input.zone)?;
    let mut sources = BTreeMap::new();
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
        let body = open_body(directory, &row.file)
            .with_context(|| format!("open backup for '{}'", row.path))?;
        let record = VerifiedBackupFile::read(
            body,
            digest(&row.metadata_blake3)?,
            digest(&row.body_sha256)?,
        )
        .with_context(|| format!("verify backup for '{}'", row.path))?;
        sources.insert(row.path.clone(), row.file);
        files.insert(row.path, record);
    }
    Ok(Backup {
        zone: input.zone,
        physical_target: input.physical_target,
        files,
        directory: directory.to_owned(),
        sources,
    })
}

pub(crate) fn verify_file_backup(data_dir: &Path, zone: &str, manifest: &Path) -> Result<()> {
    let replica = stopped_replica(data_dir, zone)?;
    let input = read_backup(manifest)?;
    ensure!(
        input.zone == zone,
        "backup identifies zone '{}', expected '{zone}'",
        input.zone
    );
    let count = input.files.len();
    let (source, manifest) = verify_records(&replica, input.physical_target, input.files)?;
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

#[derive(Debug, clap::Args)]
pub(crate) struct PublishArgs {
    /// Manifest with the trusted file versions and backup body paths.
    manifest: PathBuf,
    /// Immutable stopped zone directories, separate from the retained working Node.
    #[arg(long)]
    backup_dir: PathBuf,
    /// Physical UUID of the volume receiving these historical versions.
    #[arg(long)]
    target_id: uuid::Uuid,
    /// Require the manifest SHA-256 from a previously verified backup receipt.
    #[arg(long, value_name = "DIGEST", value_parser = digest)]
    expect_manifest_sha256: Option<[u8; 32]>,
}

pub(crate) fn publish(common: CommonArgs, request: PublishArgs) -> Result<()> {
    ensure!(
        !request.target_id.is_nil(),
        "a nonzero physical target is required"
    );
    let backup = read_backup(&request.manifest)?;
    let zones = [backup.zone.as_str()];
    replica_recovery::check(&common, &request.backup_dir, &zones)?;
    let source = stopped_replica(&request.backup_dir, &backup.zone)?;
    let plan = FileBackupPublication::prepare(&source, backup.physical_target, backup.files)?;
    if let Some(expected) = request.expect_manifest_sha256 {
        ensure!(
            plan.manifest_digest() == expected,
            "backup differs from the expected manifest SHA-256"
        );
    }
    replica_recovery::run(
        &common,
        &zones,
        |zm| {
            zm.registry()
                .open_persisted_zone(&backup.zone, &zm.runtime_handle())?;
            replica_recovery::ready_group(zm, &backup.zone)
        },
        |zm, group| {
            let publication =
                plan.publish(&group, request.target_id, &zm.runtime_handle(), |path| {
                    open_body(
                        &backup.directory,
                        backup.sources.get(path).ok_or_else(|| {
                            std::io::Error::other("file missing from the backup manifest")
                        })?,
                    )
                })?;
            Ok(serde_json::json!({
                "zone": backup.zone,
                "target_id": request.target_id,
                "publication": publication,
                "manifest_sha256": hex::encode(plan.manifest_digest()),
            }))
        },
    )
}
