//! Verify the exact stopped parent and target images named by a backup custodian.
use super::stopped_replica;
use anyhow::{ensure, Context, Result};
use nexus_raft::raft::{mount_parent::inspect_original_mount_backup, RaftStorage, ZonePersistence};
use ring::digest::{Context as ShaContext, SHA256};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{BufReader, Read, Write},
    path::Path,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    parent: Replica,
    target: Replica,
    paths: Vec<String>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Replica {
    zone: String,
    #[serde(with = "hex::serde")]
    raft_sha256: [u8; 32],
    #[serde(with = "hex::serde")]
    state_sha256: [u8; 32],
}

impl Replica {
    fn verified_copy(&self, source: &Path, scratch: &Path) -> Result<ZonePersistence> {
        contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, &self.zone)?;
        let original = stopped_replica(source, &self.zone)?;
        ensure!(
            !ZonePersistence::has_tombstone(source, &self.zone),
            "replica '{}' is marked for removal",
            self.zone
        );
        let copy = ZonePersistence::create(scratch, &self.zone)?;
        fs::create_dir(copy.raft_path())?;
        copy_verified(&original.sm_path(), &copy.sm_path(), &self.state_sha256)?;
        copy_verified(
            &RaftStorage::database_path(&original.raft_path()),
            &RaftStorage::database_path(&copy.raft_path()),
            &self.raft_sha256,
        )?;
        Ok(copy)
    }
}

fn copy_verified(source: &Path, destination: &Path, expected: &[u8; 32]) -> Result<()> {
    let mut input = File::open(source).with_context(|| format!("open {}", source.display()))?;
    ensure!(
        input.metadata()?.is_file(),
        "expected a regular database file at {}",
        source.display()
    );
    input
        .try_lock_shared()
        .with_context(|| format!("lock stopped database {}", source.display()))?;
    let mut output = File::create_new(destination)?;
    let mut digest = ShaContext::new(&SHA256);
    let mut buffer = vec![0u8; 128 * 1024];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
        output.write_all(&buffer[..count])?;
    }
    ensure!(
        digest.finish().as_ref() == expected,
        "{} differs from its backup SHA-256",
        source.display()
    );
    Ok(())
}

pub(crate) fn verify_mount_backup(data_dir: &Path, zone: &str, manifest: &Path) -> Result<()> {
    let input: Manifest = serde_json::from_reader(BufReader::new(File::open(manifest)?))
        .with_context(|| format!("read {}", manifest.display()))?;
    ensure!(input.parent.zone == zone, "expected parent zone '{zone}'");
    let mut paths = BTreeSet::new();
    for path in input.paths {
        contracts::validate_zone_wire_path(&path)?;
        ensure!(
            paths.insert(path),
            "duplicate path in mount backup manifest"
        );
    }
    ensure!(!paths.is_empty(), "specify the original mount paths");
    let mut scratch = tempfile::Builder::new();
    scratch.prefix("nexus-mount-backup-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        scratch.permissions(fs::Permissions::from_mode(0o700));
    }
    let scratch = scratch.tempdir()?;
    let parent = input.parent.verified_copy(data_dir, scratch.path())?;
    let separate;
    let target = if input.target.zone == zone {
        ensure!(
            input.parent == input.target,
            "a same-zone route must use one backup image"
        );
        &parent
    } else {
        separate = input.target.verified_copy(data_dir, scratch.path())?;
        &separate
    };
    let observed = inspect_original_mount_backup(&parent, target, &paths)?;
    let mut out = std::io::stdout().lock();
    serde_json::to_writer(
        &mut out,
        &serde_json::json!({
            "images": { "parent": input.parent, "target": input.target },
            "observed": observed,
        }),
    )?;
    writeln!(out)?;
    Ok(())
}
