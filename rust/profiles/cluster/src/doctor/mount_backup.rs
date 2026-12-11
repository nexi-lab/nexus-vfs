//! Verify the exact stopped parent and target images named by a backup custodian.
use super::stopped_replica;
use anyhow::{ensure, Context, Result};
use nexus_raft::raft::mount_parent::{inspect_original_mount_backup, VerifiedMountReplica};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{BufReader, Write},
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
    fn read(&self, source: &Path) -> Result<VerifiedMountReplica> {
        contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, &self.zone)?;
        let original = stopped_replica(source, &self.zone)?;
        Ok(VerifiedMountReplica::read(
            &original,
            self.raft_sha256,
            self.state_sha256,
        )?)
    }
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
    let parent = input.parent.read(data_dir)?;
    let separate;
    let target = if input.target.zone == zone {
        ensure!(
            input.parent == input.target,
            "a same-zone route must use one backup image"
        );
        &parent
    } else {
        separate = input.target.read(data_dir)?;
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
