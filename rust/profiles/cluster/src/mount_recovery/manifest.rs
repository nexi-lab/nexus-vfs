//! Custodian evidence for a target volume or an original route between two volumes.
use super::*;
use nexus_raft::raft::mount_backup::MountBackup;
use nexus_raft::raft::mount_parent::{read_original_mount_backup, OriginalMountBackup};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fs::File, io::BufReader};

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Replica {
    pub zone: String,
    #[serde(with = "hex::serde")]
    raft_sha256: [u8; 32],
    #[serde(with = "hex::serde")]
    state_sha256: [u8; 32],
}

impl Replica {
    pub fn backup(&self) -> MountBackup {
        MountBackup {
            raft_sha256: self.raft_sha256,
            state_sha256: self.state_sha256,
        }
    }

    pub fn read(&self, root: &Path) -> Result<VerifiedMountReplica> {
        let replica = crate::doctor::stopped_replica(root, &self.zone)?;
        Ok(VerifiedMountReplica::read(
            &replica,
            self.raft_sha256,
            self.state_sha256,
        )?)
    }
}

pub(super) struct Manifest {
    pub parent: Replica,
    pub target: Replica,
    pub paths: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    target: Replica,
    parent: Option<Replica>,
    #[serde(default, deserialize_with = "unique_paths")]
    paths: BTreeSet<String>,
}

pub(super) enum Backup {
    Target(Replica),
    Mounts(Manifest),
}

impl Backup {
    pub fn load(path: &Path) -> Result<Self> {
        let doc: Document = serde_json::from_reader(BufReader::new(File::open(path)?))
            .with_context(|| format!("read {}", path.display()))?;
        let validate = |r: &Replica| {
            contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, &r.zone)
        };
        validate(&doc.target)?;
        let Some(parent) = doc.parent else {
            ensure!(
                doc.paths.is_empty(),
                "mount paths require an original parent"
            );
            return Ok(Self::Target(doc.target));
        };
        validate(&parent)?;
        ensure!(!doc.paths.is_empty(), "specify the original mount paths");
        ensure!(
            parent.zone != doc.target.zone || parent == doc.target,
            "a same-zone route must use one backup image"
        );
        Ok(Self::Mounts(Manifest {
            parent,
            target: doc.target,
            paths: doc.paths,
        }))
    }

    pub fn target(&self) -> &Replica {
        match self {
            Self::Target(target) => target,
            Self::Mounts(mounts) => &mounts.target,
        }
    }
}

fn unique_paths<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<BTreeSet<String>, D::Error> {
    use serde::de::Error;
    let mut paths = BTreeSet::new();
    for path in Vec::<String>::deserialize(input)? {
        contracts::validate_zone_wire_path(&path).map_err(D::Error::custom)?;
        if !paths.insert(path) {
            return Err(D::Error::custom("duplicate path in mount backup manifest"));
        }
    }
    if paths.is_empty() {
        return Err(D::Error::custom("specify the original mount paths"));
    }
    Ok(paths)
}

impl Manifest {
    pub fn replicas(&self) -> impl Iterator<Item = &Replica> {
        std::iter::once(&self.parent)
            .chain((self.target.zone != self.parent.zone).then_some(&self.target))
    }

    pub fn load(path: &Path) -> Result<Self> {
        match Backup::load(path)? {
            Backup::Mounts(mounts) => Ok(mounts),
            Backup::Target(_) => {
                anyhow::bail!("recovering a mount requires its original parent and paths")
            }
        }
    }

    pub fn inspect(&self, root: &Path) -> Result<(VerifiedMountReplica, OriginalMountBackup)> {
        let parent = self.parent.read(root)?;
        let separate;
        let target = if self.parent.zone == self.target.zone {
            &parent
        } else {
            separate = self.target.read(root)?;
            &separate
        };
        let observed = read_original_mount_backup(&parent, target, &self.paths)?;
        Ok((parent, observed))
    }
}
