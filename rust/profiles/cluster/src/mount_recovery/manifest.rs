//! Custodian-supplied digests identify both sides of an original mount.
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

    pub fn is_present(&self, root: &Path) -> std::io::Result<bool> {
        match std::fs::symlink_metadata(root.join(&self.zone)) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    pub parent: Replica,
    pub target: Replica,
    #[serde(deserialize_with = "unique_paths")]
    pub paths: BTreeSet<String>,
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
        let input: Self = serde_json::from_reader(BufReader::new(File::open(path)?))
            .with_context(|| format!("read {}", path.display()))?;
        for image in [&input.parent, &input.target] {
            contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, &image.zone)?;
        }
        ensure!(
            input.parent.zone != input.target.zone || input.parent == input.target,
            "a same-zone route must use one backup image"
        );
        Ok(input)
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
