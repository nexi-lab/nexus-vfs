//! Prepare the verified zone images held by one custodian.
use super::manifest::{Backup, Manifest, Replica};
use super::write_report;
use anyhow::{ensure, Result};
use nexus_raft::raft::mount_backup::stage_original_mounts;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    /// Custodian manifests describing target volumes or original mounts.
    #[arg(required = true, num_args = 1..)]
    manifests: Vec<PathBuf>,
    #[arg(long)]
    backup_dir: PathBuf,
    /// New directory for the prepared zone backups.
    #[arg(long)]
    output: PathBuf,
    /// Stage this zone from the supplied manifests. Repeat for additional local zones.
    /// Omitting this option requires every zone in the manifests.
    #[arg(long = "zone", value_name = "ZONE")]
    zones: Vec<String>,
}

struct LocalImage<'a> {
    replica: &'a Replica,
    parents: Vec<&'a Manifest>,
    target: bool,
}

pub(crate) fn run(args: Args) -> Result<()> {
    let manifests = args
        .manifests
        .iter()
        .map(|path| Backup::load(path))
        .collect::<Result<Vec<_>>>()?;
    let selected: BTreeSet<_> = args.zones.iter().collect();
    let mut local = BTreeMap::new();
    for backup in &manifests {
        let target = backup.target();
        let parent = match backup {
            Backup::Mounts(mounts) => Some(mounts),
            Backup::Target(_) => None,
        };
        for (replica, route) in std::iter::once((target, None))
            .chain(parent.map(|mounts| (&mounts.parent, Some(mounts))))
        {
            let image = local.entry(&replica.zone).or_insert_with(|| LocalImage {
                replica,
                parents: Vec::new(),
                target: false,
            });
            ensure!(
                image.replica == replica,
                "different original images for zone '{}'",
                replica.zone
            );
            if let Some(mounts) = route {
                image.parents.push(mounts);
            } else {
                image.target = true;
            }
        }
    }
    for zone in &selected {
        ensure!(
            local.contains_key(*zone),
            "zone '{zone}' is absent from the supplied manifests"
        );
    }
    let mut cuts = BTreeMap::new();
    for (zone, image) in local {
        if !selected.is_empty() && !selected.contains(zone) {
            continue;
        }
        let verified = image.replica.read(&args.backup_dir)?;
        if image.target {
            verified.original_mount_target()?;
        }
        for manifest in image.parents {
            verified.original_mounts_to(&manifest.target.zone, &manifest.paths)?;
        }
        cuts.insert(zone.clone(), image.replica.backup());
    }
    stage_original_mounts(&args.backup_dir, &args.output, &cuts)?;
    write_report(&json!({"output":args.output, "zones":cuts.keys().collect::<Vec<_>>() }))
}
