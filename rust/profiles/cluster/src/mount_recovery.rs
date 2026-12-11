//! Recover historical mount grants with the original voter and its persisted membership.
mod manifest;

use crate::{open_zone_manager, CommonArgs, ListenerBind};
use anyhow::{anyhow, ensure, Context, Result};
use manifest::{Manifest, Replica};
use nexus_raft::raft::{
    mount_backup::{
        require_outside_backup, stage_original_mounts, MountBackup, MountEnrollment,
        PreparedMountReplica, VerifiedMountParent, VerifiedMountTarget,
    },
    mount_parent::{Status, VerifiedMountReplica},
    mount_references::{Decision, Operation},
    RaftStorage, ZonePersistence,
};
use nexus_raft::{ZoneHandle, ZoneLoadPolicy, ZoneManager};
use serde_json::json;
use std::{
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};
use uuid::Uuid;

const LEADER_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, clap::Args)]
pub(super) struct Args {
    /// Manifest of original parent and target database digests and mount paths.
    manifest: PathBuf,
    /// Separate stopped backup containing the two original zone directories.
    #[arg(long)]
    backup_dir: PathBuf,
    /// Stable UUID for this original target. Reuse it on every invocation.
    #[arg(long)]
    target_id: Uuid,
    /// Original target UUID of an intermediate parent enrolled through an incoming mount.
    #[arg(long)]
    parent_target_id: Option<Uuid>,
}

#[derive(Debug, clap::Args)]
pub(super) struct Stage {
    /// Custodian manifests for all zones being staged.
    #[arg(required = true, num_args = 1..)]
    manifests: Vec<PathBuf>,
    #[arg(long)]
    backup_dir: PathBuf,
    /// New directory for the prepared zone backups.
    #[arg(long)]
    output: PathBuf,
}

pub(super) fn stage(args: Stage) -> Result<()> {
    let mut images = std::collections::BTreeMap::new();
    for manifest in &args.manifests {
        let input = Manifest::load(manifest)?;
        input.inspect(&args.backup_dir)?;
        for image in [input.parent, input.target] {
            let cut = image.backup();
            ensure!(
                images
                    .insert(image.zone.clone(), cut)
                    .is_none_or(|previous| previous == cut),
                "different original images for zone '{}'",
                image.zone
            );
        }
    }
    stage_original_mounts(&args.backup_dir, &args.output, &images)?;
    write_report(&json!({"output":args.output,"zones":images.keys().collect::<Vec<_>>() }))
}

pub(super) fn verify_mount_backup(data: &Path, zone: &str, manifest: &Path) -> Result<()> {
    let input = Manifest::load(manifest)?;
    ensure!(input.parent.zone == zone, "expected parent zone '{zone}'");
    let (_, observed) = input.inspect(data)?;
    observed.require_recorded_references()?;
    write_report(
        &json!({"images":{"parent":input.parent,"target":input.target},"observed":observed}),
    )
}

fn write_report(report: &serde_json::Value) -> Result<()> {
    let mut out = std::io::stdout().lock();
    serde_json::to_writer(&mut out, report)?;
    writeln!(out)?;
    Ok(())
}

fn files(root: &Path, zone: &str) -> Result<[PathBuf; 2]> {
    let disk = ZonePersistence::open(root, zone)?;
    Ok([
        RaftStorage::database_path(&disk.raft_path()),
        disk.sm_path(),
    ])
}

fn check_working_copy(input: &Manifest, source: &Path, working: &Path, epoch: &str) -> Result<()> {
    let working = working.canonicalize()?;
    let source = source.canonicalize()?;
    require_outside_backup(&source, &working)?;
    require_outside_backup(&working, &source)?;
    let mut originals = Vec::new();
    let mut destinations = Vec::new();
    for zone in [&input.parent.zone, &input.target.zone] {
        originals.extend(files(&source, zone)?);
        destinations.extend(files(&working, zone)?);
    }
    if working.join(epoch).is_dir() {
        destinations.extend(files(&working, epoch)?);
        if source.join(epoch).is_dir() {
            originals.extend(files(&source, epoch)?);
        }
    }
    let originals = originals
        .iter()
        .map(same_file::Handle::from_path)
        .collect::<std::io::Result<Vec<_>>>()?;
    for path in destinations {
        ensure!(
            !originals.contains(&same_file::Handle::from_path(&path)?),
            "working database {} aliases the immutable backup",
            path.display()
        );
    }
    Ok(())
}

fn enrolled(working: &Path, image: &Replica, enrollment: MountEnrollment) -> Result<bool> {
    let disk = ZonePersistence::open(working, &image.zone)?;
    image
        .backup()
        .enrolled_at(&disk, enrollment)
        .map_err(Into::into)
}

pub(super) fn run(common: CommonArgs, request: Args) -> Result<()> {
    ensure!(
        !common.no_tls,
        "original mount recovery requires the working Node's TLS identity"
    );
    ensure!(
        !request.target_id.is_nil() && !request.parent_target_id.is_some_and(|id| id.is_nil()),
        "original target IDs must be nonzero"
    );
    let input = Manifest::load(&request.manifest)?;
    let same_zone = input.parent.zone == input.target.zone;
    ensure!(
        !same_zone
            || request
                .parent_target_id
                .is_none_or(|id| id == request.target_id),
        "same-zone recovery requires one original target ID"
    );
    let working = common.replicas();
    let epoch = crate::epoch_zone_id(common.no_tls);
    check_working_copy(&input, &request.backup_dir, working, epoch)?;
    let identity = common
        .identity_dir
        .clone()
        .unwrap_or_else(nexus_raft::identity::default_identity_dir);
    for directory in [&identity, &common.data_dir, &common.data_dir.join("tls")] {
        require_outside_backup(&request.backup_dir, directory)?;
    }
    ensure!(
        nexus_raft::node_storage::read_node_id(working)
            .map_err(anyhow::Error::msg)?
            .is_some(),
        "working node has no retained Node ID"
    );
    crate::load_node_tls(&common.data_dir)?;
    let (source, _) = input.inspect(&request.backup_dir)?;
    let target_enrolled = enrolled(
        working,
        &input.target,
        MountEnrollment::Target(request.target_id),
    )?;
    let parent_proof = match request.parent_target_id {
        Some(id) => MountEnrollment::Target(id),
        None => MountEnrollment::Parent,
    };
    let parent_enrolled = !same_zone && enrolled(working, &input.parent, parent_proof)?;
    // Authenticate both working replicas before either election can change its stores.
    let prepare = |image: &Replica| -> Result<_> {
        Ok(PreparedMountReplica::read(
            &ZonePersistence::open(working, &image.zone)?,
            image.backup(),
        )?)
    };
    let target_image = (!target_enrolled)
        .then(|| prepare(&input.target))
        .transpose()?;
    let parent_image = if !same_zone && !parent_enrolled {
        ensure!(
            request.parent_target_id.is_none(),
            "working parent has no matching incoming target enrollment"
        );
        Some(prepare(&input.parent)?)
    } else {
        None
    };
    let epoch_separate = epoch != input.parent.zone && epoch != input.target.zone;
    let policy = ZoneLoadPolicy::Only(if epoch_separate {
        vec![epoch.to_string()]
    } else {
        vec![]
    });
    let bundle = open_zone_manager(&common, None, policy, ListenerBind::Advertised)?;
    let zm = bundle.zm;
    let result = (|| {
        if epoch_separate {
            check_deletions(&zm, epoch, &input)?;
        }
        let registry = zm.registry();
        let rt = zm.runtime_handle();
        let verified_target = match target_image {
            Some(image) => Some(image.open_target(&registry, &rt)?),
            None => {
                registry.open_persisted_zone(&input.target.zone, &rt)?;
                None
            }
        };
        let opening = match parent_image {
            Some(image) => ParentOpening::Verified(image.open_parent(&registry, source, &rt)?),
            None => {
                if !same_zone {
                    registry.open_persisted_zone(&input.parent.zone, &rt)?;
                }
                ParentOpening::Enrolled(
                    source,
                    if same_zone {
                        MountEnrollment::Target(request.target_id)
                    } else {
                        parent_proof
                    },
                )
            }
        };
        let target = ready_group(&zm, &input.target.zone)?;
        let parent = ready_group(&zm, &input.parent.zone)?;
        if !epoch_separate {
            check_deletions(&zm, epoch, &input)?;
        }
        rt.block_on(recover_routes(
            &input,
            request.target_id,
            verified_target,
            target,
            opening,
            parent,
        ))
    })();
    zm.shutdown();
    write_report(&result?)
}

fn ready_group(zm: &ZoneManager, zone: &str) -> Result<std::sync::Arc<ZoneHandle>> {
    let group = zm
        .get_zone(zone)
        .ok_or_else(|| anyhow!("recovery replica '{zone}' is unavailable"))?;
    ensure!(
        zm.registry().wait_for_zone_leader(zone, LEADER_TIMEOUT),
        "no leader for recovery replica '{zone}'"
    );
    Ok(group)
}

enum ParentOpening {
    Verified(VerifiedMountParent),
    Enrolled(VerifiedMountReplica, MountEnrollment),
}

async fn recover_routes(
    input: &Manifest,
    target_id: Uuid,
    voter: Option<VerifiedMountTarget>,
    target: std::sync::Arc<ZoneHandle>,
    opening: ParentOpening,
    parent: std::sync::Arc<ZoneHandle>,
) -> Result<serde_json::Value> {
    let backup = input.target.backup();
    let operation = Operation::EnrollOriginal {
        target: *target_id.as_bytes(),
        backup: backup.commitment(&input.target.zone),
    };
    let receipt = match voter {
        Some(voter) => voter.enroll(target_id).await?,
        None => target
            .consensus_node()
            .read_mount_reference_receipt(operation)
            .await?
            .context("original target enrollment is unavailable at quorum")?,
    };
    ensure!(
        receipt.operation == operation && receipt.decision == Decision::Accepted,
        "original target refused enrollment: {:?}",
        receipt.decision
    );
    let parent = match opening {
        ParentOpening::Verified(parent) => parent,
        ParentOpening::Enrolled(source, enrollment) => {
            VerifiedMountParent::resume(source, parent, enrollment).await?
        }
    };
    let mut grants = std::collections::BTreeMap::new();
    for path in &input.paths {
        let outcome = parent.adopt(path, &target, target_id, backup).await?;
        ensure!(
            outcome.status == Status::Mounted,
            "original route '{path}' returned {:?}",
            outcome.status
        );
        grants.insert(
            path,
            outcome
                .generation
                .context("mounted route has no generation")?,
        );
    }
    Ok(
        json!({"parent":input.parent.zone,"target":input.target.zone,"target_id":target_id,"grants":grants}),
    )
}

fn check_deletions(zm: &ZoneManager, epoch: &str, input: &Manifest) -> Result<()> {
    if let Some(group) = zm.get_zone(epoch) {
        ensure!(
            zm.registry().wait_for_zone_leader(epoch, LEADER_TIMEOUT),
            "no leader for '{epoch}'"
        );
        zm.runtime_handle().block_on(async {
            tokio::time::timeout(
                LEADER_TIMEOUT,
                group.consensus_node().read_linearizable(|_| ()),
            )
            .await
            .with_context(|| format!("timed out confirming deletions in '{epoch}'"))
        })??;
        crate::wire_deletion_registry(zm, false, zm.node_id());
        for zone in [&input.parent.zone, &input.target.zone] {
            ensure!(
                !zm.registry().deletion_outranks_disk(zone),
                "zone '{zone}' has a published deletion"
            );
        }
    }
    Ok(())
}
