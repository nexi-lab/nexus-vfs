//! Recover historical mount grants with the original voter and its persisted membership.
mod manifest;
mod target;
mod working;
use target::Target;
pub(super) use target::{enroll, TargetArgs};
pub(super) mod staging;

use crate::CommonArgs;
use anyhow::{anyhow, ensure, Context, Result};
use manifest::{Manifest, Replica};
use nexus_raft::raft::{
    mount_backup::{MountEnrollment, PreparedMountReplica, VerifiedMountParent},
    mount_parent::{Status, VerifiedMountReplica},
    ZonePersistence,
};
use nexus_raft::{ZoneHandle, ZoneManager};
use serde_json::json;
use std::{io::Write, path::Path, time::Duration};
use uuid::Uuid;

const LEADER_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, clap::Args)]
pub(super) struct Args {
    #[command(flatten)]
    target: TargetArgs,
    /// Original target UUID of an intermediate parent enrolled through an incoming mount.
    #[arg(long)]
    parent_target_id: Option<Uuid>,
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

fn enrolled(working: &Path, image: &Replica, enrollment: MountEnrollment) -> Result<bool> {
    let disk = ZonePersistence::open(working, &image.zone)?;
    image
        .backup()
        .enrolled_at(&disk, enrollment)
        .map_err(Into::into)
}

pub(super) fn run(common: CommonArgs, request: Args) -> Result<()> {
    let Args {
        target: request,
        parent_target_id,
    } = request;
    let input = request.manifest()?;
    let same_zone = input.parent.zone == input.target.zone;
    ensure!(
        !parent_target_id.is_some_and(|id| id.is_nil()),
        "original target IDs must be nonzero"
    );
    ensure!(
        !same_zone || parent_target_id.is_none_or(|id| id == request.target_id),
        "same-zone recovery requires one original target ID"
    );
    let images = input.replicas().collect::<Vec<_>>();
    working::check(&common, &request.backup_dir, &images)?;
    let working = common.replicas();
    let source = input.parent.read(&request.backup_dir)?;
    source.original_mounts_to(&input.target.zone, &input.paths)?;
    let target_image = if same_zone {
        Target::prepare(working, &input.target, request.target_id, Some(&source))?
    } else {
        let archive = input
            .target
            .is_present(&request.backup_dir)?
            .then(|| input.target.read(&request.backup_dir))
            .transpose()?;
        Target::prepare(working, &input.target, request.target_id, archive.as_ref())?
    };
    let parent_proof = match parent_target_id {
        Some(id) => MountEnrollment::Target(id),
        None => MountEnrollment::Parent,
    };
    let parent_enrolled = !same_zone && enrolled(working, &input.parent, parent_proof)?;
    // Authenticate both working replicas before either election can change its stores.
    let parent_image = if !same_zone && !parent_enrolled {
        ensure!(
            parent_target_id.is_none(),
            "working parent has no matching incoming target enrollment"
        );
        Some(PreparedMountReplica::read(
            &ZonePersistence::open(working, &input.parent.zone)?,
            input.parent.backup(),
        )?)
    } else {
        None
    };
    working::run(
        &common,
        &images,
        |zm| {
            let registry = zm.registry();
            let rt = zm.runtime_handle();
            let target = target_image.open(zm)?;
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
            let parent = ready_group(zm, &input.parent.zone)?;
            Ok((target, opening, parent))
        },
        |zm, (target, opening, parent)| {
            zm.runtime_handle()
                .block_on(recover_routes(&input, target, opening, parent))
        },
    )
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
    target: target::OpenTarget,
    opening: ParentOpening,
    parent: std::sync::Arc<ZoneHandle>,
) -> Result<serde_json::Value> {
    target.confirm().await?;
    let parent = match opening {
        ParentOpening::Verified(parent) => parent,
        ParentOpening::Enrolled(source, enrollment) => {
            VerifiedMountParent::resume(source, parent, enrollment).await?
        }
    };
    let mut grants = std::collections::BTreeMap::new();
    for path in &input.paths {
        let outcome = parent
            .adopt(path, &target.group, target.id, target.backup)
            .await?;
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
        json!({"parent":input.parent.zone,"target":input.target.zone,"target_id":target.id,"grants":grants}),
    )
}
