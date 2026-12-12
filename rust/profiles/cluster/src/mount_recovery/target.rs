//! Enroll an original target voter and confirm its existing Raft receipt.
use super::{
    manifest::{Backup, Replica},
    ready_group, working, VerifiedMountReplica,
};
use crate::CommonArgs;
use anyhow::{ensure, Context, Result};
use nexus_raft::{
    raft::{
        mount_backup::{MountBackup, PreparedMountReplica, VerifiedMountTarget},
        mount_references::{Decision, Operation},
        ZonePersistence,
    },
    ZoneHandle, ZoneManager,
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use uuid::Uuid;

#[derive(Debug, clap::Args)]
pub(crate) struct TargetArgs {
    /// Backup manifest containing the original target database digests.
    manifest: PathBuf,
    /// Separate stopped backup containing the original zones used by this command.
    #[arg(long)]
    pub(super) backup_dir: PathBuf,
    /// Original target UUID. Required when neither the backup nor its enrollment has one.
    #[arg(long)]
    pub(super) target_id: Option<Uuid>,
}

impl TargetArgs {
    pub(super) fn manifest_path(&self) -> Result<&Path> {
        ensure!(
            !self.target_id.is_some_and(|id| id.is_nil()),
            "original target IDs must be nonzero"
        );
        Ok(&self.manifest)
    }
}

pub(crate) fn enroll(common: CommonArgs, request: TargetArgs) -> Result<()> {
    let backup = Backup::load(request.manifest_path()?)?;
    let input = backup.target();
    let images = [input.zone.as_str()];
    working::check(&common, &request.backup_dir, &images)?;
    let source = input.read(&request.backup_dir)?;
    let target = Target::prepare(common.replicas(), input, request.target_id, Some(&source))?;
    working::run(
        &common,
        &images,
        |zm| target.open(zm),
        |zm, target| {
            zm.runtime_handle().block_on(target.confirm())?;
            Ok(
                serde_json::json!({"zone":input.zone, "target_id":target.id, "backup_commitment":hex::encode(target.backup.commitment(target.group.zone_id()))}),
            )
        },
    )
}

pub(super) struct Target<'a> {
    image: &'a Replica,
    pub(super) id: Uuid,
    prepared: Option<PreparedMountReplica>,
}

impl<'a> Target<'a> {
    pub(super) fn prepare(
        working: &Path,
        image: &'a Replica,
        requested: Option<Uuid>,
        source: Option<&VerifiedMountReplica>,
    ) -> Result<Self> {
        let archived = source
            .map(|cut| cut.original_mount_target())
            .transpose()?
            .and_then(|target| target.physical_target);
        if let (Some(physical), Some(id)) = (archived, requested) {
            ensure!(
                physical == id,
                "original target backup identifies {physical}, requested {id}"
            );
        }
        let disk = ZonePersistence::open(working, &image.zone)?;
        let backup = image.backup();
        let enrolled = backup.enrolled_target_at(&disk)?;
        ensure!(
            source.is_some() || enrolled.is_some(),
            "target '{}' needs its original backup or the matching committed enrollment",
            image.zone
        );
        let id = archived.or(requested).or(enrolled)
            .context("the verified original has no physical target ID: supply --target-id for its first enrollment")?;
        let prepared = if let Some(registered) = enrolled {
            ensure!(
                registered == id,
                "matching committed enrollment identifies {registered}, requested {id}"
            );
            None
        } else {
            Some(PreparedMountReplica::read(&disk, backup)?)
        };
        Ok(Self {
            image,
            id,
            prepared,
        })
    }

    pub(super) fn open(self, zm: &ZoneManager) -> Result<OpenTarget> {
        let registry = zm.registry();
        let rt = zm.runtime_handle();
        let voter = match self.prepared {
            Some(image) => Some(image.open_target(&registry, &rt)?),
            None => {
                registry.open_persisted_zone(&self.image.zone, &rt)?;
                None
            }
        };
        Ok(OpenTarget {
            group: ready_group(zm, &self.image.zone)?,
            backup: self.image.backup(),
            id: self.id,
            voter,
        })
    }
}

pub(super) struct OpenTarget {
    pub(super) group: Arc<ZoneHandle>,
    pub(super) backup: MountBackup,
    pub(super) id: Uuid,
    voter: Option<VerifiedMountTarget>,
}

impl OpenTarget {
    pub(super) async fn confirm(&self) -> Result<()> {
        let operation = Operation::EnrollOriginal {
            target: *self.id.as_bytes(),
            backup: self.backup.commitment(self.group.zone_id()),
        };
        let receipt = match &self.voter {
            Some(voter) => voter.enroll(self.id).await?,
            None => self
                .group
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
        Ok(())
    }
}
