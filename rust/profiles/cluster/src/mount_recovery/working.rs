//! Open the retained node and confirm its deletion authority before recovering grants.
use super::{manifest::Replica, LEADER_TIMEOUT};
use crate::{open_zone_manager, CommonArgs, ListenerBind};
use anyhow::{ensure, Context, Result};
use nexus_raft::{
    raft::{mount_backup::require_outside_backup, RaftStorage, ZonePersistence},
    ZoneLoadPolicy, ZoneManager,
};
use std::path::{Path, PathBuf};

fn files(root: &Path, zone: &str) -> Result<[PathBuf; 2]> {
    let disk = ZonePersistence::open(root, zone)?;
    Ok([
        RaftStorage::database_path(&disk.raft_path()),
        disk.sm_path(),
    ])
}

fn check_working_copy(
    images: &[&Replica],
    source: &Path,
    working: &Path,
    epoch: &str,
) -> Result<()> {
    let working = working.canonicalize()?;
    let source = source.canonicalize()?;
    require_outside_backup(&source, &working)?;
    require_outside_backup(&working, &source)?;
    let mut originals = Vec::new();
    let mut destinations = Vec::new();
    for image in images {
        if image.is_present(&source)? {
            originals.extend(files(&source, &image.zone)?);
        }
        destinations.extend(files(&working, &image.zone)?);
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

pub(super) fn check(common: &CommonArgs, backup_dir: &Path, images: &[&Replica]) -> Result<()> {
    ensure!(
        !common.no_tls,
        "original mount recovery requires the working Node's TLS identity"
    );
    check_working_copy(
        images,
        backup_dir,
        common.replicas(),
        contracts::CONTROL_ZONE_ID,
    )?;
    let identity = common
        .identity_dir
        .clone()
        .unwrap_or_else(nexus_raft::identity::default_identity_dir);
    for directory in [&identity, &common.data_dir, &common.data_dir.join("tls")] {
        require_outside_backup(backup_dir, directory)?;
    }
    ensure!(
        nexus_raft::node_storage::read_node_id(common.replicas())
            .map_err(anyhow::Error::msg)?
            .is_some(),
        "working node has no retained Node ID"
    );
    crate::load_node_tls(&common.data_dir)?;
    Ok(())
}

pub(super) fn run<T>(
    common: &CommonArgs,
    images: &[&Replica],
    open: impl FnOnce(&ZoneManager) -> Result<T>,
    recover: impl FnOnce(&ZoneManager, T) -> Result<serde_json::Value>,
) -> Result<()> {
    let epoch = contracts::CONTROL_ZONE_ID;
    let separate = images.iter().all(|image| image.zone != epoch);
    let policy = ZoneLoadPolicy::Only(if separate {
        vec![epoch.to_owned()]
    } else {
        vec![]
    });
    let manager = open_zone_manager(common, None, policy, ListenerBind::Advertised)?.zm;
    let result = (|| {
        if separate {
            check_deletions(&manager, epoch, images)?;
        }
        let groups = open(&manager)?;
        if !separate {
            check_deletions(&manager, epoch, images)?;
        }
        recover(&manager, groups)
    })();
    manager.shutdown();
    super::write_report(&result?)
}

fn check_deletions(zm: &ZoneManager, epoch: &str, images: &[&Replica]) -> Result<()> {
    let deletions = crate::wire_deletion_registry(zm, false, zm.node_id())
        .with_context(|| format!("mount recovery requires deletion registry '{epoch}'"))?;
    let replicas = zm.registry();
    ensure!(
        replicas.wait_for_zone_leader(epoch, LEADER_TIMEOUT),
        "no leader for '{epoch}'"
    );
    for image in images {
        let zone = &image.zone;
        if let Some(decision) = deletions
            .confirmed_replica_deletion(zone)
            .map_err(anyhow::Error::msg)
            .with_context(|| format!("confirm deletion of '{zone}' in '{epoch}'"))?
        {
            ensure!(
                !replicas.deletion_matches(zone, decision)?,
                "zone '{zone}' has a published deletion"
            );
        }
    }
    Ok(())
}
