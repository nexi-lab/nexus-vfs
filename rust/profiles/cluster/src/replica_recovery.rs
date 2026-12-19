//! Open a retained node and check its control quorum before recovering a volume.
use crate::{open_local_node, open_zone_manager, CommonArgs, ListenerBind};
use anyhow::{ensure, Context, Result};
use nexus_raft::{
    raft::{mount_backup::require_outside_backup, RaftStorage, ZonePersistence},
    ZoneLoadPolicy, ZoneManager,
};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

pub(super) const LEADER_TIMEOUT: Duration = Duration::from_secs(30);

fn files(root: &Path, zone: &str) -> Result<[PathBuf; 2]> {
    let disk = ZonePersistence::open(root, zone)?;
    Ok([
        RaftStorage::database_path(&disk.raft_path()),
        disk.sm_path(),
    ])
}

fn check_working_copy(zones: &[&str], source: &Path, working: &Path, epoch: &str) -> Result<()> {
    let working = working.canonicalize()?;
    let source = source.canonicalize()?;
    require_outside_backup(&source, &working)?;
    require_outside_backup(&working, &source)?;
    let mut originals = Vec::new();
    let mut destinations = Vec::new();
    for &zone in zones {
        if has_zone(&source, zone)? {
            originals.extend(files(&source, zone)?);
        }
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

pub(super) fn check(common: &CommonArgs, backup_dir: &Path, zones: &[&str]) -> Result<()> {
    ensure!(
        !common.no_tls,
        "replica recovery requires the working Node's TLS identity"
    );
    check_working_copy(
        zones,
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
    zones: &[&str],
    open: impl FnOnce(&ZoneManager) -> Result<T>,
    recover: impl FnOnce(&ZoneManager, T) -> Result<serde_json::Value>,
) -> Result<()> {
    let epoch = contracts::CONTROL_ZONE_ID;
    let separate = !zones.contains(&epoch);
    let policy = ZoneLoadPolicy::Only(if separate {
        vec![epoch.to_owned()]
    } else {
        vec![]
    });
    let manager = open_zone_manager(
        common,
        open_local_node(common)?,
        None,
        policy,
        ListenerBind::Advertised,
    )?
    .zm;
    let result = (|| {
        if separate {
            check_deletions(&manager, epoch, zones)?;
        }
        let groups = open(&manager)?;
        if !separate {
            check_deletions(&manager, epoch, zones)?;
        }
        recover(&manager, groups)
    })();
    manager.shutdown();
    write_report(&result?)
}

fn check_deletions(zm: &ZoneManager, epoch: &str, zones: &[&str]) -> Result<()> {
    // Each zone's record is confirmed at the epoch zone's leader below.
    let deletions = crate::install_deletion_registry(zm, false, zm.node_id())
        .with_context(|| format!("replica recovery requires deletion registry '{epoch}'"))?;
    let replicas = zm.registry();
    ensure!(
        replicas.wait_for_zone_leader(epoch, LEADER_TIMEOUT),
        "no leader for '{epoch}'"
    );
    for &zone in zones {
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

pub(super) fn write_report(report: &serde_json::Value) -> Result<()> {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    serde_json::to_writer(&mut out, report)?;
    writeln!(out)?;
    Ok(())
}

pub(super) fn ready_group(
    zm: &ZoneManager,
    zone: &str,
) -> Result<std::sync::Arc<nexus_raft::ZoneHandle>> {
    let group = zm
        .get_zone(zone)
        .ok_or_else(|| anyhow::anyhow!("recovery replica '{zone}' is unavailable"))?;
    ensure!(
        zm.registry().wait_for_zone_leader(zone, LEADER_TIMEOUT),
        "no leader for recovery replica '{zone}'"
    );
    Ok(group)
}

pub(super) fn has_zone(root: &Path, zone: &str) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(root.join(zone)) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}
