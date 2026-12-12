use super::{CommonArgs, Result};
use anyhow::Context;
use std::io::Write;

pub(super) async fn initialize(common: &CommonArgs, zone: &str) -> Result<()> {
    let home = common
        .node_home
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("init-file-zone requires --node-home"))?;
    let identity_dir = common
        .identity_dir
        .clone()
        .unwrap_or_else(nexus_raft::identity::default_identity_dir);
    let identity = nexus_raft::identity::load(&identity_dir).map_err(anyhow::Error::msg)?;
    anyhow::ensure!(
        common.peers.trim().is_empty() && common.token.is_none() && identity.peers.is_empty() && identity.zones.is_empty(),
        "initializing a new founder requires an identity without existing membership or join configuration"
    );
    anyhow::ensure!(
        common.cluster_init.is_empty() && common.cluster_init_mount.is_empty()
            && common.cluster_init_subtree.is_empty() && common.mount_drivers.is_empty() && !common.force,
        "init-file-zone creates one new data zone; specify serving topology when starting the daemon"
    );
    if common.root_path.is_some() {
        common.refuse_root_fs_inside_zone_storage()?;
    }
    let (node_id, publication) =
        nexus_raft::raft::prepare_file_founder(home, zone, common.root_path.as_deref()).await?;
    writeln!(
        std::io::stdout().lock(),
        "{}",
        serde_json::json!({
            "zone": zone, "node_id": node_id.to_string(), "publication": publication.to_string()
        })
    )
    .with_context(|| {
        format!(
            "installed zone '{zone}' at {} (node {node_id}, publication {publication}), but could not write its receipt",
            home.display()
        )
    })
}
