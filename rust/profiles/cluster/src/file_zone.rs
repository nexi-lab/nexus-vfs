use super::{CommonArgs, Result};
use anyhow::Context;
use std::io::Write;

pub(super) async fn initialize(
    common: &CommonArgs,
    zones: &[String],
    native: &[String],
) -> Result<()> {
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
        common.cluster_init.is_empty()
            && common.cluster_init_mount.is_empty()
            && common.cluster_init_subtree.is_empty()
            && common.mount_drivers.is_empty()
            && !common.force,
        "specify serving topology when starting the daemon after init-file-zone"
    );
    if common.root_path.is_some() {
        common.refuse_root_fs_inside_zone_storage()?;
    }
    let zones: Vec<_> = zones.iter().map(String::as_str).collect();
    let native: Vec<_> = native.iter().map(String::as_str).collect();
    let (node_id, receipts) =
        nexus_raft::raft::prepare_file_volumes(home, &zones, &native, common.root_path.as_deref())
            .await?;
    let mut output = std::io::stdout().lock();
    let publications = receipts
        .publications
        .into_iter()
        .map(|(zone, id)| (zone, "publication", id));
    let targets = receipts
        .native_targets
        .into_iter()
        .map(|(zone, id)| (zone, "native_target", id));
    for (zone, kind, id) in publications.chain(targets) {
        writeln!(output, "{}", serde_json::json!({
            "zone": zone, "node_id": node_id.to_string(), (kind): id.to_string()
        })).with_context(|| format!("installed zone '{zone}' at {} (node {node_id}, {kind} {id}), but could not write its receipt", home.display()))?;
    }
    Ok(())
}

pub(super) async fn read_publication(
    common: &CommonArgs,
    zone: &str,
    expect: Option<uuid::Uuid>,
) -> Result<()> {
    use lib::transport_primitives::SharedTlsConfig;
    use nexus_raft::transport::{ClientConfig, RaftApiClient};

    contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, zone)
        .map_err(anyhow::Error::msg)?;
    anyhow::ensure!(
        !common.no_tls,
        "file-publication requires Node TLS credentials"
    );
    let (endpoint, tls) = super::local_daemon_target(common)?;
    let read = async {
        let config = ClientConfig {
            tls: SharedTlsConfig::new(Some(tls)),
            ..Default::default()
        };
        RaftApiClient::connect(&endpoint, config)
            .await?
            .with_zone_id(zone.to_owned())
            .get_file_publication()
            .await
    };
    let selected = tokio::time::timeout(std::time::Duration::from_secs(10), read)
        .await
        .context("file publication query timed out")??;
    if let Some(expected) = expect {
        match selected {
            Some(actual) => anyhow::ensure!(
                actual == expected,
                "zone '{zone}' selects {actual}, expected {expected}"
            ),
            None => {
                anyhow::bail!("zone '{zone}' has no selected file publication, expected {expected}")
            }
        }
    }
    writeln!(
        std::io::stdout().lock(),
        "{}",
        serde_json::json!({
            "zone": zone, "publication": selected.map(|value| value.to_string())
        })
    )?;
    Ok(())
}
