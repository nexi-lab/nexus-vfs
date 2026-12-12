use super::{local_daemon_target, CommonArgs, Result};
use anyhow::Context;
use lib::transport_primitives::SharedTlsConfig;
use nexus_raft::transport::{ClientConfig, MountAuthority, RaftApiClient};
use std::io::Write;

#[derive(Debug, clap::Args)]
pub(super) struct Args {
    zone: String,
    /// Require this previously recorded UUID. A mismatch exits with an error.
    #[arg(long)]
    expect: Option<uuid::Uuid>,
}

pub(super) enum Identity {
    FilePublication,
    MountTarget,
    MountParent,
}

impl Args {
    pub(super) async fn inspect(&self, common: &CommonArgs, identity: Identity) -> Result<()> {
        contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, &self.zone)
            .map_err(anyhow::Error::msg)?;
        let (label, field) = match identity {
            Identity::FilePublication => ("file publication", "publication"),
            Identity::MountTarget => ("mount target", "target_id"),
            Identity::MountParent => ("mount parent", "parent_id"),
        };
        anyhow::ensure!(!common.no_tls, "{label} requires Node TLS credentials");
        let (endpoint, tls) = local_daemon_target(common)?;
        let read = async {
            let config = ClientConfig {
                tls: SharedTlsConfig::new(Some(tls)),
                ..Default::default()
            };
            let mut client = RaftApiClient::connect(&endpoint, config)
                .await?
                .with_zone_id(self.zone.clone());
            match identity {
                Identity::FilePublication => client.get_file_publication().await,
                Identity::MountTarget => {
                    client
                        .mount_identity(MountAuthority::Target, self.expect)
                        .await
                }
                Identity::MountParent => {
                    client
                        .mount_identity(MountAuthority::Parent, self.expect)
                        .await
                }
            }
        };
        let selected = tokio::time::timeout(std::time::Duration::from_secs(10), read)
            .await
            .with_context(|| format!("{label} query timed out"))??;
        if let Some(expected) = self.expect {
            let zone = &self.zone;
            match selected {
                Some(actual) => anyhow::ensure!(
                    actual == expected,
                    "zone '{zone}' selects {actual}, expected {expected}"
                ),
                None => anyhow::bail!("zone '{zone}' has no selected {label}, expected {expected}"),
            }
        }
        writeln!(
            std::io::stdout().lock(),
            "{}",
            serde_json::json!({
                "zone": self.zone, (field): selected.map(|id| id.to_string())
            })
        )?;
        Ok(())
    }
}
