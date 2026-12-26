//! Recover the published paths of a federation from its seed nodes.

use anyhow::{bail, Result};
use nexus_raft::transport::{call_discover_zones_rpc, DiscoveredZone, NodeAddress};
use nexus_raft::zone_manager::MountDecl;
use nexus_raft::ZoneManager;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(super) struct Publication {
    pub(super) mounts: BTreeMap<String, MountDecl>,
    pub(super) zones: Vec<String>,
}

/// A successful empty publication describes a peer with no matching exports.
/// If every seed is unavailable, no publication was observed.
///
/// A home zone is taken from no publication: a node holds one by its own id
/// or by the control zone's membership. The released daemon publishes every
/// mount of its root, the home mounts a later release left there included.
pub(super) async fn discover(
    manager: &ZoneManager,
    peers: &[NodeAddress],
    selected: Option<&[String]>,
) -> Result<Option<Publication>> {
    let selected = selected.map(|zones| zones.iter().collect::<BTreeSet<_>>());
    let mut seen = BTreeSet::new();
    let mut publication = None;
    for peer in peers {
        let tls = manager
            .registry()
            .tls_config()
            .map_err(anyhow::Error::msg)?;
        let entries = match call_discover_zones_rpc(&peer.endpoint, tls, 10).await {
            Ok(entries) => entries,
            Err(error) => {
                tracing::debug!(peer = %peer.endpoint, %error, "DiscoverZones request failed");
                continue;
            }
        };
        let result = publication.get_or_insert_with(Publication::default);
        if entries.is_empty() {
            tracing::info!(peer = %peer.endpoint,
                "DiscoverZones: peer is reachable but publishes NO federation zone. {}",
                super::HOW_TO_PUBLISH_A_ZONE);
        }
        for entry in entries {
            let wanted = selected
                .as_ref()
                .is_none_or(|zones| zones.contains(&entry.zone_id));
            if wanted && nexus_raft::identity::selects_membership(&entry.zone_id) {
                result.insert(&mut seen, entry)?;
            }
        }
    }
    Ok(publication)
}

impl Publication {
    fn insert(&mut self, seen: &mut BTreeSet<String>, entry: DiscoveredZone) -> Result<()> {
        let mount = MountDecl::subtree_of(&entry.zone_id, &entry.target_subtree);
        if let Some(prior) = self.mounts.get(&entry.mount_path) {
            if prior != &mount {
                bail!(
                    "conflicting exports for {}: {}:{} and {}:{}",
                    entry.mount_path,
                    prior.zone,
                    prior.subtree,
                    mount.zone,
                    mount.subtree
                );
            }
            return Ok(());
        }
        if seen.insert(entry.zone_id.clone()) {
            self.zones.push(entry.zone_id);
        }
        self.mounts.insert(entry.mount_path, mount);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_can_repeat_one_export_and_must_agree_on_its_subtree() {
        let mut publication = Publication::default();
        let mut seen = BTreeSet::new();
        let entry = |path: &str, zone: &str, subtree: &str| DiscoveredZone {
            mount_path: path.to_owned(),
            zone_id: zone.to_owned(),
            target_subtree: subtree.to_owned(),
        };
        for _ in 0..2 {
            publication
                .insert(&mut seen, entry("/teams", "work", "/teams"))
                .unwrap();
            publication
                .insert(&mut seen, entry("/users", "work", "/people"))
                .unwrap();
        }
        assert_eq!(publication.zones, ["work"]);
        assert_eq!(publication.mounts.len(), 2);
        assert!(publication
            .insert(&mut seen, entry("/teams", "work", "/"))
            .is_err());
        assert!(publication
            .insert(&mut seen, entry("/teams", "other", "/teams"))
            .is_err());
        assert_eq!(
            publication.mounts["/teams"],
            MountDecl::subtree_of("work", "/teams")
        );
    }
}
