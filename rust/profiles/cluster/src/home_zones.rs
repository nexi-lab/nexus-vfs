//! Home zones: every node of a cluster owns one zone and holds a learner
//! replica of every other member's.
//!
//! A node founds its home zone ([`contracts::home_zone_id`]) with itself as
//! the only voter and mounts it at [`contracts::home_path`] before it
//! announces readiness. It leads that zone whatever happens to the other
//! members, so what it writes there never waits for one of them. It follows
//! each other member of the control zone: it joins that member's home zone as
//! a learner, through that member, and mounts it at that member's path. What
//! a node holds is thereby a function of its node id and of the control
//! zone's membership, and nothing else records it.
//!
//! Following is the node's own repeated work, not a step of its boot: a member
//! that is away, or that enrolled after this node started, is followed by a
//! later pass.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use nexus_raft::distributed_coordinator::join_zone_via_peers;
use nexus_raft::transport::NodeAddress;
use nexus_raft::zone_manager::MountDecl;
use nexus_raft::ZoneManager;
use tokio::time::Instant;

/// How often the control zone's members are compared with the home zones this
/// node holds. A pass that finds nothing to do reads this node's own state.
const PASS_INTERVAL: Duration = Duration::from_secs(10);

/// The wait before a home zone that could not be settled is tried again: the
/// first, and the longest it doubles to. A member that is away, that left the
/// cluster, or that runs a release without home zones costs one request in
/// each such wait.
const FIRST_RETRY_WAIT: Duration = PASS_INTERVAL;
const LONGEST_RETRY_WAIT: Duration = Duration::from_secs(10 * 60);

/// A home zone that could not be settled, and when it is tried again.
struct Retry {
    at: Instant,
    wait: Duration,
}

fn retry_wait(previous: Option<Duration>) -> Duration {
    previous.map_or(FIRST_RETRY_WAIT, |wait| (wait * 2).min(LONGEST_RETRY_WAIT))
}

pub(super) struct HomeZones {
    zm: Arc<ZoneManager>,
    node_id: u64,
    /// The address this node asks a leader to reach it at as a member.
    advertise: String,
}

impl HomeZones {
    pub(super) fn new(zm: Arc<ZoneManager>, advertise: String) -> Self {
        Self {
            node_id: zm.node_id(),
            zm,
            advertise,
        }
    }

    /// Found this node's home zone if it holds none, and mount it.
    ///
    /// An error means the root does not mount the home zone at this node's
    /// path, so a write there would land in `root`: the node is not to serve.
    /// A home zone that did not settle while the root mounts it is reported
    /// and is no error here: its path reaches no other zone, and the node's
    /// other zones do not wait for this one. The pass tries it again.
    pub(super) async fn settle_own(&self) -> Result<()> {
        let zone = contracts::home_zone_id(self.node_id);
        let path = contracts::home_path(self.node_id);
        let Err(error) = self.settle(self.node_id, None).await else {
            tracing::info!(%zone, %path, "home zone of this node held and mounted");
            return Ok(());
        };
        let mounted = self.zm.registry().root_mount_at(&path).await;
        if !mounted.is_ok_and(|mount| mount.is_some_and(|mount| mount.zone == zone)) {
            return Err(error.context(format!("settle the home zone '{zone}' at {path}")));
        }
        tracing::error!(%zone, %path, "home zone of this node is mounted and did not settle: {error:#}");
        Ok(())
    }

    /// Compare the control zone's members with what this node holds, forever.
    pub(super) async fn run(self) {
        let mut retries = HashMap::new();
        loop {
            self.pass(&mut retries).await;
            tokio::time::sleep(PASS_INTERVAL).await;
        }
    }

    async fn pass(&self, retries: &mut HashMap<u64, Retry>) {
        let mut others: Vec<(u64, NodeAddress)> = self
            .zm
            .registry()
            .get_peers(contracts::CONTROL_ZONE_ID)
            .unwrap_or_default()
            .into_iter()
            .filter(|(member, _)| *member != self.node_id)
            .collect();
        others.sort_unstable_by_key(|(member, _)| *member);
        let owners: Vec<(u64, Option<NodeAddress>)> = std::iter::once((self.node_id, None))
            .chain(others.into_iter().map(|(member, at)| (member, Some(at))))
            .collect();
        retries.retain(|waiting, _| owners.iter().any(|(owner, _)| owner == waiting));

        for (owner, address) in owners {
            if retries
                .get(&owner)
                .is_some_and(|retry| Instant::now() < retry.at)
            {
                continue;
            }
            let zone = contracts::home_zone_id(owner);
            match self.settle(owner, address.as_ref()).await {
                Ok(settled) => {
                    let waited = retries.remove(&owner).is_some();
                    if settled || waited {
                        tracing::info!(
                            %zone,
                            path = %contracts::home_path(owner),
                            own = owner == self.node_id,
                            "home zone held and mounted"
                        );
                    }
                }
                Err(error) => {
                    let waited = retries.get(&owner).map(|retry| retry.wait);
                    let wait = retry_wait(waited);
                    // The first refusal is the news; the ones after it repeat it.
                    if waited.is_none() {
                        tracing::warn!(
                            %zone,
                            own = owner == self.node_id,
                            retry_in = ?wait,
                            "home zone not settled, it is tried again: {error:#}"
                        );
                    } else {
                        tracing::debug!(%zone, retry_in = ?wait, "home zone not settled: {error:#}");
                    }
                    retries.insert(
                        owner,
                        Retry {
                            at: Instant::now() + wait,
                            wait,
                        },
                    );
                }
            }
        }
    }

    /// Hold the home zone of `owner` on this node and mount it at the owner's
    /// path. This node founds its own; another member's is joined as a learner
    /// through that member, at `address`. Returns whether anything was done.
    async fn settle(&self, owner: u64, address: Option<&NodeAddress>) -> Result<bool> {
        let zone = contracts::home_zone_id(owner);
        let path = contracts::home_path(owner);
        let hosted = self.zm.hosts_zone(&zone);
        let recorded = self
            .zm
            .registry()
            .root_mount_at(&path)
            .await
            .map_err(|error| anyhow!("read the root's row at {path}: {error}"))?;
        if hosted && recorded.as_ref().is_some_and(|mount| mount.zone == zone) {
            return Ok(false);
        }
        if !hosted {
            match address {
                Some(owner_address) => self.join(&zone, owner_address).await?,
                None => {
                    // One founding per zone id. A mount at this path was made
                    // after a founding, so a store that is absent now was lost,
                    // and the other members hold replicas of its history. It
                    // stays absent: the registry refuses this node a join of
                    // its own home zone, whoever asks for one.
                    if let Some(mount) = recorded {
                        bail!(
                            "the root zone mounts '{}' at {path} and this node holds no store \
                             of '{zone}'; a home zone is founded once, so it is not founded \
                             again under this id",
                            mount.zone
                        );
                    }
                    self.found(&zone).await?;
                }
            }
        }
        self.zm
            .install_joined_mount(
                contracts::ROOT_ZONE_ID,
                &path,
                &MountDecl::whole_zone(&zone),
                Some(super::JOIN_QUORUM_WAIT),
            )
            .await
            .map_err(|error| anyhow!("mount {path} -> {zone}: {error}"))?;
        Ok(true)
    }

    async fn found(&self, zone: &str) -> Result<()> {
        let zm = Arc::clone(&self.zm);
        let id = zone.to_owned();
        tokio::task::spawn_blocking(move || zm.found_federation_zone(&id).map(drop))
            .await
            .context("home zone founding task")?
            .map_err(|error| anyhow!("found '{zone}': {error}"))
    }

    /// One round of the join every member of a zone goes through, asked of the
    /// zone's owner: its only voter, so the only member that can admit.
    async fn join(&self, zone: &str, owner: &NodeAddress) -> Result<()> {
        let zm = Arc::clone(&self.zm);
        let id = zone.to_owned();
        let advertise = self.advertise.clone();
        let owner = owner.clone();
        let node_id = self.node_id;
        tokio::task::spawn_blocking(move || {
            join_zone_via_peers(&zm, &id, node_id, &advertise, &[owner], Some(1), true)
        })
        .await
        .context("home zone join task")?
        .map_err(|refusal| anyhow!("join '{zone}' as a learner: {refusal}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_retry_wait_doubles_from_the_first_to_the_longest() {
        let mut wait = None;
        let mut waits = Vec::new();
        for _ in 0..8 {
            let next = retry_wait(wait);
            waits.push(next.as_secs());
            wait = Some(next);
        }
        assert_eq!(waits, [10, 20, 40, 80, 160, 320, 600, 600]);
    }
}
