//! Home zones: every node of a cluster owns one zone and holds a learner
//! replica of every other member's.
//!
//! A node founds its home zone ([`contracts::home_zone_id`]) with itself as
//! the only voter, once, and mounts it at [`contracts::home_path`]. It leads
//! that zone whatever happens to the other members, so what it writes there
//! never waits for one of them. It follows each other member of the control
//! zone: it joins that member's home zone as a learner, through that member,
//! and mounts it at that member's path. What a node holds is thereby a
//! function of its node id and of the control zone's membership.
//!
//! Holding these zones is the node's own repeated work. Its boot makes the
//! first attempt at its own and goes on whatever the outcome: a root that
//! takes no mount for now, a member that is away, and a member that enrolled
//! after this node started are each settled by a later pass.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use nexus_raft::distributed_coordinator::join_zone_via_peers;
use nexus_raft::prelude::{FullStateMachine, ZoneConsensus};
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

/// Whether `voters` is what the home zone of `owner` has: its owner alone.
fn owner_alone(zone: &str, owner: u64, voters: &[u64]) -> Result<()> {
    if voters == [owner] {
        return Ok(());
    }
    // There are votes to remove only beside the owner's own.
    let rest = if voters.contains(&owner) {
        "so remove the others from its voters"
    } else {
        "and this replica does not name its owner one"
    };
    Err(anyhow!(
        "'{zone}' has the voters {voters:?}; in a home zone its owner alone votes, {rest}"
    ))
}

/// What one attempt found amiss, all of it: the first report of a zone is the
/// one an operator reads.
fn both(first: Result<()>, second: Result<()>) -> Result<()> {
    match (first, second) {
        (Err(first), Err(second)) => Err(anyhow!("{first:#}; {second:#}")),
        (first, second) => first.and(second),
    }
}

pub(super) struct HomeZones {
    zm: Arc<ZoneManager>,
    node_id: u64,
    /// The address this node asks a leader to reach it at as a member.
    advertise: String,
    /// The home zones that did not settle, by owner.
    retries: HashMap<u64, Retry>,
}

impl HomeZones {
    pub(super) fn new(zm: Arc<ZoneManager>, advertise: String) -> Self {
        Self {
            node_id: zm.node_id(),
            zm,
            advertise,
            retries: HashMap::new(),
        }
    }

    /// Found this node's home zone if this installation founded none, and
    /// mount it.
    ///
    /// The boot goes on whatever the outcome. A root that has no leader in
    /// reach, or whose mounts wait for their operator, takes no mount for
    /// now, and the node serves its other zones meanwhile. A home zone that
    /// did not settle is reported, and the pass tries it again.
    pub(super) async fn settle_own(&mut self) {
        let outcome = self.settle(self.node_id, None).await;
        if self.account(self.node_id, outcome).is_some() {
            tracing::info!(
                zone = %contracts::home_zone_id(self.node_id),
                path = %contracts::home_path(self.node_id),
                "home zone of this node held and mounted"
            );
        }
    }

    /// Compare the control zone's members with what this node holds, forever.
    pub(super) async fn run(mut self) {
        loop {
            self.pass().await;
            tokio::time::sleep(PASS_INTERVAL).await;
        }
    }

    async fn pass(&mut self) {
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
        self.retries
            .retain(|waiting, _| owners.iter().any(|(owner, _)| owner == waiting));

        for (owner, address) in owners {
            if self
                .retries
                .get(&owner)
                .is_some_and(|retry| Instant::now() < retry.at)
            {
                continue;
            }
            let outcome = self.settle(owner, address.as_ref()).await;
            if self.account(owner, outcome) == Some(true) {
                tracing::info!(
                    zone = %contracts::home_zone_id(owner),
                    path = %contracts::home_path(owner),
                    own = owner == self.node_id,
                    "home zone held and mounted"
                );
            }
        }
    }

    /// Take the outcome of settling the home zone of `owner`: end its wait,
    /// or report the failure and set the next attempt. `Some` when the zone
    /// is held and mounted, and `Some(true)` when that is news: the attempt
    /// made it so, or ended a wait.
    fn account(&mut self, owner: u64, outcome: Result<bool>) -> Option<bool> {
        let error = match outcome {
            Ok(settled) => return Some(self.retries.remove(&owner).is_some() || settled),
            Err(error) => error,
        };
        let zone = contracts::home_zone_id(owner);
        let waited = self.retries.get(&owner).map(|retry| retry.wait);
        let wait = retry_wait(waited);
        // The first refusal is the news; the ones after it repeat it. A node's
        // own home zone is the one its operator answers for.
        match (waited, owner == self.node_id) {
            (Some(_), _) => {
                tracing::debug!(%zone, retry_in = ?wait, "home zone not settled: {error:#}");
            }
            (None, true) => tracing::error!(
                %zone,
                retry_in = ?wait,
                "home zone of this node not settled, it is tried again: {error:#}"
            ),
            (None, false) => tracing::warn!(
                %zone,
                retry_in = ?wait,
                "home zone not settled, it is tried again: {error:#}"
            ),
        }
        self.retries.insert(
            owner,
            Retry {
                at: Instant::now() + wait,
                wait,
            },
        );
        None
    }

    /// Hold the home zone of `owner` on this node and mount it at the owner's
    /// path. This node founds its own; another member's is joined as a learner
    /// through that member, at `address`. Returns whether anything was done.
    ///
    /// A zone is settled once this node's replica names the node a member and
    /// the root mounts the zone. A replica begun by a join that stopped before
    /// the owner answered names nobody, and the owner is asked again.
    async fn settle(&self, owner: u64, address: Option<&NodeAddress>) -> Result<bool> {
        let zone = contracts::home_zone_id(owner);
        let path = contracts::home_path(owner);
        let member = self
            .replica(&zone)
            .is_some_and(|replica| replica.is_replication_member(self.node_id));
        let mounted = self
            .zm
            .registry()
            .root_mount_at(&path)
            .await
            .map_err(|error| anyhow!("read the root's row at {path}: {error}"))?
            .is_some_and(|mount| mount.zone == zone);
        let settled = member && mounted;
        if !settled {
            match address {
                // Asked whenever the zone is not settled: a zone this node
                // holds is left as it is, and one whose store is gone stays
                // gone.
                None => self.found(&zone).await?,
                Some(owner_address) if !member => self.join(&zone, owner_address).await?,
                Some(_) => {}
            }
        }
        // The owner's report on the zone it holds, whether or not its root
        // takes the mount.
        let votes = match address {
            None => self.owner_alone_votes(&zone),
            Some(_) => Ok(()),
        };
        let mount = if settled {
            Ok(())
        } else {
            self.zm
                .install_joined_mount(
                    contracts::ROOT_ZONE_ID,
                    &path,
                    &MountDecl::whole_zone(&zone),
                    Some(super::JOIN_QUORUM_WAIT),
                )
                .await
                .map_err(|error| anyhow!("mount {path} -> {zone}: {error}"))
        };
        both(mount, votes)?;
        Ok(!settled)
    }

    /// This node's replica of `zone`, if it holds one that opens.
    fn replica(&self, zone: &str) -> Option<ZoneConsensus<FullStateMachine>> {
        self.zm
            .get_zone(zone)
            .map(|replica| replica.consensus_node())
    }

    /// A home zone has one voter, so what its owner writes waits for no other
    /// member. This build grants no second vote. The released daemon does,
    /// and a vote it granted while the owner ran it stays until an operator
    /// removes it.
    fn owner_alone_votes(&self, zone: &str) -> Result<()> {
        let Some(replica) = self.replica(zone) else {
            return Ok(());
        };
        owner_alone(zone, self.node_id, &replica.voters())
    }

    /// Found this node's home zone, or keep the one it holds. The registry
    /// founds one zone under the id and none after it.
    async fn found(&self, zone: &str) -> Result<()> {
        let zm = Arc::clone(&self.zm);
        let id = zone.to_owned();
        tokio::task::spawn_blocking(move || zm.found_federation_zone(&id).map(|_| ()))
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

    #[test]
    fn a_home_zone_has_its_owner_for_its_only_voter() {
        let refusal = |voters: &[u64]| {
            owner_alone("home-7", 7, voters)
                .err()
                .map(|refusal| refusal.to_string())
        };
        assert_eq!(refusal(&[7]), None);
        let beside = refusal(&[3, 7]).expect("a second voter is reported");
        assert!(
            beside.contains("[3, 7]") && beside.contains("remove the others"),
            "{beside}"
        );
        let without_the_owner: [&[u64]; 2] = [&[], &[3]];
        for voters in without_the_owner {
            let unnamed = refusal(voters).expect("a replica without its owner's vote is reported");
            assert!(
                unnamed.contains("does not name its owner") && !unnamed.contains("remove"),
                "{unnamed}"
            );
        }
    }

    #[test]
    fn an_attempt_reports_everything_it_found_amiss() {
        let amiss = |what: &str| -> Result<()> { Err(anyhow!("{what}")) };
        let report =
            |first: Result<()>, second: Result<()>| both(first, second).unwrap_err().to_string();
        assert!(both(Ok(()), Ok(())).is_ok());
        assert_eq!(report(amiss("no mount"), Ok(())), "no mount");
        assert_eq!(report(Ok(()), amiss("two voters")), "two voters");
        assert_eq!(
            report(amiss("no mount"), amiss("two voters")),
            "no mount; two voters"
        );
    }
}
