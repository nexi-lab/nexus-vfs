//! Confirm the expected voters, term and elected leader on every online replica.
use nexus_raft::transport::{ClientConfig, ClusterInfoResult, RaftApiClient};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

fn voters(info: &ClusterInfoResult, count: usize) -> Option<BTreeMap<String, u64>> {
    let config = info.config.as_ref()?;
    if config.voters.len() != count || !config.learners.is_empty() || !config.witnesses.is_empty() {
        return None;
    }
    Some(
        config
            .voters
            .iter()
            .map(|v| (v.address.clone(), v.id))
            .collect(),
    )
}

pub(crate) struct Election {
    pub(crate) members: BTreeMap<String, u64>,
    pub(crate) term: u64,
    pub(crate) leader: u64,
}

fn agreed_membership(
    views: &[(String, ClusterInfoResult)],
    expected: &BTreeSet<String>,
) -> Option<Election> {
    let (_, leader) = views
        .iter()
        .find(|(_, i)| i.is_leader && i.leader_id == i.node_id && i.node_id != 0)?;
    let membership = voters(leader, expected.len())?;
    let agrees = membership.keys().eq(expected.iter())
        && views.iter().all(|(address, info)| {
            info.term == leader.term
                && info.leader_id == leader.node_id
                && membership.get(address) == Some(&info.node_id)
                && voters(info, expected.len()).as_ref() == Some(&membership)
        });
    agrees.then_some(Election {
        members: membership,
        leader: leader.node_id,
        term: leader.term,
    })
}

pub(crate) async fn await_endpoints(
    zone: &str,
    budget: Duration,
    expected: BTreeSet<String>,
    online: Vec<String>,
    config: ClientConfig,
) -> Election {
    assert!(!expected.is_empty());
    let deadline = tokio::time::Instant::now() + budget;
    let mut clients = Vec::new();
    for endpoint in &online {
        let client =
            tokio::time::timeout_at(deadline, RaftApiClient::connect(endpoint, config.clone()))
                .await
                .expect("membership connection within budget")
                .expect("connect to running daemon");
        clients.push((endpoint.clone(), client.with_zone_id(zone.into())));
    }
    loop {
        let mut views = Vec::new();
        let mut errors = Vec::new();
        for (address, client) in &mut clients {
            match tokio::time::timeout_at(deadline, client.get_cluster_info()).await {
                Ok(Ok(info)) => views.push((address.clone(), info)),
                Ok(Err(error)) => errors.push(format!("{address}: {error}")),
                Err(error) => errors.push(format!("{address}: {error}")),
            }
        }
        if views.len() == online.len() {
            if let Some(membership) = agreed_membership(&views, &expected) {
                return membership;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "online voters must agree on the election and membership: {views:?}, errors: {errors:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
