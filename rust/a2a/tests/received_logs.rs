//! Finding the logs of messages to an agent, by what the directories hold and
//! what the permission check says of each.

use a2a::{ensure_mailbox_stream, received_logs, sent_log_path};
use contracts::lock_state::Locks;
use kernel::abc::meta_store::MetaStore;
use kernel::hal::distributed_coordinator::{
    ClusterInfo, CoordinatorResult, DistributedCoordinator, ShareInfo,
};
use kernel::kernel::{Kernel, KernelError, OperationContext};
use kernel::vfs_router::RouteResult;
use kernel::{Permission, PermissionProvider};
use std::sync::Arc;

const REFUSED: u64 = 3;
const UNHEARD: u64 = 4;

struct ByNode;

impl PermissionProvider for ByNode {
    fn check(
        &self,
        path: &str,
        _: Option<&RouteResult>,
        _: Permission,
        _: &OperationContext,
    ) -> Result<(), KernelError> {
        let below = |node| path.starts_with(&format!("{}/", contracts::home_path(node)));
        if below(REFUSED) {
            return Err(KernelError::PermissionDenied(path.into()));
        }
        if below(UNHEARD) {
            return Err(KernelError::WouldBlock(format!("{path}: not heard yet")));
        }
        Ok(())
    }
}

/// Holds the home zones of these nodes.
struct HomesOf(Vec<u64>);

impl DistributedCoordinator for HomesOf {
    fn list_zones(&self, _: &Kernel) -> Vec<String> {
        let homes = self.0.iter().map(|node| contracts::home_zone_id(*node));
        homes.chain([contracts::ROOT_ZONE_ID.into()]).collect()
    }
    fn cluster_info(&self, _: &Kernel, _: &str) -> CoordinatorResult<ClusterInfo> {
        unreachable!()
    }
    fn create_zone(&self, _: &Kernel, _: &str) -> CoordinatorResult<()> {
        unreachable!()
    }
    fn remove_zone(&self, _: &Kernel, _: &str, _: bool) -> CoordinatorResult<()> {
        unreachable!()
    }
    fn join_zone(&self, _: &Kernel, _: &str, _: bool) -> CoordinatorResult<()> {
        unreachable!()
    }
    fn wire_mount(&self, _: &Kernel, _: &str, _: &str, _: &str) -> CoordinatorResult<()> {
        unreachable!()
    }
    fn unwire_mount(&self, _: &Kernel, _: &str, _: &str) -> CoordinatorResult<()> {
        unreachable!()
    }
    fn share_zone(&self, _: &Kernel, _: &str, _: &str) -> CoordinatorResult<ShareInfo> {
        unreachable!()
    }
    fn lookup_share(&self, _: &Kernel, _: &str) -> CoordinatorResult<Option<ShareInfo>> {
        unreachable!()
    }
    fn metastore_for_zone(&self, _: &Kernel, _: &str) -> CoordinatorResult<Arc<dyn MetaStore>> {
        unreachable!()
    }
    fn locks_for_zone(&self, _: &Kernel, _: &str) -> CoordinatorResult<Arc<dyn Locks>> {
        Err("nobody locks here".into())
    }
}

fn context(agent: Option<&str>) -> OperationContext {
    let system = agent.is_none();
    OperationContext::new("test", contracts::ROOT_ZONE_ID, system, agent, system)
}

fn kernel_with(logs: impl IntoIterator<Item = String>) -> Kernel {
    let kernel = Kernel::new();
    let router = kernel.vfs_router_arc();
    router.add_mount("/", contracts::ROOT_ZONE_ID, None, false);
    let nodes = vec![1, 2, REFUSED, UNHEARD];
    for node in &nodes {
        router.add_mount(
            &contracts::home_path(*node),
            contracts::ROOT_ZONE_ID,
            None,
            false,
        );
    }
    kernel.set_permission_provider(Arc::new(Box::new(ByNode)));
    for path in logs {
        ensure_mailbox_stream(&kernel, &context(None), &path).expect("create the log");
    }
    kernel.set_distributed_coordinator(Arc::new(HomesOf(nodes)));
    kernel
}

#[test]
fn a_reader_finds_every_log_it_may_read_and_hears_of_those_not_settled() {
    let kernel = kernel_with([
        sent_log_path(2, "bob", 2, "alice"),
        sent_log_path(1, "bob", 1, "alice"),
        sent_log_path(1, "hospital/agent/eve", 1, "alice"),
        sent_log_path(1, "bob", 1, "carol"),
        sent_log_path(REFUSED, "mallory", 1, "alice"),
        sent_log_path(UNHEARD, "dave", 1, "alice"),
    ]);
    let found = received_logs(&kernel, &context(Some("alice")), "alice").expect("look");
    let logs: Vec<_> = found
        .logs
        .iter()
        .map(|log| (log.sender.as_str(), log.generation, log.node_id))
        .collect();
    // Both logs of a sender that moved, the earlier first.
    assert_eq!(
        logs,
        [("bob", 1, 1), ("bob", 2, 2), ("hospital/agent/eve", 1, 1)]
    );
    assert_eq!(found.logs[1].path, sent_log_path(2, "bob", 2, "alice"));
    assert_eq!(found.unsettled.len(), 1, "{:?}", found.unsettled);
    assert!(found.unsettled[0].contains("not heard yet"));
}

#[test]
fn nobody_wrote_to_a_reader_without_a_log() {
    let empty = received_logs(&kernel_with([]), &context(Some("alice")), "alice").unwrap();
    assert!(empty.logs.is_empty() && empty.unsettled.is_empty());
}

#[test]
fn a_thousand_senders_are_looked_through() {
    let kernel = kernel_with((0..1000).map(|i| {
        let recipient = if i % 100 == 0 { "alice" } else { "carol" };
        sent_log_path(1 + i % 2, &format!("agent-{i}"), 1, recipient)
    }));
    let start = std::time::Instant::now();
    let found = received_logs(&kernel, &context(Some("alice")), "alice").unwrap();
    println!("looked through 1000 senders in {:?}", start.elapsed());
    assert_eq!(found.logs.len(), 10);
}
