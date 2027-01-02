//! Finding the logs of messages to an agent, by what the directories hold and
//! what the permission check says of each.

use a2a::{ensure_mailbox_stream, received_logs, sent_log_path};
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

fn context(agent: Option<&str>) -> OperationContext {
    let system = agent.is_none();
    OperationContext::new("test", contracts::ROOT_ZONE_ID, system, agent, system)
}

fn kernel_with(logs: impl IntoIterator<Item = String>) -> Kernel {
    let kernel = Kernel::new();
    kernel
        .vfs_router_arc()
        .add_mount("/", contracts::ROOT_ZONE_ID, None, false);
    kernel.set_permission_provider(Arc::new(Box::new(ByNode)));
    for path in logs {
        ensure_mailbox_stream(&kernel, &context(None), &path).expect("create the log");
    }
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
