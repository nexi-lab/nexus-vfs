//! Resume committed releases after an interrupted caller, leader change or snapshot.
use super::{FullStateMachine, RaftError, Result, ZoneHandle, ZoneManager, ZoneRaftRegistry};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::watch;

struct ReleaseWorker {
    _task: tokio::task::JoinHandle<()>,
}

impl ZoneManager {
    pub(super) fn observe_mount_releases(self: &Arc<Self>) {
        let owner = Arc::downgrade(self);
        self.registry.add_on_materialized(Arc::new(move |zone, _| {
            if let Some(manager) = owner.upgrade() {
                manager.watch_mount_releases(zone);
            }
        }));
        for zone in self.registry.resident_zones() {
            self.watch_mount_releases(&zone);
        }
    }

    fn watch_mount_releases(&self, zone: &str) {
        self.registry
            .resident_resource_with_tasks(zone, |node, tasks| {
                let rt = self.runtime_handle();
                let parent = ZoneHandle::new(node.clone(), rt.clone(), zone.to_owned());
                let zones = Arc::downgrade(&self.registry);
                ReleaseWorker {
                    _task: tasks.spawn(&rt, |stop| watch_releases(zones, parent, stop)),
                }
            });
    }
}

enum Pass {
    Empty,
    Advanced,
    Waiting,
}

async fn watch_releases(
    zones: Weak<ZoneRaftRegistry>,
    parent: Arc<ZoneHandle>,
    mut stop: watch::Receiver<bool>,
) {
    let node = parent.consensus_node();
    let wakeup = node
        .with_state_machine(|sm| sm.mount_withdrawal_wakeup.clone())
        .await;
    let mut delay = Duration::from_secs(1);
    while !*stop.borrow() {
        // Discovery is local. Settlement confirms the current head through quorum
        // and commits only the matching target receipt.
        let waiting = match settle_releases(&zones, &parent, &stop).await {
            Ok(Pass::Advanced) => {
                delay = Duration::from_secs(1);
                continue;
            }
            Ok(Pass::Empty) => false,
            Ok(Pass::Waiting) => true,
            Err(error) => {
                tracing::debug!(zone = parent.zone_id(), %error, "mount release pending");
                true
            }
        };
        tokio::select! {
            _ = stop.changed() => return,
            _ = wakeup.notified() => { delay = Duration::from_secs(1); }
            _ = tokio::time::sleep(delay), if waiting => { delay = (delay * 2).min(Duration::from_secs(30)); }
        }
    }
}

async fn settle_releases(
    zones: &Weak<ZoneRaftRegistry>,
    parent: &ZoneHandle,
    stop: &watch::Receiver<bool>,
) -> Result<Pass> {
    let node = parent.consensus_node();
    let Some(queue) = node
        .with_state_machine(FullStateMachine::release_queue)
        .await?
    else {
        return Ok(Pass::Empty);
    };
    let targets = tokio::task::spawn_blocking(move || queue.targets())
        .await
        .map_err(|e| RaftError::Storage(e.to_string()))??;
    if targets.is_empty() {
        return Ok(Pass::Empty);
    }
    let mut result = Pass::Waiting;
    for (id, zone) in targets {
        if *stop.borrow() || !node.is_leader() {
            break;
        }
        let registry = zones.upgrade().ok_or(RaftError::ChannelClosed)?;
        let name = zone.clone();
        let target = tokio::task::spawn_blocking(move || registry.try_get_node(&name))
            .await
            .map_err(|e| RaftError::Storage(e.to_string()))?;
        match target {
            Ok(Some(node)) => {
                let group = ZoneHandle::new(node, parent.runtime_handle(), zone);
                match parent.settle_next_mount(id, &group).await {
                    Ok(Some(out)) if out.status.settled_transfer() => result = Pass::Advanced,
                    Err(error) => {
                        tracing::debug!(parent = parent.zone_id(), target = group.zone_id(), %error, "target mount receipt pending")
                    }
                    _ => {}
                }
            }
            Ok(None) => {}
            Err(error) => {
                tracing::debug!(parent = parent.zone_id(), %zone, %error, "mount target unavailable")
            }
        }
    }
    Ok(result)
}
