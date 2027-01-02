//! Which logs hold messages to an agent.
//!
//! Each sender keeps its own log in the home zone of its node, so a reader looks
//! through the home zones this node holds, as the zones view names them: `/home`
//! itself has no entry to list. Within a zone the directories are the only index.
//! Who may be read is the permission check's to say, and every log is asked for.

use crate::addresses::{agent_home_of, agent_of_segment, sent_log_path};
use crate::{AgentHome, A2A_INBOX_BASE};
use kernel::kernel::syscall::ReaddirOpts;
use kernel::kernel::{Kernel, KernelError, OperationContext};
use kernel::Permission;

/// The log of what `sender` sent while its name was bound to `node_id`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SentLog {
    pub sender: String,
    /// A higher generation of the same sender is the later log.
    pub generation: u64,
    pub node_id: u64,
    pub path: String,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReceivedLogs {
    /// By sender, and by generation within one.
    pub logs: Vec<SentLog>,
    /// What this node cannot answer yet, and why: a home zone it holds and has
    /// not mounted, or a binding it has not heard of. It is no answer that nobody
    /// wrote, so the reader looks again when the node hears more.
    pub unsettled: Vec<String>,
}

/// The logs of messages to `reader` that `ctx` may read. A log that is refused,
/// like one of a removed node, is left out.
pub fn received_logs(
    kernel: &Kernel,
    ctx: &OperationContext,
    reader: &str,
) -> Result<ReceivedLogs, KernelError> {
    let mut found = ReceivedLogs::default();
    let zones = kernel.readdir_paged(
        contracts::ZONES_PATH_PREFIX,
        contracts::ROOT_ZONE_ID,
        ctx.is_admin,
        0,
        None,
    );
    for node_id in zones
        .items
        .iter()
        .filter_map(|(zone, _)| contracts::home_zone_owner(zone))
    {
        if let Err(error) = search_home(kernel, ctx, reader, node_id, &mut found) {
            found.unsettled.push(error.to_string());
        }
    }
    found.logs.sort_unstable();
    Ok(found)
}

fn search_home(
    kernel: &Kernel,
    ctx: &OperationContext,
    reader: &str,
    node_id: u64,
    found: &mut ReceivedLogs,
) -> Result<(), KernelError> {
    let home = contracts::home_path(node_id);
    if kernel.try_stat(&home, contracts::ROOT_ZONE_ID)?.is_none() {
        return Err(KernelError::WouldBlock(format!("{home} is not mounted")));
    }
    let agents = format!("{home}{A2A_INBOX_BASE}");
    for segment in children(kernel, &agents)? {
        let Some(sender) = agent_of_segment(&segment) else {
            continue;
        };
        for directory in children(kernel, &format!("{agents}/{segment}"))? {
            let stored = format!("{A2A_INBOX_BASE}/{segment}/{directory}");
            let Some(AgentHome::Of { generation, .. }) = agent_home_of(&stored) else {
                continue;
            };
            let path = sent_log_path(node_id, &sender, generation, reader);
            if kernel.try_stat(&path, contracts::ROOT_ZONE_ID)?.is_none() {
                continue;
            }
            match kernel.check_permission(&path, Permission::Read, ctx) {
                Ok(()) => found.logs.push(SentLog {
                    sender: sender.clone(),
                    generation,
                    node_id,
                    path,
                }),
                Err(KernelError::PermissionDenied(_)) => {}
                Err(error) => found.unsettled.push(error.to_string()),
            }
        }
    }
    Ok(())
}

/// The names in `directory`; none if it does not exist.
fn children(kernel: &Kernel, directory: &str) -> Result<Vec<String>, KernelError> {
    let zone = contracts::ROOT_ZONE_ID;
    match kernel.sys_readdir_checked(directory, zone, false, ReaddirOpts::default()) {
        Ok(entries) => Ok(entries
            .into_iter()
            .filter_map(|(path, _)| Some(path.trim_end_matches('/').rsplit('/').next()?.to_owned()))
            .collect()),
        Err(KernelError::FileNotFound(_)) => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}
