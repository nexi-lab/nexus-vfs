//! Agent-attributed writes are private to the workspace owner. Process paths
//! identify that owner by pid, while durable paths name the agent directly.
//! Conversation and mailbox paths have their own authorization.

use std::sync::Arc;

use contracts::is_system_path;
use kernel::core::agents::registry::AgentRegistry;
use kernel::core::dispatch::{HookContext, HookOutcome, NativeInterceptHook};

pub(crate) const WORKSPACE_SEGMENT: &str = "workspace";

/// Only match the exact directory or its descendants. Skip unrelated writes
/// before consulting the registry or allocating a string.
fn workspace_owner<'a>(path: &'a str, namespace: &str) -> Option<&'a str> {
    let tail = path.strip_prefix(namespace)?.strip_prefix('/')?;
    let (owner, relative) = tail.split_once('/')?;
    let first = relative.split('/').next()?;
    (!owner.is_empty() && first == WORKSPACE_SEGMENT).then_some(owner)
}

pub(crate) struct WorkspaceBoundaryHook {
    agents: Arc<AgentRegistry>,
}

impl WorkspaceBoundaryHook {
    pub(crate) fn new(agents: Arc<AgentRegistry>) -> Self {
        Self { agents }
    }

    fn check(&self, path: &str, caller: &str) -> Result<(), String> {
        if is_system_path(path) {
            return Ok(());
        }
        if let Some(owner) = workspace_owner(path, a2a::A2A_INBOX_BASE) {
            return if owner == caller {
                Ok(())
            } else {
                Err(Self::teaching_error(path, owner, caller))
            };
        }
        let Some(pid) = workspace_owner(path, "/proc") else {
            return Ok(());
        };
        // A process with no live descriptor cannot authorize a writer.
        match self.agents.name_of(pid) {
            Some(owner) if owner == caller => Ok(()),
            Some(owner) => Err(Self::teaching_error(path, &owner, caller)),
            None => Err(Self::teaching_error(path, pid, caller)),
        }
    }

    /// Build the structured teaching error the hook returns on cross-owner
    /// writes.
    ///
    /// It names the caller's own chat list rather than a message path: the
    /// message path depends on both participants, and a `readdir` there
    /// answers the question the caller actually has in one step it can take
    /// from inside the error.
    fn teaching_error(path: &str, owner: &str, caller_agent_id: &str) -> String {
        format!(
            "EPERM at {path}: this workspace belongs to '{owner}' and is private. \
             You are '{caller_agent_id}'. Messages are not written into a workspace — they go \
             to the conversation you share with the other agent. List your conversations at \
             /agents/{caller_agent_id}/conversations/ and append to that peer's transcript.",
        )
    }
}

impl NativeInterceptHook for WorkspaceBoundaryHook {
    fn name(&self) -> &str {
        "workspace_boundary"
    }

    fn on_pre(&self, ctx: &HookContext) -> Result<HookOutcome, String> {
        let caller = &ctx.identity().agent_id;
        // Unattributed infrastructure operations retain their own policy.
        if caller.is_empty() {
            return Ok(HookOutcome::Pass);
        }
        match ctx {
            HookContext::Read(_) => (),
            HookContext::Write(_) | HookContext::Delete(_) => self.check(ctx.path(), caller)?,
            HookContext::Rename(rename) => {
                self.check(&rename.old_path, caller)?;
                self.check(&rename.new_path, caller)?;
            }
        }
        Ok(HookOutcome::Pass)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel::core::agents::registry::AgentDescriptor;
    use kernel::core::dispatch::{HookIdentity, ReadHookCtx, WriteHookCtx};

    /// A hook over a registry where pid `p1` belongs to agent `owner-agent`.
    ///
    /// The pid and the name are deliberately DIFFERENT strings. They are in
    /// production too — a pid is uuid-allocated and a name is the profile id —
    /// and a fixture that let them coincide is what allowed a hook comparing
    /// one to the other to look correct.
    fn hook_with_p1() -> WorkspaceBoundaryHook {
        let agents = Arc::new(AgentRegistry::new());
        agents.register(AgentDescriptor {
            pid: "p1".to_string(),
            name: "owner-agent".to_string(),
            ..Default::default()
        });
        WorkspaceBoundaryHook::new(agents)
    }

    fn ctx(path: &str, caller: &str) -> HookContext {
        HookContext::Write(WriteHookCtx {
            path: path.to_string(),
            identity: HookIdentity {
                agent_id: caller.to_string(),
                user_id: caller.to_string(),
                zone_id: "root".to_string(),
                is_admin: false,
            },
            content: Vec::new(),
            is_new_file: true,
            content_id: None,
            new_version: 1,
            size_bytes: None,
        })
    }

    #[test]
    fn durable_workspace_is_private_across_process_lifetimes() {
        use kernel::core::dispatch::{DeleteHookCtx, RenameHookCtx};
        let hook = hook_with_p1();
        let own = "/agents/owner-agent/workspace";
        let peer = "/agents/other/workspace/file";
        let write = ctx(own, "owner-agent");
        assert!(hook.on_pre(&write).is_ok());
        assert!(hook.on_pre(&ctx(own, "other")).is_err());
        assert!(hook.on_pre(&ctx(peer, "owner-agent")).is_err());
        assert!(hook
            .on_pre(&ctx("/agents/other/workspaces-a", "owner-agent"))
            .is_ok());
        assert!(hook
            .on_pre(&ctx(
                "/agents/other/conversations/owner-agent",
                "owner-agent"
            ))
            .is_ok());
        assert!(hook
            .on_pre(&HookContext::Delete(DeleteHookCtx {
                path: peer.into(),
                identity: write.identity().clone(),
            }))
            .is_err());
        let rename = |from: &str, to: &str| {
            hook.on_pre(&HookContext::Rename(RenameHookCtx {
                old_path: from.into(),
                new_path: to.into(),
                identity: write.identity().clone(),
                is_directory: false,
            }))
        };
        let file = "/agents/owner-agent/workspace/file";
        assert!(rename(file, peer).is_err());
        assert!(rename(peer, file).is_err());
        assert!(rename(file, "/proc/p1/workspace/new").is_ok());
    }

    #[test]
    fn passes_when_caller_owns_workspace() {
        let hook = hook_with_p1();
        let c = ctx("/proc/p1/workspace/notes.md", "owner-agent");
        assert!(
            hook.on_pre(&c).is_ok(),
            "the workspace owner must be able to write its own workspace"
        );
    }

    /// A second session of the same agent reaches the same workspace.
    ///
    /// Two pids under one name are one actor: identity is minted per name, so
    /// they authenticate identically and share one conversation. A workspace
    /// they could not both write would be the only place that treated them as
    /// two.
    #[test]
    fn passes_for_another_session_of_the_same_agent() {
        let agents = Arc::new(AgentRegistry::new());
        for pid in ["p1", "p2"] {
            agents.register(AgentDescriptor {
                pid: pid.to_string(),
                name: "owner-agent".to_string(),
                ..Default::default()
            });
        }
        let hook = WorkspaceBoundaryHook::new(agents);
        assert!(hook
            .on_pre(&ctx("/proc/p1/workspace/notes.md", "owner-agent"))
            .is_ok());
    }

    /// A pid with no descriptor fails CLOSED.
    ///
    /// The workspace of a reaped or never-registered pid is nobody's to write,
    /// and a permission gate that opened on a missing record would be widest
    /// exactly when it knows least.
    #[test]
    fn rejects_when_the_owner_pid_is_unknown() {
        let hook = WorkspaceBoundaryHook::new(Arc::new(AgentRegistry::new()));
        assert!(hook
            .on_pre(&ctx("/proc/ghost/workspace/notes.md", "owner-agent"))
            .is_err());
    }

    /// A stranger gets no write into someone else's workspace, anywhere —
    /// including at a path shaped like a message leaf, because a conversation
    /// lives outside every workspace and a workspace holds no message surface
    /// a non-owner could need.
    #[test]
    fn rejects_a_stranger_everywhere_inside_the_workspace() {
        let hook = hook_with_p1();
        for path in [
            "/proc/p1/workspace/notes.md",
            "/proc/p1/workspace/transcript",
        ] {
            assert!(
                hook.on_pre(&ctx(path, "stranger")).is_err(),
                "{path} must not be writable by a non-owner"
            );
        }
    }

    #[test]
    fn passes_for_paths_outside_workspace_namespace() {
        let hook = hook_with_p1();
        let c = ctx("/agents/scode-standard/config.toml", "stranger");
        assert!(hook.on_pre(&c).is_ok());
    }

    #[test]
    fn passes_for_pid_namespace_outside_workspace_segment() {
        // /proc/{pid}/agent and /proc/{pid}/sessions/ are runtime metadata
        // paths owned by their pid but not workspace files; the hook only
        // governs the workspace segment.
        let hook = hook_with_p1();
        let c = ctx("/proc/p1/sessions/foo.jsonl", "stranger");
        assert!(hook.on_pre(&c).is_ok());
    }

    #[test]
    fn rejects_cross_owner_write_with_teaching_payload() {
        let hook = hook_with_p1();
        let c = ctx("/proc/p1/workspace/projects/nexus/src/main.rs", "p_other");
        let err = hook.on_pre(&c).unwrap_err();
        assert!(err.contains("EPERM"));
        assert!(
            err.contains("owner-agent"),
            "the error must name the OWNER, not the pid the caller cannot act on: {err}"
        );
        assert!(err.contains("p_other"));
        assert!(
            err.contains("/agents/p_other/conversations/"),
            "the error must point the caller at its own chat list: {err}"
        );
    }

    #[test]
    fn read_path_does_not_trigger_boundary() {
        let hook = hook_with_p1();
        let read = HookContext::Read(ReadHookCtx {
            path: "/proc/p1/workspace/notes.md".to_string(),
            identity: HookIdentity {
                agent_id: "p_other".to_string(),
                user_id: "p_other".to_string(),
                zone_id: "root".to_string(),
                is_admin: false,
            },
            content: None,
            content_id: None,
        });
        assert!(hook.on_pre(&read).is_ok());
    }

    #[test]
    fn empty_caller_passes_through() {
        // Internal dispatchers without an authenticated caller must not
        // be blocked by the boundary check (kernel writes, recovery, …).
        let hook = hook_with_p1();
        let c = ctx("/proc/p1/workspace/notes.md", "");
        assert!(hook.on_pre(&c).is_ok());
    }
}
