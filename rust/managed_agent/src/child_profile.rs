//! Deployment-owned bindings for the daemon's private child handshake.

use std::path::{Path, PathBuf};

use kernel::kernel::syscall::KernelSyscall;
use kernel::kernel::OperationContext;
use kernel::meta_store::{DT_DIR, DT_MOUNT};
use serde::Deserialize;

use crate::bootstrap::BootstrapConnection;
use crate::workspace_boundary_hook::WORKSPACE_SEGMENT;
use crate::SpawnSpec;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManagedChildProfile {
    agent: String,
    owner: String,
    zone: String,
    model: String,
    pub(crate) connection: BootstrapConnection,
    pub(crate) launch: SpawnSpec,
}

impl ManagedChildProfile {
    pub(crate) fn load(path: &Path) -> Result<Self, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("read managed child profile: {e}"))?;
        let profile: Self = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid managed child profile: {e}"))?;
        if [
            &profile.agent,
            &profile.owner,
            &profile.zone,
            &profile.model,
        ]
        .iter()
        .any(|s| s.is_empty() || s.trim() != *s)
            || !valid_agent_segment(&profile.agent)
            || !profile.connection.endpoint.starts_with("https://")
            || !profile.connection.credential_directory.is_absolute()
            || !profile.connection.credential_directory.is_dir()
            || !Path::new(&profile.launch.cmd).is_absolute()
            || !Path::new(&profile.launch.cwd).is_absolute()
        {
            return Err("managed child profile requires an identity, TLS endpoint, credential directory and absolute launch paths".into());
        }
        Ok(profile)
    }

    pub(crate) fn authorizes(&self, agent: &str, owner: &str, zone: &str, model: &str) -> bool {
        self.agent == agent && self.owner == owner && self.zone == zone && self.model == model
    }

    /// File tools use the registered agent's durable VFS directory. The native
    /// working directory is for shell commands, and procfs ends with the process.
    pub(crate) fn workspace<K: KernelSyscall>(
        &self,
        kernel: &K,
        ctx: &OperationContext,
    ) -> Result<String, String> {
        if ctx.agent_id.as_deref() != Some(self.agent.as_str())
            || ctx.user_id != self.owner
            || ctx.zone_id != self.zone
        {
            return Err("managed workspace identity mismatch".into());
        }
        let base = a2a::A2A_INBOX_BASE;
        let agent = format!("{base}/{}", self.agent);
        let root = format!("{agent}/{WORKSPACE_SEGMENT}");
        // Creation is not recursive. Reusing a provisioned parent must not
        // require the child to hold write permission on the entire namespace.
        for path in [base, agent.as_str(), root.as_str()] {
            match kernel
                .try_stat(path, &ctx.zone_id)
                .map_err(|e| e.to_string())?
            {
                Some(entry) if matches!(entry.entry_type, DT_DIR | DT_MOUNT) => {}
                Some(_) => return Err(format!("not a workspace directory: {path}")),
                None => crate::proc_entry::create_dt_dir(kernel, ctx, path)?,
            }
        }
        Ok(root)
    }

    pub(crate) fn shell_root(&self) -> PathBuf {
        PathBuf::from(&self.launch.cwd)
    }
}

fn valid_agent_segment(value: &str) -> bool {
    !value.is_empty()
        && !matches!(value, "." | "..")
        && !value.contains(['/', '\\'])
        && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reattaching_a_child_keeps_its_agent_workspace_outside_procfs() {
        use kernel::core::agents::registry::AgentDescriptor;
        use kernel::kernel::Kernel;

        let kernel = Kernel::new();
        let ctx = OperationContext::new("owner", "root", false, Some("ops"), false);
        let mut profile = ManagedChildProfile {
            agent: "ops".into(),
            owner: "owner".into(),
            zone: "root".into(),
            model: "model".into(),
            connection: BootstrapConnection {
                endpoint: "https://localhost".into(),
                credential_directory: PathBuf::from("/identity"),
            },
            launch: SpawnSpec::default(),
        };
        let desc = AgentDescriptor {
            pid: "p1".into(),
            name: profile.agent.clone(),
            owner_id: profile.owner.clone(),
            zone_id: profile.zone.clone(),
            ..Default::default()
        };
        crate::proc_entry::register_proc_entry(&kernel, &desc).unwrap();
        let path = profile.workspace(&kernel, &ctx).unwrap();
        assert_eq!(path, "/agents/ops/workspace");
        assert!(kernel.sys_stat("/agents/ops", "root").is_some());
        let mut unbound = ctx.clone();
        unbound.user_id = "other-owner".into();
        assert!(profile.workspace(&kernel, &unbound).is_err());
        unbound = ctx.clone();
        unbound.zone_id = "other-zone".into();
        assert!(profile.workspace(&kernel, &unbound).is_err());
        crate::proc_entry::unregister_proc_entry(&kernel, &desc);
        assert!(kernel.sys_stat(&path, "root").is_some());
        assert_eq!(profile.workspace(&kernel, &ctx).unwrap(), path);
        profile.agent = "other".into();
        let other = OperationContext::new("owner", "root", false, Some("other"), false);
        assert!(profile.workspace(&kernel, &ctx).is_err());
        assert_ne!(profile.workspace(&kernel, &other).unwrap(), path);
    }

    #[test]
    fn deployment_agent_is_one_workspace_segment() {
        assert!(valid_agent_segment("ops-4"));
        for invalid in ["", ".", "..", "../other", "one/two", r"one\two", "foo\0bar"] {
            assert!(!valid_agent_segment(invalid));
        }
    }
}
