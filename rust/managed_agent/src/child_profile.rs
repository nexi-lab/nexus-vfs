//! Deployment-owned bindings for the daemon's private child handshake.

use std::path::{Path, PathBuf};

use a2a::addresses::valid_agent_segment;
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
                peer_storage: a2a::PeerStorage::Legacy,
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
    fn managed_profile_preserves_only_the_owner_storage_declaration() {
        let home = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir(&home).unwrap();
        let path = home.join("profile.json");
        let mut config = serde_json::json!({
            "agent": "worker", "owner": "owner", "zone": "root", "model": "test",
            "launch": {"cmd": home.join("child"), "cwd": home},
            "connection": {"endpoint": "https://localhost", "credentialDirectory": home}
        });
        let load = |doc: &serde_json::Value| {
            std::fs::write(&path, doc.to_string()).unwrap();
            ManagedChildProfile::load(&path)
        };
        assert!(load(&config).unwrap().connection.peer_storage.is_legacy());
        config["connection"]["peerStorage"] = "vfs-stream-v1".into();
        let profile = load(&config).unwrap();
        assert_eq!(
            profile.connection.peer_storage,
            a2a::PeerStorage::VfsStreamV1
        );
        assert!(profile.authorizes("worker", "owner", "root", "test"));
        assert!(!profile.authorizes("other", "owner", "root", "test"));
        check_stream_control_admission(&path);
        config["connection"]["peerStorage"] = "typo".into();
        assert!(load(&config).is_err());
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(home).unwrap();
    }

    fn check_stream_control_admission(path: &Path) {
        use crate::ManagedAgentService;
        use kernel::kernel::Kernel;
        use kernel::service_registry::{RustCallError, RustService};
        use std::sync::Arc;

        let kernel = Arc::new(Kernel::new());
        let service =
            ManagedAgentService::install_configured(&kernel, None, Some(path), None).unwrap();
        let mut controller = OperationContext::new("owner", "root", false, Some("control"), false);
        controller.subject_type = "agent".into();
        controller.subject_id = controller.agent_id.clone();
        let mut req = crate::tests::req("worker");
        req.owner_id = "owner".into();
        req.model = "test".into();
        req.managed_child = true;
        for protocol in [None, Some(a2a::session::SESSION_PROTOCOL)] {
            req.session_protocol = protocol.map(str::to_owned);
            let payload = serde_json::to_vec(&req).unwrap();
            let result = service.dispatch_with_context(&controller, "start_session_v1", &payload);
            assert!(matches!(
                result,
                Err(RustCallError::InvalidArgument(reason)) if reason.contains("acp-live/1")
            ));
        }
        let instances = kernel.agent_registry().list(None, None, None, None);
        assert!(instances.is_empty());
        let cid = a2a::conversation_id("worker", "control");
        let transcript = a2a::conversation_transcript_path(&cid);
        assert!(kernel.try_stat(&transcript, "root").unwrap().is_none());
        req.session_protocol = Some(a2a::session::LIVE_SESSION_PROTOCOL.into());
        service.check_control_transport(&req, &controller).unwrap();
    }

    #[test]
    fn deployment_agent_is_one_workspace_segment() {
        assert!(valid_agent_segment("ops-4"));
        for invalid in ["", ".", "..", "../other", "one/two", r"one\two", "foo\0bar"] {
            assert!(!valid_agent_segment(invalid));
        }
    }
}
