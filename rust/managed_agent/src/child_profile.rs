//! Deployment-owned bindings for the daemon's private child handshake.

use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::bootstrap::BootstrapConnection;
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

    pub(crate) fn shell_root(&self) -> PathBuf {
        PathBuf::from(&self.launch.cwd)
    }
}
