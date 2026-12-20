use super::{
    file_versions::{ImportManifest, Operation},
    Command, CommandResult, FullStateMachine, NewZone, RaftError, Result, StateMachine,
    ZoneRaftRegistry,
};
use std::{path::Path, time::Duration};

mod staging;

struct FreshNode {
    _staged: staging::Staging,
    destination: std::path::PathBuf,
    id: u64,
    data: std::path::PathBuf,
}

impl FreshNode {
    fn prepare(destination: &Path, mount: Option<&Path>) -> Result<Self> {
        let name = destination
            .file_name()
            .ok_or_else(|| RaftError::Config("a new data directory name is required".into()))?;
        let parent = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let storage = |e: std::io::Error| {
            RaftError::Storage(format!("initialize '{}': {e}", destination.display()))
        };
        std::fs::create_dir_all(parent).map_err(storage)?;
        let parent = parent.canonicalize().map_err(storage)?;
        let destination = parent.join(name);
        match destination.symlink_metadata() {
            Ok(_) => {
                return Err(RaftError::Config(format!(
                    "data directory already exists: {}",
                    destination.display()
                )))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(storage(e)),
        }
        let staged = staging::Staging::acquire(&parent, &destination).map_err(storage)?;
        let data = staged.data.join(name);
        staging::create_private(&data).map_err(storage)?;
        let node_id = crate::node_storage::initialize_private(&data).map_err(storage)?;
        if let Some(mount) = mount {
            crate::node_mount::validate(&destination, Some(&data), mount).map_err(storage)?;
        }
        Ok(Self {
            _staged: staged,
            data,
            destination,
            id: node_id,
        })
    }

    fn install(self) -> Result<u64> {
        let root = self.data.as_path();
        let destination = self.destination.as_path();
        #[cfg(unix)]
        lib::file_durability::sync_directory(root)
            .map_err(|e| RaftError::Storage(e.to_string()))?;
        lib::file_durability::install_new_directory(root, destination)
            .map_err(|e| RaftError::Storage(e.to_string()))?;

        #[cfg(unix)]
        lib::file_durability::sync_directory(root.parent().expect("staging slot"))
            .and_then(|()| {
                lib::file_durability::sync_directory(
                    destination.parent().expect("installation parent"),
                )
            })
            .map_err(|e| {
                RaftError::Storage(format!(
                    "node installed at '{}', parent synchronization failed: {e}",
                    destination.display()
                ))
            })?;
        Ok(self.id)
    }
}

/// Install a new Node identity and host directory without creating a Raft group.
pub fn prepare_empty_node(destination: &Path, mount: Option<&Path>) -> Result<u64> {
    FreshNode::prepare(destination, mount)?.install()
}

/// Identities confirmed by the original groups before their shared node home is installed.
#[derive(Default)]
pub struct FileVolumeReceipts<'a> {
    pub publications: Vec<(&'a str, uuid::Uuid)>,
    pub native_targets: Vec<(&'a str, uuid::Uuid)>,
}

#[derive(Clone, Copy)]
enum FileSource {
    Replicated,
    Native,
}

/// Qualify the requested native targets and replicated file publications on a new node.
pub async fn prepare_file_volumes<'a>(
    destination: &Path,
    replicated: &[&'a str],
    native: &[&'a str],
    mount: Option<&Path>,
) -> Result<(u64, FileVolumeReceipts<'a>)> {
    if replicated.is_empty() && native.is_empty() {
        return Err(RaftError::Config(
            "at least one file zone is required".into(),
        ));
    }
    let mut names = std::collections::BTreeSet::new();
    for &zone in replicated.iter().chain(native) {
        contracts::validate_zone_id(zone).map_err(|e| RaftError::Config(e.to_string()))?;
        if !names.insert(zone) {
            return Err(RaftError::Config(format!("duplicate file zone '{zone}'")));
        }
    }

    let node = FreshNode::prepare(destination, mount)?;
    let root = node.data.as_path();
    let registry = ZoneRaftRegistry::new(root.to_path_buf(), node.id);
    let volumes = replicated
        .iter()
        .map(|&zone| (zone, FileSource::Replicated))
        .chain(native.iter().map(|&zone| (zone, FileSource::Native)));
    let result = confirm_volumes(&registry, volumes).await;
    registry.shutdown().released().await;
    drop(registry);
    let receipts = result?;
    #[cfg(unix)]
    for zone in names {
        let disk = super::ZonePersistence::open(root, zone)
            .map_err(|e| RaftError::Storage(e.to_string()))?;
        lib::file_durability::sync_directory_ancestors(&disk.raft_path(), Some(root))
            .map_err(|e| RaftError::Storage(e.to_string()))?;
    }
    Ok((node.install()?, receipts))
}

async fn confirm_volumes<'a>(
    registry: &ZoneRaftRegistry,
    volumes: impl Iterator<Item = (&'a str, FileSource)>,
) -> Result<FileVolumeReceipts<'a>> {
    // Start the private groups together so their elections can overlap.
    let mut members = Vec::new();
    for (zone, source) in volumes {
        let member = registry
            .create_zone_with(
                zone,
                &tokio::runtime::Handle::current(),
                NewZone::MountTarget,
            )
            .map_err(|e| RaftError::Storage(e.to_string()))?;
        members.push((zone, source, member));
    }
    let mut receipts = FileVolumeReceipts::default();
    for (zone, source, member) in members {
        let electing = member.clone();
        let elected =
            tokio::task::spawn_blocking(move || electing.wait_for_leader(Duration::from_secs(30)))
                .await
                .map_err(|e| RaftError::Raft(e.to_string()))?;
        if !elected {
            return Err(RaftError::Timeout(30));
        }
        require_success(member.enable_file_format().await?)?;
        match source {
            FileSource::Replicated => {
                let select = Operation::activate_publication(ImportManifest::default().digest());
                require_success(member.propose(Command::FileVersion(select)).await?)?;
                let lineage = member
                    .read_linearizable(FullStateMachine::file_publication_lineage)
                    .await??
                    .ok_or_else(|| {
                        RaftError::InvalidState(format!(
                            "zone '{zone}' has no selected file publication"
                        ))
                    })?;
                receipts
                    .publications
                    .push((zone, uuid::Uuid::from_bytes(lineage)));
            }
            FileSource::Native => {
                let target = member
                    .read_linearizable(|sm| -> Result<_> {
                        if sm.file_format_enabled()? && !sm.raft_publication_active()? {
                            return sm
                                .mount_target_for_declaration()
                                .map(|target| target.and_then(|(id, open)| open.then_some(id)));
                        }
                        Ok(None)
                    })
                    .await??
                    .ok_or_else(|| {
                        RaftError::InvalidState(format!("zone '{zone}' has no open native target"))
                    })?;
                receipts
                    .native_targets
                    .push((zone, uuid::Uuid::from_bytes(target)));
            }
        }
    }
    Ok(receipts)
}

/// Install a fresh node with replicated regular-file bodies in every requested zone.
pub async fn prepare_file_zones<'a>(
    destination: &Path,
    zones: &[&'a str],
    mount: Option<&Path>,
) -> Result<(u64, Vec<(&'a str, uuid::Uuid)>)> {
    let (node, receipts) = prepare_file_volumes(destination, zones, &[], mount).await?;
    Ok((node, receipts.publications))
}

/// Install a single-zone founder and return its publication.
pub async fn prepare_file_founder(
    destination: &Path,
    zone: &str,
    mount: Option<&Path>,
) -> Result<(u64, uuid::Uuid)> {
    let (node, publications) = prepare_file_zones(destination, &[zone], mount).await?;
    Ok((node, publications[0].1))
}

fn require_success(result: CommandResult) -> Result<()> {
    match result {
        CommandResult::Success => Ok(()),
        other => Err(RaftError::ProposalRejected(format!(
            "file founder initialization: {other:?}"
        ))),
    }
}
