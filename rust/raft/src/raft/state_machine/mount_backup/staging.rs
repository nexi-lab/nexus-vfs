//! Stage original zone files before the first working voter can advance its election term.
use super::{
    storage, BackupImage, BackupRole, MountBackup, VerifiedMountParent, VerifiedMountTarget,
};
use crate::raft::{
    mount_parent::VerifiedMountReplica,
    staging::{create_private, Staging},
    state_machine::inspection::replica::copy_database,
    RaftError, RaftStorage, Result, ZonePersistence, ZoneRaftRegistry,
};
use redb::{ReadableDatabase, TableDefinition};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

/// Local to the installed database. Application snapshots and Raft commands do not carry it.
const ORIGIN: TableDefinition<&str, &[u8]> = TableDefinition::new("local.original-mount-image.v1");

fn stores(replica: &ZonePersistence, cut: MountBackup) -> [(&'static str, PathBuf, [u8; 32]); 2] {
    [
        (
            "raft",
            RaftStorage::database_path(&replica.raft_path()),
            cut.raft_sha256,
        ),
        ("state", replica.sm_path(), cut.state_sha256),
    ]
}

/// Keep node writes outside the custodian's backup, including path aliases and
/// children of directories that have not yet been created.
pub fn require_outside_backup(backup: &Path, directory: &Path) -> Result<()> {
    let (ancestor, _) = crate::node_mount::location(directory).map_err(storage)?;
    if crate::node_mount::contains(backup, &ancestor).map_err(storage)? {
        return Err(storage(
            "the stopped backup and working node require separate directories",
        ));
    }
    Ok(())
}

/// Copy the named stopped zones into one new directory. Nothing in the destination is served
/// until all the supplied database digests have been verified and the directory is published.
pub fn stage_original_mounts(
    source: &Path,
    destination: &Path,
    images: &BTreeMap<String, MountBackup>,
) -> Result<()> {
    if images.is_empty() {
        return Err(storage("specify original zone images"));
    }
    let source = source.canonicalize().map_err(storage)?;
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()
        .map_err(storage)?;
    let name = destination
        .file_name()
        .ok_or_else(|| storage("expected a new backup directory name"))?;
    let destination = parent.join(name);
    require_outside_backup(&source, &parent)?;
    if destination.try_exists().map_err(storage)? {
        return Err(storage(
            "stage into a new directory outside the source backup",
        ));
    }
    let slot = Staging::acquire(&parent, &destination).map_err(storage)?;
    let output = slot.data.join("replicas");
    create_private(&output).map_err(storage)?;
    for (zone, cut) in images {
        contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, zone)
            .map_err(storage)?;
        let original = ZonePersistence::open(&source, zone).map_err(storage)?;
        original.require_retained_backup()?;
        let zone_source = original.zone_path().canonicalize().map_err(storage)?;
        if !zone_source.starts_with(&source) {
            return Err(storage(format!(
                "zone '{zone}' is outside the supplied backup"
            )));
        }
        copy_entry(
            &zone_source,
            &output.join(zone),
            &zone_source,
            &mut Vec::new(),
        )?;
        let replica = ZonePersistence::open(&output, zone).map_err(storage)?;
        replica.require_retained_backup()?;
        let commitment = cut.commitment(zone);
        for (role, path, expected) in stores(&replica, *cut) {
            // The staging slot is private. Seal only the bytes vouched for by the custodian.
            let backend = super::verified_backend(&path, &expected)?;
            let store =
                crate::storage::RedbStore::from_locked_backend(&path, backend).map_err(storage)?;
            let tx = store.raw().begin_write().map_err(storage)?;
            {
                let mut facts = tx.open_table(ORIGIN).map_err(storage)?;
                if facts
                    .insert(role, commitment.as_slice())
                    .map_err(storage)?
                    .is_some()
                {
                    return Err(storage("stage from the original unstaged backup"));
                }
            }
            tx.commit().map_err(storage)?;
            drop(store);
            fs::OpenOptions::new()
                .write(true)
                .open(path)
                .map_err(storage)?
                .sync_all()
                .map_err(storage)?;
        }
    }
    slot.install(&output, &destination).map_err(storage)
}

fn copy_entry(src: &Path, dest: &Path, root: &Path, ancestors: &mut Vec<PathBuf>) -> Result<()> {
    let resolved = src.canonicalize().map_err(storage)?;
    if !resolved.starts_with(root) || ancestors.contains(&resolved) {
        return Err(storage(format!(
            "backup link escapes or cycles at {}",
            src.display()
        )));
    }
    let metadata = resolved.metadata().map_err(storage)?;
    if metadata.is_file() {
        let mut input = fs::File::open(&resolved).map_err(storage)?;
        let mut output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dest)
            .map_err(storage)?;
        std::io::copy(&mut input, &mut output).map_err(storage)?;
        output
            .set_permissions(metadata.permissions())
            .map_err(storage)?;
        output.sync_all().map_err(storage)?;
    } else if metadata.is_dir() {
        create_private(dest).map_err(storage)?;
        ancestors.push(resolved.clone());
        for entry in fs::read_dir(&resolved).map_err(storage)? {
            let entry = entry.map_err(storage)?;
            copy_entry(
                &entry.path(),
                &dest.join(entry.file_name()),
                root,
                ancestors,
            )?;
        }
        ancestors.pop();
        #[cfg(unix)]
        lib::file_durability::sync_directory(dest).map_err(storage)?;
    } else {
        return Err(storage(format!(
            "expected a regular backup file or directory at {}",
            src.display()
        )));
    }
    Ok(())
}

pub struct PreparedMountReplica {
    zone: String,
    original: MountBackup,
    current: MountBackup,
}

impl PreparedMountReplica {
    /// Read both local provenance records on private copies. The actual voter must subsequently
    /// acquire these exact current bytes under its own database locks.
    pub fn read(replica: &ZonePersistence, original: MountBackup) -> Result<Self> {
        replica.require_retained_backup()?;
        let zone = replica
            .zone_path()
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| storage("invalid zone name"))?;
        let expected = original.commitment(zone);
        let mut digests = [[0; 32]; 2];
        for ((role, path, _), digest) in stores(replica, original).into_iter().zip(&mut digests) {
            let (file, hash) = copy_database(&path)?;
            let db = redb::Database::builder()
                .set_cache_size(0)
                .create_file(file)
                .map_err(storage)?;
            let tx = db.begin_read().map_err(storage)?;
            let origin = tx
                .open_table(ORIGIN)
                .map_err(|err| storage(format!("read staged {role} origin for '{zone}': {err}")))?;
            if origin
                .get(role)
                .map_err(storage)?
                .as_ref()
                .map(|v| v.value())
                != Some(expected.as_slice())
            {
                return Err(storage(format!(
                    "staged {role} origin differs from the original backup of '{zone}'"
                )));
            }
            *digest = hash;
        }
        Ok(Self {
            zone: zone.into(),
            original,
            current: MountBackup {
                raft_sha256: digests[0],
                state_sha256: digests[1],
            },
        })
    }

    pub fn open_target(
        self,
        registry: &ZoneRaftRegistry,
        rt: &tokio::runtime::Handle,
    ) -> Result<VerifiedMountTarget> {
        let node = registry
            .open_mount_backup(
                &self.zone,
                BackupImage::Working(self.current),
                BackupRole::Target,
                rt,
            )
            .map_err(storage)?;
        Ok(VerifiedMountTarget::new(
            node,
            self.original.commitment(&self.zone),
        ))
    }

    pub fn open_parent(
        self,
        registry: &ZoneRaftRegistry,
        source: VerifiedMountReplica,
        rt: &tokio::runtime::Handle,
    ) -> Result<VerifiedMountParent> {
        if source.zone() != self.zone || source.backup() != self.original {
            return Err(RaftError::InvalidState(
                "staged parent and original backup differ".into(),
            ));
        }
        let node = registry
            .open_mount_backup(
                &self.zone,
                BackupImage::Working(self.current),
                BackupRole::Parent,
                rt,
            )
            .map_err(storage)?;
        let group = crate::zone_handle::ZoneHandle::new(node, rt.clone(), self.zone);
        Ok(VerifiedMountParent::new(source, group))
    }
}
