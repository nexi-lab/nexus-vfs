//! Physical roots of a cluster node. Replicas retain their per-zone directories.
//! A managed root declares its layout before a daemon opens any node-local stores.
use std::{
    fs, io,
    path::{Path, PathBuf},
};

pub(crate) const ID_FILE: &str = ".node_id";
pub(crate) const HOST: &str = ".node-state";
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) const HOME_ZONE_FILE: &str = ".home_zone";
const MANAGED: &[u8] = b"NEXUS-NODE-LAYOUT-1\n";

fn stored_id(path: &Path, record: &[u8]) -> io::Result<u64> {
    let bytes: [u8; 8] = record.try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("node id file '{}' is not 8 bytes", path.display()),
        )
    })?;
    let id = u64::from_be_bytes(bytes);
    if id == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "node id file '{}' contains 0 (reserved by raft-rs)",
                path.display()
            ),
        ));
    }
    Ok(id)
}

fn inspect(root: &Path) -> io::Result<(PathBuf, Option<u64>)> {
    let path = root.join(ID_FILE);
    let record = match fs::read(&path) {
        Ok(record) => record,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if root.join(HOST).join(ID_FILE).try_exists()? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "managed node is missing its layout record",
                ));
            }
            return Ok((root.to_path_buf(), None));
        }
        Err(e) => return Err(e),
    };
    if record == MANAGED {
        let host = root.join(HOST);
        let identity = host.join(ID_FILE);
        let bytes = fs::read(&identity)?;
        return Ok((host, Some(stored_id(&identity, &bytes)?)));
    }
    Ok((root.to_path_buf(), Some(stored_id(&path, &record)?)))
}

/// Resolve the directory holding the host filesystem, credentials and local databases.
pub fn host_directory(root: &Path) -> io::Result<PathBuf> {
    inspect(root).map(|(host, _)| host)
}

/// Read a node's identity without creating any state.
pub fn read_node_id(root: &Path) -> Result<Option<u64>, String> {
    inspect(root)
        .map(|(_, id)| id)
        .map_err(|e| format!("read node identity at '{}': {e}", root.display()))
}

/// Called only inside a new, privately owned installation directory.
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) fn initialize_private(root: &Path) -> io::Result<u64> {
    use std::io::Write;

    let host = root.join(HOST);
    fs::create_dir(&host)?;
    fs::create_dir(host.join("rootfs"))?;
    let node_id =
        crate::distributed_coordinator::read_or_mint_node_id(host.to_str().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "data directory must be UTF-8")
        })?)
        .map_err(io::Error::other)?;
    let mut record = fs::File::create_new(root.join(ID_FILE))?;
    record.write_all(MANAGED)?;
    record.sync_all()?;
    #[cfg(unix)]
    lib::file_durability::sync_directory(&host)?;
    Ok(node_id)
}

/// The home zone this installation founded, if it founded one.
///
/// The record lies beside the node id the zone is named after and lasts as
/// long as that id: an installation that lost both mints another id and
/// founds another zone. It is what tells a home zone that was never founded
/// from one whose store is gone.
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) fn founded_home_zone(root: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(host_directory(root)?.join(HOME_ZONE_FILE)) {
        Ok(zone) => Ok(Some(zone.trim_end().to_owned())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Record that this installation founded `zone` as its home zone.
#[cfg(all(feature = "grpc", has_protos))]
pub(crate) fn record_home_zone(root: &Path, zone: &str) -> io::Result<()> {
    use std::io::Write;

    let host = host_directory(root)?;
    let mut staged = tempfile::NamedTempFile::new_in(&host)?;
    writeln!(staged, "{zone}")?;
    staged.as_file().sync_all()?;
    staged
        .persist(host.join(HOME_ZONE_FILE))
        .map_err(|e| e.error)?;
    #[cfg(unix)]
    lib::file_durability::sync_directory(&host)?;
    Ok(())
}

/// Validate an explicit serving root for an installed managed node.
pub fn validate_serving_root(home: &Path, mount: &Path) -> io::Result<()> {
    crate::node_mount::validate(home, None, mount)
}

/// The host directory is outside the replica catalog.
pub fn is_host_entry(root: &Path, name: &std::ffi::OsStr) -> io::Result<bool> {
    Ok(name == HOST && host_directory(root)? != root)
}

#[cfg(all(test, feature = "grpc", has_protos))]
mod tests {
    use super::*;

    #[test]
    fn the_founding_record_of_a_home_zone_lies_beside_the_node_id() {
        let dir = tempfile::tempdir().unwrap();
        let flat = dir.path().join("flat");
        fs::create_dir(&flat).unwrap();
        crate::distributed_coordinator::read_or_mint_node_id(flat.to_str().unwrap()).unwrap();
        let managed = dir.path().join("managed");
        fs::create_dir(&managed).unwrap();
        initialize_private(&managed).unwrap();

        for (root, beside_the_id) in [(&flat, flat.clone()), (&managed, managed.join(HOST))] {
            assert!(beside_the_id.join(ID_FILE).is_file());
            assert_eq!(founded_home_zone(root).unwrap(), None);
            record_home_zone(root, "home-7").unwrap();
            assert_eq!(founded_home_zone(root).unwrap().as_deref(), Some("home-7"));
            assert_eq!(
                fs::read(beside_the_id.join(HOME_ZONE_FILE)).unwrap(),
                b"home-7\n"
            );
        }
    }
}
