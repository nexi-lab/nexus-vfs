//! Physical roots of a cluster node. Replicas retain their per-zone directories.
//! A managed root declares its layout before a daemon opens any node-local stores.
use std::{
    fs, io,
    path::{Path, PathBuf},
};

pub(crate) const ID_FILE: &str = ".node_id";
pub(crate) const HOST: &str = ".node-state";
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

/// Validate an explicit serving root for an installed managed node.
pub fn validate_serving_root(home: &Path, mount: &Path) -> io::Result<()> {
    crate::node_mount::validate(home, None, mount)
}

/// The host directory is outside the replica catalog.
pub fn is_host_entry(root: &Path, name: &std::ffi::OsStr) -> io::Result<bool> {
    Ok(name == HOST && host_directory(root)? != root)
}
