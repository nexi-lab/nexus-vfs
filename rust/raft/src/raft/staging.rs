use std::{
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

/// The OS lock owns one preparation at a time in this parent directory. A hard
/// link to that lock identifies the private slot across process or machine restarts.
pub(super) struct Staging {
    pub(super) data: PathBuf,
    _lock: File,
}

impl Staging {
    /// Publish a complete child of this slot. Both names are durable when this returns.
    pub(super) fn install(&self, prepared: &Path, destination: &Path) -> io::Result<()> {
        #[cfg(unix)]
        lib::file_durability::sync_directory(prepared)?;
        lib::file_durability::install_new_directory(prepared, destination)?;
        #[cfg(unix)]
        lib::file_durability::sync_directory(&self.data)
            .and_then(|()| {
                lib::file_durability::sync_directory(
                    destination.parent().expect("installation parent"),
                )
            })
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "installed at '{}', parent synchronization failed: {error}",
                        destination.display()
                    ),
                )
            })?;
        Ok(())
    }

    pub(super) fn acquire(parent: &Path, destination: &Path) -> io::Result<Self> {
        let workspace = parent.join(".nexus-founder-work");
        if destination
            .ancestors()
            .any(|p| p.file_name().is_some_and(|n| n == ".nexus-founder-work"))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination is the installer workspace",
            ));
        }
        private_directory(&workspace)?;
        let lock_path = workspace.join("lock");
        match lock_path.symlink_metadata() {
            Ok(m) if !m.is_file() || m.len() != 0 => return Err(unrecognized(&lock_path)),
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        lock.try_lock().map_err(io::Error::from)?;

        let slot = workspace.join("slot");
        private_directory(&slot)?;
        let owner = slot.join("owner");
        match owner.symlink_metadata() {
            Ok(m) if m.is_file() && same_file::is_same_file(&lock_path, &owner)? => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound && slot.read_dir()?.next().is_none() => {
                fs::hard_link(&lock_path, &owner)?;
            }
            _ => return Err(unrecognized(&slot)),
        }
        #[cfg(unix)]
        lib::file_durability::sync_directory_ancestors(&slot, Some(parent))?;
        let data = slot.join("data");
        discard_payload(&data)?;
        create_private(&data)?;
        Ok(Self { data, _lock: lock })
    }
}

fn private_directory(path: &Path) -> io::Result<()> {
    match create_private(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && path.symlink_metadata()?.is_dir() => {
            Ok(())
        }
        Err(e) => Err(e),
    }
}

pub(super) fn create_private(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    fs::create_dir(path)
}

fn unrecognized(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("unrecognized founder workspace at '{}'", path.display()),
    )
}

fn discard_payload(data: &Path) -> io::Result<()> {
    match data.symlink_metadata() {
        Ok(m) if m.is_dir() => fs::remove_dir_all(data),
        Ok(_) => Err(unrecognized(data)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        if let Err(error) = discard_payload(&self.data) {
            tracing::warn!(%error, "founder workspace cleanup deferred");
        }
    }
}
