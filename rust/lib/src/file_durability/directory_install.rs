use std::{io, path::Path};

/// Install a prepared directory on the same filesystem, preserving any existing destination.
/// Callers synchronize staged contents before installation and the parent afterward.
///
/// The rename is exclusive where the filesystem has one. A filesystem that
/// has none says so (a sandbox's shared view of a host directory does), and
/// the directory is installed with [`install_at_vacant_name`]. Callers are
/// the only writer of the destination's name while they install.
pub fn install_new_directory(staged: &Path, destination: &Path) -> io::Result<()> {
    #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
    {
        use rustix::fs::{renameat_with, RenameFlags, CWD};
        // What each system answers when the filesystem lacks the flag.
        #[cfg(target_vendor = "apple")]
        const NO_EXCLUSIVE_RENAME: rustix::io::Errno = rustix::io::Errno::NOTSUP;
        #[cfg(not(target_vendor = "apple"))]
        const NO_EXCLUSIVE_RENAME: rustix::io::Errno = rustix::io::Errno::INVAL;
        match renameat_with(CWD, staged, CWD, destination, RenameFlags::NOREPLACE) {
            Err(NO_EXCLUSIVE_RENAME) => install_at_vacant_name(staged, destination),
            installed => Ok(installed?),
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_WRITE_THROUGH};
        let wide = |path: &Path| -> io::Result<Vec<u16>> {
            let mut name: Vec<_> = path.as_os_str().encode_wide().collect();
            if name.contains(&0) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "null in directory name",
                ));
            }
            name.push(0);
            Ok(name)
        };
        let source = wide(staged)?;
        let target = wide(destination)?;
        // SAFETY: both buffers contain terminated UTF-16 paths and outlive the native call.
        if unsafe { MoveFileExW(source.as_ptr(), target.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(any(
        target_vendor = "apple",
        target_os = "linux",
        target_os = "android",
        windows
    )))]
    {
        let _ = (staged, destination);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "exclusive directory installation is unavailable",
        ))
    }
}

/// Install where the filesystem has no exclusive rename: look at the name,
/// then rename. The installation is still one step, so a stop leaves the
/// destination absent or complete. A destination that exists is preserved.
/// The caller is the only writer of this name, so none appears between the
/// look and the rename; the rename itself preserves anything but an empty
/// directory.
#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
fn install_at_vacant_name(staged: &Path, destination: &Path) -> io::Result<()> {
    match destination.symlink_metadata() {
        Ok(_) => Err(io::ErrorKind::AlreadyExists.into()),
        Err(absent) if absent.kind() == io::ErrorKind::NotFound => {
            std::fs::rename(staged, destination)
        }
        Err(unreadable) => Err(unreadable),
    }
}

#[cfg(all(
    test,
    any(
        target_vendor = "apple",
        target_os = "linux",
        target_os = "android",
        windows
    )
))]
mod tests {
    use super::*;

    fn a_competing_destination_survives(install: fn(&Path, &Path) -> io::Result<()>) {
        let root = tempfile::tempdir().unwrap();
        let staged = root.path().join("staged");
        let destination = root.path().join("destination");
        std::fs::create_dir(&staged).unwrap();
        std::fs::write(staged.join("new"), b"ready").unwrap();
        std::fs::create_dir(&destination).unwrap();
        assert!(install(&staged, &destination).is_err());
        assert_eq!(destination.read_dir().unwrap().count(), 0);
        std::fs::write(destination.join("old"), b"existing").unwrap();
        assert!(install(&staged, &destination).is_err());
        assert_eq!(std::fs::read(destination.join("old")).unwrap(), b"existing");
        assert_eq!(std::fs::read(staged.join("new")).unwrap(), b"ready");
        let unused = root.path().join("unused");
        install(&staged, &unused).unwrap();
        assert_eq!(std::fs::read(unused.join("new")).unwrap(), b"ready");
    }

    #[test]
    fn a_competing_empty_or_populated_destination_survives_installation() {
        a_competing_destination_survives(install_new_directory);
    }

    #[cfg(not(windows))]
    #[test]
    fn a_filesystem_without_an_exclusive_rename_installs_at_a_vacant_name_only() {
        a_competing_destination_survives(install_at_vacant_name);
    }
}
