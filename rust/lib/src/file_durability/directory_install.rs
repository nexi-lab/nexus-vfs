use std::{io, path::Path};

/// Install a prepared directory on the same filesystem, preserving any existing destination.
/// Callers synchronize staged contents before installation and the parent afterward.
pub fn install_new_directory(staged: &Path, destination: &Path) -> io::Result<()> {
    #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
    {
        use rustix::fs::{renameat_with, RenameFlags, CWD};
        renameat_with(CWD, staged, CWD, destination, RenameFlags::NOREPLACE)?;
        Ok(())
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

/// Install a prepared directory at a name only the caller writes: the caller
/// serializes its own writers of `destination`, and no other program creates
/// that name. The installation is one rename, so a stop leaves the destination
/// absent or complete, and a destination found in place is preserved. It asks
/// the filesystem for no exclusive rename, which a sandbox's shared view of a
/// host directory lacks.
/// Callers synchronize staged contents before installation and the parent afterward.
pub fn install_directory_at_owned_name(staged: &Path, destination: &Path) -> io::Result<()> {
    // The native move is exclusive and reaches the disk before it returns.
    #[cfg(windows)]
    {
        install_new_directory(staged, destination)
    }
    #[cfg(not(windows))]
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

    fn a_destination_in_place_survives(install: fn(&Path, &Path) -> io::Result<()>) {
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
        a_destination_in_place_survives(install_new_directory);
    }

    #[test]
    fn an_empty_or_populated_destination_at_an_owned_name_survives_installation() {
        a_destination_in_place_survives(install_directory_at_owned_name);
    }
}
