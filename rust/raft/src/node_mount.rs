//! Compare an operator's serving root with the node home using the native filesystem.
use std::{
    io,
    path::{Component, Path, PathBuf},
};

/// Physical existing ancestor and still-missing path components. Resolve links before
/// processing a parent component. A dangling link cannot establish a serving root.
pub(crate) fn location(path: &Path) -> io::Result<(PathBuf, PathBuf)> {
    let mut anchor = PathBuf::new();
    let mut tail = PathBuf::new();
    for component in std::path::absolute(path)?.components() {
        match component {
            Component::ParentDir => {
                if !tail.pop() {
                    anchor.pop();
                }
            }
            Component::Normal(name) if tail.as_os_str().is_empty() => {
                let next = anchor.join(name);
                match next.canonicalize() {
                    Ok(real) => anchor = real,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        match next.symlink_metadata() {
                            Err(missing) if missing.kind() == io::ErrorKind::NotFound => {
                                tail.push(name)
                            }
                            Ok(_) => return Err(e),
                            Err(other) => return Err(other),
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            Component::Normal(name) => tail.push(name),
            Component::CurDir => {}
            _ => anchor.push(component.as_os_str()),
        }
    }
    if !anchor.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            anchor.display().to_string(),
        ));
    }
    Ok((anchor, tail))
}

pub(crate) fn contains(ancestor: &Path, child: &Path) -> io::Result<bool> {
    for path in child.ancestors() {
        if same_file::is_same_file(ancestor, path)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// During installation the prepared directory has the final basename in a private
/// parent on the same filesystem. Lookups there have the volume's own case and
/// Unicode semantics even before the node home becomes visible.
pub(crate) fn validate(home: &Path, prepared: Option<&Path>, mount: &Path) -> io::Result<()> {
    let (anchor, tail) = location(mount)?;
    let (physical, overlaps) = if let Some(candidate) = prepared {
        let parent = home.parent().expect("installation parent");
        if tail.as_os_str().is_empty() && contains(&anchor, parent)? {
            (anchor, true)
        } else if same_file::is_same_file(&anchor, parent)? && !tail.as_os_str().is_empty() {
            let shadow = candidate.parent().expect("private parent").join(&tail);
            let (existing, _) = location(&shadow)?;
            let overlap = contains(candidate, &existing)?;
            (existing, overlap)
        } else {
            (anchor, false)
        }
    } else {
        let real = home.canonicalize()?;
        let overlap =
            contains(&real, &anchor)? || (tail.as_os_str().is_empty() && contains(&anchor, &real)?);
        (anchor, overlap)
    };
    if overlaps {
        let public = prepared
            .unwrap_or(home)
            .join(super::node_storage::HOST)
            .join("rootfs");
        if public.is_dir() && contains(&public, &physical)? {
            return Ok(());
        }
        return Err(io::Error::new(io::ErrorKind::InvalidInput,
            format!("serving root '{}' overlaps node storage '{}'; use the default root or an independent directory", mount.display(), home.display())));
    }
    Ok(())
}
