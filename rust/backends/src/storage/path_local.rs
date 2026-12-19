//! `PathLocalBackend` — path-addressed local filesystem ObjectStore impl.
//!
//! Path-addressed storage: files live at `root_path/<content_id>` where
//! `content_id` is the blob path, no CAS hashing.  Used by mounts that
//! want reference-mode local storage (the data already lives at the path
//! you give us; we don't move it).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use kernel::abc::object_store::{BackendStat, ObjectStore, StorageError, WriteResult};

// ── PathLocalBackend ────────────────────────────────────────────────

/// Path-based local filesystem backend (Rust equivalent of Python PathLocalBackend).
///
/// Files are stored at their actual paths under `root_path`. No CAS
/// transformation, no deduplication. `content_id` is the blob path.
pub struct PathLocalBackend {
    root_path: PathBuf,
    fsync: bool,
}

impl PathLocalBackend {
    pub fn new(root: &Path, fsync: bool) -> io::Result<Self> {
        fs::create_dir_all(root)?;
        Ok(Self {
            root_path: root.to_path_buf(),
            fsync,
        })
    }

    /// Flush what `file` wrote to the device when the mount asks for it. The
    /// handle that wrote is the one flushed: Windows flushes only a handle
    /// opened for writing.
    fn flush(&self, file: &fs::File) -> Result<(), StorageError> {
        if self.fsync {
            file.sync_all().map_err(StorageError::IOError)?;
        }
        Ok(())
    }

    /// Resolve backend_path to absolute file path under root.
    pub(crate) fn resolve_path(&self, backend_path: &str) -> Result<PathBuf, StorageError> {
        let clean = backend_path.trim_start_matches('/');
        if clean.contains("..") {
            return Err(StorageError::IOError(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("path traversal detected: {backend_path}"),
            )));
        }
        Ok(self.root_path.join(clean))
    }
}

impl ObjectStore for PathLocalBackend {
    fn name(&self) -> &str {
        "path_local"
    }

    fn write_content(
        &self,
        content: &[u8],
        content_id: &str,
        _ctx: &kernel::kernel::OperationContext,
        offset: u64,
    ) -> Result<WriteResult, StorageError> {
        if content_id.is_empty() {
            return Err(StorageError::IOError(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PathLocalBackend requires content_id (blob path)",
            )));
        }
        let file_path = self.resolve_path(content_id)?;

        // Ensure parent directory exists (only needed on create; open-for-write
        // below errors cleanly if the parent vanishes mid-op).
        if let Some(parent) = file_path.parent() {
            fs::create_dir_all(parent).map_err(StorageError::IOError)?;
        }

        use std::io::{Seek, SeekFrom, Write};
        if offset == 0 {
            // Fast path: truncate + write full content. Hash + size
            // come from `content` directly — no read-back needed.
            let mut f = fs::File::create(&file_path).map_err(StorageError::IOError)?;
            f.write_all(content).map_err(StorageError::IOError)?;
            self.flush(&f)?;
            let hash = lib::hash::hash_content(content);
            // PAS contract: content_id = backend_path (the addressing key
            // the metastore stores so subsequent read_content(content_id)
            // can resolve back to the same file). The hash is preserved
            // in `version` for OCC.
            return Ok(WriteResult {
                content_id: content_id.to_string(),
                version: hash,
                size: content.len() as u64,
            });
        }

        // Partial-write slow path: open for rw, extend via
        // set_len so the file system zero-fills the hole when offset >
        // current size (POSIX sparse-file semantics — ext4/xfs/ntfs
        // all honor this), then seek + write_all. `create(true)` so we
        // don't fail when backend_path was never written before —
        // matches pwrite(O_CREAT); kernel gates on "file exists" at
        // the metastore layer, not here.
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .read(false)
            .open(&file_path)
            .map_err(StorageError::IOError)?;
        let cur_len = f.metadata().map_err(StorageError::IOError)?.len();
        let new_len = cur_len.max(offset + content.len() as u64);
        if new_len > cur_len {
            f.set_len(new_len).map_err(StorageError::IOError)?;
        }
        f.seek(SeekFrom::Start(offset))
            .map_err(StorageError::IOError)?;
        f.write_all(content).map_err(StorageError::IOError)?;
        self.flush(&f)?;
        drop(f);

        // Partial writes only: final bytes differ from `content`, so
        // we must read back to compute the post-splice hash + size.
        // Gated behind offset > 0 so the common full-overwrite path
        // skips the readback.
        let final_bytes = fs::read(&file_path).map_err(StorageError::IOError)?;
        let hash = lib::hash::hash_content(&final_bytes);
        // PAS: content_id = backend_path; version carries the hash.
        Ok(WriteResult {
            content_id: content_id.to_string(),
            version: hash,
            size: final_bytes.len() as u64,
        })
    }

    fn read_content(
        &self,
        content_id: &str,
        ctx: &kernel::kernel::OperationContext,
    ) -> Result<Vec<u8>, StorageError> {
        Ok(self
            .read_content_range(content_id, ctx, contracts::FileRange::WHOLE)?
            .bytes)
    }

    fn read_content_range(
        &self,
        content_id: &str,
        _ctx: &kernel::kernel::OperationContext,
        range: contracts::FileRange,
    ) -> Result<kernel::abc::object_store::ContentRead, StorageError> {
        if content_id.is_empty() {
            return Err(StorageError::IOError(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PathLocalBackend requires content_id",
            )));
        }
        let file_path = self.resolve_path(content_id)?;
        super::local_file::read_range(&file_path, content_id, range)
    }

    fn delete_content(&self, content_id: &str) -> Result<(), StorageError> {
        // For PAS local, content_id is not the path — need backend_path from context.
        // In practice, kernel calls sys_unlink which does metastore.delete() + backend cleanup.
        // delete_content with just content_id (hash) is a no-op for path backends.
        let _ = content_id;
        Ok(())
    }

    fn get_content_size(&self, content_id: &str) -> Result<u64, StorageError> {
        let path = self.resolve_path(content_id)?;
        match fs::metadata(&path) {
            Ok(m) => Ok(m.len()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Err(StorageError::NotFound(content_id.to_string()))
            }
            Err(e) => Err(StorageError::IOError(e)),
        }
    }

    fn mkdir(&self, path: &str, parents: bool, _exist_ok: bool) -> Result<(), StorageError> {
        let dir_path = self.resolve_path(path)?;
        if parents {
            fs::create_dir_all(&dir_path).map_err(StorageError::IOError)
        } else {
            fs::create_dir(&dir_path).map_err(StorageError::IOError)
        }
    }

    fn rmdir(&self, path: &str, recursive: bool) -> Result<(), StorageError> {
        let dir_path = self.resolve_path(path)?;
        if recursive {
            fs::remove_dir_all(&dir_path).map_err(StorageError::IOError)
        } else {
            fs::remove_dir(&dir_path).map_err(StorageError::IOError)
        }
    }

    fn delete_file(&self, path: &str) -> Result<(), StorageError> {
        let file_path = self.resolve_path(path)?;
        fs::remove_file(&file_path).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                StorageError::NotFound(path.to_string())
            } else {
                StorageError::IOError(e)
            }
        })
    }

    fn rename(&self, old_path: &str, new_path: &str) -> Result<(), StorageError> {
        let old = self.resolve_path(old_path)?;
        let new = self.resolve_path(new_path)?;
        // Ensure parent directory of destination exists
        if let Some(parent) = new.parent() {
            fs::create_dir_all(parent).map_err(StorageError::IOError)?;
        }
        fs::rename(&old, &new).map_err(StorageError::IOError)
    }

    fn copy_file(&self, src_path: &str, dst_path: &str) -> Result<WriteResult, StorageError> {
        let src = self.resolve_path(src_path)?;
        let dst = self.resolve_path(dst_path)?;
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(StorageError::IOError)?;
        }
        let size = fs::copy(&src, &dst).map_err(StorageError::IOError)?;
        let content = fs::read(&dst).map_err(StorageError::IOError)?;
        let hash = lib::hash::hash_content(&content);
        // PAS contract: content_id = backend path, not content hash.
        // The hash goes in version for OCC; content_id must equal dst_path
        // so sys_read can resolve the file on disk after a copy.
        Ok(WriteResult {
            content_id: dst_path.to_string(),
            version: hash,
            size,
        })
    }

    fn stat(&self, path: &str) -> Result<BackendStat, StorageError> {
        let target = if path.is_empty() {
            self.root_path.clone()
        } else {
            self.resolve_path(path)?
        };
        let md = fs::metadata(&target).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                StorageError::NotFound(path.to_string())
            } else {
                StorageError::IOError(e)
            }
        })?;
        Ok(BackendStat {
            size: if md.is_dir() { 0 } else { md.len() },
            is_dir: md.is_dir(),
        })
    }

    fn list_dir(&self, path: &str) -> Result<Vec<String>, StorageError> {
        let dir_path = if path.is_empty() {
            self.root_path.clone()
        } else {
            self.resolve_path(path)?
        };
        let rd = fs::read_dir(&dir_path).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                StorageError::NotFound(path.to_string())
            } else {
                StorageError::IOError(e)
            }
        })?;
        let mut entries = Vec::new();
        for entry in rd {
            let entry = entry.map_err(StorageError::IOError)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let ft = entry.file_type().map_err(StorageError::IOError)?;
            if ft.is_dir() {
                entries.push(format!("{name}/"));
            } else {
                entries.push(name);
            }
        }
        entries.sort();
        Ok(entries)
    }

    fn resolve_physical_path(&self, content_id: &str) -> Option<std::path::PathBuf> {
        self.resolve_path(content_id).ok()
    }
}

// PathAddressingEngine impl: forwards to filesystem primitives.  The
// trait is a *path-addressed ObjectStore* contract — every method here
// uses the backend path directly with no CAS hashing.
impl crate::addressing::path::PathAddressingEngine for PathLocalBackend {
    fn stream_content(
        &self,
        _content_id: &str,
        backend_path: &str,
        chunk_size: usize,
    ) -> Result<crate::addressing::path::ContentStream, StorageError> {
        self.stream_file(backend_path, chunk_size)
    }

    fn stream_file(
        &self,
        path: &str,
        chunk_size: usize,
    ) -> Result<crate::addressing::path::ContentStream, StorageError> {
        let file_path = self.resolve_path(path)?;
        let f = fs::File::open(&file_path).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                StorageError::NotFound(path.to_string())
            } else {
                StorageError::IOError(e)
            }
        })?;
        let chunk = chunk_size.max(1);
        let iter = ChunkedReader { file: f, chunk };
        Ok(Box::new(iter))
    }

    fn write_file_chunked(
        &self,
        path: &str,
        chunks: Box<dyn Iterator<Item = Result<Vec<u8>, StorageError>> + Send>,
        _content_type: &str,
    ) -> Result<Option<String>, StorageError> {
        use std::io::Write;
        let file_path = self.resolve_path(path)?;
        if let Some(parent) = file_path.parent() {
            fs::create_dir_all(parent).map_err(StorageError::IOError)?;
        }
        let mut f = fs::File::create(&file_path).map_err(StorageError::IOError)?;
        for chunk in chunks {
            let bytes = chunk?;
            f.write_all(&bytes).map_err(StorageError::IOError)?;
        }
        self.flush(&f)?;
        Ok(None)
    }

    fn get_size_by_path(&self, backend_path: &str) -> Result<u64, StorageError> {
        let file_path = self.resolve_path(backend_path)?;
        fs::metadata(&file_path).map(|m| m.len()).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                StorageError::NotFound(backend_path.to_string())
            } else {
                StorageError::IOError(e)
            }
        })
    }

    fn get_version_by_path(&self, _backend_path: &str) -> Result<Option<String>, StorageError> {
        // Local filesystem has no versioning.
        Ok(None)
    }

    fn content_exists(&self, _content_id: &str, backend_path: &str) -> Result<bool, StorageError> {
        let file_path = self.resolve_path(backend_path)?;
        Ok(file_path.exists())
    }

    fn is_directory(&self, path: &str) -> Result<bool, StorageError> {
        if path.is_empty() {
            return Ok(true);
        }
        let dir_path = self.resolve_path(path)?;
        Ok(dir_path.is_dir())
    }

    fn read_path(&self, _content_id: &str, backend_path: &str) -> Result<Vec<u8>, StorageError> {
        // No OperationContext is needed for path-addressed local reads.
        // For PAS backends content_id and backend_path are equivalent (the
        // file's location); pass backend_path through as the addressing key.
        let ctx = kernel::kernel::OperationContext::new("", "", false, None, true);
        self.read_content(backend_path, &ctx)
    }
}

/// Iterator over fixed-size chunks read from a file.
struct ChunkedReader {
    file: fs::File,
    chunk: usize,
}

impl Iterator for ChunkedReader {
    type Item = Result<Vec<u8>, StorageError>;

    fn next(&mut self) -> Option<Self::Item> {
        use std::io::Read;
        let mut buf = vec![0u8; self.chunk];
        match self.file.read(&mut buf) {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some(Ok(buf))
            }
            Err(e) => Some(Err(StorageError::IOError(e))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addressing::path::PathAddressingEngine;
    use kernel::kernel::OperationContext;

    fn context() -> OperationContext {
        OperationContext::new("owner", "root", false, None, false)
    }

    /// A flush that fails is reported, so each of these succeeds only where
    /// the handle it flushes can be flushed.
    #[test]
    fn every_write_path_flushes_on_a_mount_that_asks_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let disk = PathLocalBackend::new(dir.path(), true).unwrap();
        disk.write_content(b"whole", "whole", &context(), 0)
            .unwrap();
        disk.write_content(b"tail", "whole", &context(), 5).unwrap();
        let chunks: [Result<Vec<u8>, StorageError>; 2] = [Ok(b"one".to_vec()), Ok(b"two".to_vec())];
        disk.write_file_chunked("chunked", Box::new(chunks.into_iter()), "")
            .unwrap();
        assert_eq!(fs::read(dir.path().join("whole")).unwrap(), b"wholetail");
        assert_eq!(fs::read(dir.path().join("chunked")).unwrap(), b"onetwo");
    }

    /// Linux accepts bytes written to a pipe and refuses to flush one.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_write_whose_flush_fails_is_an_error_on_a_mount_that_asks_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let pipe = dir.path().join("pipe");
        let name = std::ffi::CString::new(pipe.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        for (fsync, stored) in [(true, false), (false, true)] {
            let reader = std::thread::spawn({
                let pipe = pipe.clone();
                move || fs::read(pipe).unwrap()
            });
            let disk = PathLocalBackend::new(dir.path(), fsync).unwrap();
            let written = disk.write_content(b"bytes", "pipe", &context(), 0);
            assert_eq!(written.is_ok(), stored, "fsync={fsync}");
            assert_eq!(reader.join().unwrap(), b"bytes");
        }
    }
}
