//! What a write to a path-addressed file replaces, kept until the metastore
//! has answered.
//!
//! A path-addressed backend holds one file per path, and the file changes
//! before the metastore accepts the generation that names its new bytes. If
//! the metastore then answers that it stored nothing, the file has to read as
//! it did before the write. The kernel reaches the file through the backend's
//! physical path, as its descriptor table does for reads, and writes the
//! replaced bytes back in place, so the file keeps its identity and mode.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::KernelError;
use crate::abc::object_store::ObjectStore;

/// Replaced bytes are held in memory up to this size, or up to the size of
/// the write that replaces them, which its caller already holds. More than
/// that goes to a temporary file with no name, so a small write to a large
/// file holds a bounded amount.
const IN_MEMORY: u64 = 4 * 1024 * 1024;

pub(crate) struct PreImage {
    path: PathBuf,
    before: Before,
    /// The file's length and modification time when last seen here: at
    /// capture, then as the finished write left it.
    seen: Option<(u64, SystemTime)>,
    written: bool,
}

enum Before {
    Absent,
    /// A regular file of `len` bytes. `bytes` are the ones from `at` that the
    /// write replaces.
    File {
        len: u64,
        at: u64,
        bytes: Replaced,
    },
}

enum Replaced {
    Memory(Vec<u8>),
    Spilled(File),
}

/// Record what writing `incoming` bytes at `offset` replaces in the file
/// `backend` keeps for `content_id`. `None` for a backend whose writes never
/// change readable bytes in place, and where the path holds something other
/// than a regular file or nothing.
pub(crate) fn capture(
    backend: &dyn ObjectStore,
    content_id: &str,
    offset: u64,
    incoming: usize,
) -> Result<Option<PreImage>, KernelError> {
    let Some(path) = backend.resolve_physical_path(content_id) else {
        return Ok(None);
    };
    PreImage::capture(path, offset, incoming).map_err(|error| {
        KernelError::BackendError(format!(
            "cannot record the content a write to '{content_id}' replaces: {error}"
        ))
    })
}

/// Put the file back after `error` showed that no generation names the new
/// bytes, and hand `error` back for the caller. An error keeps its kind, which
/// a client sees as a code, when the file could not be put back.
pub(crate) fn undo(replaced: Option<PreImage>, error: KernelError) -> KernelError {
    let Some(Err(restore)) = replaced.map(PreImage::restore) else {
        return error;
    };
    tracing::error!(%error, %restore, "a refused write was not undone");
    let note = format!("; the file was not put back as it was: {restore}");
    match error {
        KernelError::BackendError(said) => KernelError::BackendError(said + &note),
        KernelError::IOError(said) => KernelError::IOError(said + &note),
        KernelError::WouldBlock(said) => KernelError::WouldBlock(said + &note),
        other => other,
    }
}

fn state(path: &Path) -> Option<(u64, SystemTime)> {
    let found = fs::metadata(path).ok()?;
    Some((found.len(), found.modified().ok()?))
}

impl PreImage {
    /// An offset of zero replaces the whole file, as the backends write it.
    /// `None` when the path holds something other than a regular file.
    fn capture(path: PathBuf, offset: u64, incoming: usize) -> io::Result<Option<Self>> {
        let found = match fs::metadata(&path) {
            Ok(found) if found.is_file() => found,
            Ok(_) => return Ok(None),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // Through a link with no target a write creates the target,
                // which this path does not name.
                let before = fs::symlink_metadata(&path)
                    .is_err()
                    .then_some(Before::Absent);
                return Ok(before.map(|before| Self {
                    path,
                    before,
                    seen: None,
                    written: false,
                }));
            }
            Err(error) => return Err(error),
        };
        let len = found.len();
        let (at, count) = if offset == 0 {
            (0, len)
        } else {
            let at = offset.min(len);
            (at, (incoming as u64).min(len - at))
        };
        // An append replaces nothing, so it needs no read of the file. A file
        // that shrinks while it is read fails the capture.
        let bytes = if count == 0 {
            Replaced::Memory(Vec::new())
        } else {
            let mut file = File::open(&path)?;
            file.seek(SeekFrom::Start(at))?;
            if count <= IN_MEMORY.max(incoming as u64) {
                let mut held = vec![0; count as usize];
                file.read_exact(&mut held)?;
                Replaced::Memory(held)
            } else {
                // Copied a megabyte at a time where the platform has no
                // file-to-file copy.
                let mut spill = io::BufWriter::with_capacity(1 << 20, spill_file(&path)?);
                if io::copy(&mut file.take(count), &mut spill)? != count {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                Replaced::Spilled(spill.into_inner().map_err(io::IntoInnerError::into_error)?)
            }
        };
        Ok(Some(Self {
            path,
            before: Before::File { len, at, bytes },
            seen: found.modified().ok().map(|modified| (len, modified)),
            written: false,
        }))
    }

    /// Note the file as the finished write left it.
    pub(crate) fn written(&mut self) {
        self.seen = state(&self.path);
        self.written = true;
    }

    /// Make the file read as it did at capture.
    ///
    /// Another program may write the same file. What it wrote after the write
    /// finished is not undone, and a write that failed is undone only if the
    /// file changed since capture. Both compare length and modification time,
    /// so a change that keeps the length within one tick of the file system's
    /// clock goes unseen.
    fn restore(self) -> io::Result<()> {
        let now = state(&self.path);
        if self.written {
            if now != self.seen {
                return Err(io::Error::other(
                    "another program changed it after the write",
                ));
            }
        } else if now == self.seen {
            return Ok(());
        }
        match self.before {
            Before::Absent => match fs::remove_file(&self.path) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
                _ => Ok(()),
            },
            Before::File { len, at, bytes } => {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(&self.path)?;
                file.seek(SeekFrom::Start(at))?;
                match bytes {
                    Replaced::Memory(held) => file.write_all(&held)?,
                    Replaced::Spilled(mut spill) => {
                        spill.rewind()?;
                        io::copy(&mut spill, &mut file)?;
                    }
                }
                file.set_len(len)?;
                file.sync_all()
            }
        }
    }
}

/// A file with no name for replaced bytes too large to hold in memory.
fn spill_file(target: &Path) -> io::Result<File> {
    // Linux can create a file that never has a name, on the volume that holds
    // the target. Where it cannot, and on other systems, a file starts under
    // a name, which must not show up in a directory the backend serves, so it
    // goes to the system's temporary directory.
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let beside = target.parent().map(|directory| {
            OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_TMPFILE)
                .mode(0o600)
                .open(directory)
        });
        if let Some(Ok(file)) = beside {
            return Ok(file);
        }
    }
    let _ = target;
    tempfile::tempfile()
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::super::convenience::{KernelConvenience, MountOptions};
    use super::super::{Kernel, OperationContext, WriteRequest};
    use super::*;
    use crate::abc::object_store::{StorageError, WriteResult};
    use crate::meta_store::{FileMetadata, LocalMetaStore, MetaStore, MetaStoreError};

    fn replace(path: &Path, offset: u64, content: &[u8]) -> PreImage {
        let saved = PreImage::capture(path.to_path_buf(), offset, content.len())
            .unwrap()
            .unwrap();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        if offset == 0 {
            fs::write(path, content).unwrap();
        } else {
            let mut file = OpenOptions::new().write(true).open(path).unwrap();
            file.seek(SeekFrom::Start(offset)).unwrap();
            file.write_all(content).unwrap();
        }
        let mut saved = saved;
        saved.written();
        saved
    }

    #[test]
    fn a_replaced_file_reads_as_before_whether_the_write_shrank_or_grew_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger");
        for content in [b"new".as_slice(), b"a longer replacement".as_slice()] {
            fs::write(&path, b"original").unwrap();
            replace(&path, 0, content).restore().unwrap();
            assert_eq!(fs::read(&path).unwrap(), b"original");
        }
    }

    #[test]
    fn a_patched_file_gets_back_its_bytes_and_its_length() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger");
        // Inside the file, across its end, and past its end.
        for (offset, content) in [
            (2, b"XYZ".as_slice()),
            (6, b"WXYZ".as_slice()),
            (12, b"tail".as_slice()),
        ] {
            fs::write(&path, b"original").unwrap();
            replace(&path, offset, content).restore().unwrap();
            assert_eq!(fs::read(&path).unwrap(), b"original");
        }
    }

    #[test]
    fn a_large_file_is_spilled_for_a_smaller_write_and_held_for_one_as_large() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("archive");
        let original: Vec<u8> = (0..IN_MEMORY as usize + 4097)
            .map(|i| (i % 251) as u8)
            .collect();
        fs::write(&path, &original).unwrap();

        let spilled = |saved: &PreImage| match &saved.before {
            Before::File { bytes, .. } => matches!(bytes, Replaced::Spilled(_)),
            Before::Absent => panic!("an existing file was recorded as absent"),
        };
        let saved = replace(&path, 0, b"short");
        assert!(spilled(&saved));
        let listed: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(listed, ["archive"], "the spill is visible beside its file");
        saved.restore().unwrap();
        assert!(fs::read(&path).unwrap() == original);

        let saved = replace(&path, 0, &vec![b'n'; original.len()]);
        assert!(!spilled(&saved));
        saved.restore().unwrap();
        assert!(fs::read(&path).unwrap() == original);
    }

    #[test]
    fn a_created_file_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("made/ledger");
        replace(&path, 0, b"created").restore().unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn a_file_another_program_changed_after_the_write_is_left_as_that_program_wrote_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger");
        fs::write(&path, b"original").unwrap();
        let saved = replace(&path, 0, b"modified");
        fs::write(&path, b"edited elsewhere").unwrap();
        saved.restore().unwrap_err();
        assert_eq!(fs::read(&path).unwrap(), b"edited elsewhere");
    }

    #[test]
    fn a_write_that_failed_is_undone_only_if_it_changed_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger");
        fs::write(&path, b"original").unwrap();

        // Nothing changed: the file is not opened, so one that cannot be
        // written is no failure to report.
        let saved = PreImage::capture(path.clone(), 0, 8).unwrap().unwrap();
        let mut locked = fs::metadata(&path).unwrap().permissions();
        locked.set_readonly(true);
        fs::set_permissions(&path, locked.clone()).unwrap();
        saved.restore().unwrap();
        #[allow(clippy::permissions_set_readonly_false)]
        locked.set_readonly(false);
        fs::set_permissions(&path, locked).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"original");

        // Part of the write reached the file before it failed.
        let saved = PreImage::capture(path.clone(), 0, 8).unwrap().unwrap();
        fs::write(&path, b"mod").unwrap();
        saved.restore().unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"original");
    }

    #[test]
    fn an_error_keeps_its_kind_when_the_file_cannot_be_put_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger");
        fs::write(&path, b"original").unwrap();
        let saved = replace(&path, 0, b"modified");
        fs::write(&path, b"edited elsewhere").unwrap();
        let error = undo(Some(saved), KernelError::WouldBlock("no leader".into()));
        assert!(
            matches!(&error, KernelError::WouldBlock(said) if said.contains("another program")),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_append_to_a_file_that_cannot_be_read_needs_no_pre_image_bytes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        fs::write(&path, b"original").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o200)).unwrap();
        replace(&path, 8, b" and more").restore().unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"original");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_with_no_target_has_no_pre_image() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path().join("missing"), &link).unwrap();
        assert!(PreImage::capture(link, 0, 1).unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_restored_file_keeps_its_inode_and_mode() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tool");
        fs::write(&path, b"original").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o750)).unwrap();
        let before = fs::metadata(&path).unwrap();

        replace(&path, 0, b"replacement").restore().unwrap();
        let after = fs::metadata(&path).unwrap();
        assert_eq!(after.ino(), before.ino());
        assert_eq!(after.mode(), before.mode());
    }

    #[test]
    fn a_directory_at_the_path_has_no_pre_image() {
        let dir = tempfile::tempdir().unwrap();
        assert!(PreImage::capture(dir.path().to_path_buf(), 0, 1)
            .unwrap()
            .is_none());
    }

    /// Files written in place under their content ID.
    struct InPlace(PathBuf);

    impl InPlace {
        fn file(&self, id: &str) -> PathBuf {
            self.0.join(id.trim_start_matches('/'))
        }
    }

    impl ObjectStore for InPlace {
        fn name(&self) -> &str {
            "in-place"
        }

        fn write_content(
            &self,
            content: &[u8],
            id: &str,
            _ctx: &OperationContext,
            _offset: u64,
        ) -> Result<WriteResult, StorageError> {
            fs::write(self.file(id), content).map_err(StorageError::IOError)?;
            Ok(WriteResult {
                content_id: id.to_string(),
                version: String::new(),
                size: content.len() as u64,
            })
        }

        fn read_content(&self, id: &str, _ctx: &OperationContext) -> Result<Vec<u8>, StorageError> {
            fs::read(self.file(id)).map_err(StorageError::IOError)
        }

        fn resolve_physical_path(&self, id: &str) -> Option<PathBuf> {
            Some(self.file(id))
        }
    }

    /// A store shared by every mount, which refuses the row of one path.
    struct Refusing {
        rows: LocalMetaStore,
        refused: Mutex<Option<&'static str>>,
    }

    impl MetaStore for Refusing {
        fn get(&self, path: &str) -> Result<Option<FileMetadata>, MetaStoreError> {
            self.rows.get(path)
        }

        fn put(&self, path: &str, metadata: FileMetadata) -> Result<(), MetaStoreError> {
            if *self.refused.lock().unwrap() == Some(path) {
                return Err(MetaStoreError::IOError("row refused".into()));
            }
            self.rows.put(path, metadata)
        }

        fn delete(&self, path: &str) -> Result<bool, MetaStoreError> {
            self.rows.delete(path)
        }

        fn list(&self, prefix: &str) -> Result<Vec<FileMetadata>, MetaStoreError> {
            self.rows.list(prefix)
        }

        fn exists(&self, path: &str) -> Result<bool, MetaStoreError> {
            self.rows.exists(path)
        }
    }

    #[test]
    fn a_shared_batch_refused_part_way_puts_back_only_the_files_whose_rows_are_unstored() {
        const PATHS: [&str; 2] = ["/ledger", "/sibling"];
        // The store takes the rows in order and stops at the one it refuses.
        for (refused, stored) in [("/sibling", [true, false]), ("/ledger", [false, false])] {
            let dir = tempfile::tempdir().unwrap();
            let files = Arc::new(InPlace(dir.path().join("files")));
            fs::create_dir(&files.0).unwrap();
            let store = Arc::new(Refusing {
                rows: LocalMetaStore::open(&dir.path().join("rows.redb")).unwrap(),
                refused: Mutex::default(),
            });
            let kernel = Kernel::new();
            *kernel.metastore.write() = Some(store.clone());
            let ctx = OperationContext::new("owner", "root", true, None, true);
            kernel
                .mount(
                    "/",
                    MountOptions::new(&ctx, "in-place").with_backend(files.clone()),
                )
                .unwrap();
            for path in PATHS {
                assert_eq!(kernel.write(path, &ctx, b"original", 0).unwrap().gen, 1);
            }

            *store.refused.lock().unwrap() = Some(refused);
            let batch = PATHS.map(|path| WriteRequest {
                path: path.into(),
                content: b"modified".to_vec(),
                offset: 0,
            });
            assert!(kernel.sys_write(&batch, &ctx).iter().all(Result::is_err));

            for (path, stored) in PATHS.into_iter().zip(stored) {
                let (generation, content) = if stored {
                    (2, b"modified")
                } else {
                    (1, b"original")
                };
                assert_eq!(store.rows.get(path).unwrap().unwrap().gen, generation);
                assert_eq!(fs::read(files.file(path)).unwrap(), content, "{path}");
            }
        }
    }
}
