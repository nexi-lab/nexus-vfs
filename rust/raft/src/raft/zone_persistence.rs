//! Per-zone on-disk lifecycle with RAII-backed crash safety.
//!
//! A zone dir's replica record ([`ZonePersistence::has_replica_record`]) is
//! the authoritative answer to "does this node host zone X?". The
//! `ZoneRaftRegistry.zones` DashMap is a pure live-handle index derived from
//! disk + runtime state — it never claims independent membership authority.
//!
//! Three states this module keeps a zone dir out of:
//!
//! 1. **Failed create** — `ZonePersistence` is armed on `create()` and
//!    disarmed on `commit()`; Drop rolls back the dir while armed, so a setup
//!    that returns an error between the two leaves no zone dir.
//!
//! 2. **Stopped create** — a stopped process runs no Drop. A new consensus
//!    history is completed under a staging name and takes its own name in
//!    one rename, so a creation stopped before the rename leaves a dir
//!    without a replica record, which the next creation founds.
//!
//! 3. **Incomplete remove** — the tombstone (`.removed` marker) is the
//!    durable commit point: once it exists, startup MUST complete the
//!    teardown instead of opening.

use std::io;
use std::path::{Path, PathBuf};

use lib::file_durability::install_directory_at_owned_name;
#[cfg(unix)]
use lib::file_durability::{sync_directory, PublishedButNotDurable};
use serde::{Deserialize, Serialize};

const TOMBSTONE_NAME: &str = ".removed";
/// The directory of a replica's consensus history.
const HISTORY_NAME: &str = "raft";
/// Where a new consensus history is completed before it takes its name.
const HISTORY_STAGING: &str = ".raft-staged";
/// In-dir marker of when this zone's LOCAL replica was created — the
/// wall-clock the boot resurrection check compares the replicated
/// deletion epoch against ("deleted after this copy was made ⇒ stale
/// copy, do not materialize").
const CREATION_EPOCH_NAME: &str = ".creation-epoch";

/// Tombstone payload (R12). Historically the tombstone was a zero-byte
/// marker; a zero-byte or unparsable file is read back as `deletion_epoch
/// == 0` (legacy), which suppresses nothing extra — the file's mere
/// existence still triggers the existing tombstone cleanup.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeletionRecord {
    pub version: u32,
    pub zone_id: String,
    /// Strictly increasing per zone; the boot check is
    /// `deletion_epoch > local creation epoch`.
    pub deletion_epoch: u64,
    pub deleted_at_ms: u64,
    pub initiated_by_node: u64,
}

/// Recovery is permitted while the registry owns removal of a stopped replica.
#[derive(Clone, Copy)]
pub(crate) enum ColdRead {
    Inspect,
    Recover,
    /// A diagnostic may recover a private copy of an unclean database.
    Audit,
}

impl ColdRead {
    pub(crate) fn read<T>(
        self,
        path: &Path,
        inspect: impl FnOnce(redb::ReadTransaction) -> super::Result<T>,
    ) -> super::Result<T> {
        use redb::{Database, DatabaseError, ReadOnlyDatabase, ReadableDatabase};
        let source_locked = || super::RaftError::DataDirLocked(path.display().to_string());
        let error = |err: DatabaseError| {
            let err = crate::storage::StorageError::from(err);
            if err.is_data_dir_locked() {
                source_locked()
            } else {
                super::RaftError::Storage(format!("open {}: {err}", path.display()))
            }
        };
        let read = |database: &dyn ReadableDatabase| {
            let txn = database
                .begin_read()
                .map_err(|err| super::RaftError::Storage(err.to_string()))?;
            inspect(txn)
        };
        match ReadOnlyDatabase::open(path) {
            Ok(db) => read(&db),
            Err(DatabaseError::RepairAborted) if matches!(self, Self::Audit) => {
                // Use the same shared file lock as redb. Keep it through the
                // observation, including any reads of the companion zone file.
                let source_error = |err: io::Error| {
                    super::RaftError::Storage(format!("inspect {}: {err}", path.display()))
                };
                let mut source = std::fs::File::open(path).map_err(source_error)?;
                source.try_lock_shared().map_err(|err| match err {
                    std::fs::TryLockError::WouldBlock => source_locked(),
                    std::fs::TryLockError::Error(err) => source_error(err),
                })?;
                let scratch_error = |err: io::Error| {
                    super::RaftError::Storage(format!(
                        "prepare temporary recovery copy of {}: {err}",
                        path.display()
                    ))
                };
                let mut copy = tempfile::tempfile().map_err(scratch_error)?;
                io::copy(&mut source, &mut copy).map_err(scratch_error)?;
                let db = Database::builder().create_file(copy).map_err(|err| {
                    super::RaftError::Storage(format!(
                        "recover temporary copy of {}: {err}",
                        path.display()
                    ))
                })?;
                read(&db)
            }
            Err(DatabaseError::RepairAborted) if matches!(self, Self::Recover) => {
                let db = Database::open(path).map_err(error)?;
                read(&db)
            }
            Err(err) => Err(error(err)),
        }
    }
}

/// Owns the on-disk dir for a single zone. See module doc.
#[derive(Debug)]
pub struct ZonePersistence {
    zone_path: PathBuf,
    tombstone_path: PathBuf,
    /// When `true`, `Drop` rolls back the zone dir via `remove_dir_all`.
    /// Set by `create()`, cleared by `commit()`.
    armed: bool,
}

impl ZonePersistence {
    /// Create a fresh zone dir. Returns an armed handle — if `Drop` runs
    /// before `commit()`, the dir is rolled back.
    ///
    /// Creating the final directory claims rollback ownership. Independent
    /// creators of the same zone receive AlreadyExists.
    pub fn create(base: &Path, zone_id: &str) -> io::Result<Self> {
        let zone_path = base.join(zone_id);
        let tombstone_path = zone_path.join(TOMBSTONE_NAME);
        if let Some(parent) = zone_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::create_dir(&zone_path)?;
        Ok(Self {
            zone_path,
            tombstone_path,
            armed: true,
        })
    }

    /// Open an existing zone dir. The returned handle is not armed — the
    /// dir is already persisted state, Drop must not remove it on
    /// transient errors in the rest of setup.
    pub fn open(base: &Path, zone_id: &str) -> io::Result<Self> {
        let zone_path = base.join(zone_id);
        let tombstone_path = zone_path.join(TOMBSTONE_NAME);
        if !zone_path.exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("Zone dir '{}' does not exist", zone_path.display()),
            ));
        }
        Ok(Self {
            zone_path,
            tombstone_path,
            armed: false,
        })
    }

    /// True iff `{zone_id}/.removed` exists. Startup sees this and runs
    /// `cleanup_tombstoned` instead of opening.
    pub fn has_tombstone(base: &Path, zone_id: &str) -> bool {
        base.join(zone_id).join(TOMBSTONE_NAME).exists()
    }

    /// Fail closed on an unreadable removal marker when verifying a backup.
    #[cfg(all(feature = "grpc", has_protos))]
    pub(super) fn require_retained_backup(&self) -> super::Result<()> {
        let path = self.zone_path.display();
        if self.tombstone_path.try_exists().map_err(|error| {
            super::RaftError::Storage(format!("inspect removal marker for {path}: {error}"))
        })? {
            return Err(super::RaftError::InvalidState(format!(
                "replica {path} is marked for removal"
            )));
        }
        Ok(())
    }

    /// Does `dir` look like a zone's storage directory — the `raft/` + `sm` pair this
    /// type lays out?
    ///
    /// Asked by callers that must not treat such a directory as ordinary storage: the
    /// cluster profile refuses to serve one as the VFS root, because doing so puts a
    /// zone's consensus log and state machine in the namespace the daemon answers for.
    /// The question lives here because the answer is this layout, and a second
    /// spelling of it elsewhere is one that can disagree with `raft_path` / `sm_path`.
    ///
    /// Shape, not contents: a directory that merely looks like this is refused rather
    /// than opened, which is the safe direction for a caller deciding what NOT to do.
    pub fn looks_like_zone_dir(dir: &Path) -> bool {
        dir.join(HISTORY_NAME).is_dir() && dir.join("sm").exists()
    }

    /// Whether a consensus history is installed in `zone_dir`. A history takes
    /// its name complete, so the name says the replica has one.
    pub fn has_history(zone_dir: &Path) -> io::Result<bool> {
        match std::fs::metadata(Self::history_dir(zone_dir)) {
            Ok(metadata) => Ok(metadata.is_dir()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// A history or a creation record identifies an allocated replica even when
    /// both databases are missing. A creation record dates an installed history,
    /// so a dir with neither never held a replica.
    pub fn has_replica_record(zone_dir: &Path) -> io::Result<bool> {
        Ok(Self::has_history(zone_dir)? || zone_dir.join(CREATION_EPOCH_NAME).try_exists()?)
    }

    /// Remove the staged history a stopped creation left in `zone_dir`. It was
    /// never a replica: nothing reads a history before it has its name.
    pub(crate) fn discard_staged_history(zone_dir: &Path) -> io::Result<()> {
        match std::fs::remove_dir_all(zone_dir.join(HISTORY_STAGING)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }

    /// Where `zone_dir` keeps its consensus history.
    pub(crate) fn history_dir(zone_dir: &Path) -> PathBuf {
        zone_dir.join(HISTORY_NAME)
    }

    pub fn raft_path(&self) -> PathBuf {
        Self::history_dir(&self.zone_path)
    }

    pub fn sm_path(&self) -> PathBuf {
        self.zone_path.join("sm")
    }

    pub fn zone_path(&self) -> &Path {
        &self.zone_path
    }

    /// Disarm rollback. Call after the zone is fully registered in the
    /// in-memory map. Any error thereafter is a runtime error, not a
    /// setup-rollback scenario.
    pub fn commit(&mut self) {
        self.armed = false;
    }

    /// Write the tombstone. Must be called before tearing down the raft
    /// group — it is the single observable commit point of "this zone is
    /// being removed". Any crash between `write_tombstone` and `destroy`
    /// leaves a tombstoned dir that startup deterministically cleans up.
    ///
    /// Written atomically via `fs::write` on a zero-byte file. A crash
    /// during the write leaves the file missing; caller re-tries from
    /// the beginning of `remove_zone`.
    pub fn write_tombstone(&self) -> io::Result<()> {
        std::fs::write(&self.tombstone_path, b"")?;
        Ok(())
    }

    /// Write the tombstone with a deletion epoch (R12) — the deprovision
    /// path. The epoch payload is OFFLINE AUDIT DATA: boot destroys a
    /// tombstoned directory unconditionally on the tombstone's EXISTENCE,
    /// and the anti-resurrection comparison a missed-fan-out replica
    /// performs at boot reads the REPLICATED registry's deletion epoch
    /// against the local `.creation-epoch` (zone_registry), never this
    /// file. Written via temp-file + rename (the identity.rs pattern): a
    /// crash mid-write leaves the previous state, never a torn record.
    pub fn write_tombstone_with_epoch(&self, record: &DeletionRecord) -> io::Result<()> {
        let bytes = serde_json::to_vec(record).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("deletion record encode: {e}"),
            )
        })?;
        write_atomic(&self.tombstone_path, &bytes)
    }

    /// Record the epoch a recorded deletion must exceed to outrank this
    /// replica: the wall-clock ms of a re-found, which dates the replica
    /// after every deletion recorded until then, and 0 for a replica that was
    /// founded or joined in the ordinary way, which every recorded deletion
    /// of its zone outranks. An unreadable or missing epoch reads as 0.
    /// The record marks its dir as a replica's, so it is written for an
    /// installed history only.
    /// Written via temp-file + rename, same as the tombstone above.
    pub fn write_creation_epoch(&self, epoch_ms: u64) -> io::Result<()> {
        write_atomic(
            &self.zone_path.join(CREATION_EPOCH_NAME),
            epoch_ms.to_string().as_bytes(),
        )
    }

    /// Read a zone dir's creation epoch, if present. `None` = no marker
    /// (pre-R12 dir or write failed) — callers treat it as epoch 0.
    pub fn read_creation_epoch(base: &Path, zone_id: &str) -> Option<u64> {
        std::fs::read_to_string(base.join(zone_id).join(CREATION_EPOCH_NAME))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    /// Delete the zone dir. Caller MUST have released all handles to
    /// files inside (redb snapshots, raft storage, etc.) — consumes self
    /// so the type system prevents use-after-destroy.
    pub fn destroy(mut self) -> io::Result<()> {
        self.armed = false; // disarm before the explicit rmdir
        if self.zone_path.exists() {
            std::fs::remove_dir_all(&self.zone_path)?;
        }
        Ok(())
    }

    /// Best-effort cleanup of a zone dir that still has a tombstone after
    /// restart. Called from `open_existing_zones_from_disk`.
    pub fn cleanup_tombstoned(base: &Path, zone_id: &str) -> io::Result<()> {
        let zone_path = base.join(zone_id);
        if zone_path.exists() {
            std::fs::remove_dir_all(&zone_path)?;
        }
        Ok(())
    }
}

/// A new consensus history on its way to its name.
///
/// The history is written in a staging directory of the zone and takes its
/// name in one rename, once everything a replica starts with is in it and its
/// database is closed. A creation stopped before the rename leaves no history,
/// and the staging directory is removed by whichever creation or index finds
/// it. Dropped without an installation, the staging is removed at once.
///
/// One process works in a data directory, and it creates a zone's replica
/// once at a time: nothing else writes either name.
pub(crate) struct StagedHistory<'a> {
    zone_dir: &'a Path,
    staging: PathBuf,
}

impl<'a> StagedHistory<'a> {
    /// Start a history in `zone_dir`, in place of any a stopped creation left.
    pub(crate) fn begin(zone_dir: &'a Path) -> io::Result<Self> {
        ZonePersistence::discard_staged_history(zone_dir)?;
        std::fs::create_dir_all(zone_dir)?;
        let staging = zone_dir.join(HISTORY_STAGING);
        std::fs::create_dir(&staging)?;
        Ok(Self { zone_dir, staging })
    }

    /// The directory the history is written in.
    pub(crate) fn directory(&self) -> &Path {
        &self.staging
    }

    /// Give the history its name. The replica is durable when this returns:
    /// the history's files, its name, and the zone dir's own name. An error of
    /// [`lib::file_durability::PublishedButNotDurable`] says the history has
    /// its name, and a later open resumes it.
    pub(crate) fn install(self) -> io::Result<()> {
        #[cfg(unix)]
        sync_directory(&self.staging)?;
        install_directory_at_owned_name(
            &self.staging,
            &ZonePersistence::history_dir(self.zone_dir),
        )?;
        #[cfg(unix)]
        sync_directory(self.zone_dir)
            .and_then(|()| naming_directory(self.zone_dir).map_or(Ok(()), sync_directory))
            .map_err(PublishedButNotDurable::into_io_error)?;
        Ok(())
    }
}

/// The directory that holds `dir`'s name. A relative one-name path leaves it
/// unspelled, and a filesystem root has none.
#[cfg(unix)]
fn naming_directory(dir: &Path) -> Option<&Path> {
    dir.parent().map(|parent| match parent {
        unspelled if unspelled.as_os_str().is_empty() => Path::new("."),
        parent => parent,
    })
}

impl Drop for StagedHistory<'_> {
    fn drop(&mut self) {
        // An installed history has left this name, and nothing is removed.
        if let Err(error) = ZonePersistence::discard_staged_history(self.zone_dir) {
            tracing::warn!(
                zone_path = %self.zone_dir.display(),
                %error,
                "a staged history stays until the next creation or start removes it",
            );
        }
    }
}

/// What a creation leaves when its process is stopped after one of the steps
/// that precede the installation of its history. Each is made by running the
/// creation's steps up to there and rolling nothing back.
#[cfg(test)]
#[derive(Clone, Copy, Debug)]
pub(crate) enum StoppedCreation {
    /// The zone dir is made.
    Directory,
    /// The staging directory is made.
    Staging,
    /// The staged history's database is created.
    Database,
    /// The staged history is founded and closed.
    Founded,
}

#[cfg(test)]
impl StoppedCreation {
    pub(crate) const ALL: [Self; 4] = [
        Self::Directory,
        Self::Staging,
        Self::Database,
        Self::Founded,
    ];
    /// The voter of a staged founding, which no later creation may take over.
    pub(crate) const STAGED_FOUNDER: u64 = 9_999;

    /// Leave `zone_id`'s dir in `base` as this stop does. Returns the dir.
    pub(crate) fn leave(self, base: &Path, zone_id: &str) -> PathBuf {
        let dir = ZonePersistence::create(base, zone_id).unwrap();
        let zone_dir = dir.zone_path().to_path_buf();
        std::mem::forget(dir);
        if matches!(self, Self::Directory) {
            return zone_dir;
        }
        let staged = StagedHistory::begin(&zone_dir).unwrap();
        if !matches!(self, Self::Staging) {
            let history = super::RaftStorage::open(staged.directory()).unwrap();
            if matches!(self, Self::Founded) {
                history
                    .bootstrap_empty_store(Self::STAGED_FOUNDER, None, None)
                    .unwrap();
            }
        }
        std::mem::forget(staged);
        zone_dir
    }
}

/// Write `bytes` to `path` atomically: temp file in the same directory,
/// then rename over the target (the identity.rs persistence pattern). A
/// crash mid-write leaves the previous state instead of a torn record.
/// The temp file is fsynced before the rename (and the parent dir fsynced
/// after it, where the platform allows) so a POWER LOSS cannot drop the
/// marker the rename installed — a lost `.creation-epoch` reads back as 0
/// and the next 60s sweep would destroy the zone it was protecting.
fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut file = std::fs::File::create(&tmp)?;
    std::io::Write::write_all(&mut file, bytes)?;
    file.sync_all()?;
    drop(file);
    lib::file_durability::replace_file(&tmp, path)?;
    #[cfg(unix)]
    {
        // Persist the directory entry the rename just replaced. Opening a
        // directory and fsyncing it is a no-op error on Windows, which has
        // no direct equivalent — accepted there (the file-level fsync above
        // already carries the data).
        if let Some(dir) = path.parent() {
            if let Ok(dir_file) = std::fs::File::open(dir) {
                let _ = dir_file.sync_all();
            }
        }
    }
    Ok(())
}

impl Drop for ZonePersistence {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_dir_all(&self.zone_path);
            tracing::warn!(
                zone_path = %self.zone_path.display(),
                "ZonePersistence dropped while armed — rolled back partial zone dir",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn cold_reads_preserve_missing_and_owned_stores() {
        let home = TempDir::new().unwrap();
        let path = home.path().join("replica.redb");
        for access in [ColdRead::Inspect, ColdRead::Recover] {
            assert!(access.read(&path, |_| Ok(())).is_err());
            assert!(!path.exists());
        }
        let owner = redb::Database::create(&path).unwrap();
        for access in [ColdRead::Inspect, ColdRead::Recover] {
            assert!(access.read(&path, |_| Ok(())).is_err());
        }
        drop(owner);
        ColdRead::Inspect.read(&path, |_| Ok(())).unwrap();
    }

    #[test]
    fn a_stopped_creation_leaves_no_replica_record() {
        for stop in StoppedCreation::ALL {
            let tmp = TempDir::new().unwrap();
            let zone = stop.leave(tmp.path(), "z1");
            assert!(!ZonePersistence::has_history(&zone).unwrap(), "{stop:?}");
            assert!(
                !ZonePersistence::has_replica_record(&zone).unwrap(),
                "{stop:?}"
            );
            ZonePersistence::discard_staged_history(&zone).unwrap();
            assert!(zone.read_dir().unwrap().next().is_none(), "{stop:?}");
        }
    }

    #[test]
    fn a_staged_history_takes_its_name_complete_and_once() {
        let tmp = TempDir::new().unwrap();
        let zone = tmp.path().join("z1");
        let history = ZonePersistence::history_dir(&zone);

        // Given up before its installation, a staged history leaves nothing.
        let staged = StagedHistory::begin(&zone).unwrap();
        std::fs::write(staged.directory().join("log"), b"given up").unwrap();
        drop(staged);
        assert!(zone.read_dir().unwrap().next().is_none());

        let staged = StagedHistory::begin(&zone).unwrap();
        std::fs::write(staged.directory().join("log"), b"complete").unwrap();
        assert!(!ZonePersistence::has_history(&zone).unwrap());
        staged.install().unwrap();
        assert!(ZonePersistence::has_history(&zone).unwrap());
        assert_eq!(std::fs::read(history.join("log")).unwrap(), b"complete");
        assert_eq!(zone.read_dir().unwrap().count(), 1);

        // An installed history keeps its name.
        let staged = StagedHistory::begin(&zone).unwrap();
        std::fs::write(staged.directory().join("log"), b"second").unwrap();
        assert!(staged.install().is_err());
        assert_eq!(std::fs::read(history.join("log")).unwrap(), b"complete");
        assert_eq!(zone.read_dir().unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_zone_dir_is_named_in_the_directory_above_it() {
        let named_in = |dir: &'static str| naming_directory(Path::new(dir));
        assert_eq!(named_in("/data/z1"), Some(Path::new("/data")));
        assert_eq!(named_in("data/z1"), Some(Path::new("data")));
        assert_eq!(named_in("z1"), Some(Path::new(".")));
        assert_eq!(named_in("/"), None);
    }

    #[test]
    fn test_create_then_commit_leaves_dir() {
        let tmp = TempDir::new().unwrap();
        {
            let mut p = ZonePersistence::create(tmp.path(), "z1").unwrap();
            p.commit();
        }
        assert!(tmp.path().join("z1").exists());
    }

    #[test]
    fn test_create_without_commit_rolls_back() {
        let tmp = TempDir::new().unwrap();
        {
            let _p = ZonePersistence::create(tmp.path(), "z1").unwrap();
            // drop without commit
        }
        assert!(!tmp.path().join("z1").exists());
    }

    #[test]
    fn test_create_existing_errors() {
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("z1")).unwrap();
        let err = ZonePersistence::create(tmp.path(), "z1").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    }

    #[test]
    fn competing_creators_preserve_the_committed_zone() {
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().join("data");
        let start = std::sync::Barrier::new(8);
        let claims = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        ZonePersistence::create(&base, "z1")
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|w| w.join().unwrap())
                .collect::<Vec<_>>()
        });
        let mut owners = claims.into_iter().filter_map(|claim| match claim {
            Ok(owner) => Some(owner),
            Err(error) => {
                assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
                None
            }
        });
        let mut winner = owners.next().expect("one creator must own the zone");
        let marker = winner.sm_path();
        std::fs::write(&marker, b"committed").unwrap();
        winner.commit();
        let competing_owners = owners.count();
        assert_eq!(std::fs::read(marker).unwrap(), b"committed");
        assert_eq!(competing_owners, 0);
    }

    #[test]
    fn test_open_nonexistent_errors() {
        let tmp = TempDir::new().unwrap();
        let err = ZonePersistence::open(tmp.path(), "z1").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn test_tombstone_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let mut p = ZonePersistence::create(tmp.path(), "z1").unwrap();
        p.commit();
        assert!(!ZonePersistence::has_tombstone(tmp.path(), "z1"));
        p.write_tombstone().unwrap();
        assert!(ZonePersistence::has_tombstone(tmp.path(), "z1"));
    }

    #[test]
    fn test_destroy_removes_dir() {
        let tmp = TempDir::new().unwrap();
        let mut p = ZonePersistence::create(tmp.path(), "z1").unwrap();
        p.commit();
        // Drop some content inside to exercise recursive remove.
        std::fs::write(tmp.path().join("z1").join("marker"), b"x").unwrap();
        p.destroy().unwrap();
        assert!(!tmp.path().join("z1").exists());
    }

    #[test]
    fn test_cleanup_tombstoned_removes_dir() {
        let tmp = TempDir::new().unwrap();
        let zone_path = tmp.path().join("z1");
        std::fs::create_dir_all(&zone_path).unwrap();
        std::fs::write(zone_path.join(TOMBSTONE_NAME), b"").unwrap();
        std::fs::write(zone_path.join("some-data"), b"x").unwrap();
        ZonePersistence::cleanup_tombstoned(tmp.path(), "z1").unwrap();
        assert!(!zone_path.exists());
    }

    #[test]
    fn test_epoch_tombstone_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let mut p = ZonePersistence::create(tmp.path(), "z1").unwrap();
        p.commit();
        p.write_creation_epoch(1_700_000_000_000).unwrap();
        assert_eq!(
            ZonePersistence::read_creation_epoch(tmp.path(), "z1"),
            Some(1_700_000_000_000)
        );
        let rec = DeletionRecord {
            version: 1,
            zone_id: "z1".into(),
            deletion_epoch: 1_700_000_000_001,
            deleted_at_ms: 1_700_000_000_001,
            initiated_by_node: 7,
        };
        p.write_tombstone_with_epoch(&rec).unwrap();
        // The tombstone's payload is offline audit data (boot keys off the
        // file's existence), so the roundtrip check reads the bytes back
        // directly and decodes them.
        let on_disk = std::fs::read(tmp.path().join("z1").join(TOMBSTONE_NAME)).unwrap();
        assert_eq!(
            serde_json::from_slice::<DeletionRecord>(&on_disk).unwrap(),
            rec
        );
    }

    #[test]
    fn test_missing_epoch_reads_none() {
        let tmp = TempDir::new().unwrap();
        assert_eq!(ZonePersistence::read_creation_epoch(tmp.path(), "z1"), None);
    }

    #[test]
    fn test_open_does_not_rollback_on_drop() {
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("z1")).unwrap();
        {
            let _p = ZonePersistence::open(tmp.path(), "z1").unwrap();
            // drop — must NOT remove the dir (not armed).
        }
        assert!(tmp.path().join("z1").exists());
    }
}
