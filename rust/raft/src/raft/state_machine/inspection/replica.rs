//! Pin a stopped log and state image to the checksums of the bytes inspected.
use crate::raft::state_machine::{inspection, namespace_view::NamespaceView};
use crate::raft::{storage::StoppedRaftState, RaftError, RaftStorage, Result, ZonePersistence};
use redb::{Database, ReadOnlyTable, ReadableDatabase};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
};

pub struct ReplicaImage {
    zone: String,
    backup: crate::raft::mount_backup::MountBackup,
    log: StoppedRaftState,
    state: Database,
}

impl ReplicaImage {
    /// Check the custodian's log and state digests before reading either image.
    pub fn read(
        source: &ZonePersistence,
        raft_sha256: [u8; 32],
        state_sha256: [u8; 32],
    ) -> Result<Self> {
        Self::capture(
            source,
            Some(crate::raft::mount_backup::MountBackup {
                raft_sha256,
                state_sha256,
            }),
        )
    }

    pub(in crate::raft::state_machine) fn capture(
        source: &ZonePersistence,
        expected: Option<crate::raft::mount_backup::MountBackup>,
    ) -> Result<Self> {
        let path = source.zone_path();
        let zone = path
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or_else(|| RaftError::Config("invalid zone directory name".into()))?;
        source.require_retained_backup()?;
        let (log, raft_sha256) = verified_copy(
            &RaftStorage::database_path(&source.raft_path()),
            expected.map(|pair| pair.raft_sha256),
        )?;
        let (state, state_sha256) =
            verified_copy(&source.sm_path(), expected.map(|pair| pair.state_sha256))?;
        let open = |file| {
            Database::builder()
                .set_cache_size(0)
                .create_file(file)
                .map_err(|e| RaftError::Storage(format!("open verified backup of '{zone}': {e}")))
        };
        let log = open(log)?;
        let txn = log
            .begin_read()
            .map_err(|e| RaftError::Storage(e.to_string()))?;
        Ok(Self {
            zone: zone.into(),
            backup: crate::raft::mount_backup::MountBackup {
                raft_sha256,
                state_sha256,
            },
            log: RaftStorage::inspect_transaction(txn)?,
            state: open(state)?,
        })
    }

    pub(in crate::raft) fn zone(&self) -> &str {
        &self.zone
    }
    pub(in crate::raft) fn backup(&self) -> crate::raft::mount_backup::MountBackup {
        self.backup
    }

    pub(in crate::raft::state_machine) fn inspect<T>(
        &self,
        inspect: impl FnOnce(
            inspection::Position,
            &NamespaceView,
            &ReadOnlyTable<&'static [u8], &'static [u8]>,
        ) -> Result<T>,
    ) -> Result<T> {
        let txn = self
            .state
            .begin_read()
            .map_err(|e| RaftError::Storage(e.to_string()))?;
        inspection::namespace_at(&self.zone, txn, &self.log, inspect)
    }
}

fn verified_copy(path: &Path, expected: Option<[u8; 32]>) -> Result<(File, [u8; 32])> {
    let (copy, digest) = copy_database(path)?;
    if expected.is_some_and(|value| digest != value) {
        return Err(RaftError::Storage(format!(
            "{} differs from its backup SHA-256",
            path.display()
        )));
    }
    Ok((copy, digest))
}

pub(in crate::raft::state_machine) fn copy_database(path: &Path) -> Result<(File, [u8; 32])> {
    let failed =
        |err: std::io::Error| RaftError::Storage(format!("verify {}: {err}", path.display()));
    let mut input = File::open(path).map_err(failed)?;
    let info = input.metadata().map_err(failed)?;
    if !info.is_file() || info.len() == 0 {
        return Err(RaftError::Storage(format!(
            "expected a nonempty database file at {}",
            path.display()
        )));
    }
    input.try_lock_shared().map_err(|e| {
        RaftError::Storage(format!("lock stopped database {}: {e}", path.display()))
    })?;
    // The OS reclaims the anonymous copy even if the diagnostic is killed during repair.
    let mut copy = tempfile::tempfile().map_err(failed)?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; 128 * 1024];
    loop {
        let count = input.read(&mut buffer).map_err(failed)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
        copy.write_all(&buffer[..count]).map_err(failed)?;
    }
    Ok((copy, digest.finalize().into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    #[test]
    fn killing_the_reader_releases_its_verified_copy() {
        const CHILD: &str = "NEXUS_TEST_MOUNT_BACKUP_INPUT";
        let bytes = b"backup content for the interrupted verification";
        let digest = Sha256::digest(bytes).into();
        if let Some(source) = std::env::var_os(CHILD) {
            let _open = verified_copy(Path::new(&source), Some(digest)).unwrap();
            println!("verified copy open");
            std::io::stdout().flush().unwrap();
            let _ = std::io::stdin().read_exact(&mut [0]);
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let source = home.path().join("source");
        std::fs::write(&source, bytes).unwrap();
        let scratch = home.path().join("scratch");
        std::fs::create_dir(&scratch).unwrap();
        let name = std::thread::current().name().unwrap().to_owned();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture"])
            .env(CHILD, &source)
            .env("TMPDIR", &scratch)
            .env("TMP", &scratch)
            .env("TEMP", &scratch)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        assert!(output
            .lines()
            .map_while(std::result::Result::ok)
            .any(|line| line.contains("verified copy open")));
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(std::fs::read_dir(scratch).unwrap().count(), 0);
        assert_eq!(std::fs::read(source).unwrap(), bytes);
    }
}
