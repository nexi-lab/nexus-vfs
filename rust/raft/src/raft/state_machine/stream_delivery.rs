//! Durable append receipts belong to the same transaction and snapshot as
//! entries and the tail. Trimming entry bodies must not forget a request.

use super::{CommandResult, ReadableTable, Result};
use crate::raft::RaftError;
use kernel::core::stream::wal::watch_path_from_wal_stream_key;

mod window;

fn receipt_key(prefix: &str, request: &[u8; 32]) -> String {
    // Fixed-width request followed by the exact stream identity.
    format!(
        "__stream_receipt__{}{prefix}",
        blake3::Hash::from(*request).to_hex()
    )
}

fn parse_receipt(bytes: &[u8], tail: u64) -> Result<(u64, &[u8])> {
    let bytes: &[u8; 40] = bytes
        .try_into()
        .map_err(|_| RaftError::Storage("invalid stream receipt".into()))?;
    let offset = u64::from_be_bytes(bytes[..8].try_into().expect("fixed-size receipt"));
    if offset >= tail {
        return Err(RaftError::Storage("stream receipt past tail".into()));
    }
    Ok((offset, &bytes[8..]))
}

/// Return a prior outcome or reserve the offset for the normal append arm.
/// A storage error aborts the entire write transaction, including this row.
pub(super) fn reserve_append(
    table: &mut redb::Table<'_, &[u8], &[u8]>,
    prefix: &str,
    request: &[u8; 32],
    observed_tail: Option<u64>,
    data: &[u8],
    tail: u64,
) -> Result<Option<CommandResult>> {
    if !valid_prefix(prefix) {
        return Ok(Some(CommandResult::Error(
            "invalid durable stream prefix".into(),
        )));
    }
    let key = receipt_key(prefix, request);
    let digest = blake3::hash(data);
    if let Some(record) = table
        .get(key.as_bytes())
        .map_err(|e| RaftError::Storage(format!("get stream receipt: {e}")))?
    {
        let (offset, stored) = parse_receipt(record.value(), tail)?;
        return Ok(Some(if stored == digest.as_bytes() {
            CommandResult::StreamReplay(offset)
        } else {
            CommandResult::Error("stream request reused with different data".into())
        }));
    }
    if tail == u64::MAX {
        return Ok(Some(CommandResult::Error("stream offset exhausted".into())));
    }
    if let Some(refusal) = window::admit(table, prefix, request, observed_tail, tail)? {
        return Ok(Some(refusal));
    }
    let mut receipt = [0; 40];
    receipt[..8].copy_from_slice(&tail.to_be_bytes());
    receipt[8..].copy_from_slice(digest.as_bytes());
    table
        .insert(key.as_bytes(), receipt.as_slice())
        .map_err(|e| RaftError::Storage(format!("insert stream receipt: {e}")))?;
    Ok(None)
}

fn valid_prefix(prefix: &str) -> bool {
    prefix.ends_with('/')
        && watch_path_from_wal_stream_key(prefix).is_some_and(|p| p.starts_with('/') && p.len() > 1)
}

// Each consumer has exactly one progress record per WAL. Persist the resource
// binding, not the holder ID. A new holder of the same resource resumes, while
// a holder on an unrelated resource cannot move that position.
fn cursor_key(prefix: &str, consumer: &[u8; 32]) -> String {
    format!(
        "__stream_cursor__{}{prefix}",
        blake3::Hash::from(*consumer).to_hex()
    )
}

fn cursor(bytes: Option<&[u8]>, resource: &str) -> Result<Option<u64>> {
    let Some(bytes) = bytes else {
        return Ok(Some(0));
    };
    let record: &[u8; 40] = bytes
        .try_into()
        .map_err(|_| RaftError::Storage("invalid stream cursor".into()))?;
    if record[8..] != *blake3::hash(resource.as_bytes()).as_bytes() {
        return Ok(None);
    }
    Ok(Some(u64::from_be_bytes(record[..8].try_into().unwrap())))
}

fn counter(value: Option<&[u8]>) -> Result<u64> {
    value
        .map(|raw| {
            raw.try_into()
                .map(u64::from_be_bytes)
                .map_err(|_| RaftError::Storage("invalid stream boundary".into()))
        })
        .transpose()
        .map(|v| v.unwrap_or(0))
}

impl super::FullStateMachine {
    #[cfg(any(test, all(feature = "grpc", has_protos)))]
    pub(crate) fn stream_append_offset(
        &self,
        prefix: &str,
        request: &[u8; 32],
    ) -> Result<Option<u64>> {
        if !valid_prefix(prefix) {
            return Err(RaftError::UnsupportedOperation(
                "invalid durable stream prefix",
            ));
        }
        let Some(row) = self
            .stream_entries
            .get(receipt_key(prefix, request).as_bytes())?
        else {
            return Ok(None);
        };
        let tail = counter(
            self.stream_entries
                .get(super::stream_tail_key(prefix).as_bytes())?
                .as_deref(),
        )?;
        Ok(Some(parse_receipt(&row, tail)?.0))
    }

    fn active_consumer(&self, consumer: &[u8; 32], resource: &str, id: &str, now: u64) -> bool {
        let tag = kernel::kernel::stream_delivery::StreamLease::tag(consumer);
        self.advisory
            .lock()
            .holds_exclusive_lease(resource, id, &tag, now)
    }

    /// Called under the applied read barrier. Re-check after any blocking read.
    pub fn stream_cursor(
        &self,
        prefix: &str,
        consumer: &[u8; 32],
        resource: &str,
        id: &str,
        now: u64,
    ) -> Result<u64> {
        self.stream_range(prefix, consumer, resource, id, now)
            .map(|range| range.start)
    }

    /// A watch needs only the unread interval, never the frame contents.
    pub(crate) fn stream_range(
        &self,
        prefix: &str,
        consumer: &[u8; 32],
        resource: &str,
        id: &str,
        now: u64,
    ) -> Result<std::ops::Range<u64>> {
        if !valid_prefix(prefix) || !self.active_consumer(consumer, resource, id, now) {
            return Err(RaftError::UnsupportedOperation(
                "no current exclusive stream lease",
            ));
        }
        let get = |key: String| self.stream_entries.get(key.as_bytes());
        let current = cursor(get(cursor_key(prefix, consumer))?.as_deref(), resource)?.ok_or(
            RaftError::UnsupportedOperation("consumer bound to another resource"),
        )?;
        let earliest = counter(get(super::stream_earliest_key(prefix))?.as_deref())?;
        let tail = counter(get(super::stream_tail_key(prefix))?.as_deref())?;
        if current < earliest || current > tail {
            return Err(RaftError::UnsupportedOperation(
                "stream cursor outside retained range",
            ));
        }
        Ok(current..tail)
    }

    /// Lock mutations close the previous metadata transaction before changing
    /// the advisory map. Validate the current holder even on an idempotent retry.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn commit_stream_frame(
        &self,
        txn: &redb::WriteTransaction,
        prefix: &str,
        consumer: &[u8; 32],
        resource: &str,
        id: &str,
        expected: u64,
        now: u64,
    ) -> Result<CommandResult> {
        if !valid_prefix(prefix) || !self.active_consumer(consumer, resource, id, now) {
            return Ok(CommandResult::Error(
                "no current exclusive stream lease".into(),
            ));
        }
        let failure = |e: redb::StorageError| RaftError::Storage(format!("stream cursor: {e}"));
        let mut table = txn
            .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
                self.stream_entries.name(),
            ))
            .map_err(|e| RaftError::Storage(format!("open stream cursors: {e}")))?;
        let key = cursor_key(prefix, consumer);
        let Some(current) = cursor(
            table
                .get(key.as_bytes())
                .map_err(failure)?
                .as_ref()
                .map(|v| v.value()),
            resource,
        )?
        else {
            return Ok(CommandResult::Error(
                "consumer bound to another resource".into(),
            ));
        };
        let number = |name: String| {
            counter(
                table
                    .get(name.as_bytes())
                    .map_err(failure)?
                    .as_ref()
                    .map(|v| v.value()),
            )
        };
        let tail = number(super::stream_tail_key(prefix))?;
        let earliest = number(super::stream_earliest_key(prefix))?;
        if current > tail || earliest > tail {
            return Err(RaftError::Storage("stream cursor beyond tail".into()));
        }
        // A lost reply may be reconciled even after more frames were consumed.
        if expected < current {
            return Ok(CommandResult::Success);
        }
        if current != expected || expected >= tail || expected < earliest {
            return Ok(CommandResult::Error(
                "stream frame is not the next retained record".into(),
            ));
        }
        let mut record = [0u8; 40];
        record[..8].copy_from_slice(&(expected + 1).to_be_bytes());
        record[8..].copy_from_slice(blake3::hash(resource.as_bytes()).as_bytes());
        table
            .insert(key.as_bytes(), record.as_slice())
            .map_err(failure)?;
        Ok(CommandResult::Success)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Command, CommandResult, FullStateMachine, StateMachine};
    use crate::storage::RedbStore;
    use kernel::core::stream::wal::wal_stream_prefix;

    fn keyed(path: &str, id: u8, payload: &[u8]) -> Command {
        Command::AppendStreamOnce {
            stream_prefix: wal_stream_prefix(path),
            request: [id; 32],
            data: payload.to_vec(),
        }
    }

    fn fresh(result: CommandResult, expected: u64) {
        assert!(matches!(result, CommandResult::Value(bytes) if bytes == expected.to_be_bytes()));
    }

    #[test]
    fn lost_reply_replays_offset_across_reopen_trim_and_snapshot() {
        let store = RedbStore::open_temporary().unwrap();
        let mut sm = FullStateMachine::new(&store).unwrap();
        let prefix = wal_stream_prefix("/log");
        let first = keyed("/log", 1, b"original");
        assert_eq!(sm.stream_append_offset(&prefix, &[1; 32]).unwrap(), None);
        assert!(first.validate_ec_submission().is_err());
        // Simulate a lost response. An unrelated write advances the stream.
        drop(sm.apply(1, &first).unwrap());
        fresh(
            sm.apply(
                2,
                &Command::AppendStreamEntry {
                    stream_prefix: prefix.clone(),
                    data: b"later".to_vec(),
                },
            )
            .unwrap(),
            1,
        );
        drop(sm);
        let mut sm = FullStateMachine::new(&store).unwrap();
        assert!(matches!(
            sm.apply(3, &first).unwrap(),
            CommandResult::StreamReplay(0)
        ));
        assert!(matches!(
            sm.apply(4, &keyed("/log", 1, b"changed")).unwrap(),
            CommandResult::Error(_)
        ));
        assert_eq!(sm.stream_tail(&prefix).unwrap(), 2);
        assert_eq!(
            sm.get_stream_entry(&format!("{prefix}0")).unwrap().unwrap(),
            b"original"
        );
        assert!(sm
            .get_stream_entry(&format!("{prefix}2"))
            .unwrap()
            .is_none());
        // Identical bytes with another request, or the same request on a
        // different stream, do not alias the earlier append.
        fresh(sm.apply(5, &keyed("/log", 2, b"original")).unwrap(), 2);
        fresh(sm.apply(6, &keyed("/other", 1, b"changed")).unwrap(), 0);
        assert!(matches!(
            sm.apply(
                7,
                &Command::SealStreamSegment {
                    stream_prefix: prefix.clone(),
                    base: 0,
                    end: 2,
                    content_id: "segment-id".into(),
                    origin: "local".into(),
                    size: 123,
                }
            )
            .unwrap(),
            CommandResult::Success
        ));
        assert!(sm
            .get_stream_entry(&format!("{prefix}0"))
            .unwrap()
            .is_none());
        assert!(matches!(
            sm.apply(
                8,
                &Command::TrimStreamSegment {
                    stream_prefix: prefix.clone(),
                    up_to_seq: 2,
                    trimmed: vec![("segment-id".into(), "local".into())],
                }
            )
            .unwrap(),
            CommandResult::Success
        ));
        let snapshot = sm.snapshot().unwrap();
        let other = RedbStore::open_temporary().unwrap();
        let mut restored = FullStateMachine::new(&other).unwrap();
        restored.restore_snapshot(&snapshot).unwrap();
        assert_eq!(
            restored.stream_append_offset(&prefix, &[1; 32]).unwrap(),
            Some(0)
        );
        assert_eq!(
            restored.stream_append_offset(&prefix, &[2; 32]).unwrap(),
            Some(2)
        );
        assert!(matches!(
            restored.apply(9, &first).unwrap(),
            CommandResult::StreamReplay(0)
        ));
        assert!(matches!(
            restored.apply(10, &keyed("/log", 1, b"changed")).unwrap(),
            CommandResult::Error(_)
        ));
        assert_eq!(restored.stream_tail(&prefix).unwrap(), 3);
        // A reader that never consumed the discarded prefix cannot silently
        // fast-forward to the earliest remaining frame.
        restored
            .apply(11, &claim("/reader", "r", &[7; 32], 1, 100))
            .unwrap();
        assert!(restored
            .stream_cursor(&prefix, &[7; 32], "/reader", "r", 101)
            .is_err());
        for expected in [0, 2] {
            assert!(matches!(
                restored
                    .apply(
                        12 + expected,
                        &commit("/reader", "r", [7; 32], expected, 101)
                    )
                    .unwrap(),
                CommandResult::Error(_)
            ));
        }
        assert!(restored
            .get_stream_entry(&format!("{prefix}0"))
            .unwrap()
            .is_none());
    }

    fn claim(resource: &str, id: &str, who: &[u8; 32], holders: u32, now: u64) -> Command {
        Command::AcquireLock {
            path: resource.into(),
            lock_id: id.into(),
            max_holders: holders,
            ttl_secs: 10,
            holder_info: kernel::kernel::stream_delivery::StreamLease::tag(who),
            now_secs: now,
        }
    }

    fn commit(resource: &str, id: &str, who: [u8; 32], expected: u64, now: u64) -> Command {
        Command::CommitStreamFrame {
            stream_prefix: wal_stream_prefix("/log"),
            consumer: who,
            lock_key: resource.into(),
            lock_id: id.into(),
            expected,
            now_secs: now,
        }
    }

    #[test]
    fn a_changed_holder_fences_a_commit_even_when_the_position_did_not_change() {
        let store = RedbStore::open_temporary().unwrap();
        let mut sm = FullStateMachine::new(&store).unwrap();
        let prefix = wal_stream_prefix("/log");
        let who = [12; 32];
        let seat = "/agents/a";
        fresh(sm.apply(1, &keyed("/log", 1, b"first")).unwrap(), 0);
        sm.apply(2, &claim(seat, "old", &who, 1, 100)).unwrap();
        let p = sm.stream_cursor(&prefix, &who, seat, "old", 101).unwrap();
        assert_eq!(p, 0);
        let release = Command::ReleaseLock {
            path: seat.into(),
            lock_id: "old".into(),
        };
        sm.apply(3, &release).unwrap();
        sm.apply(4, &claim(seat, "new", &who, 1, 102)).unwrap();
        // Even the original TTL has not elapsed. Only the holder changed.
        let stale = commit(seat, "old", who, p, 103);
        let rejected = sm.apply(5, &stale).unwrap();
        assert!(matches!(rejected, CommandResult::Error(_)));
        let current = sm.stream_cursor(&prefix, &who, seat, "new", 103).unwrap();
        assert_eq!(current, p);
        let valid = commit(seat, "new", who, p, 103);
        let accepted = sm.apply(6, &valid).unwrap();
        assert!(matches!(accepted, CommandResult::Success));
        let next = sm.stream_cursor(&prefix, &who, seat, "new", 104).unwrap();
        assert_eq!(next, 1);
    }

    #[test]
    fn consumer_progress_survives_replay_and_refuses_stale_or_unrelated_authority() {
        use CommandResult::{Error, Success};
        let store = RedbStore::open_temporary().unwrap();
        let mut sm = FullStateMachine::new(&store).unwrap();
        let prefix = wal_stream_prefix("/log");
        let who = [12; 32];
        let seat = "/agents/a";
        let first = commit(seat, "first", who, 0, 102);
        assert!(first.validate_ec_submission().is_err());
        fresh(sm.apply(1, &keyed("/log", 1, b"one")).unwrap(), 0);
        fresh(sm.apply(2, &keyed("/log", 2, b"two")).unwrap(), 1);
        assert!(matches!(sm.apply(3, &first).unwrap(), Error(_)));
        sm.apply(4, &claim(seat, "first", &who, 1, 100)).unwrap();
        sm.apply(5, &claim("/many", "shared", &who, 2, 100))
            .unwrap();
        for (index, invalid) in [
            commit("/many", "shared", who, 0, 101),
            commit(seat, "first", [1; 32], 0, 101),
            commit(seat, "other", who, 0, 101),
            commit(seat, "first", who, 0, 99),
            commit(seat, "first", who, 1, 101),
        ]
        .iter()
        .enumerate()
        {
            assert!(matches!(
                sm.apply(6 + index as u64, invalid).unwrap(),
                Error(_)
            ));
        }
        assert_eq!(
            sm.stream_cursor(&prefix, &who, seat, "first", 102).unwrap(),
            0
        );
        let second = commit(seat, "first", who, 1, 102);
        let past_tail = commit(seat, "first", who, 2, 102);
        let (results, status) = sm.apply_run(&[
            (11, &first),
            (12, &first),
            (13, &second),
            (14, &past_tail),
            (15, &first),
        ]);
        status.unwrap();
        assert!(matches!(
            results.as_slice(),
            [Success, Success, Success, Error(_), Success]
        ));
        assert_eq!(
            sm.stream_cursor(&prefix, &who, seat, "first", 103).unwrap(),
            2
        );
        assert!(sm.stream_cursor(&prefix, &who, seat, "first", 110).is_err());
        assert!(matches!(
            sm.apply(16, &commit(seat, "first", who, 1, 110)).unwrap(),
            Error(_)
        ));
        sm.apply(17, &claim(seat, "next", &who, 1, 111)).unwrap();
        sm.apply(18, &claim("/else", "wrong-seat", &who, 1, 111))
            .unwrap();
        fresh(sm.apply(19, &keyed("/log", 3, b"three")).unwrap(), 2);
        let snapshot = sm.snapshot().unwrap();
        let other = RedbStore::open_temporary().unwrap();
        let mut recovered = FullStateMachine::new(&other).unwrap();
        recovered.restore_snapshot(&snapshot).unwrap();
        assert_eq!(
            recovered
                .stream_cursor(&prefix, &who, seat, "next", 112)
                .unwrap(),
            2
        );
        assert!(recovered
            .stream_cursor(&prefix, &who, "/else", "wrong-seat", 112)
            .is_err());
        assert!(matches!(recovered.apply(20, &first).unwrap(), Error(_)));
        assert!(matches!(
            recovered
                .apply(21, &commit("/else", "wrong-seat", who, 2, 112))
                .unwrap(),
            Error(_)
        ));
        assert!(matches!(
            recovered
                .apply(22, &commit(seat, "next", who, 2, 112))
                .unwrap(),
            Success
        ));
        assert_eq!(
            recovered
                .stream_cursor(&prefix, &who, seat, "next", 112)
                .unwrap(),
            3
        );
        drop(recovered);
        let mut reopened = FullStateMachine::new(&other).unwrap();
        // A new grant at the same resource resumes even with a new lock ID.
        reopened
            .apply(23, &claim(seat, "new", &who, 1, 122))
            .unwrap();
        assert_eq!(
            reopened
                .stream_cursor(&prefix, &who, seat, "new", 122)
                .unwrap(),
            3
        );
    }

    #[test]
    fn a_versioned_lease_expires_legacy_children_without_reinterpreting_old_log_entries() {
        let store = RedbStore::open_temporary().unwrap();
        let mut sm = FullStateMachine::new(&store).unwrap();
        let root = "/agents/a";
        let old = claim("/agents/a/receiver.lock", "old", &[9; 32], 1, 10);
        let current = |now_secs| Command::AcquireExclusiveLease {
            path: root.into(),
            lock_id: "current".into(),
            ttl_secs: 10,
            holder_info: "receiver".into(),
            now_secs,
        };
        assert!(current(19).validate_ec_submission().is_err());
        let granted = |result| matches!(result, CommandResult::LockResult(r) if r.acquired);
        assert!(granted(sm.apply(1, &old).unwrap()));
        assert!(!granted(sm.apply(2, &current(19)).unwrap()));
        assert!(!granted(
            sm.apply(3, &claim(root, "legacy", &[8; 32], 1, 20))
                .unwrap()
        ));
        assert!(granted(sm.apply(4, &current(20)).unwrap()));
        assert!(!granted(
            sm.apply(
                5,
                &claim("/agents/a/receiver.lock", "other", &[8; 32], 1, 21)
            )
            .unwrap()
        ));
        assert!(granted(
            sm.apply(6, &claim("/agents/b", "other", &[8; 32], 1, 21))
                .unwrap()
        ));
    }

    #[test]
    fn a_delayed_renewal_cannot_acquire_a_vacant_seat_or_replace_its_successor() {
        let store = RedbStore::open_temporary().unwrap();
        let mut sm = FullStateMachine::new(&store).unwrap();
        let who = [7; 32];
        let resource = "/seat";
        let renew = |owner: &[u8; 32], now_secs| Command::RenewExclusiveLease {
            path: resource.into(),
            lock_id: "first".into(),
            ttl_secs: 10,
            holder_info: kernel::kernel::stream_delivery::StreamLease::tag(owner),
            now_secs,
        };
        let granted = |result| matches!(result, CommandResult::LockResult(r) if r.acquired);
        assert!(renew(&who, 99).validate_ec_submission().is_err());
        assert!(!granted(sm.apply(1, &renew(&who, 99)).unwrap()));
        assert!(granted(
            sm.apply(2, &claim(resource, "first", &who, 1, 100))
                .unwrap()
        ));
        assert!(!granted(sm.apply(3, &renew(&[8; 32], 101)).unwrap()));
        assert!(granted(sm.apply(4, &renew(&who, 109)).unwrap()));
        assert!(!granted(sm.apply(5, &renew(&who, 119)).unwrap()));
        assert!(granted(
            sm.apply(6, &claim(resource, "second", &who, 1, 119))
                .unwrap()
        ));
        assert!(!granted(sm.apply(7, &renew(&who, 120)).unwrap()));
        fresh(sm.apply(8, &keyed("/log", 1, b"body")).unwrap(), 0);
        assert!(matches!(
            sm.apply(9, &commit(resource, "first", who, 0, 120))
                .unwrap(),
            CommandResult::Error(_)
        ));
        assert!(matches!(
            sm.apply(10, &commit(resource, "second", who, 0, 120))
                .unwrap(),
            CommandResult::Success
        ));
    }

    #[test]
    fn repeated_request_in_one_apply_batch_allocates_one_offset() {
        let store = RedbStore::open_temporary().unwrap();
        let mut sm = FullStateMachine::new(&store).unwrap();
        let a = keyed("/log", 1, b"first");
        let b = keyed("/log", 2, b"second");
        let mismatch = keyed("/log", 1, b"different");
        let (results, status) = sm.apply_run(&[(1, &a), (2, &b), (3, &a), (4, &mismatch), (5, &b)]);
        status.unwrap();
        assert!(matches!(
            results.as_slice(),
            [
                CommandResult::Value(_),
                CommandResult::Value(_),
                CommandResult::StreamReplay(0),
                CommandResult::Error(_),
                CommandResult::StreamReplay(1),
            ]
        ));
        assert_eq!(sm.stream_tail(&wal_stream_prefix("/log")).unwrap(), 2);
        let bad = Command::AppendStreamOnce {
            stream_prefix: "/not-a-wal/".into(),
            request: [1; 32],
            data: vec![],
        };
        assert!(matches!(
            sm.apply(6, &bad).unwrap(),
            CommandResult::Error(_)
        ));
        assert_eq!(sm.stream_tail("/not-a-wal/").unwrap(), 0);
    }
}
