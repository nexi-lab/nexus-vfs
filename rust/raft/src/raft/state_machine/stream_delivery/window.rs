//! Per-WAL receipt retirement. An issued ticket carries an immutable lower
//! bound on its possible append offset. Forgetting offset e therefore fences
//! every missing ticket issued below e + 1. Always reconcile a retained result
//! before checking that floor, even if its ticket was issued much earlier.

use super::{parse_receipt, receipt_key, CommandResult, RaftError, ReadableTable, Result};

// A protocol constant, identical on every replica. It bounds receipt rows,
// never the WAL, unread frames or consumer progress. Changing it needs a
// format transition: the ring modulus is part of the persisted layout.
pub(super) const LIMIT: u64 = 4096;

fn invalid(reason: impl std::fmt::Display) -> RaftError {
    RaftError::Storage(format!("stream receipt window: {reason}"))
}

fn header(prefix: &str) -> String {
    format!("__stream_window__{prefix}")
}

fn slot(prefix: &str, count: u64) -> String {
    format!("__stream_slot__{:016x}{prefix}", count % LIMIT)
}

impl super::super::FullStateMachine {
    /// A legacy sender can be first on a new WAL. Record its origin only
    /// after *replicated* format selection, never from a local capability.
    /// The first write and the selection may be in the same apply batch.
    pub(in crate::raft::state_machine) fn mark_fresh_stream(
        &self,
        txn: &redb::WriteTransaction,
        table: &mut redb::Table<'_, &[u8], &[u8]>,
        prefix: &str,
    ) -> Result<()> {
        if !super::valid_prefix(prefix) {
            return Ok(());
        }
        let rows = txn
            .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
                self.control_state.name(),
            ))
            .map_err(invalid)?;
        if Self::member_reader_selected_in(&rows, crate::raft::MemberReader::StreamDelivery)? {
            initialize(table, prefix)?;
        }
        Ok(())
    }
}

fn initialize(table: &mut redb::Table<'_, &[u8], &[u8]>, prefix: &str) -> Result<()> {
    if table
        .insert(header(prefix).as_bytes(), [0; 16].as_slice())
        .map_err(invalid)?
        .is_some()
    {
        return Err(invalid("existing window without a stream tail"));
    }
    Ok(())
}

/// All lookups, admission and rotation use the same redb transaction as the
/// entry, receipt, tail and applied index. No read from a replica, wall clock
/// or process-local cache can change an apply decision.
pub(super) fn admit(
    table: &mut redb::Table<'_, &[u8], &[u8]>,
    prefix: &str,
    request: &[u8; 32],
    observed: Option<u64>,
    tail: u64,
) -> Result<Option<CommandResult>> {
    let key = header(prefix);
    let (mut floor, count) = match table.get(key.as_bytes()).map_err(invalid)? {
        Some(record) => {
            let pair: &[u8; 16] = record.value().try_into().map_err(invalid)?;
            (
                u64::from_be_bytes(pair[..8].try_into().unwrap()),
                u64::from_be_bytes(pair[8..].try_into().unwrap()),
            )
        }
        None if tail == 0 => (0, 0),
        // Opaque pre-upgrade history has no trustworthy request ages.
        // Never reinitialize the floor of a nonempty WAL on a miss.
        None => return Ok(Some(CommandResult::StreamReceiptExpired)),
    };
    if count > tail || floor > tail || (count <= LIMIT) != (floor == 0) {
        return Err(invalid("inconsistent counters"));
    }

    // The offline importer copies opaque historical ids with their original
    // receipts. The first ticket freezes that legacy prefix. It can never be
    // re-opened by a downgraded writer, even after snapshot installation.
    if count == 0 && observed.is_none() {
        if tail == 0 {
            initialize(table, prefix)?;
        }
        return Ok(None);
    }
    let lower = observed.unwrap_or(0);
    if lower < floor {
        return Ok(Some(CommandResult::StreamReceiptExpired));
    }
    if lower > tail {
        return Ok(Some(CommandResult::Error(
            "stream ticket is ahead of the committed tail".into(),
        )));
    }

    let index = slot(prefix, count);
    let old = table
        .get(index.as_bytes())
        .map_err(invalid)?
        .map(|row| <[u8; 32]>::try_from(row.value()).map_err(invalid))
        .transpose()?;
    match (count >= LIMIT, old) {
        (false, None) => {}
        (true, Some(previous)) => {
            let old_key = receipt_key(prefix, &previous);
            let old = table
                .remove(old_key.as_bytes())
                .map_err(invalid)?
                .ok_or_else(|| invalid("missing receipt"))?;
            let (evicted, _) = parse_receipt(old.value(), tail)?;
            if evicted < floor {
                return Err(invalid("offset already retired"));
            }
            floor = evicted + 1;
        }
        _ => return Err(invalid("inconsistent slot")),
    }
    // reserve_append rejected tail == u64::MAX and count <= tail.
    let mut state = [0; 16];
    state[..8].copy_from_slice(&floor.to_be_bytes());
    state[8..].copy_from_slice(&(count + 1).to_be_bytes());
    table
        .insert(index.as_bytes(), request.as_slice())
        .map_err(invalid)?;
    table
        .insert(key.as_bytes(), state.as_slice())
        .map_err(invalid)?;
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raft::{Command, FullStateMachine, StateMachine};
    use crate::storage::RedbStore;
    use kernel::core::stream::wal::wal_stream_prefix;
    use redb::ReadableDatabase;

    fn digest(n: u64) -> [u8; 32] {
        *blake3::hash(&n.to_be_bytes()).as_bytes()
    }

    fn send(p: &str, lower: u64, n: u64) -> Command {
        Command::AppendStreamTicket {
            stream_prefix: p.into(),
            request: digest(n),
            observed_tail: lower,
            data: b"frame".to_vec(),
        }
    }

    fn fresh(result: CommandResult, offset: u64) {
        assert!(matches!(result, CommandResult::Value(v) if v == offset.to_be_bytes()));
    }

    #[test]
    fn window_rollover_fences_missing_requests_across_reopen_and_snapshot() {
        let store = RedbStore::open_temporary().unwrap();
        let mut sm = FullStateMachine::new(&store).unwrap();
        let p = wal_stream_prefix("/ticketed");
        let first = send(&p, 0, 0);
        assert!(first.validate_ec_submission().is_err());
        let mut commands: Vec<_> = (0..=LIMIT).map(|n| send(&p, 0, n)).collect();
        // First and second tickets were issued together. Only the first is
        // retired. Both retries see the eviction inside the same apply run.
        commands.push(send(&p, 0, 0));
        commands.push(send(&p, 0, 1));
        let batch: Vec<_> = commands
            .iter()
            .enumerate()
            .map(|(i, command)| (i as u64 + 1, command))
            .collect();
        let (results, status) = sm.apply_run(&batch);
        status.unwrap();
        assert_eq!(results.len(), batch.len());
        assert!(matches!(
            &results[LIMIT as usize + 1..],
            [
                CommandResult::StreamReceiptExpired,
                CommandResult::StreamReplay(1)
            ]
        ));
        for (i, result) in results.into_iter().take(LIMIT as usize + 1).enumerate() {
            fresh(result, i as u64);
        }
        drop(sm);
        let sm = FullStateMachine::new(&store).unwrap();
        assert_eq!(sm.stream_append_offset(&p, &digest(0)).unwrap(), None);
        assert_eq!(sm.stream_append_offset(&p, &digest(1)).unwrap(), Some(1));
        let snapshot = sm.snapshot().unwrap();
        let second = RedbStore::open_temporary().unwrap();
        let mut restored = FullStateMachine::new(&second).unwrap();
        restored.restore_snapshot(&snapshot).unwrap();
        let mut index = batch.len() as u64;
        let mut apply = |command: &Command| {
            index += 1;
            restored.apply(index, command).unwrap()
        };
        for old in [first, send(&p, 0, LIMIT + 2)] {
            assert!(matches!(apply(&old), CommandResult::StreamReceiptExpired));
        }
        assert!(matches!(
            apply(&send(&p, 0, 1)),
            CommandResult::StreamReplay(1)
        ));
        let mut conflict = send(&p, 0, 1);
        if let Command::AppendStreamTicket { data, .. } = &mut conflict {
            *data = b"changed".to_vec();
        }
        assert!(matches!(apply(&conflict), CommandResult::Error(_)));
        assert!(matches!(
            apply(&send(&p, LIMIT + 2, LIMIT + 3)),
            CommandResult::Error(_)
        ));
        fresh(apply(&send(&p, LIMIT + 1, LIMIT + 1)), LIMIT + 1);
        assert!(matches!(
            apply(&send(&p, 0, 1)),
            CommandResult::StreamReceiptExpired
        ));
        assert_eq!(restored.stream_tail(&p).unwrap(), LIMIT + 2);
        assert_eq!(
            restored
                .get_stream_entry(&format!("{p}0"))
                .unwrap()
                .unwrap(),
            b"frame"
        );
        let read = restored.stream_entries.raw_db().begin_read().unwrap();
        let schema = redb::TableDefinition::<&[u8], &[u8]>::new(restored.stream_entries.name());
        let table = read.open_table(schema).unwrap();
        let count = |kind: &[u8]| {
            table
                .iter()
                .unwrap()
                .filter(|row| row.as_ref().unwrap().0.value().starts_with(kind))
                .count() as u64
        };
        assert_eq!(count(b"__stream_receipt__"), LIMIT);
        assert_eq!(count(b"__stream_slot__"), LIMIT);
        assert_eq!(count(b"__stream_window__"), 1);
    }

    #[test]
    fn window_distinguishes_old_history_from_an_ordinary_first_writer_after_selection() {
        let store = RedbStore::open_temporary().unwrap();
        let mut sm = FullStateMachine::new(&store).unwrap();
        let p = wal_stream_prefix("/new-after-selection");
        let old = wal_stream_prefix("/old-before-selection");
        let plain = |path: &str| Command::AppendStreamEntry {
            stream_prefix: path.to_owned(),
            data: b"older writer".to_vec(),
        };
        fresh(sm.apply(1, &plain(&old)).unwrap(), 0);
        sm.apply(
            2,
            &Command::RequireMemberReader(crate::raft::MemberReader::StreamDelivery),
        )
        .unwrap();
        fresh(sm.apply(3, &plain(&p)).unwrap(), 0);
        drop(sm);
        let mut sm = FullStateMachine::new(&store).unwrap();
        fresh(sm.apply(4, &send(&p, 1, 2)).unwrap(), 1);
        fresh(sm.apply(5, &plain(&old)).unwrap(), 1);
        assert!(matches!(
            sm.apply(6, &send(&old, 2, 3)).unwrap(),
            CommandResult::StreamReceiptExpired
        ));
        assert_eq!(sm.stream_tail(&old).unwrap(), 2);
    }

    #[test]
    fn window_refuses_unmarked_history_and_an_aborted_rotation_is_not_visible() {
        let store = RedbStore::open_temporary().unwrap();
        let mut sm = FullStateMachine::new(&store).unwrap();
        let p = wal_stream_prefix("/old");
        let unmarked = Command::AppendStreamEntry {
            stream_prefix: p.clone(),
            data: b"existing".to_vec(),
        };
        fresh(sm.apply(1, &unmarked).unwrap(), 0);
        assert!(matches!(
            sm.apply(2, &send(&p, 1, 1)).unwrap(),
            CommandResult::StreamReceiptExpired
        ));
        let other = wal_stream_prefix("/new");
        fresh(sm.apply(3, &send(&other, 0, 0)).unwrap(), 0);
        let txn = sm.stream_entries.raw_db().begin_write().unwrap();
        let later = send(&other, 1, 1);
        fresh(sm.execute_metadata_in_txn(4, &txn, &later).unwrap(), 1);
        txn.abort().unwrap();
        drop(sm);
        let mut reopened = FullStateMachine::new(&store).unwrap();
        assert_eq!(reopened.stream_tail(&p).unwrap(), 1);
        assert_eq!(reopened.stream_tail(&other).unwrap(), 1);
        assert_eq!(
            reopened.stream_append_offset(&other, &digest(1)).unwrap(),
            None
        );
        fresh(reopened.apply(4, &later).unwrap(), 1);
    }
}
