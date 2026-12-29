//! Design experiment only. Use the real append transaction and snapshot
//! codec without giving a new meaning to any shipped request or wire byte.

use super::super::{stream_tail_key, Command, CommandResult, FullStateMachine, StateMachine};
use super::{counter, parse_receipt, receipt_key, ReadableTable};
use crate::storage::RedbStore;
use kernel::core::stream::wal::wal_stream_prefix;
use redb::TableDefinition;

// Deliberately tiny to force rollover. Never infer a production limit from it.
const LIMIT: u64 = 3;

#[derive(Clone, Copy)]
struct Ticket {
    observed_tail: u64,
    nonce: u64,
    writer: u64,
}

impl Ticket {
    fn key(self) -> [u8; 32] {
        let mut hash = blake3::Hasher::new_derive_key("receipt window experiment only");
        hash.update(&self.observed_tail.to_be_bytes());
        hash.update(&self.nonce.to_be_bytes());
        hash.update(&self.writer.to_be_bytes());
        *hash.finalize().as_bytes()
    }
}

fn ticket(observed_tail: u64, nonce: u64) -> Ticket {
    Ticket {
        observed_tail,
        nonce,
        writer: 1,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Fresh(u64),
    Replay(u64),
    Conflict,
    ExpiredUnknown,
    Future,
    Aborted,
    MissingIndex,
}

fn slot(prefix: &str, n: u64) -> String {
    format!("__window_trial_slot__{}{prefix}", n % LIMIT)
}

fn header(prefix: &str) -> String {
    format!("__window_trial_header__{prefix}")
}

// The real redb write lock spans the lookup, eviction and existing
// execute_metadata_in_txn. No receipt is removed on an unsuccessful attempt.
// Keyed writes in this fresh WAL use only trial tickets.
// Neither existing arbitrary IDs nor user-controlled offsets are reinterpreted.
fn exercise(
    sm: &FullStateMachine,
    prefix: &str,
    token: Ticket,
    data: &[u8],
    abort: bool,
) -> Outcome {
    let txn = sm.stream_entries.raw_db().begin_write().unwrap();
    let schema = TableDefinition::<&[u8], &[u8]>::new(sm.stream_entries.name());
    let id = token.key();
    let key = receipt_key(prefix, &id);
    let state = header(prefix);
    let mut table = txn.open_table(schema).unwrap();
    let tail = counter(
        table
            .get(stream_tail_key(prefix).as_bytes())
            .unwrap()
            .as_ref()
            .map(|v| v.value()),
    )
    .unwrap();

    // An issued lower bound can precede the floor even though the actual
    // append is still in the ring. Look up its precise result first.
    if let Some(known) = table.get(key.as_bytes()).unwrap() {
        let (offset, digest) = parse_receipt(known.value(), tail).unwrap();
        return if digest == blake3::hash(data).as_bytes() {
            Outcome::Replay(offset)
        } else {
            Outcome::Conflict
        };
    }
    let (mut floor, count) = match table.get(state.as_bytes()).unwrap() {
        Some(row) => {
            let h: &[u8; 16] = row.value().try_into().unwrap();
            (
                u64::from_be_bytes(h[..8].try_into().unwrap()),
                u64::from_be_bytes(h[8..].try_into().unwrap()),
            )
        }
        None if tail == 0 => (0, 0),
        None => return Outcome::MissingIndex,
    };
    if token.observed_tail < floor {
        return Outcome::ExpiredUnknown;
    }
    if token.observed_tail > tail {
        return Outcome::Future;
    }
    let slot = slot(prefix, count);
    let old = table
        .get(slot.as_bytes())
        .unwrap()
        .map(|row| <[u8; 32]>::try_from(row.value()).unwrap());
    match (count >= LIMIT, old) {
        (false, None) => {}
        (true, Some(old_id)) => {
            let old_key = receipt_key(prefix, &old_id);
            let Some(receipt) = table.remove(old_key.as_bytes()).unwrap() else {
                return Outcome::MissingIndex;
            };
            let (evicted, _) = parse_receipt(receipt.value(), tail).unwrap();
            assert!(evicted >= floor);
            // Every evicted ticket was admitted at observed_tail <= evicted.
            // This persistent floor therefore fences all retired tickets.
            floor = evicted.checked_add(1).unwrap();
        }
        _ => return Outcome::MissingIndex,
    }
    let mut next = [0; 16];
    next[..8].copy_from_slice(&floor.to_be_bytes());
    next[8..].copy_from_slice(&count.checked_add(1).unwrap().to_be_bytes());
    table.insert(slot.as_bytes(), id.as_slice()).unwrap();
    table.insert(state.as_bytes(), next.as_slice()).unwrap();
    drop(table);
    let command = Command::AppendStreamOnce {
        stream_prefix: prefix.into(),
        request: id,
        data: data.to_vec(),
    };
    let result = sm
        .execute_metadata_in_txn(tail + 1, &txn, &command)
        .unwrap();
    assert!(matches!(result, CommandResult::Value(v) if v == tail.to_be_bytes()));
    if abort {
        txn.abort().unwrap();
        return Outcome::Aborted;
    }
    txn.commit().unwrap();
    Outcome::Fresh(tail)
}

fn put(sm: &FullStateMachine, p: &str, t: Ticket) -> Outcome {
    exercise(sm, p, t, b"identical", false)
}

#[test]
fn retained_replay_precedes_expiry_and_loss_never_becomes_a_new_write() {
    let store = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&store).unwrap();
    let p = wal_stream_prefix("/window");
    let first = ticket(0, 0);
    let delayed = ticket(0, 1);
    assert_eq!(put(&sm, &p, ticket(1, 0)), Outcome::Future);
    assert_eq!(put(&sm, &p, first), Outcome::Fresh(0));
    assert_eq!(put(&sm, &p, delayed), Outcome::Fresh(1));
    assert_eq!(put(&sm, &p, ticket(2, 2)), Outcome::Fresh(2));
    let other = Ticket { writer: 2, ..first };
    assert_eq!(put(&sm, &p, other), Outcome::Fresh(3));
    assert_eq!(put(&sm, &p, delayed), Outcome::Replay(1));
    assert_eq!(put(&sm, &p, first), Outcome::ExpiredUnknown);
    assert_eq!(put(&sm, &p, ticket(0, 7)), Outcome::ExpiredUnknown);
    assert_eq!(put(&sm, &p, other), Outcome::Replay(3));
    assert_eq!(
        exercise(&sm, &p, delayed, b"changed", false),
        Outcome::Conflict
    );
    assert_eq!(sm.stream_tail(&p).unwrap(), 4);
    // The negative control uses the actual append path without the new
    // admission guard. Dropping just the receipt really appends a duplicate.
    let unguarded = Command::AppendStreamOnce {
        stream_prefix: p.clone(),
        request: first.key(),
        data: b"identical".to_vec(),
    };
    assert!(matches!(
        sm.apply(10, &unguarded).unwrap(),
        CommandResult::Value(_)
    ));
    assert_eq!(sm.stream_tail(&p).unwrap(), 5);
}

#[test]
fn trial_ring_rollback_snapshot_and_unkeyed_gaps_preserve_the_fence() {
    let store = RedbStore::open_temporary().unwrap();
    let p = wal_stream_prefix("/window");
    let other = wal_stream_prefix("/separate");
    let mut sm = FullStateMachine::new(&store).unwrap();
    let first = ticket(0, 0);
    assert_eq!(put(&sm, &p, first), Outcome::Fresh(0));
    let gap = Command::AppendStreamEntry {
        stream_prefix: p.clone(),
        data: b"unkeyed".to_vec(),
    };
    assert!(matches!(
        sm.apply(2, &gap).unwrap(),
        CommandResult::Value(_)
    ));
    assert_eq!(put(&sm, &p, ticket(2, 1)), Outcome::Fresh(2));
    assert_eq!(put(&sm, &p, ticket(3, 2)), Outcome::Fresh(3));
    let next = ticket(4, 3);
    assert_eq!(
        exercise(&sm, &p, next, b"identical", true),
        Outcome::Aborted
    );
    drop(sm);
    let sm = FullStateMachine::new(&store).unwrap();
    assert_eq!(sm.stream_tail(&p).unwrap(), 4);
    assert_eq!(put(&sm, &p, first), Outcome::Replay(0));
    assert_eq!(put(&sm, &p, next), Outcome::Fresh(4));
    assert_eq!(put(&sm, &other, first), Outcome::Fresh(0));
    let bytes = sm.snapshot().unwrap();
    let second = RedbStore::open_temporary().unwrap();
    let mut restored = FullStateMachine::new(&second).unwrap();
    restored.restore_snapshot(&bytes).unwrap();
    assert_eq!(put(&restored, &p, first), Outcome::ExpiredUnknown);
    assert_eq!(put(&restored, &p, next), Outcome::Replay(4));
    assert_eq!(put(&restored, &other, first), Outcome::Replay(0));
    assert_eq!(put(&restored, &p, ticket(5, 4)), Outcome::Fresh(5));
    assert_eq!(put(&restored, &p, ticket(2, 1)), Outcome::ExpiredUnknown);
    assert_eq!(restored.stream_tail(&p).unwrap(), 6);
}

#[test]
fn never_admit_a_trial_write_into_an_unmarked_legacy_history() {
    let store = RedbStore::open_temporary().unwrap();
    let mut sm = FullStateMachine::new(&store).unwrap();
    let p = wal_stream_prefix("/window");
    let legacy = Command::AppendStreamOnce {
        stream_prefix: p.clone(),
        request: [7; 32],
        data: b"legacy".to_vec(),
    };
    assert!(matches!(
        sm.apply(1, &legacy).unwrap(),
        CommandResult::Value(_)
    ));
    assert_eq!(put(&sm, &p, ticket(1, 1)), Outcome::MissingIndex);
    assert_eq!(sm.stream_tail(&p).unwrap(), 1);
    assert!(matches!(
        sm.apply(2, &legacy).unwrap(),
        CommandResult::StreamReplay(0)
    ));
}

#[test]
fn repeated_rollovers_bound_the_physical_receipts_and_refuse_incomplete_state() {
    let store = RedbStore::open_temporary().unwrap();
    let sm = FullStateMachine::new(&store).unwrap();
    let p = wal_stream_prefix("/window");
    for i in 0..100 {
        assert_eq!(put(&sm, &p, ticket(i, i)), Outcome::Fresh(i));
        assert_eq!(put(&sm, &p, ticket(i, i)), Outcome::Replay(i));
    }
    for i in 0..100 {
        let expected = if i < 100 - LIMIT {
            Outcome::ExpiredUnknown
        } else {
            Outcome::Replay(i)
        };
        assert_eq!(put(&sm, &p, ticket(i, i)), expected);
    }
    assert_eq!(sm.stream_tail(&p).unwrap(), 100);
    let db = sm.stream_entries.raw_db();
    let schema = TableDefinition::<&[u8], &[u8]>::new(sm.stream_entries.name());
    let txn = db.begin_write().unwrap();
    let mut table = txn.open_table(schema).unwrap();
    for (kind, expected) in [
        ("__stream_receipt__", LIMIT),
        ("__window_trial_slot__", LIMIT),
        ("__window_trial_header__", 1),
    ] {
        let n = table
            .iter()
            .unwrap()
            .filter(|r| r.as_ref().unwrap().0.value().starts_with(kind.as_bytes()))
            .count();
        assert_eq!(n as u64, expected);
    }
    table.remove(slot(&p, 100).as_bytes()).unwrap();
    drop(table);
    txn.commit().unwrap();
    assert_eq!(put(&sm, &p, ticket(100, 100)), Outcome::MissingIndex);
    assert_eq!(sm.stream_tail(&p).unwrap(), 100);
}
