//! Isolate the lookup cost in a single stored read view after repeated source imports.
use super::super::{object, page, FullStateMachine, ImportPage, Object, PAGE};
use super::{binding, imported};
use crate::storage::RedbStore;
use std::time::Instant;

#[test]
fn a_head_range_only_requires_the_extents_it_intersects() {
    let db = RedbStore::open_temporary().unwrap();
    let state = FullStateMachine::new(&db).unwrap();
    let txn = db.raw().begin_write().unwrap();
    {
        let mut rows = txn
            .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
                state.file_versions.name(),
            ))
            .unwrap();
        let descriptor = Object::Published {
            size: 2 * PAGE as u64 + 1,
            stage: 3,
        };
        rows.insert(
            object("book").as_slice(),
            descriptor.encode().unwrap().as_slice(),
        )
        .unwrap();
        // Leave the first extent absent so a whole-file fetch cannot satisfy the read.
        rows.insert(page(3, PAGE as u64).as_slice(), vec![7; PAGE].as_slice())
            .unwrap();
        rows.insert(page(3, 2 * PAGE as u64).as_slice(), &[9][..])
            .unwrap();
    }
    txn.commit().unwrap();
    let view = state.file_view().unwrap();
    let range = contracts::FileRange {
        offset: 2 * PAGE as u64 - 1,
        length: Some(2),
    };
    assert_eq!(view.head_body("/book", "book", range).unwrap(), [7, 9]);
    assert!(view
        .head_body("/book", "book", contracts::FileRange::WHOLE)
        .is_err());
}

#[test]
#[ignore = "measure imported body lookups on an idle host"]
fn lookup_with_interrupted_revisions() {
    let handle = "ledger";
    let path = "/ledger";
    let body = vec![17; 4096];
    let selected = ImportPage::commitment(0, &[0; 32], &body);
    let prefix = vec![9; PAGE];
    // The second layout changes only the key range of the unfinished descriptors.
    // It measures whether separating them would keep published reads bounded.
    for (partials, separate) in [
        (0u64, false),
        (16, false),
        (16, true),
        (256, true),
        (256, false),
    ] {
        let db = RedbStore::open_temporary().unwrap();
        let state = FullStateMachine::new(&db).unwrap();
        let txn = db.raw().begin_write().unwrap();
        {
            let mut rows = txn
                .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
                    state.file_versions.name(),
                ))
                .unwrap();
            rows.insert(binding(path).as_slice(), selected.as_slice())
                .unwrap();
            let full = Object::Published {
                size: body.len() as u64,
                stage: 1,
            };
            rows.insert(
                imported(handle, &selected).as_slice(),
                full.encode().unwrap().as_slice(),
            )
            .unwrap();
            rows.insert(page(1, 0).as_slice(), body.as_slice()).unwrap();
            for attempt in 0..partials {
                let stage = 2 + attempt;
                let next = ImportPage::commitment(PAGE as u64, &[0; 32], &attempt.to_be_bytes());
                let root = ImportPage::commitment(0, &next, &prefix);
                let pending = Object::Importing {
                    stage,
                    prefix: PAGE as u64,
                    size: PAGE as u64 + 8,
                    next_page_hash: next,
                };
                let mut address = imported(handle, &root);
                if separate {
                    address[0] = b'u';
                }
                rows.insert(address.as_slice(), pending.encode().unwrap().as_slice())
                    .unwrap();
                rows.insert(page(stage, 0).as_slice(), prefix.as_slice())
                    .unwrap();
            }
        }
        txn.commit().unwrap();
        let view = state.file_view().unwrap();
        let mut samples = [Vec::new(), Vec::new()];
        for round in 0..220 {
            for method in [round % 2, 1 - round % 2] {
                let start = Instant::now();
                let read = if method == 0 {
                    view.file_body(handle, 0, None)
                } else {
                    view.head_body(path, handle, contracts::FileRange::WHOLE)
                }
                .unwrap();
                let elapsed = start.elapsed();
                assert_eq!(read, body);
                if round >= 20 {
                    samples[method].push(elapsed.as_nanos());
                }
            }
        }
        for (lookup, mut times) in ["handle", "head"].into_iter().zip(samples) {
            times.sort_unstable();
            println!(
                "IMPORT_LOOKUP partials={partials} separate={separate} lookup={lookup} n={} p50_ns={} p95_ns={}",
                times.len(),
                times[99],
                times[189]
            );
        }
    }
}
