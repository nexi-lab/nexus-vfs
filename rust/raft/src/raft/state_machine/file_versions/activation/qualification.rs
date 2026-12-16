//! Warm local apply time for an activation over many paths pointing to a prepared body.
//! The setup creates namespace bindings. Raft apply prepares the shared body.
use super::super::body;
use crate::prelude::{Command, CommandResult, FullStateMachine, StateMachine};
use crate::raft::file_versions::{ImportManifest, ImportPage, Operation};
use crate::storage::RedbStore;
use crate::transport::proto::nexus::core::FileMetadata;
use prost::Message;
use sha2::{Digest, Sha256};
use std::time::Instant;

#[test]
fn time_manifest_apply() {
    for names in [100, 1_000, 10_000, 100_000] {
        let db = RedbStore::open_temporary().unwrap();
        let mut state = FullStateMachine::new(&db).unwrap();
        state.prepare_format_fixture();
        let root = ImportPage::commitment(0, &[0; 32], &[]);
        let mut manifest = ImportManifest::default();
        let txn = db.raw().begin_write().unwrap();
        let mut table = txn
            .open_table(redb::TableDefinition::<&[u8], &[u8]>::new("sm_metadata"))
            .unwrap();
        let mut bindings = txn
            .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(
                super::super::TABLE,
            ))
            .unwrap();
        let mut first = None;
        for i in 0..names {
            let path = format!("/dir/{i:08}");
            let attr = FileMetadata {
                path: path.clone(),
                content_id: "shared-body".into(),
                gen: 1,
                ..Default::default()
            }
            .encode_to_vec();
            manifest.add(path.as_bytes(), &attr, &root);
            table.insert(path.as_bytes(), attr.as_slice()).unwrap();
            bindings
                .insert(body::binding(&path).as_slice(), root.as_slice())
                .unwrap();
            if first.is_none() {
                first = Some((path, attr));
            }
        }
        drop(bindings);
        drop(table);
        txn.commit().unwrap();
        let (key, attributes) = first.unwrap();
        let prep = Command::FileVersion(Operation::ImportPage(ImportPage {
            key,
            attributes,
            created_at_ms: None,
            modified_at_ms: None,
            source_root: root,
            next_page_hash: [0u8; 32],
            offset: 0,
            bytes: Vec::new(),
        }));
        assert!(matches!(
            state.apply(1, &prep).unwrap(),
            CommandResult::Success
        ));
        let cmd = Command::FileVersion(Operation::activate_publication(manifest.digest()));
        let started = Instant::now();
        assert!(matches!(
            state.apply(2, &cmd).unwrap(),
            CommandResult::Success
        ));
        println!(
            "MANIFEST_APPLY names={names} us={}",
            started.elapsed().as_micros()
        );
    }
}

#[test]
#[ignore = "private scale qualification with a reopened database"]
fn time_distinct_objects_after_reopen() {
    use super::super::{Object, TABLE};
    for names in [10_000, 100_000] {
        let dir = tempfile::tempdir().unwrap();
        let db_file = dir.path().join("distinct.redb");
        let digest = {
            let db = RedbStore::open(&db_file).unwrap();
            let state = FullStateMachine::new(&db).unwrap();
            state.prepare_format_fixture();
            let transaction = db.raw().begin_write().unwrap();
            let mut namespace = transaction
                .open_table(redb::TableDefinition::<&[u8], &[u8]>::new("sm_metadata"))
                .unwrap();
            let mut objects = transaction
                .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(TABLE))
                .unwrap();
            let mut manifest = ImportManifest::default();
            let root = ImportPage::commitment(0, &[0; 32], &[]);
            for index in 0..names {
                let path = format!("/dir/{index:08}");
                let id = Sha256::digest(path.as_bytes())
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>();
                let body = Object::Published {
                    size: 0,
                    stage: index,
                };
                objects
                    .insert(
                        body::imported(&id, &root).as_slice(),
                        body.encode().unwrap().as_slice(),
                    )
                    .unwrap();
                let attr = FileMetadata {
                    path: path.clone(),
                    content_id: id,
                    gen: 1,
                    ..Default::default()
                }
                .encode_to_vec();
                namespace.insert(path.as_bytes(), attr.as_slice()).unwrap();
                objects
                    .insert(body::binding(&path).as_slice(), root.as_slice())
                    .unwrap();
                manifest.add(path.as_bytes(), &attr, &root);
            }
            drop(objects);
            drop(namespace);
            transaction.commit().unwrap();
            manifest.digest()
        };
        let db = RedbStore::open(&db_file).unwrap();
        let mut state = FullStateMachine::new(&db).unwrap();
        let command = Command::FileVersion(Operation::activate_publication(digest));
        let started = Instant::now();
        assert!(matches!(
            state.apply(1, &command).unwrap(),
            CommandResult::Success
        ));
        println!(
            "DISTINCT_REOPEN_APPLY names={names} us={}",
            started.elapsed().as_micros()
        );
    }
}

#[test]
#[ignore = "private concurrent publication benchmark"]
fn measure_quorum_reads_during_publication() {
    use super::super::{Object, TABLE};
    use crate::raft::{ZoneLoadPolicy, ZonePersistence};
    use crate::ZoneManager;
    use std::time::Duration;
    let dir = tempfile::tempdir().unwrap();
    let names = 100_000;
    let other_zone = std::env::var_os("NEXUS_PRIVATE_PERF_OTHER_ZONE").is_some();
    let open = || {
        ZoneManager::with_node_id_opts(
            "scale",
            1,
            dir.path().to_str().unwrap(),
            vec![],
            "127.0.0.1:0",
            None,
            None,
            None,
            ZoneLoadPolicy::Only(vec!["scale".into(), "serving".into()]),
            true,
        )
        .unwrap()
    };
    {
        let manager = open();
        let zone = manager.create_zone("scale").unwrap();
        assert!(zone.wait_for_leader(Duration::from_secs(10)));
        manager
            .runtime_handle()
            .block_on(zone.consensus_node().enable_file_format())
            .unwrap();
        manager.shutdown();
    }
    let file = ZonePersistence::open(dir.path(), "scale")
        .unwrap()
        .sm_path();
    let digest = {
        let db = RedbStore::open(&file).unwrap();
        let transaction = db.raw().begin_write().unwrap();
        let mut namespace = transaction
            .open_table(redb::TableDefinition::<&[u8], &[u8]>::new("sm_metadata"))
            .unwrap();
        let mut objects = transaction
            .open_table(redb::TableDefinition::<&[u8], &[u8]>::new(TABLE))
            .unwrap();
        let mut manifest = ImportManifest::default();
        let root = ImportPage::commitment(0, &[0; 32], &[]);
        for index in 0..names {
            let path = format!("/dir/{index:08}");
            let id = Sha256::digest(path.as_bytes())
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let body = Object::Published {
                size: 0,
                stage: index,
            };
            objects
                .insert(
                    body::imported(&id, &root).as_slice(),
                    body.encode().unwrap().as_slice(),
                )
                .unwrap();
            let attr = FileMetadata {
                path: path.clone(),
                content_id: id,
                gen: 1,
                ..Default::default()
            }
            .encode_to_vec();
            namespace.insert(path.as_bytes(), attr.as_slice()).unwrap();
            objects
                .insert(body::binding(&path).as_slice(), root.as_slice())
                .unwrap();
            manifest.add(path.as_bytes(), &attr, &root);
        }
        let directory = FileMetadata {
            path: "/unrelated".into(),
            entry_type: kernel::meta_store::DT_DIR as i32,
            ..Default::default()
        }
        .encode_to_vec();
        namespace
            .insert(b"/unrelated".as_slice(), directory.as_slice())
            .unwrap();
        drop(objects);
        drop(namespace);
        transaction.commit().unwrap();
        manifest.digest()
    };
    let manager = open();
    let zone = manager.get_zone("scale").unwrap();
    assert!(zone.wait_for_leader(Duration::from_secs(10)));
    let node = zone.consensus_node();
    let reader = if other_zone {
        let serving = manager.create_zone("serving").unwrap();
        assert!(serving.wait_for_leader(Duration::from_secs(10)));
        let serving = serving.consensus_node();
        let directory = FileMetadata {
            path: "/unrelated".into(),
            entry_type: kernel::meta_store::DT_DIR as i32,
            ..Default::default()
        }
        .encode_to_vec();
        assert!(matches!(
            manager
                .runtime_handle()
                .block_on(serving.propose(Command::SetMetadata {
                    key: "/unrelated".into(),
                    value: directory,
                }))
                .unwrap(),
            CommandResult::Success
        ));
        serving
    } else {
        node.clone()
    };
    manager.runtime_handle().block_on(async {
        assert!(!node
            .read_linearizable(|sm| sm.raft_publication_active())
            .await
            .unwrap()
            .unwrap());
        let mut results = Vec::new();
        for phase in ["baseline", "inspect", "selection", "steady"] {
            let start = tokio::time::Instant::now() + Duration::from_millis(100);
            let mut queries = tokio::task::JoinSet::new();
            for item in 0..400 {
                let node = reader.clone();
                let scheduled = start + Duration::from_millis(item * 5);
                queries.spawn(async move {
                    tokio::time::sleep_until(scheduled).await;
                    let entered = tokio::time::Instant::now();
                    let result = tokio::time::timeout(
                        Duration::from_secs(2),
                        node.read_linearizable(|sm| sm.get_metadata("/unrelated")),
                    )
                    .await;
                    let ok = match result {
                        Ok(Ok(Ok(Some(bytes)))) => {
                            FileMetadata::decode(bytes.as_slice()).unwrap().path == "/unrelated"
                        }
                        _ => false,
                    };
                    let finished = tokio::time::Instant::now();
                    (
                        item,
                        ok,
                        (entered - scheduled).as_micros() as u64,
                        (finished - entered).as_micros() as u64,
                        (finished - scheduled).as_micros() as u64,
                    )
                });
            }
            let activation = if phase == "inspect" {
                tokio::time::sleep_until(start + Duration::from_millis(400)).await;
                let entered = Instant::now();
                let snapshot = node
                    .read_linearizable(|sm| sm.file_view())
                    .await
                    .unwrap()
                    .unwrap();
                let inspected = tokio::task::spawn_blocking(move || snapshot.inspect_manifest())
                    .await
                    .unwrap()
                    .unwrap();
                assert!(
                    matches!(inspected, super::ManifestInspection::Complete(hash) if hash == digest)
                );
                assert!(!node
                    .read_linearizable(|sm| sm.raft_publication_active())
                    .await
                    .unwrap()
                    .unwrap());
                Some(entered.elapsed().as_micros() as u64)
            } else if phase == "selection" {
                tokio::time::sleep_until(start + Duration::from_millis(400)).await;
                let entered = Instant::now();
                let cmd = Command::FileVersion(Operation::activate_publication(digest));
                assert!(matches!(
                    node.propose(cmd).await.unwrap(),
                    CommandResult::Success
                ));
                Some(entered.elapsed().as_micros() as u64)
            } else {
                None
            };
            let mut samples = Vec::new();
            while let Some(value) = queries.join_next().await {
                samples.push(value.unwrap());
            }
            samples.sort_by_key(|s| s.0);
            results.push(
                serde_json::json!({"phase":phase,"publication_us":activation,"samples":samples}),
            );
        }
        assert!(node
            .read_linearizable(|sm| sm.raft_publication_active())
            .await
            .unwrap()
            .unwrap());
        println!(
            "PUBLICATION_READS {}",
            serde_json::json!({"files":names,"differentZone":other_zone,"intervalMs":5,"windows":results})
        );
    });
    manager.shutdown();
}
