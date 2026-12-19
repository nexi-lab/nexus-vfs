use super::{kernel_to_proto, Operation, ReplicatedFiles, PAGE as EXTENT};
use crate::{zone_meta_store::ZoneMetaStore, ZoneManager};
use kernel::abc::meta_store::MetaStore;
use kernel::abc::object_store::FilePublisher;
use kernel::kernel::syscall::KernelSyscall;
use kernel::kernel::{Kernel, OperationContext, ReadRequest, WriteRequest};
use std::{sync::Arc, time::Duration};

#[test]
#[ignore = "runs against a private, stopped, single-voter daemon fixture"]
fn import_ordinary_file_fixture() {
    use crate::raft::{file_versions::ImportPage, CommandResult, ZoneLoadPolicy};
    use crate::transport::proto::nexus::core::FileMetadata as StoredMetadata;
    use prost::Message;
    use serde::Deserialize;
    use sha2::{Digest, Sha256};
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::PathBuf;

    #[derive(Deserialize)]
    struct Source {
        zone: String,
        key: String,
        id: String,
        gen: u64,
        size: u64,
        sha256: String,
        source_root: [u8; 32],
        created_at_ms: Option<i64>,
        modified_at_ms: Option<i64>,
    }

    fn sha256(data: &[u8]) -> String {
        Sha256::digest(data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
    let dir = PathBuf::from(std::env::var_os("G4_IMPORT_FIXTURE").unwrap())
        .canonicalize()
        .unwrap();
    assert!(dir.join("disposable-single-voter").is_file());
    let data = dir.join("data");
    let node_id = u64::from_be_bytes(fs::read(data.join(".node_id")).unwrap().try_into().unwrap());
    let manifest: Vec<Source> =
        serde_json::from_slice(&fs::read(dir.join("manifest.json")).unwrap()).unwrap();
    let names = manifest
        .iter()
        .map(|s| s.zone.clone())
        .collect::<BTreeSet<_>>();
    let manager = ZoneManager::with_node_id_opts(
        "file-import-test",
        node_id,
        data.to_str().unwrap(),
        vec![],
        "127.0.0.1:0",
        None,
        None,
        None,
        ZoneLoadPolicy::Only(names.iter().cloned().collect()),
        true,
    )
    .unwrap();
    let rt = manager.runtime_handle();
    let mut zones = BTreeMap::new();
    for name in &names {
        let zone = manager.get_zone(name).expect("persisted source zone");
        assert!(zone.wait_for_leader(Duration::from_secs(12)));
        let node = zone.consensus_node();
        let actual = rt
            .block_on(node.read_linearizable(|sm| sm.list_metadata("/")))
            .unwrap()
            .unwrap()
            .into_iter()
            .filter(|(_, bytes)| {
                StoredMetadata::decode(bytes.as_slice()).unwrap().entry_type
                    == kernel::meta_store::DT_REG as i32
            })
            .map(|(key, _)| key)
            .collect::<BTreeSet<_>>();
        let expected = manifest
            .iter()
            .filter(|s| &s.zone == name)
            .map(|s| s.key.clone())
            .collect::<BTreeSet<_>>();
        assert_eq!(actual, expected, "backup omits or adds files in {name}");
        if std::env::var("G4_IMPORT_MODE").unwrap() == "enable-format" {
            rt.block_on(node.enable_file_format()).unwrap();
        }
        let publisher = ReplicatedFiles(Arc::new(ZoneMetaStore::new_with_subtree(
            node,
            rt.clone(),
            "/".into(),
            "/".into(),
        )));
        zones.insert(name.clone(), (zone, publisher));
    }
    let mode = std::env::var("G4_IMPORT_MODE").unwrap();
    if mode == "enable-format" {
        manager.shutdown();
        return;
    }
    let stats = || {
        zones
            .iter()
            .map(|(zone, (handle, _))| {
                let node = handle.consensus_node();
                let counts = rt
                    .block_on(node.read_linearizable(|sm| {
                        sm.file_view().unwrap().objects_and_stages().unwrap()
                    }))
                    .unwrap();
                (zone.clone(), counts)
            })
            .collect::<BTreeMap<_, _>>()
    };
    let initial = stats();
    let raw_dir = dir.join("source-metadata");
    if mode == "capture" {
        fs::create_dir(&raw_dir).unwrap();
    }
    let mut plan = vec![];
    for (i, s) in manifest.iter().enumerate() {
        let (handle, _) = &zones[&s.zone];
        let node = handle.consensus_node();
        let view = rt
            .block_on(node.read_linearizable(|sm| sm.file_view()))
            .unwrap()
            .unwrap();
        let current = view.metadata(&s.key).unwrap().unwrap();
        let raw_path = raw_dir.join(i.to_string());
        if mode == "capture" {
            fs::write(&raw_path, &current).unwrap();
        }
        let raw = fs::read(raw_path).unwrap();
        let meta = StoredMetadata::decode(raw.as_slice()).unwrap();
        assert_eq!(
            (&meta.path, &meta.content_id, meta.gen, meta.size),
            (&s.key, &s.id, s.gen, s.size as i64)
        );
        let body = fs::read(dir.join("bodies").join(i.to_string())).unwrap();
        if body.len() as u64 != s.size || sha256(&body) != s.sha256 {
            assert_eq!(mode, "expect-corrupt");
            assert_eq!(initial, stats());
            fs::write(
                dir.join("corrupt-refused.json"),
                serde_json::to_vec(&initial).unwrap(),
            )
            .unwrap();
            manager.shutdown();
            return;
        }
        if view.body_ref(&s.key, s.id.clone()).unwrap().imported == Some(s.source_root) {
            assert_eq!(
                view.version_body(&s.id, Some(&s.source_root), 0, None)
                    .unwrap(),
                body
            );
            let mut expected = raw.clone();
            let mut supplement = StoredMetadata::default();
            for (observed, stored, extra) in [
                (
                    s.created_at_ms,
                    &meta.created_at,
                    &mut supplement.created_at,
                ),
                (
                    s.modified_at_ms,
                    &meta.modified_at,
                    &mut supplement.modified_at,
                ),
            ] {
                if let Some(ms) = observed {
                    if stored.is_empty() {
                        *extra = crate::metadata_time::format_timestamp_ms(Some(ms)).unwrap();
                    } else {
                        assert_eq!(crate::metadata_time::parse_timestamp_ms(stored), Some(ms));
                    }
                }
            }
            supplement.encode(&mut expected).unwrap();
            if current != expected {
                assert_eq!(current, raw, "already imported source metadata changed");
                plan.push((i, raw));
            }
        } else {
            assert_eq!(current, raw, "source metadata changed since backup");
            plan.push((i, raw));
        }
    }
    if mode == "capture" {
        assert_eq!(initial, stats());
        manager.shutdown();
        return;
    }
    assert_ne!(mode, "expect-corrupt", "corruption control did not trigger");
    let mut refused = Vec::new();
    let mut timings = Vec::new();
    for (i, raw) in &plan {
        let s = &manifest[*i];
        let (_, files) = &zones[&s.zone];
        let body = fs::read(dir.join("bodies").join(i.to_string())).unwrap();
        assert_eq!(sha256(&body), s.sha256);
        let read_import = || {
            let (zone, _) = &zones[&s.zone];
            let view = rt
                .block_on(zone.consensus_node().read_linearizable(|sm| sm.file_view()))
                .unwrap()
                .unwrap();
            view.version_body(&s.id, Some(&s.source_root), 0, None)
        };
        let suffix_hashes = fs::read(dir.join("page-proofs").join(i.to_string())).unwrap();
        let pages = body.len().div_ceil(EXTENT).max(1);
        let mut reject = |input: ImportPage, expected: &str| {
            let counts = stats();
            let CommandResult::Error(err) = files.propose(Operation::ImportPage(input)).unwrap()
            else {
                panic!("invalid import page was accepted");
            };
            assert!(err.contains(expected), "{err}");
            assert_eq!(counts, stats());
            refused.push(expected.to_string());
        };
        let sample = mode == "finish" && pages > 1;
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let observer = sample.then(|| {
            let node = zones[&s.zone].0.consensus_node().clone();
            let runtime = rt.clone();
            std::thread::spawn(move || {
                let mut latencies = Vec::new();
                while matches!(
                    stop_rx.try_recv(),
                    Err(std::sync::mpsc::TryRecvError::Empty)
                ) {
                    let started = std::time::Instant::now();
                    assert!(runtime
                        .block_on(node.read_linearizable(|sm| sm.get_metadata("/ledger")))
                        .unwrap()
                        .unwrap()
                        .is_some());
                    latencies.push(started.elapsed().as_micros());
                    std::thread::sleep(Duration::from_millis(3));
                }
                latencies
            })
        });
        let mut proposal_us = Vec::new();
        for page in 0..pages {
            let start = page * EXTENT;
            let end = (start + EXTENT).min(body.len());
            let input = ImportPage {
                key: s.key.clone(),
                attributes: raw.clone(),
                created_at_ms: s.created_at_ms,
                modified_at_ms: s.modified_at_ms,
                source_root: s.source_root,
                next_page_hash: suffix_hashes[page * 32..(page + 1) * 32]
                    .try_into()
                    .unwrap(),
                offset: start as u64,
                bytes: body[start..end].to_vec(),
            };
            if mode == "finish" && pages > 1 {
                if page == 0 {
                    let mut bad = input.clone();
                    bad.source_root[0] ^= 1;
                    reject(bad, "source body changed");
                    let mut bad = input.clone();
                    bad.bytes[0] ^= 1;
                    reject(bad, "source extent changed");
                    let mut bad = input.clone();
                    bad.attributes.extend_from_slice(&[0xf8, 0x07, 0x01]);
                    reject(bad, "source metadata changed");
                }
                if page + 1 == pages {
                    let mut bad = input.clone();
                    bad.bytes[0] ^= 1;
                    reject(bad, "source page commitment mismatch");
                }
            }
            if mode == "damaged-first-page" && pages > 1 && page == 0 {
                let mut damaged = input.clone();
                damaged.bytes[0] ^= 1;
                reject(damaged, "source page commitment mismatch");
                let mut altered_proof = input.clone();
                altered_proof.next_page_hash[0] ^= 1;
                reject(altered_proof, "source page commitment mismatch");
                assert!(read_import().is_err());
                fs::write(
                    dir.join("damaged-first.json"),
                    serde_json::to_vec(&stats()).unwrap(),
                )
                .unwrap();
                manager.shutdown();
                return;
            }
            let started = std::time::Instant::now();
            assert!(matches!(
                files.propose(Operation::ImportPage(input.clone())).unwrap(),
                CommandResult::Success
            ));
            proposal_us.push(started.elapsed().as_micros());
            assert!(matches!(
                files.propose(Operation::ImportPage(input)).unwrap(),
                CommandResult::Success
            ));
            if page + 1 < pages {
                assert!(read_import().is_err());
                if mode == "stop-after-stage" {
                    fs::write(
                        dir.join("staged.json"),
                        serde_json::to_vec(&stats()).unwrap(),
                    )
                    .unwrap();
                    manager.shutdown();
                    return;
                }
            }
        }
        drop(stop_tx);
        if let Some(worker) = observer {
            timings.push(serde_json::json!({"source_bytes":s.size,"page_bytes":EXTENT,"proposal_us":proposal_us,"same_zone_read_us":worker.join().unwrap()}));
        }
        assert_eq!(read_import().unwrap(), body);
        if mode == "stop-after-bind" {
            fs::write(
                dir.join("paused.json"),
                serde_json::to_vec(&stats()).unwrap(),
            )
            .unwrap();
            manager.shutdown();
            return;
        }
    }
    fs::write(
        dir.join(format!("{mode}.json")),
        serde_json::to_vec(
            &serde_json::json!({"planned":plan.len(),"before":initial,"after":stats(),"refused":refused,"timings":timings}),
        )
        .unwrap(),
    )
    .unwrap();
    manager.shutdown();
}

#[test]
fn ordinary_offset_and_batch_write_preserve_versions_across_mount_aliases() {
    let root = tempfile::tempdir().unwrap();
    let manager = ZoneManager::with_node_id_opts(
        "file-alias-test",
        1,
        root.path().join("raft").to_str().unwrap(),
        vec![],
        "127.0.0.1:0",
        None,
        None,
        None,
        crate::raft::ZoneLoadPolicy::Only(vec!["files".into()]),
        true,
    )
    .unwrap();
    let zone = manager.create_zone("files").unwrap();
    assert!(zone.wait_for_leader(Duration::from_secs(10)));
    let kernel = Kernel::new();
    let bind = |mount: &str| {
        Arc::new(ZoneMetaStore::new_with_subtree(
            zone.consensus_node().clone(),
            manager.runtime_handle(),
            mount.into(),
            "/verified".into(),
        ))
    };
    let files = Arc::new(ReplicatedFiles(bind("/files")));
    assert!(files.read_view().unwrap().is_none());
    assert!(files.bytes("unpublished").is_err());
    assert!(files.stage(b"premature").is_err());
    manager
        .runtime_handle()
        .block_on(zone.consensus_node().enable_file_format())
        .unwrap();
    assert!(files.stage(b"before-publication").is_err());
    assert!(matches!(
        files
            .propose(Operation::activate_publication(
                crate::raft::file_versions::ImportManifest::default().digest(),
            ))
            .unwrap(),
        crate::raft::CommandResult::Success
    ));
    for (mount, backend) in [
        ("/files", files.clone()),
        ("/alias", Arc::new(ReplicatedFiles(bind("/alias")))),
    ] {
        kernel
            .vfs_router_arc()
            .add_mount(mount, "files", Some(backend.clone()), false);
        kernel.install_mount_metastore(
            Kernel::canonical_mount_key(mount, "files"),
            backend.0.clone(),
        );
    }
    let ctx = OperationContext::new("alice", "files", false, None, false);
    let read = |path: &str| {
        KernelSyscall::sys_read(&kernel, path, &ctx, 0, 0)
            .unwrap()
            .data
            .unwrap()
    };
    let original: Vec<u8> = (0..(2 * EXTENT + 73)).map(|i| (i % 251) as u8).collect();
    let file = "/files/image";
    let alias = "/alias/image";
    let first = KernelSyscall::sys_write(&kernel, file, &ctx, &original, 0).unwrap();
    assert!(first.hit);
    let before = files
        .read_view()
        .unwrap()
        .expect("zone selected a file publisher");
    let first_meta = before.metadata(file).unwrap().unwrap();
    assert_eq!(first_meta.content_id, first.content_id);
    let mut expected = original.clone();
    let pos = EXTENT - 2;
    let patch = b"boundary";
    let modified = KernelSyscall::sys_write(&kernel, alias, &ctx, patch, pos as u64).unwrap();
    assert!(modified.hit);
    assert_eq!(modified.size, original.len() as u64);
    expected[pos..pos + patch.len()].copy_from_slice(patch);
    assert_eq!(read(file), expected);
    let after = files
        .read_view()
        .unwrap()
        .expect("zone selected a file publisher");
    assert_eq!(before.metadata(file).unwrap().unwrap(), first_meta);
    assert_eq!(
        before
            .content(
                &first_meta.path,
                first_meta.content_id.as_deref().unwrap(),
                contracts::FileRange::WHOLE
            )
            .unwrap(),
        original
    );
    let after_meta = after.metadata(file).unwrap().unwrap();
    assert_eq!(after_meta.content_id, modified.content_id);
    assert!(before
        .content(
            &after_meta.path,
            after_meta.content_id.as_deref().unwrap(),
            contracts::FileRange::WHOLE
        )
        .is_err());
    assert_eq!(
        after
            .content(
                &after_meta.path,
                after_meta.content_id.as_deref().unwrap(),
                contracts::FileRange::WHOLE
            )
            .unwrap(),
        expected
    );
    assert_eq!(
        files.bytes(first.content_id.as_deref().unwrap()).unwrap(),
        original
    );

    let hole_end = expected.len() + 17;
    let requests = [
        WriteRequest {
            path: file.into(),
            content: vec![99],
            offset: hole_end as u64,
        },
        WriteRequest {
            path: "/files/empty".into(),
            content: vec![],
            offset: 0,
        },
        WriteRequest {
            path: "/files/other".into(),
            content: b"other".to_vec(),
            offset: 0,
        },
    ];
    let results = kernel.sys_write(&requests, &ctx);
    assert_eq!(results.len(), requests.len());
    for result in results {
        assert!(result.unwrap().hit);
    }
    expected.resize(hole_end, 0);
    expected.push(99);
    assert_eq!(read(alias), expected);
    assert_eq!(read("/alias/empty"), b"");
    assert_eq!(read("/alias/other"), b"other");
    let current = files.0.get(file).unwrap().unwrap();
    assert!(before.metadata("/files/other").unwrap().is_none());
    let stage = files.stage(b"stale partial").unwrap();
    let key = files.0.to_zone_key(file);
    let mut meta = current.clone();
    meta.path = key.clone();
    let stale = files.publish(Operation::Publish {
        change: crate::raft::file_versions::journal::Change::proposed(None),
        key,
        attributes: kernel_to_proto(&meta).unwrap(),
        stage,
        size: 13,
        expected: first
            .content_id
            .map(|id| crate::raft::file_versions::BodyRef { id, imported: None }),
    });
    assert!(
        matches!(stale, Err(ref e) if e.to_string().contains("file changed during partial write"))
    );
    assert_eq!(files.0.get(file).unwrap().unwrap(), current);
    assert_eq!(read(alias), expected);

    let child = "/files/implicit/nested";
    let mut child_meta = current.clone();
    child_meta.path = child.into();
    assert!(files.0.put(child, child_meta).is_err());
    let child_write = KernelSyscall::sys_write(&kernel, child, &ctx, b"child", 0).unwrap();
    assert!(child_write.hit);
    assert_ne!(child_write.content_id, current.content_id);
    assert_eq!(read("/alias/implicit/nested"), b"child");
    let latest = files
        .read_view()
        .unwrap()
        .expect("zone selected a file publisher");
    assert!(latest.metadata("/files/implicit").unwrap().is_none());
    assert!(latest.is_implicit_directory("/files/implicit").unwrap());
    assert!(!before.is_implicit_directory("/files/implicit").unwrap());
    assert!(!latest.is_implicit_directory("/files/imp").unwrap());
    let paths = [file, "/alias/implicit", "/files/imp", child, file].map(String::from);
    let grouped = kernel.try_stat_batch(&paths, "files").unwrap();
    for (path, item) in paths.iter().zip(&grouped) {
        let point = kernel.try_stat(path, "files").unwrap();
        let project = |s: &kernel::kernel::StatResult| {
            (s.path.clone(), s.gen, s.is_directory, s.content_id.clone())
        };
        assert_eq!(point.as_ref().map(project), item.as_ref().map(project));
    }
    assert!(grouped[1].as_ref().unwrap().is_directory);
    assert!(grouped[2].is_none());
    assert_eq!(
        grouped[3].as_ref().unwrap().content_id,
        child_write.content_id
    );

    let changing = "/files/other";
    kernel.install_mount_metastore(
        Kernel::canonical_mount_key("/files", "files"),
        Arc::new(ZoneMetaStore::new_with_subtree(
            zone.consensus_node().clone(),
            manager.runtime_handle(),
            "/files".into(),
            "/replacement".into(),
        )),
    );
    for error in [
        kernel.try_stat(changing, "files").err().unwrap(),
        kernel
            .try_stat_batch(&[alias.into(), changing.into()], "files")
            .err()
            .unwrap(),
    ] {
        assert!(
            error.to_string().contains("file mount is changing"),
            "{error}"
        );
    }
    let refused = KernelSyscall::sys_read(&kernel, changing, &ctx, 0, 0)
        .err()
        .expect("operation must refuse a mismatched file mount");
    assert!(
        refused.to_string().contains("file mount is changing"),
        "{refused}"
    );
    let refused = KernelSyscall::sys_write(&kernel, changing, &ctx, b"wrong authority", 0)
        .err()
        .expect("operation must refuse a mismatched file mount");
    assert!(
        refused.to_string().contains("file mount is changing"),
        "{refused}"
    );
    let mixed = kernel.sys_write(
        &[
            WriteRequest {
                path: changing.into(),
                content: b"wrong authority".to_vec(),
                offset: 0,
            },
            WriteRequest {
                path: "/alias/unchanged-mount".into(),
                content: b"ok".to_vec(),
                offset: 0,
            },
        ],
        &ctx,
    );
    assert!(mixed[0]
        .as_ref()
        .err()
        .expect("operation must refuse a mismatched file mount")
        .to_string()
        .contains("file mount is changing"));
    assert!(mixed[1].as_ref().unwrap().hit);
    let mixed = kernel.sys_read(
        &[
            ReadRequest {
                path: changing.into(),
                offset: 0,
                len: None,
                timeout_ms: 0,
            },
            ReadRequest {
                path: "/alias/other".into(),
                offset: 0,
                len: None,
                timeout_ms: 0,
            },
        ],
        &ctx,
    );
    assert!(mixed[0]
        .as_ref()
        .err()
        .expect("mismatched mount read")
        .to_string()
        .contains("file mount is changing"));
    assert_eq!(
        mixed[1].as_ref().unwrap().data.as_deref(),
        Some(b"other".as_slice())
    );
    assert_eq!(read("/alias/other"), b"other");
}
