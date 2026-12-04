//! Byte ownership on ordinary zone mounts and content-addressed stores.
mod common;

use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_zone_backed_by_each_nodes_root_reads_from_the_last_writer() {
    use common::{free_port, Daemon, Vfs};
    use kernel::kernel::vfs_proto::{
        nexus_vfs_service_client::NexusVfsServiceClient, BatchReadItemRequest, BatchReadRequest,
        StatRequest,
    };

    let state = tempfile::tempdir().unwrap();
    let budget = Duration::from_secs(60);
    let founder_port = free_port();
    let founder_addr = format!("127.0.0.1:{founder_port}");
    let start = |name: &str, addr: &str, is_founder: bool| {
        let dir = state.path().join(name);
        let data = dir.join("data");
        let identity = dir.join("identity");
        let disk = dir.join("disk");
        let mut args = vec!["--bind-addr", addr, "--root-path", disk.to_str().unwrap()];
        let mut env = vec![
            ("NEXUS_DATA_DIR", data.to_str().unwrap()),
            ("NEXUS_IDENTITY_DIR", identity.to_str().unwrap()),
            ("NEXUS_ADVERTISE_ADDR", addr),
            ("NEXUS_NO_TLS", "true"),
            ("NEXUS_INSECURE_NO_AUTH", "true"),
            ("RUST_LOG", common::LOG_FILTER),
        ];
        if is_founder {
            args.extend([
                "--cluster-init",
                "library",
                "--cluster-init-mount",
                "/shared=library",
            ]);
        } else {
            env.push(("NEXUS_PEERS", &founder_addr));
        }
        Daemon::spawn(&args, &env)
    };
    let mut founder = start("founder", &founder_addr, true);
    founder.wait_ready(budget).await.unwrap();
    let reader_port = free_port();
    let reader_addr = format!("127.0.0.1:{reader_port}");
    let mut peer = start("reader", &reader_addr, false);
    peer.wait_ready(budget).await.unwrap();
    let mut writer = Vfs::dial_ready(founder_port, budget).await;
    let mut reader = Vfs::dial_ready(reader_port, budget).await;
    let mut rpc = NexusVfsServiceClient::connect(format!("http://{reader_addr}"))
        .await
        .unwrap();
    let path = "/shared/ledger";
    let body = b"first disk";
    let namesake = b"other disk";
    writer.write_file(path, body, "").await.unwrap();
    let row = tokio::time::timeout(budget, async {
        loop {
            let row = rpc
                .stat(StatRequest {
                    path: path.into(),
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner();
            if row.found && row.last_writer_address == founder_addr {
                break row;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("reader observed the confirmed writer");
    let key = row.content_id.trim_start_matches('/');
    assert_eq!(key, "ledger");
    assert_eq!(
        std::fs::read(state.path().join("founder/disk").join(key)).unwrap(),
        body
    );
    assert_eq!(reader.read_file(path, "").await.unwrap(), body);
    let copy = state.path().join("reader/disk").join(key);
    std::fs::write(&copy, namesake).unwrap();
    assert_eq!(reader.read_file(path, "").await.unwrap(), body);
    let response = rpc
        .batch_read(BatchReadRequest {
            items: vec![BatchReadItemRequest {
                path: path.into(),
                offset: 1,
                length: Some(3),
            }],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.results.len(), 1);
    assert!(!response.results[0].is_error);
    assert_eq!(response.results[0].content, body[1..4]);
    assert_eq!(std::fs::read(copy).unwrap(), namesake);
}

#[cfg(feature = "driver-cas-local")]
mod content_addresses {
    use std::sync::Arc;

    use backends::storage::cas_local::CasLocalBackend;
    use kernel::abc::object_store::ObjectStore;
    use kernel::kernel::convenience::{KernelConvenience, MountOptions};
    use kernel::kernel::{Kernel, OperationContext, ReadRequest, WriteRequest};
    use kernel::meta_store::{LocalMetaStore, MetaStore};

    fn mount(
        address: &str,
        backend: Arc<dyn ObjectStore>,
        store: &Arc<LocalMetaStore>,
        ctx: &OperationContext,
    ) -> Kernel {
        let kernel = Kernel::new();
        kernel.set_self_address(address);
        kernel
            .mount(
                "/",
                MountOptions::new(ctx, backend.name())
                    .with_backend(backend.clone())
                    .with_metastore(store.clone()),
            )
            .unwrap();
        kernel
    }

    #[test]
    fn a_local_content_hash_serves_confirmed_bytes_when_the_writer_is_offline() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = OperationContext::new("reader", "root", true, None, true);
        let store = Arc::new(LocalMetaStore::in_memory().unwrap());
        let bytes = b"verified copy";
        let path = "/ledger";
        let first = Arc::new(CasLocalBackend::new(&dir.path().join("first"), false).unwrap());
        let writer = mount("writer:2126", first, &store, &ctx);
        let write = WriteRequest {
            path: path.into(),
            content: bytes.to_vec(),
            offset: 0,
        };
        writer.sys_write(&[write], &ctx).pop().unwrap().unwrap();
        let row = store.get(path).unwrap().unwrap();
        assert_eq!(row.last_writer_address.as_deref(), Some("writer:2126"));
        drop(writer);

        let second = Arc::new(CasLocalBackend::new(&dir.path().join("second"), false).unwrap());
        let copy = second.write_content(bytes, "", &ctx, 0).unwrap();
        assert_eq!(row.content_id.as_deref(), Some(copy.content_id.as_str()));
        let reader = mount("reader:2126", second, &store, &ctx);
        let request = ReadRequest {
            path: path.into(),
            offset: 2,
            len: Some(4),
            timeout_ms: 0,
        };
        let read = reader.sys_read(&[request], &ctx).pop().unwrap().unwrap();
        assert_eq!(read.data.unwrap(), bytes[2..6]);
        assert_eq!(
            reader.read_local_path_content(path, &ctx).unwrap().unwrap(),
            bytes
        );
        assert_eq!(reader.read_local_zone_content("root", path).unwrap(), bytes);
    }

    #[test]
    fn a_native_write_does_not_refer_to_an_unrelated_immutable_object_with_the_same_name() {
        use backends::storage::path_local::PathLocalBackend;
        let dir = tempfile::tempdir().unwrap();
        let ctx = OperationContext::new("reader", "root", true, None, true);
        let store = Arc::new(LocalMetaStore::in_memory().unwrap());
        let cas = Arc::new(CasLocalBackend::new(&dir.path().join("cas"), false).unwrap());
        let old = b"file from CAS";
        let confirmed = b"file from PAS";
        let independent = cas.write_content(old, "", &ctx, 0).unwrap();
        let path = format!("/{}", independent.content_id);

        let disk = Arc::new(PathLocalBackend::new(&dir.path().join("disk"), false).unwrap());
        let writer = mount("writer:2126", disk, &store, &ctx);
        let write = WriteRequest {
            path: path.clone(),
            content: confirmed.to_vec(),
            offset: 0,
        };
        writer.sys_write(&[write], &ctx).pop().unwrap().unwrap();
        let row = store.get(&path).unwrap().unwrap();
        assert_eq!(
            row.content_id.as_deref(),
            Some(independent.content_id.as_str())
        );
        assert_eq!(row.size, old.len() as u64);
        assert_eq!(row.last_writer_address.as_deref(), Some("writer:2126"));
        assert_eq!(
            std::fs::read(dir.path().join("disk").join(&independent.content_id)).unwrap(),
            confirmed
        );
        drop(writer);

        let reader = mount("reader:2126", cas, &store, &ctx);
        let request = ReadRequest {
            path: path.clone(),
            offset: 0,
            len: None,
            timeout_ms: 0,
        };
        let read = reader.sys_read(&[request], &ctx).pop().unwrap();
        if let Ok(read) = read {
            assert_eq!(
                read.data.unwrap(),
                confirmed,
                "the published write must determine successful bytes"
            );
        }
        assert!(reader.read_local_path_content(&path, &ctx).is_err());
        assert!(reader.read_local_zone_content("root", &path).is_err());
    }
}
