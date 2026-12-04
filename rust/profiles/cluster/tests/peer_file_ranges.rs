//! Ordinary mounted reads through the authenticated peer transport.
mod common;

use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::sync::Arc;
use std::time::Duration;

use backends::storage::path_local::PathLocalBackend;
use kernel::kernel::convenience::{KernelConvenience, MountOptions};
use kernel::kernel::{Kernel, OperationContext, ReadRequest};
use kernel::meta_store::{FileMetadata, LocalMetaStore, MetaStore, DT_REG};
use nexus_raft::blob_fetcher_handler::KernelBlobFetcher;
use nexus_raft::transport::{generate_node_cert, generate_zone_ca};
use nexus_raft::zone_manager::TlsFiles;
use nexus_raft::ZoneManager;
use transport::peer_blob::PeerBlobClient;

#[test]
fn one_byte_of_a_remote_file_can_be_read_across_the_message_size_limit() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let endpoint = format!("127.0.0.1:{}", common::free_port());
    let (ca, ca_key) = generate_zone_ca("root").unwrap();
    common::write_tls_bundle(root, 1, &ca, &ca_key, "");
    let tls = root.join("tls");
    let manager = ZoneManager::with_node_id(
        "peer-file-range",
        1,
        root.join("raft").to_str().unwrap(),
        vec![],
        &endpoint,
        Some(TlsFiles {
            cert_path: tls.join("node.pem"),
            key_path: tls.join("node-key.pem"),
            ca_path: tls.join("ca.pem"),
            ca_key_path: None,
            join_token_hash: None,
        }),
        Some(format!("https://{endpoint}")),
        None,
    )
    .unwrap();
    let zone = "library";
    let replica = manager.create_zone(zone).unwrap();
    assert!(replica.wait_for_leader(Duration::from_secs(15)));
    let owner = Arc::new(Kernel::new());
    owner.set_self_address(&endpoint);
    let reader = Kernel::new();
    let mounted_reader = Kernel::new();
    mounted_reader.set_self_address("reader:2126");
    let ctx = OperationContext::new("reader", zone, true, None, true);
    let disk = root.join("books");
    let local = Arc::new(PathLocalBackend::new(&disk, false).unwrap());
    let metadata = Arc::new(LocalMetaStore::open(&root.join("files.redb")).unwrap());
    owner
        .mount(
            "/",
            MountOptions::new(&ctx, "path-local")
                .with_zone(zone)
                .with_backend(local)
                .with_metastore(metadata.clone()),
        )
        .unwrap();
    reader.vfs_router_arc().add_mount("/", zone, None, false);
    reader.install_mount_metastore(Kernel::canonical_mount_key("/", zone), metadata.clone());
    let reader_disk = root.join("reader-books");
    mounted_reader
        .mount(
            "/",
            MountOptions::new(&ctx, "path-local")
                .with_zone(zone)
                .with_backend(Arc::new(
                    PathLocalBackend::new(&reader_disk, false).unwrap(),
                ))
                .with_metastore(metadata.clone()),
        )
        .unwrap();
    *manager.blob_fetcher_slot().write() = Some(Arc::new(KernelBlobFetcher::new(owner.clone())));
    let (cert, key) = generate_node_cert(2, "root", &ca, &ca_key, &[], None).unwrap();
    let peer = PeerBlobClient::new(reader.runtime().handle().clone());
    peer.install_tls_config(lib::transport_primitives::TlsConfig {
        ca_pem: ca,
        cert_pem: cert,
        key_pem: key,
    });
    let peer = Arc::new(peer);
    reader.set_peer_client(peer.clone());
    mounted_reader.set_peer_client(peer);

    for size in [1024_u64, contracts::MAX_GRPC_MESSAGE_BYTES as u64] {
        let filename = format!("book-{size}");
        let path = format!("/{filename}");
        let mut file = File::create(disk.join(&filename)).unwrap();
        file.write_all(b"ABC").unwrap();
        file.seek(SeekFrom::Start(size - 1)).unwrap();
        file.write_all(b"Z").unwrap();
        drop(file);
        let mut namesake = File::create(reader_disk.join(&filename)).unwrap();
        namesake.write_all(b"xyz").unwrap();
        namesake.seek(SeekFrom::Start(size - 1)).unwrap();
        namesake.write_all(b"!").unwrap();
        drop(namesake);
        metadata
            .put(
                &path,
                FileMetadata {
                    path: path.clone(),
                    entry_type: DT_REG,
                    size,
                    zone_id: Some(zone.into()),
                    content_id: Some(filename),
                    last_writer_address: Some(endpoint.clone()),
                    ..Default::default()
                },
            )
            .unwrap();
        let requests = [ReadRequest {
            path: path.clone(),
            offset: size - 1,
            len: Some(1),
            timeout_ms: 0,
        }];
        for (site, kernel) in [
            ("origin", owner.as_ref()),
            ("peer", &reader),
            ("peer with another disk", &mounted_reader),
        ] {
            let item = kernel
                .sys_read(&requests, &ctx)
                .pop()
                .unwrap()
                .unwrap_or_else(|error| {
                    panic!("{site} one-byte read of {size}-byte file: {error}")
                });
            assert_eq!(
                item.data.as_deref(),
                Some(b"Z".as_slice()),
                "{site}: {size}"
            );
            let ranges = [
                (1, Some(2), b"BC".as_slice()),
                (2, Some(0), b"".as_slice()),
                (size - 1, None, b"Z".as_slice()),
                (size, Some(u64::MAX), b"".as_slice()),
                (u64::MAX, None, b"".as_slice()),
            ];
            let batch = ranges.map(|(offset, len, _)| ReadRequest {
                path: path.clone(),
                offset,
                len,
                timeout_ms: 0,
            });
            for (item, (offset, len, expected)) in
                kernel.sys_read(&batch, &ctx).into_iter().zip(ranges)
            {
                assert_eq!(
                    item.unwrap().data.as_deref(),
                    Some(expected),
                    "{site}, size={size}, offset={offset}, len={len:?}"
                );
            }
        }
        let tail = contracts::FileRange {
            offset: size - 1,
            length: Some(1),
        };
        assert_eq!(
            owner.read_local_zone_file_range(zone, &path, tail).unwrap(),
            b"Z"
        );
        assert!(mounted_reader
            .read_local_zone_file_range(zone, &path, tail)
            .is_err());
        if size == 1024 {
            assert_eq!(
                owner.read_local_zone_content(zone, &path).unwrap().len(),
                1024
            );
            assert!(mounted_reader.read_local_zone_content(zone, &path).is_err());
        }
    }
}
