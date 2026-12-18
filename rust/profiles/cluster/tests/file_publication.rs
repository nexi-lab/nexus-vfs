use backends::storage::path_local::PathLocalBackend;
use kernel::abc::object_store::ObjectStore;
use kernel::kernel::{convenience::KernelConvenience, Kernel, OperationContext};
use nexus_raft::distributed_coordinator::{bootstrap_or_join_zone, RaftDistributedCoordinator};
use nexus_raft::raft::{
    file_publication_trials::{ImportManifest, Operation},
    Command, CommandResult,
};
use nexus_raft::transport::{generate_node_cert, generate_zone_ca, NodeAddress};
use nexus_raft::zone_manager::TlsFiles;
use nexus_raft::zone_meta_store::ZoneMetaStore;
use nexus_raft::ZoneManager;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_secs(30);

fn start(id: u64, data: &Path, addr: &str, tls: Option<TlsFiles>) -> Arc<ZoneManager> {
    start_at(id, data, addr, tls, addr)
}

fn start_at(
    id: u64,
    data: &Path,
    addr: &str,
    tls: Option<TlsFiles>,
    advertised: &str,
) -> Arc<ZoneManager> {
    let public = tls.as_ref().map(|_| format!("https://{advertised}"));
    let manager = ZoneManager::with_node_id(
        "file-publication",
        id,
        data.to_str().unwrap(),
        vec![],
        addr,
        tls,
        public,
        None,
    )
    .unwrap();
    // These tests exercise storage formats the previous release cannot read.
    manager.allow_storage_upgrade();
    manager.create_zone("root").unwrap();
    manager
        .runtime_handle()
        .block_on(
            manager
                .get_zone("root")
                .unwrap()
                .consensus_node()
                .campaign(),
        )
        .unwrap();
    manager
}

fn mount_kernel(manager: &Arc<ZoneManager>, address: &str, native: Option<&Path>) -> Arc<Kernel> {
    let backend = native
        .map(|path| Arc::new(PathLocalBackend::new(path, true).unwrap()) as Arc<dyn ObjectStore>);
    mount_kernel_with_backend(manager, address, backend)
}

fn mount_kernel_with_backend(
    manager: &Arc<ZoneManager>,
    address: &str,
    backend: Option<Arc<dyn ObjectStore>>,
) -> Arc<Kernel> {
    let kernel = Arc::new(Kernel::new());
    let router = kernel.vfs_router_arc();
    router.add_mount("/", "root", backend, false);
    let root = manager.get_zone("root").unwrap();
    router.install_metastore(
        &Kernel::canonical_mount_key("/", "root"),
        Arc::new(ZoneMetaStore::new(
            root.consensus_node(),
            manager.runtime_handle(),
            "/".into(),
        )),
    );
    Arc::new(RaftDistributedCoordinator::new()).install_with_kernel(
        manager.clone(),
        manager.runtime_handle(),
        address,
        &kernel,
        Arc::new(transport::federation::FederationClient::new(
            manager.runtime_handle(),
            None,
        )),
    );
    kernel
}

fn try_select_empty_zone(manager: &ZoneManager, name: &str) -> nexus_raft::raft::Result<()> {
    let zone = manager.get_zone(name).unwrap();
    manager.runtime_handle().block_on(async {
        let consensus = zone.consensus_node();
        consensus.enable_file_format().await?;
        let receipt = consensus
            .propose(Command::FileVersion(Operation::activate_publication(
                ImportManifest::default().digest(),
            )))
            .await?;
        assert!(
            matches!(receipt, CommandResult::Success | CommandResult::Value(_)),
            "{receipt:?}"
        );
        Ok(())
    })
}

fn select_empty_zone(manager: &ZoneManager, name: &str) {
    try_select_empty_zone(manager, name).unwrap();
}

#[test]
fn ordinary_mounts_open_the_selected_file_publisher_and_share_batch_views() {
    let data = tempfile::tempdir().unwrap();
    let address = "127.0.0.1:0";
    let manager = start(27, data.path(), address, None);
    for name in ["archive", "volumes"] {
        assert!(manager.create_zone(name).unwrap().wait_for_leader(DEADLINE));
        select_empty_zone(&manager, name);
        manager
            .mount_subtree("root", &format!("/{name}"), name, "/first", false)
            .unwrap();
    }
    let kernel = mount_kernel(&manager, address, None);
    let ctx = OperationContext::new("reader", "root", true, None, true);
    for name in ["archive", "volumes"] {
        let path = format!("/{name}/message");
        let data = b"selected body";
        let written = kernel.write(&path, &ctx, data, 0).unwrap();
        assert!(written.hit);
        assert_eq!(written.size, data.len() as u64);
        assert_eq!(
            kernel.read(&path, &ctx, 0, 0).unwrap().data.as_deref(),
            Some(data.as_slice())
        );
        let router = kernel.vfs_router_arc();
        let publisher = || {
            router
                .try_route(&path, "root")
                .unwrap()
                .unwrap()
                .file_publication
                .unwrap()
        };
        assert!(Arc::ptr_eq(&publisher(), &publisher()));
        let results = kernel.try_stat_batch(&vec![path; 64], "root").unwrap();
        assert_eq!(results.len(), 64);
        assert!(results
            .iter()
            .all(|s| s.as_ref().is_some_and(|s| s.size == data.len() as u64)));
    }
    manager.shutdown();
}

#[test]
fn published_ranges_share_a_generation_and_bound_cross_page_reads() {
    use kernel::kernel::ReadRequest;
    use nexus_raft::raft::file_publication_trials::PAGE;

    let data = tempfile::tempdir().unwrap();
    let address = "127.0.0.1:0";
    let manager = start(42, data.path(), address, None);
    assert!(manager
        .create_zone("library")
        .unwrap()
        .wait_for_leader(DEADLINE));
    select_empty_zone(&manager, "library");
    manager.mount("root", "/library", "library", false).unwrap();
    let kernel = mount_kernel(&manager, address, None);
    let ctx = OperationContext::new("reader", "root", true, None, true);
    let path = "/library/book";
    let bytes: Vec<u8> = (0..PAGE * 2 + 1).map(|i| (i % 251) as u8).collect();
    let written = kernel.write(path, &ctx, &bytes, 0).unwrap();
    assert!(written.hit);
    let tail = kernel
        .read(path, &ctx, 0, (bytes.len() - 2) as u64)
        .unwrap();
    assert_eq!(tail.data.as_deref(), Some(&bytes[bytes.len() - 2..]));
    assert_eq!(tail.content_id, written.content_id);
    let windows = [
        (PAGE as u64 - 1, Some(2), &bytes[PAGE - 1..PAGE + 1]),
        (PAGE as u64 - 1, Some(2), &bytes[PAGE - 1..PAGE + 1]),
        (PAGE as u64 * 2, Some(u64::MAX), &bytes[PAGE * 2..]),
        (1, Some(0), &bytes[0..0]),
        (u64::MAX, None, &bytes[0..0]),
    ];
    let reads: Vec<_> = windows
        .iter()
        .map(|&(offset, len, _)| ReadRequest {
            path: path.into(),
            offset,
            len,
            timeout_ms: 0,
        })
        .collect();
    kernel.set_read_batch_max_aggregate_bytes(3);
    let results = kernel.sys_read(&reads, &ctx);
    assert_eq!(results.len(), windows.len());
    for (row, (_, _, expected)) in results.into_iter().zip(windows) {
        let row = row.unwrap();
        assert_eq!(row.data.as_deref(), Some(expected));
        assert_eq!(row.content_id, written.content_id);
        assert_eq!(row.gen, tail.gen);
    }
    manager.shutdown();
}

#[test]
fn opened_file_view_keeps_its_subtree_and_generation_across_remount() {
    let data = tempfile::tempdir().unwrap();
    let address = "127.0.0.1:0";
    let manager = start(28, data.path(), address, None);
    assert!(manager
        .create_zone("library")
        .unwrap()
        .wait_for_leader(DEADLINE));
    select_empty_zone(&manager, "library");
    for (mount, subtree) in [("/shared", "/first"), ("/all", "/")] {
        manager
            .mount_subtree("root", mount, "library", subtree, false)
            .unwrap();
    }
    let kernel = mount_kernel(&manager, address, None);
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let public = "/shared/book";
    let canonical_alias = "/all/first/book";
    assert!(kernel.write(public, &ctx, b"first", 0).unwrap().hit);
    assert!(kernel.write("/all/book", &ctx, b"other", 0).unwrap().hit);
    let original = kernel.read(public, &ctx, 0, 0).unwrap();
    let route = kernel
        .vfs_router_arc()
        .try_route(public, "root")
        .unwrap()
        .unwrap();
    let view = route
        .file_publication
        .unwrap()
        .read_view()
        .unwrap()
        .unwrap();

    manager.unmount("root", "/shared").unwrap();
    manager
        .mount_subtree("root", "/shared", "library", "/", false)
        .unwrap();
    assert!(
        kernel
            .write(canonical_alias, &ctx, b"newer", 0)
            .unwrap()
            .hit
    );
    let current = kernel.read(canonical_alias, &ctx, 0, 0).unwrap();
    let other = kernel.read(public, &ctx, 0, 0).unwrap();
    assert_eq!(current.data.as_deref(), Some(b"newer".as_slice()));
    assert_eq!(current.gen, original.gen + 1);
    assert_eq!(other.data.as_deref(), Some(b"other".as_slice()));
    assert_eq!(other.gen, original.gen);
    assert_ne!(other.content_id, original.content_id);

    let held = view.metadata(public).unwrap().unwrap();
    assert_eq!(held.content_id, original.content_id);
    assert_eq!(held.gen, original.gen);
    assert_eq!(
        view.content(
            public,
            held.content_id.as_deref().unwrap(),
            contracts::FileRange::WHOLE
        )
        .unwrap(),
        b"first"
    );
    drop(view);
    manager.shutdown();
}

#[test]
fn preparing_members_preserves_native_reads_until_publication() {
    let data = tempfile::tempdir().unwrap();
    let disk = tempfile::tempdir().unwrap();
    let address = "127.0.0.1:0";
    let manager = start(42, data.path(), address, None);
    let group = manager.create_zone("volumes").unwrap();
    assert!(group.wait_for_leader(DEADLINE));
    manager
        .mount_subtree("root", "/shared", "volumes", "/first", false)
        .unwrap();
    let original = mount_kernel(&manager, address, Some(disk.path()));
    let ctx = OperationContext::new("reader", "root", true, None, true);
    let file = "/shared/ledger";
    let data = b"existing native contents";
    assert!(original.write(file, &ctx, data, 0).unwrap().hit);
    let check = |k: &Kernel| {
        assert_eq!(
            k.read(file, &ctx, 0, 0).unwrap().data.as_deref(),
            Some(data.as_slice())
        )
    };
    check(&original);
    let node = group.consensus_node();
    manager
        .runtime_handle()
        .block_on(node.enable_file_format())
        .unwrap();
    assert!(!manager
        .runtime_handle()
        .block_on(node.with_state_machine(|sm| sm.published_file_view().map(|view| view.is_some())))
        .unwrap());
    check(&original);
    check(&mount_kernel(&manager, address, Some(disk.path())));
    manager.shutdown();
}

#[path = "file_publication/import_origin.rs"]
mod import_origin;
#[path = "file_publication/import_reads.rs"]
mod import_reads;
#[path = "file_publication/learner_snapshot.rs"]
mod learner_snapshot;
#[path = "file_publication/namespace.rs"]
mod namespace;
#[path = "file_publication/native_export.rs"]
mod native_export;
#[path = "file_publication/native_retirement.rs"]
mod native_retirement;
#[path = "file_publication/ordinary_history.rs"]
mod ordinary_history;
#[path = "file_publication/overwrite_latency.rs"]
mod overwrite_latency;
#[path = "file_publication/publication_visibility.rs"]
mod publication_visibility;
#[path = "file_publication/read_barrier_latency.rs"]
mod read_barrier_latency;
#[path = "file_publication/reclamation.rs"]
mod reclamation;
#[path = "file_publication/recorded_restore.rs"]
mod recorded_restore;
#[path = "file_publication/rename.rs"]
mod rename;
#[path = "file_publication/workspace.rs"]
mod workspace;

fn member_tls_paths(dir: &Path) -> TlsFiles {
    TlsFiles {
        cert_path: dir.join("member.pem"),
        key_path: dir.join("member.key"),
        ca_path: dir.join("ca.pem"),
        ca_key_path: None,
        join_token_hash: None,
    }
}

fn member_credentials(name: &str, disks: &[tempfile::TempDir]) -> Vec<TlsFiles> {
    let (ca, signer) = generate_zone_ca(name).unwrap();
    disks
        .iter()
        .enumerate()
        .map(|(i, disk)| {
            let id = 41 + i as u64;
            let (cert, key) =
                generate_node_cert(id, name, &ca, &signer, &[], Some("member")).unwrap();
            let tls = member_tls_paths(disk.path());
            std::fs::write(&tls.cert_path, cert).unwrap();
            std::fs::write(&tls.key_path, key).unwrap();
            std::fs::write(&tls.ca_path, &ca).unwrap();
            tls
        })
        .collect()
}

fn start_voting_zone(
    name: &str,
    disks: &[tempfile::TempDir],
) -> (Vec<Arc<ZoneManager>>, Vec<String>, usize) {
    let listeners: Vec<_> = (0..disks.len())
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addresses: Vec<_> = listeners
        .iter()
        .map(|l| l.local_addr().unwrap().to_string())
        .collect();
    drop(listeners);
    let credentials = member_credentials(name, disks);
    let nodes: Vec<_> = disks
        .iter()
        .enumerate()
        .map(|(i, disk)| {
            start(
                41 + i as u64,
                disk.path(),
                &addresses[i],
                Some(credentials[i].clone()),
            )
        })
        .collect();
    let founder = &nodes[0];
    let storage = founder.create_zone(name).unwrap();
    founder
        .runtime_handle()
        .block_on(storage.consensus_node().campaign())
        .unwrap();
    for i in 1..nodes.len() {
        let seeds: Vec<_> = (0..i)
            .map(|peer| {
                NodeAddress::parse(&format!("{}@{}", 41 + peer, addresses[peer]), true).unwrap()
            })
            .collect();
        bootstrap_or_join_zone(
            &nodes[i],
            name,
            41 + i as u64,
            &addresses[i],
            &seeds,
            false,
            Some(3),
            false,
        )
        .unwrap();
    }
    let replicas: Vec<_> = nodes
        .iter()
        .map(|n| n.get_zone(name).unwrap().consensus_node())
        .collect();
    let members: Vec<_> = (41..41 + disks.len() as u64).collect();
    let started = Instant::now();
    let writer_index = loop {
        if let Some(i) = replicas.iter().position(|n| n.is_leader()) {
            let leader = &replicas[i];
            if replicas.iter().all(|n| {
                let mut voters = n.voters();
                voters.sort_unstable();
                voters == members && n.leader_id() == Some(leader.id()) && n.term() == leader.term()
            }) {
                break i;
            }
        }
        assert!(
            started.elapsed() < DEADLINE,
            "voters did not agree on membership and leader"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    (nodes, addresses, writer_index)
}

fn enable_voting_file_format(nodes: &[Arc<ZoneManager>], name: &str) -> usize {
    let started = Instant::now();
    loop {
        for (index, candidate) in nodes.iter().enumerate() {
            let member = candidate.get_zone(name).unwrap().consensus_node();
            if member.is_leader() {
                let prepared = candidate
                    .runtime_handle()
                    .block_on(member.enable_file_format());
                if matches!(prepared, Ok(CommandResult::Success)) {
                    return index;
                }
                assert!(
                    started.elapsed() < DEADLINE,
                    "reader preparation: {prepared:?}"
                );
            }
        }
        assert!(
            started.elapsed() < DEADLINE,
            "reader preparation did not commit"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn surviving_voters_serve_both_subtrees_and_accept_the_next_version() {
    let disks: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let name = "shared-storage";
    let (nodes, addresses, writer_index) = start_voting_zone(name, &disks);
    let endpoint = |i: usize| format!("https://{}", addresses[i]);
    let ctx = OperationContext::new("reader", "root", true, None, true);
    let cas_disk = tempfile::tempdir().unwrap();
    let cas = Arc::new(
        backends::storage::cas_local::CasLocalBackend::new(cas_disk.path(), false).unwrap(),
    );
    let old_bytes = b"file from CAS";
    let confirmed = b"file from PAS";
    let old = cas.write_content(old_bytes, "", &ctx, 0).unwrap();
    let key = format!("/{}", old.content_id);
    let source_disk = tempfile::tempdir().unwrap();
    let (_, imported) = import_origin::write_legacy_file(
        &nodes[writer_index],
        name,
        &addresses[writer_index],
        Arc::new(PathLocalBackend::new(source_disk.path(), false).unwrap()),
        &key,
        confirmed,
        &ctx,
    );
    let indexed_disk = tempfile::tempdir().unwrap();
    let (_, indexed) = import_origin::write_legacy_file(
        &nodes[writer_index],
        name,
        &addresses[writer_index],
        Arc::new(
            backends::storage::cas_local::CasLocalBackend::new(indexed_disk.path(), false).unwrap(),
        ),
        "/indexed",
        old_bytes,
        &ctx,
    );
    let node = nodes[writer_index].get_zone(name).unwrap().consensus_node();
    let runtime = nodes[writer_index].runtime_handle();
    enable_voting_file_format(&nodes, name);
    let imports = [imported, indexed];
    let manifest = import_origin::import_manifest(&imports);
    for operation in imports
        .into_iter()
        .map(Operation::ImportPage)
        .chain([Operation::activate_publication(manifest)])
    {
        let receipt = runtime
            .block_on(node.propose(Command::FileVersion(operation)))
            .unwrap();
        assert!(matches!(receipt, CommandResult::Success), "{receipt:?}");
    }
    drop(node);
    for manager in &nodes {
        manager
            .mount_subtree("root", "/legacy", name, "/", false)
            .unwrap();
        manager
            .mount_subtree("root", "/left", name, "/volumes/first", false)
            .unwrap();
        manager
            .mount_subtree("root", "/right", name, "/volumes/second", false)
            .unwrap();
    }
    let writer = mount_kernel(&nodes[writer_index], &addresses[writer_index], None);
    let left = "/left/ledger";
    let right = "/right/ledger";
    let first: Vec<_> = (0..310_107).map(|i| (i % 237) as u8).collect();
    assert!(writer.write(left, &ctx, &first, 0).unwrap().hit);
    let initial = writer
        .write(right, &ctx, b"before tracking", 0)
        .unwrap()
        .content_id;
    let owner_history = |i: usize| {
        let zone = nodes[i].get_zone(name).unwrap();
        nodes[i].runtime_handle().block_on(zone.file_history())
    };
    let published = owner_history(writer_index).unwrap().unwrap();
    let plain = published
        .changes_after(None, std::num::NonZeroU8::MAX)
        .unwrap()
        .into_iter()
        .find(|(_, change)| change.path == "/volumes/second/ledger")
        .unwrap()
        .0;
    drop(published);
    let transaction = *uuid::Uuid::now_v7().as_bytes();
    let file_view = |member: usize| {
        let store = nodes[member].get_zone(name).unwrap().consensus_node();
        nodes[member]
            .runtime_handle()
            .block_on(
                store.read_linearizable(|state| state.published_file_view().unwrap().unwrap()),
            )
            .unwrap()
    };
    let history = |member| file_view(member).journal_entries(&transaction).unwrap();
    let store = nodes[writer_index].get_zone(name).unwrap().consensus_node();
    let runtime = nodes[writer_index].runtime_handle();
    assert!(matches!(
        runtime
            .block_on(
                store.propose(Command::FileVersion(Operation::OpenParticipant(
                    transaction
                )))
            )
            .unwrap(),
        CommandResult::Success
    ));
    let file_owner = nexus_raft::raft::file_publication_trials::ReplicatedFiles(Arc::new(
        ZoneMetaStore::new_with_subtree(store, runtime, "/right".into(), "/volumes/second".into()),
    ));
    let tracked = file_owner
        .replace_file(
            kernel::meta_store::FileMetadata {
                path: right.into(),
                ..Default::default()
            },
            b"second volume",
            0,
            Some(transaction),
        )
        .unwrap();
    assert_eq!(tracked.previous.unwrap().content_id, initial);
    let [(record, _)] = file_view(writer_index)
        .journal_records(&transaction)
        .unwrap()
        .try_into()
        .unwrap();
    let acknowledged = history(writer_index);
    assert_eq!(acknowledged.len(), 1);
    let refused = vec![11; 5 * nexus_raft::raft::file_publication_trials::PAGE + 17];
    assert!(writer
        .write(&format!("{left}/child"), &ctx, &refused, 0)
        .is_err());
    let ticket = reclamation::reclaim_next_provisional(&nodes[writer_index], name).unwrap();
    assert_eq!(ticket.1, refused.len() as u64);
    nodes[writer_index].shutdown();
    assert!(TcpStream::connect_timeout(
        &addresses[writer_index].parse().unwrap(),
        Duration::from_millis(200)
    )
    .is_err());
    let started = Instant::now();
    let survivors: Vec<_> = (0..nodes.len()).filter(|&i| i != writer_index).collect();
    let leader = loop {
        if let Some(i) = survivors
            .iter()
            .copied()
            .find(|&i| nodes[i].get_zone(name).unwrap().is_leader())
        {
            break i;
        }
        assert!(
            started.elapsed() < DEADLINE,
            "surviving pair did not elect a leader"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    source_disk.close().unwrap();
    indexed_disk.close().unwrap();
    let survivor = mount_kernel_with_backend(&nodes[leader], &addresses[leader], Some(cas.clone()));
    let legacy_path = format!("/legacy{key}");
    let selected = survivor.try_stat(&legacy_path, "root").unwrap().unwrap();
    assert_eq!(
        selected.content_id.as_deref(),
        Some(old.content_id.as_str())
    );
    assert_eq!(
        selected.last_writer_address.as_deref(),
        Some(addresses[writer_index].as_str())
    );
    assert_eq!(cas.read_content(&old.content_id, &ctx).unwrap(), old_bytes);
    assert_eq!(
        survivor
            .read(&legacy_path, &ctx, 0, 0)
            .unwrap()
            .data
            .unwrap(),
        confirmed
    );
    assert_eq!(
        survivor.read_local_zone_content(name, &key).unwrap(),
        confirmed
    );
    let read = |kernel: &Kernel, path| kernel.read(path, &ctx, 0, 0).unwrap().data.unwrap();
    assert_eq!(read(&survivor, "/legacy/indexed"), old_bytes);
    assert_eq!(
        survivor.read_local_zone_content(name, "/indexed").unwrap(),
        old_bytes
    );
    assert_eq!(
        survivor
            .try_stat("/legacy/indexed", "root")
            .unwrap()
            .unwrap()
            .content_id,
        Some(old.content_id.clone())
    );
    assert_eq!(read(&survivor, left), first);
    assert_eq!(read(&survivor, right), b"second volume");
    assert_eq!(history(leader), acknowledged);
    assert_eq!(
        reclamation::reclaim_next_provisional(&nodes[leader], name),
        Some(ticket)
    );
    assert!(reclamation::reclaim_next_provisional(&nodes[leader], name).is_none());
    let rewrite = survivor.write(right, &ctx, b"majority rewrite", 0).unwrap();
    assert!(rewrite.hit);
    assert_eq!(rewrite.old_content_id, tracked.selected.content_id);
    let continued = history(leader);
    assert_eq!(continued.len(), 2);
    assert_eq!(continued[..1], acknowledged);
    assert_eq!(continued[1].path, "/volumes/second/ledger");
    assert_ne!(continued[1].event, continued[0].event);
    let content = |bytes: &[u8]| {
        use nexus_raft::transport::proto::nexus::core::FileMetadata;
        use prost::Message;
        FileMetadata::decode(bytes).unwrap().content_id
    };
    assert_eq!(continued[0].before.as_deref().map(content), initial);
    assert_eq!(
        continued[0].after.as_deref().map(content),
        rewrite.old_content_id
    );
    assert_eq!(
        continued[1].before.as_deref().map(content),
        rewrite.old_content_id
    );
    assert_eq!(
        continued[1].after.as_deref().map(content),
        rewrite.content_id
    );
    let list = survivor
        .sys_readdir_checked("/left", "root", true, Default::default())
        .unwrap();
    assert_eq!(list, vec![(left.to_owned(), kernel::meta_store::DT_REG)]);
    assert_eq!(
        survivor
            .sys_readdir_peer_dispatch("/left", "root", true)
            .unwrap(),
        list
    );
    assert!(survivor
        .sys_readdir_peer_dispatch("/left/absent", "root", true)
        .unwrap()
        .is_empty());
    let peer = survivors.into_iter().find(|&i| i != leader).unwrap();
    let fresh = mount_kernel(&nodes[peer], &addresses[peer], None);
    assert_eq!(read(&fresh, left), first);
    assert_eq!(read(&fresh, right), b"majority rewrite");
    nodes[peer].runtime_handle().block_on(async {
        use lib::transport_primitives::{create_channel, ClientConfig};
        use nexus_raft::transport::proto::{ReadBlobRequest, ReadZoneBlobRequest};

        let config = ClientConfig {
            tls: nodes[peer].registry().tls_config().unwrap(),
            ..Default::default()
        };
        let channel = create_channel(&endpoint(leader), &config).await.unwrap();
        let mut rpc = nexus_raft::transport::zone_api_client(channel);
        let large = rpc
            .read_zone_blob(ReadZoneBlobRequest {
                zone_id: name.into(),
                content_id: "/volumes/first/ledger".into(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(large.error.is_empty(), "{}", large.error);
        assert_eq!(large.content, first);
        let sibling = rpc
            .read_blob(ReadBlobRequest {
                content_id: right.into(),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(sibling.error.is_empty(), "{}", sibling.error);
        assert_eq!(sibling.content.as_slice(), b"majority rewrite");
    });

    use nexus_raft::raft::file_publication_trials::{journal::VersionSide, ReplicatedFiles};
    let owner = ReplicatedFiles(Arc::new(ZoneMetaStore::new_with_subtree(
        nodes[leader].get_zone(name).unwrap().consensus_node(),
        nodes[leader].runtime_handle(),
        "/right".into(),
        "/volumes/second".into(),
    )));
    for i in [leader, peer] {
        let history = owner_history(i).unwrap().unwrap();
        assert_eq!(
            history
                .body(
                    "/volumes/second/ledger",
                    &plain,
                    VersionSide::After,
                    0,
                    None
                )
                .unwrap()
                .as_deref(),
            Some(b"before tracking".as_slice())
        );
        let resumed = history
            .changes_after(Some(&plain), std::num::NonZeroU8::MIN)
            .unwrap();
        assert_eq!(resumed[0].0, record);
    }
    let recovered = owner
        .restore_recorded_body(right, transaction, record.clone(), VersionSide::Before)
        .unwrap();
    assert_eq!(recovered.selected.content_id, initial);
    assert_eq!(read(&survivor, right), b"before tracking");
    assert_eq!(read(&fresh, right), b"before tracking");
    nodes[peer].shutdown();
    assert!(TcpStream::connect_timeout(
        &addresses[peer].parse().unwrap(),
        Duration::from_millis(200)
    )
    .is_err());
    assert!(owner_history(leader).is_err());
    let minority_restore =
        owner.restore_recorded_body(right, transaction, record, VersionSide::After);
    assert!(
        minority_restore.is_err(),
        "a minority cannot select a historical body"
    );
    let minority = mount_kernel(&nodes[leader], &addresses[leader], None);
    assert!(matches!(
        minority.sys_readdir_checked("/left", "root", true, Default::default()),
        Err(kernel::kernel::KernelError::MetadataVisibility(_)
            | kernel::kernel::KernelError::WouldBlock(_))
    ));
    assert!(matches!(
        minority.sys_readdir_peer_dispatch("/left", "root", true),
        Err(kernel::kernel::KernelError::MetadataVisibility(_)
            | kernel::kernel::KernelError::WouldBlock(_))
    ));
    let failed_read = minority
        .read(left, &ctx, 0, 0)
        .err()
        .expect("a linearizable read needs quorum");
    assert!(
        matches!(
            failed_read,
            kernel::kernel::KernelError::MetadataVisibility(_)
                | kernel::kernel::KernelError::WouldBlock(_)
        ),
        "{failed_read:?}"
    );
    assert!(minority
        .write("/right/minority-only", &ctx, b"unconfirmed", 0)
        .is_err());
    nodes[leader].shutdown();
}

#[test]
fn running_native_mount_switches_only_after_its_manifest_commits() {
    use import_origin::{import_manifest, single_page};
    use nexus_raft::raft::StateMachine;

    let raft = tempfile::tempdir().unwrap();
    let disk = tempfile::tempdir().unwrap();
    let addr = "127.0.0.1:0";
    let manager = start(41, raft.path(), addr, None);
    let zone = manager.create_zone("library").unwrap();
    assert!(zone.wait_for_leader(DEADLINE));
    let node = zone.consensus_node();
    manager
        .mount_subtree("root", "/shared", "library", "/first", false)
        .unwrap();
    let host = mount_kernel(&manager, addr, Some(disk.path()));
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let public = "/shared/ledger";
    let key = "/first/ledger";
    let original = b"confirmed native file";
    let next = b"confirmed replicated rewrite";
    let retired = b"later physical modification";
    assert!(host.write(public, &ctx, original, 0).unwrap().hit);
    let route = host
        .vfs_router_arc()
        .try_route(public, "root")
        .unwrap()
        .unwrap();
    let physical = disk.path().join(route.backend_path.trim_start_matches('/'));
    assert_eq!(std::fs::read(&physical).unwrap(), original);
    let runtime = manager.runtime_handle();
    let old_image = runtime
        .block_on(node.with_state_machine(|sm| sm.ec_state_snapshot()))
        .unwrap();
    assert!(old_image
        .iter()
        .any(|command| matches!(command, Command::SetMetadata { key: old, .. } if old == key)));
    runtime.block_on(node.enable_file_format()).unwrap();
    let raw = runtime
        .block_on(node.read_linearizable(|sm| sm.get_metadata(key)))
        .unwrap()
        .unwrap()
        .unwrap();
    let source = single_page(key, raw, original.to_vec());
    let manifest = import_manifest(std::slice::from_ref(&source));
    let propose = |op| {
        runtime
            .block_on(node.propose(Command::FileVersion(op)))
            .unwrap()
    };
    assert!(matches!(
        propose(Operation::ImportPage(source)),
        CommandResult::Success
    ));
    assert_eq!(
        host.read(public, &ctx, 0, 0).unwrap().data.as_deref(),
        Some(original.as_slice())
    );
    assert!(matches!(
        propose(Operation::activate_publication(manifest)),
        CommandResult::Success
    ));
    std::fs::write(&physical, retired).unwrap();
    let read = |k: &Kernel| k.read(public, &ctx, 0, 0).unwrap().data.unwrap();
    assert_eq!(read(&host), original);
    let fresh = mount_kernel(&manager, addr, Some(disk.path()));
    assert_eq!(read(&fresh), original);
    assert!(host.write(public, &ctx, next, 0).unwrap().hit);
    assert_eq!(read(&fresh), next);
    assert_eq!(std::fs::read(&physical).unwrap(), retired);

    use nexus_raft::blob_fetcher::BlobFetcher;
    let peer = nexus_raft::blob_fetcher_handler::KernelBlobFetcher::new(fresh);
    assert_eq!(runtime.block_on(peer.read(public)).unwrap(), next);
    assert_eq!(
        runtime.block_on(peer.read_in_zone("library", key)).unwrap(),
        next
    );

    let deliver_old_image = || {
        for command in &old_image {
            assert!(matches!(
                runtime
                    .block_on(node.apply_ec_from_peer(command.clone(), 0))
                    .unwrap(),
                CommandResult::Success
            ));
        }
    };
    assert!(host.unlink(public, &ctx, false).unwrap().hit);
    deliver_old_image();
    assert!(host.try_stat(public, "root").unwrap().is_none());
    assert!(runtime
        .block_on(node.read_linearizable(|sm| sm.get_metadata(key)))
        .unwrap()
        .unwrap()
        .is_none());
    let recreated = b"new file at the original path";
    let receipt = host.write(public, &ctx, recreated, 0).unwrap();
    assert!(receipt.hit && receipt.is_new);
    deliver_old_image();
    assert_eq!(read(&host), recreated);
    assert_eq!(
        runtime.block_on(peer.read_in_zone("library", key)).unwrap(),
        recreated
    );
    manager.shutdown();
}

#[test]
fn concurrent_mounted_writers_report_the_actual_replaced_version_through_aliases() {
    use std::sync::Barrier;

    let data = tempfile::tempdir().unwrap();
    let manager = start(37, data.path(), "127.0.0.1:0", None);
    let group = "journal-data";
    assert!(manager
        .create_zone(group)
        .unwrap()
        .wait_for_leader(DEADLINE));
    select_empty_zone(&manager, group);
    for alias in ["/left", "/right"] {
        manager
            .mount_subtree("root", alias, group, "/shared", false)
            .unwrap();
    }
    let left = mount_kernel(&manager, "127.0.0.1:0", None);
    let right = mount_kernel(&manager, "127.0.0.1:0", None);
    let context = OperationContext::new("owner", "root", true, None, true);
    let mut current = left
        .write("/left/document", &context, b"initial", 0)
        .unwrap();
    assert!(current.hit && current.is_new);
    assert!(current.old_content_id.is_none());
    for generation in 0..8 {
        let first = format!("left revision {generation}");
        let second = format!("right revision {generation}");
        let ready = Barrier::new(2);
        let (a, b) = std::thread::scope(|s| {
            let concurrent = s.spawn(|| {
                ready.wait();
                left.write("/left/document", &context, first.as_bytes(), 0)
                    .unwrap()
            });
            ready.wait();
            let b = right
                .write("/right/document", &context, second.as_bytes(), 0)
                .unwrap();
            (concurrent.join().unwrap(), b)
        });
        let (first_ack, last_ack, visible) = if a.gen < b.gen {
            (a, b, second)
        } else {
            (b, a, first)
        };
        for (before, after) in [(&current, &first_ack), (&first_ack, &last_ack)] {
            assert!(after.hit && !after.is_new);
            assert_eq!(after.old_content_id, before.content_id);
            assert_eq!(after.old_size, Some(before.size));
            assert_eq!(after.old_version, Some(before.version));
            assert_eq!(after.gen, before.gen + 1);
        }
        for (kernel, path) in [(&left, "/left/document"), (&right, "/right/document")] {
            let read = kernel.read(path, &context, 0, 0).unwrap();
            assert_eq!(read.content_id, last_ack.content_id);
            assert_eq!(read.data.as_deref(), Some(visible.as_bytes()));
        }
        current = last_ack;
    }
    manager.shutdown();
}

#[test]
fn mounted_unlink_reports_the_version_removed_after_an_independent_writer() {
    use kernel::lock_manager::LockMode;
    let data = tempfile::tempdir().unwrap();
    let manager = start(38, data.path(), "127.0.0.1:0", None);
    let group = "journal-data";
    assert!(manager
        .create_zone(group)
        .unwrap()
        .wait_for_leader(DEADLINE));
    select_empty_zone(&manager, group);
    for alias in ["/left", "/right"] {
        manager
            .mount_subtree("root", alias, group, "/shared", false)
            .unwrap();
    }
    let left = mount_kernel(&manager, "127.0.0.1:0", None);
    let right = mount_kernel(&manager, "127.0.0.1:0", None);
    left.set_vfs_lock_timeout(30_000);
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let path = "/left/document";
    let alias = "/right/document";
    let locks = left.lock_manager_arc();
    for replace in [true, false] {
        let original = left.write(path, &ctx, b"first version", 0).unwrap();
        assert!(original.hit && original.is_new);
        let held = locks.blocking_acquire(path, LockMode::Write, 0);
        assert_ne!(held, 0);
        let initial = locks.contention_count();
        std::thread::scope(|scope| {
            let pending = scope.spawn(|| left.unlink(path, &ctx, false));
            let started = Instant::now();
            while locks.contention_count() == initial {
                if pending.is_finished() {
                    locks.do_release(held);
                    let early = pending.join().unwrap().unwrap();
                    panic!(
                        "unlink finished before the ordinary write lock: hit={}, content={:?}",
                        early.hit, early.content_id
                    );
                }
                assert!(
                    started.elapsed() < DEADLINE,
                    "unlink never reached the ordinary write lock"
                );
                std::thread::yield_now();
            }
            if replace {
                let replacement = right.write(alias, &ctx, b"new", 0).unwrap();
                assert_eq!(replacement.old_content_id, original.content_id);
                locks.do_release(held);
                let removed = pending.join().unwrap().unwrap();
                assert!(removed.hit);
                assert_eq!(removed.content_id, replacement.content_id);
                assert_eq!(removed.size, replacement.size);
            } else {
                let other = right.unlink(alias, &ctx, false).unwrap();
                assert!(other.hit && other.content_id == original.content_id);
                locks.do_release(held);
                assert!(!pending.join().unwrap().unwrap().hit);
            }
        });
        assert!(left.try_stat(path, "root").unwrap().is_none());
        assert!(right.try_stat(alias, "root").unwrap().is_none());
    }
    manager.shutdown();
}

#[test]
fn file_participant_journals_ordinary_mounted_writes_and_deletes_across_aliases() {
    use kernel::meta_store::FileMetadata;
    use nexus_raft::prelude::{FullStateMachine, StateMachine};
    use nexus_raft::raft::file_publication_trials::ReplicatedFiles;
    use nexus_raft::raft::{MembershipPolicy, StorageReaders};
    use nexus_raft::storage::RedbStore;
    use nexus_raft::transport::proto::nexus::core::FileMetadata as WireMetadata;
    use prost::Message;

    let directory = tempfile::tempdir().unwrap();
    let manager = start(39, directory.path(), "127.0.0.1:0", None);
    let group = "files";
    let zone = manager.create_zone(group).unwrap();
    assert!(zone.wait_for_leader(DEADLINE));
    select_empty_zone(&manager, group);
    let consensus = zone.consensus_node();
    let apply = |op| {
        manager
            .runtime_handle()
            .block_on(consensus.propose(Command::FileVersion(op)))
            .unwrap()
    };
    for alias in ["/left", "/right"] {
        manager
            .mount_subtree("root", alias, group, "/shared", false)
            .unwrap();
    }
    let left = mount_kernel(&manager, "127.0.0.1:0", None);
    let right = mount_kernel(&manager, "127.0.0.1:0", None);
    let env = OperationContext::new("owner", "root", true, None, true);
    let path = "/left/document";
    let alias = "/right/document";
    let original = left
        .write(path, &env, b"original", 0)
        .unwrap()
        .content_id
        .unwrap();

    let file_owner = ReplicatedFiles(Arc::new(ZoneMetaStore::new_with_subtree(
        consensus.clone(),
        manager.runtime_handle(),
        "/left".into(),
        "/shared".into(),
    )));
    let attributes = || FileMetadata {
        path: path.to_string(),
        ..Default::default()
    };
    let owner = *uuid::Uuid::now_v7().as_bytes();
    let competitor = *uuid::Uuid::now_v7().as_bytes();
    for id in [owner, competitor] {
        assert!(matches!(
            apply(Operation::OpenParticipant(id)),
            CommandResult::Success
        ));
    }
    let history = |id| {
        manager
            .runtime_handle()
            .block_on(
                consensus.read_linearizable(|state| state.published_file_view().unwrap().unwrap()),
            )
            .unwrap()
            .journal_entries(&id)
            .unwrap()
    };
    assert!(history(owner).is_empty());
    let mut expected = Vec::new();
    let record = |data: Option<&[u8]>| data.map(|v| WireMetadata::decode(v).unwrap().content_id);
    let first = file_owner
        .replace_file(attributes(), b"explicit", 0, Some(owner))
        .unwrap();
    assert_eq!(
        first.previous.unwrap().content_id.as_deref(),
        Some(original.as_str())
    );
    let first = first.selected.content_id.unwrap();
    expected.push((Some(original), Some(first.clone())));
    assert!(file_owner
        .replace_file(attributes(), b"rival", 0, Some(competitor))
        .is_err());
    assert!(file_owner.unlink_file(path, Some(competitor)).is_err());
    assert!(history(competitor).is_empty());
    let replacement = right
        .write(alias, &env, b"through the other mount", 0)
        .unwrap();
    assert_eq!(replacement.old_content_id, Some(first.clone()));
    let replacement = replacement.content_id.unwrap();
    expected.push((Some(first), Some(replacement.clone())));
    let unlink = left.unlink(path, &env, false).unwrap();
    assert!(unlink.hit && unlink.content_id.as_ref() == Some(&replacement));
    expected.push((Some(replacement), None));
    assert!(!right.unlink(alias, &env, false).unwrap().hit);
    // The name still belongs to this participant while its selected file is absent.
    let directory_image = WireMetadata {
        path: "/shared/document".into(),
        entry_type: kernel::meta_store::DT_DIR.into(),
        ..Default::default()
    }
    .encode_to_vec();
    let raw = |command| {
        manager
            .runtime_handle()
            .block_on(consensus.propose(command))
            .unwrap()
    };
    for command in [
        Command::SetMetadata {
            key: "/shared/document".into(),
            value: directory_image.clone(),
        },
        Command::CasSetMetadata {
            key: "/shared/document".into(),
            expected_version: 0,
            value: directory_image,
        },
        Command::DeleteMetadata {
            key: "/shared/document".into(),
        },
    ] {
        assert!(
            matches!(raw(command), CommandResult::Error(reason) if reason.contains("replicated file publication"))
        );
        assert!(left.try_stat(path, "root").unwrap().is_none());
    }
    assert!(file_owner
        .replace_file(attributes(), b"rival on absent name", 0, Some(competitor))
        .is_err());
    let created = right.write(alias, &env, b"recreated", 0).unwrap();
    assert!(created.is_new);
    expected.push((None, created.content_id.clone()));
    let entries = history(owner);
    assert_eq!(
        entries
            .iter()
            .map(|e| (record(e.before.as_deref()), record(e.after.as_deref())))
            .collect::<Vec<_>>(),
        expected
    );
    assert!(entries
        .iter()
        .all(|e| e.path == "/shared/document"
            && uuid::Uuid::from_bytes(e.event).get_version_num() == 7));
    assert_eq!(
        entries
            .iter()
            .map(|e| e.event)
            .collect::<std::collections::HashSet<_>>()
            .len(),
        entries.len()
    );

    let image = manager
        .runtime_handle()
        .block_on(consensus.read_linearizable(|state| state.snapshot().unwrap()))
        .unwrap();
    let db = RedbStore::open(directory.path().join("restored.redb")).unwrap();
    let mut cold = FullStateMachine::new(&db).unwrap();
    // The refused create above reached the group as its create-only command, so the
    // group selected that reader. A member receives the image with the readers the
    // group requires: its file format and metadata presence.
    cold.restore_snapshot_for_reader(
        &image,
        MembershipPolicy::Managed,
        StorageReaders {
            files: true,
            metadata_presence: true,
            ..Default::default()
        },
    )
    .unwrap();
    let view = cold.published_file_view().unwrap().unwrap();
    assert_eq!(view.journal_entries(&owner).unwrap(), entries);
    assert!(view.journal_entries(&competitor).unwrap().is_empty());
    let selected = created.content_id.unwrap();
    assert_eq!(view.file_body(&selected, 0, None).unwrap(), b"recreated");
    drop(view);
    for _ in 0..2 {
        assert!(matches!(
            apply(Operation::CommitParticipant(owner)),
            CommandResult::Success
        ));
    }
    assert!(matches!(
        apply(Operation::OpenParticipant(owner)),
        CommandResult::Error(_)
    ));
    assert!(file_owner
        .replace_file(attributes(), b"late", 0, Some(owner))
        .is_err());
    let next = file_owner
        .replace_file(attributes(), b"next", 0, Some(competitor))
        .unwrap();
    assert_eq!(next.previous.unwrap().content_id, Some(selected));
    assert_eq!(history(owner), entries);
    assert_eq!(history(competitor).len(), 1);
    assert_eq!(
        right.read(alias, &env, 0, 0).unwrap().data.as_deref(),
        Some(b"next".as_slice())
    );
    manager.shutdown();
}
