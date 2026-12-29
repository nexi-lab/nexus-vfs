//! Mount a target in a separately placed parent through an unrelated control member.
#[cfg(feature = "http-api")]
#[path = "mounted_file_grants.rs"]
mod grants;

#[path = "consecutive_mounts.rs"]
mod consecutive;

use crate::raft_member::provision_agent_auth;

use super::{common, published_mount, Member};
use kernel::kernel::vfs_proto::{
    zone_mount_request, zone_status_response::Presence, BatchReadItemRequest, PhysicalMountParent,
    PhysicalMountTarget, ReadFromDeviceRequest, ReadRequest,
};
use lib::transport_primitives::{
    create_node_channel, ClientConfig as ChannelConfig, SharedTlsConfig,
};
use nexus_raft::transport::{
    generate_zone_ca,
    proto::{
        raft_query, raft_query_response, zone_api_service_client::ZoneApiServiceClient,
        QueryRequest, RaftQuery,
    },
    ClientConfig, MountAuthority, RaftApiClient,
};
use std::{num::NonZeroU64, time::Duration};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unrelated_ingress_locates_exact_mount_identities() {
    let budget = Duration::from_secs(45);
    let tmp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [a, b, c] = [61, 62, 63].map(|id| Member::new(tmp.path(), id, &ca, &key));
    let bin = common::bin();
    let _a = a.start(bin, "sharedzone", budget).await;
    for member in [&b, &c] {
        std::fs::remove_file(member.data.join("tls/ca-key.pem")).unwrap();
        common::declare_voter(&member.identity, "sharedzone");
    }
    let _b = b.discover(bin, &a, budget).await;
    let _c = c.discover(bin, &a, budget).await;
    let mut ids = Vec::new();
    for (member, label) in [(&a, "a"), (&b, "b")] {
        member
            .operator(budget)
            .await
            .zone_create("library", &format!("new-{label}"), "")
            .await
            .unwrap();
        let mut group = crate::elected_zone(&member.data, member.port(), "library").await;
        ids.push((
            group.get_mount_parent().await.unwrap().unwrap(),
            group
                .mount_identity(nexus_raft::transport::MountAuthority::Target, None)
                .await
                .unwrap()
                .unwrap(),
        ));
    }
    assert_ne!(ids[0].0, ids[1].0);
    assert_ne!(ids[0].1, ids[1].1);
    for (parent, target) in &ids {
        for (cmd, field, id) in [
            ("mount-parent", "parent_id", parent),
            ("mount-target", "target_id", target),
        ] {
            let result = c.inspect_zone(bin, cmd, "library", Some(*id));
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let data: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
            assert_eq!(data[field], id.to_string());
        }
    }
    // The original parent owns its own namesake of the requested target.
    // A journal-bound transfer must still reach B's volume.
    let mut advertiser = a.operator(budget).await;
    advertiser
        .zone_create("catalog", "create-catalog", "")
        .await
        .unwrap();
    let parent = crate::elected_zone(&a.data, a.port(), "catalog")
        .await
        .get_mount_parent()
        .await
        .unwrap()
        .unwrap();
    let receipt = c
        .operator(budget)
        .await
        .zone_mount_target(
            zone_mount_request::Parent::ParentNamespace(PhysicalMountParent {
                zone_id: "catalog".into(),
                parent_id: parent.to_string(),
            }),
            "/selected-library",
            zone_mount_request::Target::TargetVolume(PhysicalMountTarget {
                zone_id: "library".into(),
                target_id: ids[1].1.to_string(),
            }),
            "select-b-despite-local-namesake",
            "",
        )
        .await
        .expect("the parent must grant the original remote target");
    assert_eq!(receipt.outcome, "MOUNTED");
    assert_eq!(receipt.mount.unwrap().i_links_count, 1);
    let absent = c.inspect_zone(bin, "mount-target", "library", Some(uuid::Uuid::new_v4()));
    assert!(!absent.status.success() && absent.stdout.is_empty());
    let unqualified = c.inspect_zone(bin, "mount-target", "library", None);
    assert!(!unqualified.status.success() && unqualified.stdout.is_empty());
    assert_eq!(
        c.operator(budget)
            .await
            .zone_status("library", "")
            .await
            .unwrap()
            .presence,
        Presence::LocalNotFound as i32
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_parent_member_reads_a_published_file_without_hosting_its_volume() {
    read_published_library(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_parent_member_reads_the_original_volume_even_when_it_hosts_a_namesake() {
    read_published_library(true).await;
}

async fn assert_ordinary_agent(files: &mut common::Vfs) {
    let denied = files.stat("/__sys__/kernel", "").await.unwrap();
    assert!(
        denied.is_error,
        "the fixture must authenticate the mTLS caller as an ordinary agent"
    );
}

async fn read_published_library(local_namesake: bool) {
    let budget = Duration::from_secs(60);
    let tmp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [publisher, reader] = [51, 52].map(|id| Member::new(tmp.path(), id, &ca, &key));
    let bin = common::bin();
    provision_agent_auth([&publisher, &reader]);
    drop(publisher.start(bin, "sharedzone", budget).await);
    let agent = publisher.mint_agent("library-reader");
    let _publisher = publisher.start(bin, "sharedzone", budget).await;
    let mut operator = publisher.operator(budget).await;
    operator
        .zone_create("library", "new-library", "")
        .await
        .unwrap();
    crate::elected_zone(&publisher.data, publisher.port(), "library").await;
    let slot = "/agents/books";
    let op = "publish-books";
    let mount = operator
        .zone_mount("sharedzone", slot, "library", op, "")
        .await
        .unwrap();
    assert_eq!(mount.outcome, "MOUNTED");
    let path = "/agents/books/ledger";
    let body = b"original library on the publisher";
    let mut source = publisher.connect_agent(&agent, budget).await;
    assert_ordinary_agent(&mut source).await;
    source.write_file(path, body, "").await.unwrap();
    assert_eq!(source.stat(path, "").await.unwrap().zone_id, "library");
    assert_eq!(source.read_file(path, "").await.unwrap(), body);

    std::fs::remove_file(reader.data.join("tls/ca-key.pem")).unwrap();
    common::declare_voter(&reader.identity, "sharedzone");
    let _reader = reader.discover(bin, &publisher, budget).await;
    let mut local = reader.operator(budget).await;
    assert_eq!(
        local.zone_status("library", "").await.unwrap().presence,
        Presence::LocalNotFound as i32
    );
    let record = local.get_zone_operation(op, "").await.unwrap();
    assert_eq!(record.status, "COMPLETED");
    assert_eq!(record.receipt.unwrap().mount, mount.mount);
    let config = ClientConfig {
        tls: SharedTlsConfig::new(Some(reader.tls.clone())),
        ..Default::default()
    };
    let mut parent = RaftApiClient::connect(&reader.endpoint(), config)
        .await
        .unwrap()
        .with_zone_id("sharedzone".into());
    tokio::time::timeout(budget, async {
        loop {
            let metadata = parent.get_metadata(slot, "sharedzone", false).await.unwrap();
            if matches!(metadata.result.and_then(|r| r.result), Some(raft_query_response::Result::GetMetadataResult(row)) if row.metadata.is_some()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }).await.expect("reader applies the published mount row");
    let mut files = reader.connect_agent(&agent, budget).await;
    assert_ordinary_agent(&mut files).await;
    let control = "/agents/reader-control";
    files.write_file(control, b"parent file", "").await.unwrap();
    assert_eq!(files.stat(control, "").await.unwrap().zone_id, "sharedzone");
    assert_eq!(files.read_file(control, "").await.unwrap(), b"parent file");
    if local_namesake {
        local
            .zone_create("library", "reader-library", "")
            .await
            .expect("create a second independent library on the reader");
        let mut other_volume = crate::elected_zone(&reader.data, reader.port(), "library").await;
        let mut original = crate::elected_zone(&publisher.data, publisher.port(), "library").await;
        assert!(other_volume.get_mount_target().await.unwrap().is_none());
        let other_id = other_volume
            .mount_identity(MountAuthority::Target, None)
            .await
            .unwrap()
            .unwrap();
        let original_id = original
            .mount_identity(MountAuthority::Target, None)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(original_id, other_id);
        assert_eq!(files.read_file(path, "").await.unwrap(), body);
        let alias = "/agents/local-books";
        local
            .zone_mount("sharedzone", alias, "library", "mount-reader-library", "")
            .await
            .expect("mount the reader's own volume under its separate alias");
        let other_path = format!("{alias}/ledger");
        let local_body = b"independent library on the reader";
        files.write_file(&other_path, local_body, "").await.unwrap();
        assert_eq!(files.read_file(&other_path, "").await.unwrap(), local_body);
        assert_eq!(source.read_file(path, "").await.unwrap(), body);
    }
    let replacement = body.to_ascii_uppercase();
    let mut first_generation = None;
    for expected in [body.as_slice(), replacement.as_slice()] {
        if first_generation.is_some() {
            source.write_file(path, expected, "").await.unwrap();
        }
        let stat = files.stat(path, "").await.unwrap();
        let read = files
            .rpc()
            .read(ReadRequest {
                path: path.into(),
                timeout_ms: 5000,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert!(stat.found && !stat.is_error, "{stat:?}");
        assert!(!read.is_error, "{read:?}");
        assert_eq!(stat.zone_id, "library");
        assert_eq!(stat.size, expected.len() as i64);
        assert_eq!(read.size, stat.size);
        assert_eq!(read.content.as_slice(), expected);
        assert_eq!(read.gen, stat.gen);
        if let Some(previous) = first_generation {
            assert!(
                read.gen > previous,
                "acknowledged overwrite must advance the generation"
            );
        }
        first_generation = Some(read.gen);
    }
    // Registrations stay with the members of the mounted zone, so this endpoint names none.
    let device = files
        .rpc()
        .read_from_device(ReadFromDeviceRequest {
            device_id: publisher.id,
            items: vec![BatchReadItemRequest {
                path: path.into(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .results;
    assert!(device[0].is_error && device[0].content.is_empty());
    let refusal: serde_json::Value = serde_json::from_slice(&device[0].error_payload).unwrap();
    assert_eq!(
        refusal["code"],
        contracts::RpcErrorCode::InvalidPath as i64,
        "{refusal}"
    );
    assert!(
        refusal["message"]
            .as_str()
            .is_some_and(|reason| reason.contains("published mount")),
        "{refusal}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unrelated_ingress_mounts_two_original_disjoint_groups() {
    mount_separate_groups(Ingress::Other).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parent_ingress_grants_and_releases_an_independent_target() {
    mount_separate_groups(Ingress::Parent).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn target_ingress_grants_and_releases_its_volume_in_an_independent_parent() {
    mount_separate_groups(Ingress::Target).await;
}

enum Ingress {
    Parent,
    Target,
    Other,
}

async fn expect_no_pending_transfer(
    parent: &Member,
    target_member: &Member,
    parent_id: uuid::Uuid,
    target_id: uuid::Uuid,
    operation: &str,
) {
    use nexus_raft::transport::proto::{
        queued_mount_transfer, zone_transport_service_client::ZoneTransportServiceClient,
        QueuedMountTransfer,
    };
    let work = QueuedMountTransfer {
        parent_zone: "catalog".into(),
        target_zone: "library".into(),
        parent_id: parent_id.as_bytes().to_vec(),
        target_id: target_id.as_bytes().to_vec(),
        sequence: 1,
        generation: 1,
        effect: Some(queued_mount_transfer::Effect::Grant(Vec::new())),
        journal_operation_id: Some(operation.into()),
    };
    for (caller, server, resolve) in [
        (parent, target_member, true),
        (target_member, parent, false),
    ] {
        let config = ChannelConfig {
            tls: Some(caller.tls.clone()),
            ..Default::default()
        };
        let channel = create_node_channel(
            &server.endpoint(),
            &config,
            NonZeroU64::new(server.id).unwrap(),
        )
        .await
        .unwrap();
        let mut peer = ZoneTransportServiceClient::new(channel);
        let error = if resolve {
            peer.resolve_mount_target(work.clone()).await.unwrap_err()
        } else {
            peer.confirm_queued_mount(work.clone()).await.unwrap_err()
        };
        assert_eq!(error.code(), tonic::Code::FailedPrecondition, "{error}");
        assert!(
            error.message().contains("pending namespace operation"),
            "{error}"
        );
    }
}

async fn mount_separate_groups(placement: Ingress) {
    let budget = Duration::from_secs(60);
    let tmp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [a, b, c] = [41, 42, 43].map(|id| Member::new(tmp.path(), id, &ca, &key));
    let bin = common::bin();
    let _a = a.start(bin, "sharedzone", budget).await;
    for m in [&b, &c] {
        std::fs::remove_file(m.data.join("tls/ca-key.pem")).unwrap();
        common::declare_voter(&m.identity, "sharedzone");
    }
    let target_daemon = b.discover(bin, &a, budget).await;
    let _c = c.discover(bin, &a, budget).await;
    for (member, zone) in [(&a, "catalog"), (&b, "library")] {
        let mut op = member.operator(budget).await;
        assert_eq!(
            op.zone_create(zone, &format!("create-{zone}"), "")
                .await
                .unwrap()
                .outcome,
            "CREATED"
        );
        crate::elected_zone(&member.data, member.port(), zone).await;
    }
    for (member, zone) in [
        (&a, "library"),
        (&b, "catalog"),
        (&c, "catalog"),
        (&c, "library"),
    ] {
        assert_eq!(
            member
                .operator(budget)
                .await
                .zone_status(zone, "")
                .await
                .unwrap()
                .presence,
            Presence::LocalNotFound as i32
        );
    }

    let config = ClientConfig {
        tls: SharedTlsConfig::new(Some(c.tls.clone())),
        ..Default::default()
    };
    let mut control = RaftApiClient::connect(&c.endpoint(), config)
        .await
        .unwrap()
        .with_zone_id(contracts::CONTROL_ZONE_ID.into());
    let membership = control.get_cluster_info().await.unwrap().config.unwrap();
    let routes: Vec<_> = membership
        .voters
        .into_iter()
        .chain(membership.learners)
        .collect();
    let tls = ChannelConfig {
        tls: Some(c.tls.clone()),
        ..Default::default()
    };
    let mut selected = Vec::new();
    for (peer, zone, query) in [
        (
            a.id,
            "catalog",
            raft_query::Query::GetMountParent(Default::default()),
        ),
        (
            b.id,
            "library",
            raft_query::Query::GetMountTarget(nexus_raft::transport::proto::GetMountTarget {
                include_founding: true,
                ..Default::default()
            }),
        ),
    ] {
        let route = routes
            .iter()
            .find(|r| r.id == peer)
            .expect("control member has an advertised route");
        let channel = create_node_channel(&route.address, &tls, NonZeroU64::new(peer).unwrap())
            .await
            .unwrap();
        let reply = ZoneApiServiceClient::new(channel)
            .query(QueryRequest {
                zone_id: zone.into(),
                read_from_leader: true,
                query: Some(RaftQuery { query: Some(query) }),
            })
            .await
            .unwrap()
            .into_inner();
        assert!(reply.success, "{reply:?}");
        let id = match reply.result.unwrap().result.unwrap() {
            raft_query_response::Result::MountParent(r) => r.parent_id.unwrap(),
            raft_query_response::Result::MountTarget(r) => r.target_id.unwrap(),
            other => panic!("unexpected observation: {other:?}"),
        };
        let id = uuid::Uuid::from_slice(&id).unwrap();
        assert!(!id.is_nil());
        selected.push(id);
    }
    let [parent, target]: [uuid::Uuid; 2] = selected.try_into().unwrap();
    eprintln!("Independent ingress confirmed catalog {parent} and library {target} through their separate quorums");
    if matches!(placement, Ingress::Other) {
        expect_no_pending_transfer(&a, &b, parent, target, "first-disjoint-mount").await;
    }
    let ingress = match placement {
        Ingress::Parent => &a,
        Ingress::Target => &b,
        Ingress::Other => &c,
    };
    let mut published = published_mount::connect(&b, &a, "catalog").await;
    if matches!(placement, Ingress::Other) {
        assert!(published
            .published_mount(parent, "/books", 1, target)
            .await
            .is_err());
    }
    let mut api = ingress.operator(budget).await;
    let mount = api
        .zone_mount_target(
            zone_mount_request::Parent::ParentNamespace(PhysicalMountParent {
                zone_id: "catalog".into(),
                parent_id: parent.to_string(),
            }),
            "/books",
            zone_mount_request::Target::TargetVolume(PhysicalMountTarget {
                zone_id: "library".into(),
                target_id: target.to_string(),
            }),
            "first-disjoint-mount",
            "",
        )
        .await;
    if mount.is_err() {
        let journal = api.get_zone_operation("first-disjoint-mount", "").await;
        eprintln!("Disjoint mount {mount:?}; control journal {journal:?}");
    }
    let receipt = mount.unwrap();
    assert_eq!(receipt.outcome, "MOUNTED");
    assert_eq!(receipt.mount.unwrap().i_links_count, 1);
    let first = if matches!(placement, Ingress::Other) {
        let outsider = Member::new(tmp.path(), 44, &ca, &key);
        Some(published_mount::check_grant(&mut published, &a, &c, &outsider, parent, target).await)
    } else {
        None
    };
    let owner = || {
        kernel::kernel::vfs_proto::zone_unmount_request::Parent::ParentNamespace(
            PhysicalMountParent {
                zone_id: "catalog".into(),
                parent_id: parent.to_string(),
            },
        )
    };
    // Lose the sole target voter after the grant. The third ingress can bind
    // the original generation but cannot acknowledge release until B returns.
    let _target = if !matches!(placement, Ingress::Other) {
        target_daemon
    } else {
        drop(target_daemon);
        let error = api
            .zone_unmount(owner(), "/books", "release-disjoint-mount", "")
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable, "{error}");
        let pending = api
            .get_zone_operation("release-disjoint-mount", "")
            .await
            .unwrap();
        assert_eq!(pending.status, "PENDING");
        let restarted = b.discover(bin, &a, budget).await;
        crate::elected_zone(&b.data, b.port(), "library").await;
        restarted
    };
    let release = api
        .zone_unmount(owner(), "/books", "release-disjoint-mount", "")
        .await
        .unwrap();
    assert_eq!(release.outcome, "UNMOUNTED");
    assert_eq!(release.mount.unwrap().i_links_count, 0);
    let replay = c
        .operator(budget)
        .await
        .zone_unmount(owner(), "/books", "release-disjoint-mount", "")
        .await
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.mount.unwrap().i_links_count, 0);
    if let Some(first) = first {
        expect_no_pending_transfer(&a, &b, parent, target, "first-disjoint-mount").await;
        assert!(published
            .published_mount(parent, "/books", first, target)
            .await
            .is_err());
        api.zone_mount_target(
            zone_mount_request::Parent::ParentNamespace(PhysicalMountParent {
                zone_id: "catalog".into(),
                parent_id: parent.to_string(),
            }),
            "/books",
            zone_mount_request::Target::TargetVolume(PhysicalMountTarget {
                zone_id: "library".into(),
                target_id: target.to_string(),
            }),
            "republish-disjoint-mount",
            "",
        )
        .await
        .unwrap();
        assert!(published
            .published_mount(parent, "/books", first, target)
            .await
            .is_err());
        let next = published_mount::generation(&a, parent, "catalog", "/books").await;
        assert_ne!(next, first);
        assert_eq!(
            published
                .published_mount(parent, "/books", next, target)
                .await
                .unwrap()
                .subtree,
            "/"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_parent_only_member_stats_a_file_through_its_own_alias() {
    use kernel::kernel::vfs_proto::{
        nexus_vfs_service_client::NexusVfsServiceClient, MountedPathRequest,
    };
    let budget = crate::BUDGET;
    let tmp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [parent, target, outsider] = [61, 62, 63].map(|id| Member::new(tmp.path(), id, &ca, &key));
    let bin = common::bin();
    provision_agent_auth([&parent, &target]);
    drop(parent.start(bin, "sharedzone", budget).await);
    let agent = parent.mint_agent("reader");
    let _parent = parent.start(bin, "sharedzone", budget).await;
    std::fs::remove_file(target.data.join("tls/ca-key.pem")).unwrap();
    common::declare_voter(&target.identity, "sharedzone");
    let _target = target.discover(bin, &parent, budget).await;
    for (member, name) in [(&parent, "catalog"), (&target, "library")] {
        let mut operator = member.operator(budget).await;
        operator
            .zone_create(name, &format!("create-{name}"), "")
            .await
            .unwrap();
        crate::elected_zone(&member.data, member.port(), name).await;
        crate::expose_agent_zone(&mut operator, name).await;
    }
    for (member, absent) in [(&parent, "library"), (&target, "catalog")] {
        assert_eq!(
            member
                .operator(budget)
                .await
                .zone_status(absent, "")
                .await
                .unwrap()
                .presence,
            Presence::LocalNotFound as i32
        );
    }
    let parent_id = crate::elected_zone(&parent.data, parent.port(), "catalog")
        .await
        .get_mount_parent()
        .await
        .unwrap()
        .unwrap();
    let target_id = crate::elected_zone(&target.data, target.port(), "library")
        .await
        .get_mount_target()
        .await
        .unwrap()
        .unwrap();
    let physical_parent = || PhysicalMountParent {
        zone_id: "catalog".into(),
        parent_id: parent_id.to_string(),
    };
    let volume = || {
        zone_mount_request::Target::TargetVolume(PhysicalMountTarget {
            zone_id: "library".into(),
            target_id: target_id.to_string(),
        })
    };
    let mut operator = parent.operator(budget).await;
    operator
        .zone_mount_target(
            zone_mount_request::Parent::ParentNamespace(physical_parent()),
            "/books",
            volume(),
            "shelve-books",
            "",
        )
        .await
        .unwrap();
    let data = b"edition one";
    let leaf = "first edition";
    let mut target_files = target.connect_agent(&agent, budget).await;
    assert_ordinary_agent(&mut target_files).await;
    target_files
        .write_file(&format!("/agents/library/{leaf}"), data, "")
        .await
        .unwrap();
    let mut files = parent.connect_agent(&agent, budget).await;
    assert_ordinary_agent(&mut files).await;
    let path = format!("/agents/catalog/books/{leaf}");
    let stat = files.stat(&path, "").await.unwrap();
    assert!(stat.found && !stat.is_error, "{stat:?}");
    assert_eq!(
        (stat.path.as_str(), stat.zone_id.as_str(), stat.size),
        (path.as_str(), "library", data.len() as i64)
    );
    assert_eq!(files.read_file(&path, "").await.unwrap(), data);
    let ranges = files
        .rpc()
        .batch_read(kernel::kernel::vfs_proto::BatchReadRequest {
            items: [(1, Some(4)), (3, Some(0)), (128, None)]
                .into_iter()
                .map(
                    |(offset, length)| kernel::kernel::vfs_proto::BatchReadItemRequest {
                        path: path.clone(),
                        offset,
                        length,
                    },
                )
                .collect(),
            auth_token: String::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .results;
    assert_eq!(ranges.len(), 3);
    for (item, expected) in ranges.iter().zip([&data[1..5], &data[..0], &data[..0]]) {
        assert!(!item.is_error, "{item:?}");
        assert_eq!(item.content, expected);
    }
    let catalog_file = "/agents/catalog/edition";
    files
        .write_file(catalog_file, b"parent edition", "")
        .await
        .unwrap();
    // The parent lists its own directory, the mount another member serves
    // included: the mount has an owning zone, and its policy admits the name.
    let listed = files.readdir_names("/agents/catalog", "").await.unwrap();
    for name in ["edition", "books"] {
        assert!(
            listed.iter().any(|entry| entry.ends_with(name)),
            "{name} in {listed:?}"
        );
    }
    for (link, destination) in [
        ("index", catalog_file),
        ("catalog", "/agents/catalog"),
        ("loop", "/agents/catalog/books/loop"),
    ] {
        let reply = target_files
            .rpc()
            .setattr(kernel::kernel::vfs_proto::SetattrRequest {
                path: format!("/agents/library/{link}"),
                entry_type: i32::from(kernel::meta_store::DT_LINK),
                link_target: Some(destination.into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!reply.is_error, "{reply:?}");
    }
    for path in [
        "/agents/catalog/books/index",
        "/agents/catalog/books/catalog/edition",
    ] {
        assert_eq!(files.read_file(path, "").await.unwrap(), b"parent edition");
    }
    assert!(files
        .read_file("/agents/catalog/books/loop", "")
        .await
        .is_err());
    let ambiguous = "/agents/catalog//books/first edition";
    // The spelling is refused as a spelling. An answer that says the mount is
    // served elsewhere would invite the caller to ask again.
    let refused = files.stat(ambiguous, "").await.unwrap();
    assert!(refused.is_error && !refused.found);
    let refusal = String::from_utf8_lossy(&refused.error_payload).into_owned();
    assert!(refusal.contains("invalid path"), "{refusal}");
    let unread = files.read_file(ambiguous, "").await.unwrap_err();
    assert!(unread.contains("invalid path"), "{unread}");
    let missing = files
        .stat("/agents/catalog/books/missing", "")
        .await
        .unwrap();
    assert!(!missing.is_error && !missing.found, "{missing:?}");
    let generation = published_mount::generation(&parent, parent_id, "catalog", "/books").await;
    let request = MountedPathRequest {
        expected_owner_zone: "library".into(),
        stat_reply_budget: 0,
        visited: Vec::new(),
        parent_zone: "catalog".into(),
        parent_id: parent_id.into_bytes().into(),
        slot: "/books".into(),
        target_zone: "library".into(),
        target_id: target_id.into_bytes().into(),
        generation,
        surface: "/agents/catalog/books".into(),
        relative: leaf.into(),
        agent_certificate_der: ::pem::parse(&agent.cert_pem).unwrap().into_contents(),
    };
    for caller in [&parent, &outsider] {
        let config = ChannelConfig {
            tls: Some(caller.tls.clone()),
            ..Default::default()
        };
        let channel = create_node_channel(
            &target.endpoint(),
            &config,
            NonZeroU64::new(target.id).unwrap(),
        )
        .await
        .unwrap();
        let mut relay = NexusVfsServiceClient::new(channel);
        if caller.id == outsider.id {
            assert_eq!(
                relay
                    .stat_mounted_file(request.clone())
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::PermissionDenied
            );
        } else {
            let mut revisited = request.clone();
            revisited
                .visited
                .push(kernel::kernel::vfs_proto::PublishedMountSlot {
                    parent_id: request.parent_id.clone(),
                    slot: request.slot.clone(),
                });
            assert_eq!(
                relay
                    .resolve_mounted_file_owner(revisited)
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::FailedPrecondition
            );
            let mut wrong_owner = request.clone();
            wrong_owner.expected_owner_zone = "catalog".into();
            assert_eq!(
                relay
                    .stat_mounted_file(wrong_owner.clone())
                    .await
                    .unwrap_err()
                    .code(),
                tonic::Code::FailedPrecondition
            );
            let read = kernel::kernel::vfs_proto::MountedFileReadRequest {
                source: Some(wrong_owner),
                response_budget: 1024,
                ..Default::default()
            };
            assert_eq!(
                relay.read_mounted_file(read).await.unwrap_err().code(),
                tonic::Code::FailedPrecondition
            );
            let mut stale = request.clone();
            stale.generation += 1;
            assert!(relay.stat_mounted_file(stale).await.is_err());
            let mut invalid = request.clone();
            invalid.agent_certificate_der =
                ::pem::parse(&parent.tls.cert_pem).unwrap().into_contents();
            assert_eq!(
                relay.stat_mounted_file(invalid).await.unwrap_err().code(),
                tonic::Code::Unauthenticated
            );

            // The owner lookup and the observation are separate RPCs. Replace the
            // grant between them, keeping the spelling, volume, owner and bytes.
            for (hint, budget) in [
                ("", 0),
                ("catalog", 4096),
                ("library", 0),
                ("library", 1),
                ("library", 4096),
            ] {
                let mut lookup = request.clone();
                lookup.expected_owner_zone = hint.into();
                lookup.stat_reply_budget = budget;
                let owner = relay
                    .resolve_mounted_file_owner(lookup)
                    .await
                    .unwrap()
                    .into_inner();
                assert_eq!(owner.zone, "library");
                if hint == owner.zone && budget == 4096 {
                    let stat = owner.stat.unwrap();
                    assert!(stat.found && !stat.is_error);
                    assert_eq!(stat.path, path);
                    assert_eq!(stat.size as usize, data.len());
                } else {
                    assert!(owner.stat.is_none());
                }
            }
            operator
                .zone_unmount(
                    kernel::kernel::vfs_proto::zone_unmount_request::Parent::ParentNamespace(
                        physical_parent(),
                    ),
                    "/books",
                    "unshelve-books",
                    "",
                )
                .await
                .unwrap();
            operator
                .zone_mount_target(
                    zone_mount_request::Parent::ParentNamespace(physical_parent()),
                    "/books",
                    volume(),
                    "reshelve-books",
                    "",
                )
                .await
                .unwrap();
            let current =
                published_mount::generation(&parent, parent_id, "catalog", "/books").await;
            assert_ne!(current, generation);
            let mut lookup = request.clone();
            lookup.expected_owner_zone = "library".into();
            lookup.stat_reply_budget = 4096;
            assert!(relay.resolve_mounted_file_owner(lookup).await.is_err());
            assert!(relay.stat_mounted_file(request.clone()).await.is_err());
            assert!(relay
                .read_mounted_file(kernel::kernel::vfs_proto::MountedFileReadRequest {
                    source: Some(request.clone()),
                    response_budget: 1024,
                    ..Default::default()
                })
                .await
                .is_err());
            assert_eq!(files.read_file(&path, "").await.unwrap(), data);
            let stat = files.stat(&path, "").await.unwrap();
            assert!(stat.found && !stat.is_error, "{stat:?}");
        }
    }
}
