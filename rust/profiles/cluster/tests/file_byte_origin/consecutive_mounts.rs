//! One ordinary path crossing two separately hosted physical mounts.
use super::{
    common, generate_zone_ca, provision_agent_auth, zone_mount_request, Member,
    PhysicalMountParent, PhysicalMountTarget,
};
use crate::BUDGET;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reader_follows_two_consecutive_remote_mounts_to_the_original_file() {
    let tmp = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let [a, b, c] = [61, 62, 63].map(|id| Member::new(tmp.path(), id, &ca, &key));
    provision_agent_auth([&a, &b, &c]);
    let bin = common::bin();
    drop(a.start(bin, "sharedzone", BUDGET).await);
    let agent = a.mint_agent("reader");
    #[cfg(feature = "http-api")]
    let (http, grants) = {
        let http = format!("127.0.0.1:{}", common::free_port());
        let grants = super::grants::FileGrants::new(&a, &http);
        (http, grants)
    };
    let _a = a.start(bin, "sharedzone", BUDGET).await;
    for member in [&b, &c] {
        std::fs::remove_file(member.data.join("tls/ca-key.pem")).unwrap();
        common::declare_voter(&member.identity, "sharedzone");
    }
    let _b = b.discover(bin, &a, BUDGET).await;
    let _c = c.discover(bin, &a, BUDGET).await;

    let endpoints = [a.endpoint(), b.endpoint(), c.endpoint()];
    crate::voting::await_endpoints(
        "sharedzone",
        BUDGET,
        endpoints.iter().cloned().collect(),
        endpoints.to_vec(),
        nexus_raft::transport::ClientConfig {
            tls: lib::transport_primitives::SharedTlsConfig::new(Some(a.tls.clone())),
            ..Default::default()
        },
    )
    .await;
    let mut zones = Vec::new();
    for (member, name) in [(&a, "catalog"), (&b, "library"), (&c, "editions")] {
        let mut operator = member.operator(BUDGET).await;
        operator
            .zone_create(name, &format!("create-{name}"), "")
            .await
            .unwrap();
        let mut group = crate::elected_zone(&member.data, member.port(), name).await;
        zones.push((
            group.get_mount_parent().await.unwrap().unwrap(),
            group.get_mount_target().await.unwrap().unwrap(),
        ));
        operator
            .zone_mount(
                "sharedzone",
                &format!("/agents/{name}"),
                name,
                &format!("root-{name}"),
                "",
            )
            .await
            .unwrap();
    }
    for (owner, parent, slot, target, parent_id, target_id) in [
        (&b, "library", "/series", "editions", zones[1].0, zones[2].1),
        (&a, "catalog", "/books", "library", zones[0].0, zones[1].1),
        (
            &b,
            "library",
            "/redirect/series",
            "editions",
            zones[1].0,
            zones[2].1,
        ),
    ] {
        let reply = owner
            .operator(BUDGET)
            .await
            .zone_mount_target(
                zone_mount_request::Parent::ParentNamespace(PhysicalMountParent {
                    zone_id: parent.into(),
                    parent_id: parent_id.to_string(),
                }),
                slot,
                zone_mount_request::Target::TargetVolume(PhysicalMountTarget {
                    zone_id: target.into(),
                    target_id: target_id.to_string(),
                }),
                &format!(
                    "{parent}-to-{target}-{}",
                    slot.trim_matches('/').replace('/', "-")
                ),
                "",
            )
            .await
            .unwrap();
        assert_eq!(reply.outcome, "MOUNTED");
    }
    let bytes = b"independently hosted third volume";
    let mut writer = c.connect_agent(&agent, BUDGET).await;
    writer
        .write_file("/agents/editions/ledger", bytes, "")
        .await
        .unwrap();
    for (member, path) in [
        (&c, "/agents/editions/ledger"),
        (&b, "/agents/library/series/ledger"),
        (&a, "/agents/catalog/books/series/ledger"),
    ] {
        let mut files = member.connect_agent(&agent, BUDGET).await;
        let stat = files.stat(path, "").await;
        let read = files.read_file(path, "").await;
        assert!(
            matches!(&stat, Ok(row) if row.found && !row.is_error && row.zone_id == "editions" && row.path == path),
            "{path}: {stat:?}; Read: {read:?}"
        );
        assert_eq!(read.unwrap(), bytes);
    }
    let mut ingress = a.connect_agent(&agent, BUDGET).await;
    let mut middle = b.connect_agent(&agent, BUDGET).await;
    ingress
        .write_file(
            "/agents/catalog/local/series/ledger",
            b"original ingress",
            "",
        )
        .await
        .unwrap();
    for (client, name, destination) in [
        (
            &mut writer,
            "/agents/editions/index",
            "/agents/catalog/local/series/ledger",
        ),
        (
            &mut middle,
            "/agents/library/shortcut",
            "/agents/catalog/local",
        ),
    ] {
        let reply = client
            .rpc()
            .setattr(kernel::kernel::vfs_proto::SetattrRequest {
                path: name.into(),
                entry_type: i32::from(kernel::meta_store::DT_LINK),
                link_target: Some(destination.into()),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!reply.is_error, "{reply:?}");
    }
    let protected = middle
        .rpc()
        .setattr(kernel::kernel::vfs_proto::SetattrRequest {
            path: "/agents/library/redirect".into(),
            entry_type: i32::from(kernel::meta_store::DT_LINK),
            link_target: Some("/agents/catalog/local".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        protected.is_error,
        "a link cannot replace a committed mount's ancestor"
    );
    assert_eq!(
        ingress
            .read_file("/agents/catalog/books/redirect/series/ledger", "")
            .await
            .unwrap(),
        bytes
    );
    for path in [
        "/agents/catalog/books/series/index",
        "/agents/catalog/books/shortcut/series/ledger",
    ] {
        assert_eq!(
            ingress.read_file(path, "").await.unwrap(),
            b"original ingress"
        );
    }
    let range = ingress
        .rpc()
        .batch_read(kernel::kernel::vfs_proto::BatchReadRequest {
            items: (1..=2)
                .map(|offset| kernel::kernel::vfs_proto::BatchReadItemRequest {
                    path: "/agents/catalog/books/series/ledger".into(),
                    offset,
                    length: Some(3),
                })
                .collect(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .results;
    assert_eq!(range.len(), 2);
    for (item, offset) in range.iter().zip(1..=2) {
        assert!(
            !item.is_error && item.content == bytes[offset..offset + 3],
            "{item:?}"
        );
    }

    #[cfg(feature = "http-api")]
    {
        drop(_b);
        let mut b = b;
        b.env = vec![
            ("NEXUS_REBAC_ENABLED", "true".into()),
            ("NEXUS_HTTP_ADDR", http),
        ];
        let _middle = b.discover(bin, &a, BUDGET).await;
        crate::elected_zone(&b.data, b.port(), "library").await;
        let path = "/agents/catalog/books/series/ledger";
        grants
            .update(reqwest::Method::POST, "library", "reader", path)
            .await;
        let stat = ingress.stat(path, "").await.unwrap();
        assert!(stat.is_error && !stat.found, "{stat:?}");
        let error: serde_json::Value = serde_json::from_slice(&stat.error_payload).unwrap();
        assert_eq!(
            error["code"],
            contracts::RpcErrorCode::PermissionError as i32
        );
        assert!(ingress.read_file(path, "").await.is_err());
        grants
            .update(reqwest::Method::POST, "editions", "reader", path)
            .await;
        assert_eq!(ingress.read_file(path, "").await.unwrap(), bytes);
    }
}
