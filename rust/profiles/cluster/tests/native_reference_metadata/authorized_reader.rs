use super::{common, list, Daemon, DiskHost, Vfs, BUDGET};
use kernel::kernel::vfs_proto::{
    BatchReadItemRequest, BatchReadRequest, BatchStatRequest, ReadRequest,
};
use lib::transport_primitives::{
    create_node_channel, local_node_identity, ClientConfig, TlsConfig, TransportError,
};
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

async fn selected_client(
    port: u16,
    member: NonZeroU64,
    config: &ClientConfig,
) -> Result<Vfs, TransportError> {
    let endpoint = format!("https://127.0.0.1:{port}");
    create_node_channel(&endpoint, config, member)
        .await
        .map(Vfs::from_channel)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires an enrolled peer and a signed native connector"]
async fn two_enrolled_members_register_their_disks_and_preserve_the_agent_grants() {
    let mut disks = enroll_reader(true, &[DIRECTORY, REPORT]).await;
    for (disk, bytes) in disks.iter().zip([b"red".as_slice(), b"blue"]) {
        std::fs::write(disk.host.disk.join("report"), bytes).unwrap();
    }
    for disk in &mut disks {
        wait_for_report(&mut disk.client).await;
        let stat = disk.client.stat(REPORT, "").await.unwrap();
        assert!(stat.is_error && !stat.found);
        let read = disk
            .client
            .rpc()
            .read(ReadRequest {
                path: REPORT.into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert!(read.is_error && read.content.is_empty());
        let batch = disk
            .client
            .rpc()
            .batch_read(BatchReadRequest {
                items: vec![BatchReadItemRequest {
                    path: REPORT.into(),
                    ..Default::default()
                }],
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        let [item] = &batch.results[..] else {
            panic!("missing batch read result")
        };
        assert!(item.is_error && item.content.is_empty());
        for payload in [
            &stat.error_payload,
            &read.error_payload,
            &item.error_payload,
        ] {
            assert_name_conflict(payload);
        }
        let status = disk
            .client
            .rpc()
            .batch_stat(BatchStatRequest {
                paths: vec![REPORT.into()],
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    }
    let parked = disks[0].host.root.path().join("detached");
    std::fs::rename(&disks[0].host.disk, &parked).unwrap();
    for disk in &mut disks {
        let status = disk
            .client
            .rpc()
            .batch_stat(BatchStatRequest {
                paths: vec![REPORT.into()],
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable);
    }
    std::fs::rename(parked, &disks[0].host.disk).unwrap();
    for disk in &mut disks {
        let stat = disk.client.stat(REPORT, "").await.unwrap();
        assert!(stat.is_error && !stat.found);
        assert_name_conflict(&stat.error_payload);
    }
    std::fs::remove_file(disks[0].host.disk.join("report")).unwrap();
    for disk in &mut disks {
        assert_eq!(disk.client.read_file(REPORT, "").await.unwrap(), b"blue");
    }
    verify_registrations(disks).await;
}

pub(super) struct EnrolledDisk {
    daemon: Daemon,
    pub(super) host: DiskHost,
    pub(super) client: Vfs,
    pub(super) member: NonZeroU64,
    agent_der: Vec<u8>,
}

const DIRECTORY: &str = "/agents/files";
const REPORT: &str = "/agents/files/report";

#[path = "authorized_reader/shared_file_stat.rs"]
mod shared_file_stat;

#[path = "authorized_reader/device_files.rs"]
pub(super) mod device_files;

#[path = "authorized_reader/selected_file.rs"]
mod selected_file;

impl DiskHost {
    fn with_identity<T>(&self, action: impl FnOnce(&[(&str, &str)]) -> T) -> T {
        super::with_host_env(self.root.path(), self.address(), action)
    }

    pub(super) async fn start_founder(&self, qualified: bool, http: &str) -> (Daemon, String) {
        let (ok, token, error) = self.with_identity(|env| common::cli(env, &["enroll-token"]));
        assert!(ok, "create fixture enrollment token: {error}");
        let settings = [
            ("NEXUS_HTTP_ADDR", http),
            ("NEXUS_REBAC_ENABLED", "true"),
            ("NEXUS_ACCEPT_ENROLLMENTS", "true"),
        ];
        if qualified {
            let mut bootstrap = self.start(None, &settings);
            bootstrap
                .wait_for_log("VFS data plane ready", BUDGET)
                .await
                .unwrap();
            drop(bootstrap);
            let tls = self.root.path().join("data/tls");
            self.enable_founder_file_format(Some(nexus_raft::zone_manager::TlsFiles {
                cert_path: tls.join("node.pem"),
                key_path: tls.join("node-key.pem"),
                ca_path: tls.join("ca.pem"),
                ca_key_path: None,
                join_token_hash: None,
            }))
            .await;
        }
        let mut daemon = self.start(None, &settings);
        daemon
            .wait_for_log("VFS data plane ready", BUDGET)
            .await
            .unwrap();
        if qualified {
            daemon
                .wait_for_log("native mount registration confirmed", BUDGET)
                .await
                .unwrap();
        }
        (daemon, token.trim().into())
    }

    pub(super) async fn join_founder(
        &self,
        founder: &str,
        invitation: &str,
        qualified: bool,
    ) -> Daemon {
        let (ok, _, _) =
            self.with_identity(|env| common::cli(env, &["enroll", founder, invitation]));
        assert!(ok, "enroll the second member with the founder");
        let http = format!("127.0.0.1:{}", common::free_port());
        let mut daemon = self.start(
            Some(founder),
            &[("NEXUS_HTTP_ADDR", &http), ("NEXUS_REBAC_ENABLED", "true")],
        );
        daemon
            .wait_for_log("VFS data plane ready", BUDGET)
            .await
            .unwrap();
        if qualified {
            daemon
                .wait_for_log("native mount registration confirmed", BUDGET)
                .await
                .unwrap();
        }
        daemon
    }

    pub(super) fn reader_credential(&self) -> lib::transport_primitives::LoadedCredential {
        common::agent_credential(&self.reader_bundle())
    }

    fn reader_bundle(&self) -> std::path::PathBuf {
        self.with_identity(|env| common::mint_agent_cert(env, "native-reader"))
    }

    pub(super) async fn grant_reader(&self, http: &str, grants: &[&str]) {
        let (ok, admin, error) = self.with_identity(|env| {
            common::cli(
                env,
                &[
                    "auth",
                    "mint",
                    "--subject-type",
                    "user",
                    "--subject-id",
                    "volume-operator",
                    "--admin",
                ],
            )
        });
        assert!(ok, "mint policy administrator: {error}");
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(BUDGET)
            .build()
            .unwrap();
        for name in grants {
            client.post(format!("http://{http}/v2/rebac/tuples")).bearer_auth(admin.trim())
                .json(&serde_json::json!({"zone":"library", "subject_type":"agent", "subject_id":"native-reader", "object_type":"file", "object_id":name, "relation":"viewer"}))
                .send().await.unwrap().error_for_status().unwrap();
        }
    }
}

pub(super) async fn assert_read_denied(client: &mut Vfs, path: &str) {
    let denied = client.stat(path, "").await.unwrap();
    assert!(denied.is_error);
    let envelope: serde_json::Value = serde_json::from_slice(&denied.error_payload).unwrap();
    assert_eq!(
        envelope["code"],
        contracts::RpcErrorCode::PermissionError as i32
    );
    let read = client
        .rpc()
        .read(ReadRequest {
            path: path.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(read.is_error && read.content.is_empty());
    let envelope: serde_json::Value = serde_json::from_slice(&read.error_payload).unwrap();
    assert_eq!(
        envelope["code"],
        contracts::RpcErrorCode::PermissionError as i32
    );
}

/// Both endpoints authenticate the same agent. Grants are applied through the founder.
pub(super) async fn enroll_reader(qualify_sources: bool, grants: &[&str]) -> [EnrolledDisk; 2] {
    enroll_reader_with_bundle(qualify_sources, grants).await.0
}

pub(super) async fn enroll_reader_with_bundle(
    qualify_sources: bool,
    grants: &[&str],
) -> ([EnrolledDisk; 2], std::path::PathBuf) {
    let first = DiskHost::new();
    let second = DiskHost::new();
    let http = format!("127.0.0.1:{}", common::free_port());
    let (origin, token) = first.start_founder(qualify_sources, &http).await;
    let peer = second
        .join_founder(&first.address().to_string(), &token, qualify_sources)
        .await;
    let bundle = first.reader_bundle();
    let grant = common::agent_credential(&bundle);
    let [left_id, right_id] = [&first, &second].map(|host| {
        let cert = std::fs::read(host.root.path().join("data/tls/node.pem")).unwrap();
        NonZeroU64::new(local_node_identity(&cert, &grant.ca_pem).unwrap().node_id).unwrap()
    });
    assert_ne!(left_id, right_id);
    let agent_der =
        lib::transport_primitives::first_certificate_der(&grant.cert_pem, "reader").unwrap();
    let config = ClientConfig {
        tls: Some(TlsConfig {
            ca_pem: grant.ca_pem,
            cert_pem: grant.cert_pem,
            key_pem: grant.key_pem,
        }),
        ..Default::default()
    };
    let mut a = selected_client(first.port, left_id, &config).await.unwrap();
    let mut b = selected_client(second.port, right_id, &config)
        .await
        .unwrap();
    assert!(selected_client(first.port, right_id, &config)
        .await
        .is_err());
    assert!(selected_client(second.port, left_id, &config)
        .await
        .is_err());
    for (host, client) in [(&first, &mut a), (&second, &mut b)] {
        std::fs::write(host.disk.join("report"), b"before grant").unwrap();
        assert_read_denied(client, REPORT).await;
    }
    first.grant_reader(&http, grants).await;
    tokio::join!(
        wait_for_reader_grants(&mut a, grants),
        wait_for_reader_grants(&mut b, grants)
    );
    (
        [
            EnrolledDisk {
                daemon: origin,
                host: first,
                client: a,
                member: left_id,
                agent_der: agent_der.clone(),
            },
            EnrolledDisk {
                daemon: peer,
                host: second,
                client: b,
                member: right_id,
                agent_der,
            },
        ],
        bundle,
    )
}

pub(super) async fn wait_for_reader_grants(client: &mut Vfs, paths: &[&str]) {
    let until = Instant::now() + BUDGET;
    for path in paths {
        loop {
            let stat = client.stat(path, "").await.unwrap();
            if !stat.is_error {
                break;
            }
            let error: serde_json::Value = serde_json::from_slice(&stat.error_payload).unwrap();
            let code = error["code"].as_i64().unwrap();
            if code == contracts::RpcErrorCode::Conflict as i64 {
                // Two fixture disks may already export a file under this granted path.
                break;
            }
            assert_eq!(
                code,
                contracts::RpcErrorCode::PermissionError as i64,
                "{path}: {error}"
            );
            assert!(
                Instant::now() < until,
                "reader grant did not reach this endpoint for {path}: {error}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

pub(super) async fn verify_registrations(
    disks: [EnrolledDisk; 2],
) -> std::collections::BTreeMap<u64, kernel::abc::meta_store::NativeMountReceipt> {
    let members = disks.each_ref().map(|disk| disk.member.get());
    let mut applied = Vec::new();
    for disk in disks {
        drop(disk.client);
        disk.daemon.stop().await;
        let db =
            nexus_raft::prelude::RedbStore::open(disk.host.root.path().join("data/library/sm"))
                .unwrap();
        let state = nexus_raft::prelude::FullStateMachine::new(&db).unwrap();
        let exact = state.applied_native_sources(DIRECTORY).unwrap();
        for path in [DIRECTORY, "/agents/files/left-note"] {
            let covering = state
                .native_sources_covering(
                    Some("library"),
                    path,
                    kernel::abc::meta_store::NativeLookup::Directory,
                )
                .unwrap()
                .unwrap();
            assert_eq!(covering.root, DIRECTORY);
            assert_eq!(covering.members, exact);
        }
        applied.push(exact);
    }
    let [left, right] = <[_; 2]>::try_from(applied).unwrap();
    assert_eq!(left, right);
    assert_eq!(left.len(), members.len());
    for member in members {
        assert!(left.contains_key(&member));
    }
    left
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires two enrolled members and a signed native connector"]
async fn peer_list_identifies_the_selected_disk_and_distinguishes_empty_missing_and_unavailable() {
    let empty = "/agents/files/empty";
    let missing = "/agents/files/missing";
    let hidden = "/agents/files/private";
    let distinct = ["/agents/files/left-only", "/agents/files/right-only"];
    let nested = [
        "/agents/files/nested/from-left",
        "/agents/files/nested/from-right",
    ];
    let mut disks = enroll_reader(
        true,
        &[
            "/agents",
            DIRECTORY,
            REPORT,
            empty,
            missing,
            distinct[0],
            distinct[1],
            "/agents/files/nested",
            nested[0],
            nested[1],
            "/shared/agents",
            "/shared/agents/files",
            "/shared/agents/files/nested",
            "/shared/agents/files/nested/from-left",
            "/shared/agents/files/nested/from-right",
            "/agents/files/type-conflict",
        ],
    )
    .await;
    for (disk, file) in disks.iter().zip(nested) {
        std::fs::create_dir(disk.host.disk.join("nested")).unwrap();
        std::fs::write(
            disk.host
                .disk
                .join(file.strip_prefix("/agents/files/").unwrap()),
            b"nested",
        )
        .unwrap();
    }
    for (disk, name) in disks.iter().zip(distinct) {
        std::fs::write(
            disk.host.disk.join(name.rsplit('/').next().unwrap()),
            b"native",
        )
        .unwrap();
    }
    let mut observed = std::collections::BTreeMap::new();
    for disk in &mut disks {
        std::fs::create_dir(disk.host.disk.join("empty")).unwrap();
        std::fs::create_dir(disk.host.disk.join("missing")).unwrap();
        std::fs::create_dir(disk.host.disk.join("private")).unwrap();
        let until = Instant::now() + BUDGET;
        let root = loop {
            let root = list(&mut disk.client, DIRECTORY, Some("")).await;
            if root.entries.iter().any(|entry| entry.name == REPORT)
                && root.entries.iter().any(|entry| entry.name == empty)
                && root.entries.iter().any(|entry| entry.name == missing)
            {
                break root;
            }
            assert!(Instant::now() < until, "granted root: {root:?}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        std::fs::remove_dir(disk.host.disk.join("missing")).unwrap();
        assert!(!root.is_error);
        assert!(!root.entries.iter().any(|entry| entry.name == hidden));
        let client_relay = disk
            .client
            .rpc()
            .observe_native_directory(kernel::kernel::vfs_proto::NativeSourceRequest {
                zone: "library".into(),
                zone_path: DIRECTORY.into(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(client_relay.code(), tonic::Code::PermissionDenied);
        let root = root.native_directory.expect("registered local source");
        assert!(root.present);
        for (path, expected, relative) in [(empty, true, "empty"), (missing, false, "missing")] {
            let reply = list(&mut disk.client, path, Some(relative)).await;
            assert!(!reply.is_error && reply.entries.is_empty(), "{reply:?}");
            let observation = reply.native_directory.unwrap();
            assert_eq!(observation.present, expected);
            assert_eq!(observation.installation, root.installation);
            assert_eq!(observation.revision, root.revision);
        }
        let mismatch = list(&mut disk.client, empty, Some("different")).await;
        assert!(
            mismatch.is_error && mismatch.native_directory.is_none() && mismatch.entries.is_empty()
        );
        let denied = list(&mut disk.client, hidden, Some("private")).await;
        assert!(denied.is_error && denied.native_directory.is_none() && denied.entries.is_empty());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&denied.error_payload).unwrap()["code"],
            contracts::RpcErrorCode::PermissionError as i32
        );
        let ordinary = list(&mut disk.client, DIRECTORY, None).await;
        assert!(
            !ordinary.is_error && ordinary.native_directory.is_none(),
            "ordinary root: {ordinary:?}"
        );
        let parked = disk.host.root.path().join("parked");
        std::fs::rename(&disk.host.disk, &parked).unwrap();
        let unavailable = list(&mut disk.client, missing, Some("missing")).await;
        assert!(
            unavailable.is_error && unavailable.native_directory.is_none(),
            "{unavailable:?}"
        );
        for payload in [&unavailable.error_payload, &mismatch.error_payload] {
            assert_ne!(
                serde_json::from_slice::<serde_json::Value>(payload).unwrap()["code"],
                contracts::RpcErrorCode::FileNotFound as i32
            );
        }
        std::fs::rename(parked, &disk.host.disk).unwrap();
        observed.insert(disk.member.get(), root);
    }
    for disk in &mut disks {
        let until = Instant::now() + BUDGET;
        loop {
            let listing = list(&mut disk.client, DIRECTORY, None).await;
            let names: Vec<_> = listing
                .entries
                .iter()
                .map(|entry| entry.name.as_str())
                .collect();
            if distinct.iter().all(|name| names.contains(name)) {
                assert!(!listing.is_error && listing.native_directory.is_none());
                assert!(!names.contains(&hidden));
                break;
            }
            assert!(
                Instant::now() < until,
                "ordinary merged directory: {listing:?}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    for disk in &mut disks {
        for (start, expected) in [
            (DIRECTORY, nested),
            (
                "/shared/agents",
                [
                    "/shared/agents/files/nested/from-left",
                    "/shared/agents/files/nested/from-right",
                ],
            ),
        ] {
            let listing = disk
                .client
                .rpc()
                .readdir(kernel::kernel::vfs_proto::ReaddirRequest {
                    path: start.to_owned(),
                    recursive: true,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner();
            let names: Vec<_> = listing.entries.iter().map(|e| e.name.as_str()).collect();
            assert!(
                !listing.is_error && expected.iter().all(|p| names.contains(p)),
                "recursive {start}: {listing:?}"
            );
            assert!(!names.iter().any(|path| path.ends_with("/private")));
            if start == "/shared/agents" {
                assert!(!names.contains(&"/shared/agents/files/report"));
            }
        }
    }
    let parked = disks[1].host.root.path().join("parked-peer");
    std::fs::rename(&disks[1].host.disk, &parked).unwrap();
    let partial = list(&mut disks[0].client, DIRECTORY, None).await;
    std::fs::rename(parked, &disks[1].host.disk).unwrap();
    assert!(
        partial.is_error && partial.entries.is_empty(),
        "offline source returned a partial directory: {partial:?}"
    );
    assert!(list(&mut disks[0].client, DIRECTORY, None)
        .await
        .entries
        .iter()
        .any(|e| e.name == distinct[1]));
    std::fs::write(disks[0].host.disk.join("type-conflict"), b"file").unwrap();
    std::fs::create_dir(disks[1].host.disk.join("type-conflict")).unwrap();
    for disk in &mut disks {
        let conflict = list(&mut disk.client, DIRECTORY, None).await;
        assert!(
            conflict.is_error && conflict.entries.is_empty(),
            "conflicting kinds: {conflict:?}"
        );
        assert_name_conflict(&conflict.error_payload);
    }
    std::fs::remove_dir(disks[1].host.disk.join("type-conflict")).unwrap();
    for disk in &mut disks {
        let restored = list(&mut disk.client, DIRECTORY, None).await;
        assert!(
            !restored.is_error
                && restored
                    .entries
                    .iter()
                    .any(|e| e.name == "/agents/files/type-conflict"
                        && e.entry_type == u32::from(kernel::meta_store::DT_REG)),
            "resolved conflict: {restored:?}"
        );
    }
    let committed = verify_registrations(disks).await;
    for (member, source) in &committed {
        let obs = &observed[member];
        assert_eq!(obs.installation.as_slice(), source.installation);
        assert_eq!(obs.revision, source.revision.get());
        assert!(committed
            .iter()
            .all(|(other, s)| other == member || obs.installation.as_slice() != s.installation));
    }
}

pub(super) fn assert_name_conflict(payload: &[u8]) {
    let error: serde_json::Value = serde_json::from_slice(payload).unwrap();
    assert_eq!(error["code"], contracts::RpcErrorCode::Conflict as i32);
}

pub(super) async fn wait_for_report(client: &mut Vfs) {
    let until = Instant::now() + BUDGET;
    loop {
        let listing = client.readdir_names(DIRECTORY, "").await;
        if listing
            .as_ref()
            .is_ok_and(|names| names.iter().any(|name| name == REPORT))
        {
            return;
        }
        assert!(
            Instant::now() < until,
            "granted native directory: {listing:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Supply each endpoint explicitly. The same agent and grants must work on the
/// selected member even when another member exports a namesake at the same path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a Nexus checkout or a built local connector"]
async fn one_authorized_reader_can_select_between_live_native_sources() {
    let dir = DIRECTORY;
    let path = REPORT;
    let [mut origin, mut peer] = enroll_reader(false, &[dir, path]).await;
    let (first, a) = (&origin.host, &mut origin.client);
    let (second, b) = (&peer.host, &mut peer.client);
    for (left, right) in [(b"red".as_slice(), b"sky".as_slice()), (b"sea", b"sun")] {
        std::fs::write(first.disk.join("report"), left).unwrap();
        std::fs::write(second.disk.join("report"), right).unwrap();
        for (client, expected) in [(&mut *a, left), (&mut *b, right)] {
            wait_for_report(client).await;
            let reply = list(client, dir, Some("")).await;
            assert!(reply.is_error && reply.native_directory.is_none() && reply.entries.is_empty());
            let stat = client.stat(path, "").await.unwrap();
            assert!(stat.found && !stat.is_error);
            assert_eq!(stat.size, expected.len() as i64);
            assert_eq!(client.read_file(path, "").await.unwrap(), expected);
        }
    }

    let saved = first.root.path().join("detached");
    std::fs::rename(&first.disk, &saved).unwrap();
    let absent_disk = a.stat(path, "").await.unwrap();
    let read = a
        .rpc()
        .read(ReadRequest {
            path: path.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let batch_stat = a
        .rpc()
        .batch_stat(BatchStatRequest {
            paths: vec![path.into()],
            ..Default::default()
        })
        .await;
    let batch = a
        .rpc()
        .batch_read(BatchReadRequest {
            items: vec![BatchReadItemRequest {
                path: path.into(),
                offset: 1,
                length: Some(1),
            }],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(b.read_file(path, "").await.unwrap(), b"sun");
    std::fs::rename(saved, &first.disk).unwrap();
    assert_eq!(a.read_file(path, "").await.unwrap(), b"sea");
    assert!(
        absent_disk.is_error,
        "missing disk yielded found={} without an error",
        absent_disk.found
    );
    assert!(
        batch_stat.is_err(),
        "grouped Stat returned a definitive observation: {batch_stat:?}"
    );
    assert_eq!(batch.results.len(), 1);
    for (failed, payload) in [
        (read.is_error, read.error_payload),
        (
            batch.results[0].is_error,
            batch.results[0].error_payload.clone(),
        ),
    ] {
        assert!(failed, "read returned bytes from an unavailable source");
        let error: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_ne!(
            error["code"],
            contracts::RpcErrorCode::FileNotFound as i32,
            "missing disk reported a missing file"
        );
    }
    std::fs::remove_file(first.disk.join("report")).unwrap();
    let deleted = a.stat(path, "").await.unwrap();
    assert!(
        !deleted.is_error && !deleted.found,
        "a reachable source can confirm deletion"
    );
}
