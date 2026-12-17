use super::*;
use kernel::kernel::vfs_proto::ZoneOperationRecord;
use std::path::PathBuf;

const ADOPTED: &str = "adopted zone-runtime records from the local root";

/// One node's home, which a test starts without TLS and with it.
struct Home {
    _directory: tempfile::TempDir,
    data: PathBuf,
    identity: PathBuf,
    port: u16,
    address: String,
}

impl Home {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        // A founder also listens for enrollments on the next port.
        let port = common::free_port_pair();
        Self {
            data: directory.path().join("data"),
            identity: directory.path().join("identity"),
            port,
            address: format!("127.0.0.1:{port}"),
            _directory: directory,
        }
    }

    async fn plaintext(&self, extra: &[(&str, &str)]) -> (Daemon, ZoneRuntime) {
        let mut settings = env(
            self.data.to_str().unwrap(),
            self.identity.to_str().unwrap(),
            &self.address,
        );
        settings.extend_from_slice(extra);
        let mut daemon = Daemon::spawn(&["--bind-addr", &self.address, "--no-tls"], &settings);
        daemon
            .wait_for_log("ZoneRuntimeService live", BUDGET)
            .await
            .unwrap();
        (daemon, ZoneRuntime::dial_ready(self.port, BUDGET).await)
    }

    fn secure_settings(&self) -> Vec<(&str, &str)> {
        vec![
            ("NEXUS_DATA_DIR", self.data.to_str().unwrap()),
            ("NEXUS_IDENTITY_DIR", self.identity.to_str().unwrap()),
            ("NEXUS_ADVERTISE_ADDR", self.address.as_str()),
            ("RUST_LOG", LOG_FILTER),
        ]
    }

    async fn secure(&self, extra: &[(&str, &str)]) -> (Daemon, ZoneRuntime) {
        let mut settings = self.secure_settings();
        settings.extend_from_slice(extra);
        let mut daemon = Daemon::spawn(&["--bind-addr", &self.address], &settings);
        daemon
            .wait_for_log("ZoneRuntimeService live", BUDGET)
            .await
            .unwrap();
        (daemon, tls_operator(self.port, &self.data).await)
    }
}

async fn records(operator: &mut ZoneRuntime, ids: &[&str]) -> Vec<ZoneOperationRecord> {
    let mut found = Vec::new();
    for id in ids {
        found.push(operator.get_zone_operation(id, "").await.unwrap());
    }
    found
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_founder_that_enables_tls_keeps_its_zone_operations() {
    const IDS: [&str; 3] = ["create-library", "unmount-absent", "join-elsewhere"];
    let home = Home::new();
    {
        let (_daemon, mut operator) = home.plaintext(&[]).await;
        operator.zone_create("library", IDS[0], "").await.unwrap();
        // Nothing is mounted at this path, and the journal records the refusal.
        operator
            .zone_unmount("root", "/absent", IDS[1], "")
            .await
            .unwrap_err();
    }
    let unreachable = format!("127.0.0.1:{}", free_port());
    let original = {
        let (_daemon, mut operator) = home
            .plaintext(&[("NEXUS_PEERS", unreachable.as_str())])
            .await;
        let unknown = operator
            .zone_join("elsewhere", false, IDS[2], "")
            .await
            .unwrap_err();
        assert_eq!(unknown.code(), Code::Unavailable, "{unknown}");
        let original = records(&mut operator, &IDS).await;
        let statuses: Vec<_> = original.iter().map(|r| r.status.as_str()).collect();
        assert_eq!(statuses, ["COMPLETED", "REJECTED", "PENDING"]);
        original
    };

    for start in 0..2 {
        let (daemon, mut operator) = home.secure(&[]).await;
        assert_eq!(daemon.log_contains(ADOPTED), start == 0);
        assert_eq!(records(&mut operator, &IDS).await, original);
        let replay = operator.zone_create("library", IDS[0], "").await.unwrap();
        assert!(replay.replayed, "{replay:?}");
        assert_eq!(replay.outcome, "CREATED");
        let reused = operator
            .zone_create("another", IDS[0], "")
            .await
            .unwrap_err();
        assert_eq!(reused.code(), Code::FailedPrecondition, "{reused}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_founder_that_enables_tls_keeps_its_deletions() {
    let home = Home::new();
    let retired = {
        let (_daemon, mut operator) = home.plaintext(&[]).await;
        operator
            .zone_create("retired", "create-retired", "")
            .await
            .unwrap();
        operator
            .zone_deprovision("retired", "retire", "")
            .await
            .unwrap();
        let retired = operator.zone_status("retired", "").await.unwrap().deletion;
        assert!(retired.is_some());
        retired
    };

    let (_daemon, mut operator) = home.secure(&[]).await;
    assert_eq!(
        operator.zone_status("retired", "").await.unwrap().deletion,
        retired
    );
    let recreated = operator
        .zone_create("retired", "create-retired-again", "")
        .await
        .unwrap_err();
    assert!(recreated.message().contains("deprovisioned"), "{recreated}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operations_recorded_after_returning_to_plaintext_join_the_next_tls_start() {
    let home = Home::new();
    let first = {
        let (_daemon, mut operator) = home.plaintext(&[]).await;
        operator
            .zone_create("first", "create-first", "")
            .await
            .unwrap();
        operator
            .get_zone_operation("create-first", "")
            .await
            .unwrap()
    };
    let second = {
        let (_daemon, mut operator) = home.secure(&[]).await;
        operator
            .zone_create("second", "create-second", "")
            .await
            .unwrap();
        operator
            .get_zone_operation("create-second", "")
            .await
            .unwrap()
    };
    let third = {
        let (_daemon, mut operator) = home.plaintext(&[]).await;
        assert_eq!(
            operator
                .get_zone_operation("create-first", "")
                .await
                .unwrap(),
            first
        );
        let unseen = operator
            .get_zone_operation("create-second", "")
            .await
            .unwrap_err();
        assert_eq!(unseen.code(), Code::NotFound, "{unseen}");
        operator
            .zone_create("third", "create-third", "")
            .await
            .unwrap();
        operator
            .get_zone_operation("create-third", "")
            .await
            .unwrap()
    };

    let (daemon, mut operator) = home.secure(&[]).await;
    assert!(daemon.log_contains(ADOPTED));
    assert_eq!(
        records(
            &mut operator,
            &["create-first", "create-second", "create-third"]
        )
        .await,
        [first, second, third]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_operation_pending_under_tls_takes_its_plaintext_completion() {
    const CREATE: &str = "create-library";
    const JOIN: &str = "join-library";
    let home = Home::new();
    // The home exists before the start that names a seed, so that start
    // resumes it. It is the home's only TLS start before the return to
    // plaintext: a founder's second one begins requiring API keys.
    drop(home.plaintext(&[]).await);
    let unreachable = format!("127.0.0.1:{}", free_port());
    let pending = {
        let (_daemon, mut operator) = home.secure(&[("NEXUS_PEERS", unreachable.as_str())]).await;
        let mut joining = tls_operator(home.port, &home.data).await;
        let join = tokio::spawn(async move { joining.zone_join("library", false, JOIN, "").await });
        // While the join holds an unadmitted replica, a create of the same
        // zone has no group to confirm and stays pending.
        tokio::time::timeout(BUDGET, async {
            loop {
                let status = operator.zone_status("library", "").await.unwrap();
                if status.cluster.is_some_and(|facts| {
                    facts.has_store && facts.commit_index == 0 && facts.voter_count == 0
                }) {
                    break;
                }
                assert!(
                    !join.is_finished(),
                    "the join ended before it staged a replica"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        let create = operator
            .zone_create("library", CREATE, "")
            .await
            .unwrap_err();
        assert_eq!(create.code(), Code::Unavailable, "{create}");
        let join = join.await.unwrap().unwrap_err();
        assert_eq!(join.code(), Code::Unavailable, "{join}");
        let pending = records(&mut operator, &[CREATE, JOIN]).await;
        assert!(pending.iter().all(|record| record.status == "PENDING"));
        pending
    };
    let completed = {
        let (_daemon, mut operator) = home.plaintext(&[]).await;
        operator.zone_create("library", CREATE, "").await.unwrap();
        let completed = operator.get_zone_operation(CREATE, "").await.unwrap();
        assert_eq!(completed.status, "COMPLETED");
        completed
    };

    let (daemon, mut operator) = home.secure(&[]).await;
    assert!(daemon.log_contains(ADOPTED));
    assert_eq!(
        records(&mut operator, &[CREATE, JOIN]).await,
        [completed, pending[1].clone()]
    );
    let replay = operator.zone_create("library", CREATE, "").await.unwrap();
    assert!(replay.replayed, "{replay:?}");
    assert_eq!(replay.outcome, "CREATED");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joiner_reads_its_founders_operations_and_keeps_its_own_private() {
    let home = Home::new();
    let original = {
        let (_daemon, mut operator) = home.plaintext(&[]).await;
        operator
            .zone_create("library", "create-library", "")
            .await
            .unwrap();
        operator
            .get_zone_operation("create-library", "")
            .await
            .unwrap()
    };
    let joiner = Home::new();
    {
        let (_daemon, mut operator) = joiner.plaintext(&[]).await;
        for (zone, id) in [("attic", "create-library"), ("cellar", "create-cellar")] {
            operator.zone_create(zone, id, "").await.unwrap();
        }
    }
    let accepting = [("NEXUS_ACCEPT_ENROLLMENTS", "true")];
    let mut issuer_settings = home.secure_settings();
    issuer_settings.extend_from_slice(&accepting);
    let (issued, token, _) = common::cli(&issuer_settings, &["enroll-token"]);
    assert!(issued, "the founder could not issue an enrollment token");
    let (_founder, mut issuer) = home.secure(&accepting).await;

    let peers = [("NEXUS_PEERS", home.address.as_str())];
    let mut joiner_settings = joiner.secure_settings();
    joiner_settings.extend_from_slice(&peers);
    let (enrolled, _, _) = common::cli(&joiner_settings, &["enroll", &home.address, token.trim()]);
    assert!(enrolled, "enrollment of the joiner failed");
    let (member_daemon, mut member) = joiner.secure(&peers).await;
    assert!(!member_daemon.log_contains(ADOPTED));
    for operator in [&mut member, &mut issuer] {
        assert_eq!(
            operator
                .get_zone_operation("create-library", "")
                .await
                .unwrap(),
            original
        );
        let private = operator
            .get_zone_operation("create-cellar", "")
            .await
            .unwrap_err();
        assert_eq!(private.code(), Code::NotFound, "{private}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_founder_stopped_during_its_first_tls_start_adopts_on_the_next() {
    let home = Home::new();
    let ids: Vec<String> = (0..120).map(|n| format!("unmount-absent-{n}")).collect();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let original = {
        let (_daemon, mut operator) = home.plaintext(&[]).await;
        for id in &ids {
            operator
                .zone_unmount("root", "/absent", id, "")
                .await
                .unwrap_err();
        }
        records(&mut operator, &ids).await
    };
    {
        let mut stopped = Daemon::spawn(&["--bind-addr", &home.address], &home.secure_settings());
        stopped
            .wait_for_log("control zone up", BUDGET)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    let (_daemon, mut operator) = home.secure(&[]).await;
    assert_eq!(records(&mut operator, &ids).await, original);
}
