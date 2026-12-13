use super::*;
use std::path::Path;

fn copy_stopped_directory(source: &Path, backup: &Path) -> std::io::Result<()> {
    std::fs::create_dir(backup)?;
    for entry in std::fs::read_dir(source)? {
        let entry = entry?;
        let dest = backup.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_stopped_directory(&entry.path(), &dest)?;
        } else {
            std::fs::copy(entry.path(), dest)?;
        }
    }
    Ok(())
}

async fn tls_operator(port: u16, data: &Path) -> ZoneRuntime {
    let tls = data.join("tls");
    ZoneRuntime::dial_tls(
        port,
        &std::fs::read(tls.join("ca.pem")).unwrap(),
        &std::fs::read(tls.join("node.pem")).unwrap(),
        &std::fs::read(tls.join("node-key.pem")).unwrap(),
        BUDGET,
    )
    .await
}

async fn assert_journal(operator: &mut ZoneRuntime, expected: &str) {
    let caps = operator.get_runtime_capabilities("").await.unwrap();
    assert_eq!(caps.zone_runtime.unwrap().journal_zone, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires the released daemon in NEXUS_E2E_BASELINE_CLUSTER_BINARY"]
async fn an_enrolled_former_founder_reads_the_existing_control_journal() {
    const COLLISION: &str = "initial-volume";
    const PRIVATE_ONLY: &str = "private-mount";
    let released = std::env::var("NEXUS_E2E_BASELINE_CLUSTER_BINARY").unwrap();
    let home = tempfile::tempdir().unwrap();
    let member_data = home.path().join("member");
    let member_id = home.path().join("member-id");
    let founder_data = home.path().join("founder");
    let founder_id = home.path().join("founder-id");
    let founder_port = common::free_port_pair();
    let member_port = loop {
        let port = free_port();
        if port != founder_port && port != founder_port + 1 {
            break port;
        }
    };
    let member_addr = format!("127.0.0.1:{member_port}");
    let founder_addr = format!("127.0.0.1:{founder_port}");
    let plain = env(
        member_data.to_str().unwrap(),
        member_id.to_str().unwrap(),
        &member_addr,
    );
    let (private, private_mount) = {
        let mut daemon = Daemon::spawn_binary(
            &released,
            &["--bind-addr", &member_addr, "--no-tls"],
            &plain,
        );
        daemon
            .wait_for_log("ZoneRuntimeService live", BUDGET)
            .await
            .unwrap();
        let mut operator = ZoneRuntime::dial_ready(member_port, BUDGET).await;
        assert_journal(&mut operator, contracts::ROOT_ZONE_ID).await;
        let private = operator
            .zone_create("local-archive", COLLISION, "")
            .await
            .unwrap();
        let mount = operator
            .zone_mount("root", "/archive", "local-archive", PRIVATE_ONLY, "")
            .await
            .unwrap();
        for receipt in [&private, &mount] {
            assert_eq!(
                operator
                    .get_zone_operation(&receipt.operation_id, "")
                    .await
                    .unwrap()
                    .receipt
                    .as_ref(),
                Some(receipt)
            );
        }
        (private, mount)
    };
    let original_node = nexus_raft::distributed_coordinator::read_node_id(&member_data)
        .unwrap()
        .unwrap();
    let prior_data = home.path().join("prior-data");
    let prior_id = home.path().join("prior-id");
    copy_stopped_directory(&member_data, &prior_data).unwrap();
    copy_stopped_directory(&member_id, &prior_id).unwrap();
    let founder_env = [
        ("NEXUS_DATA_DIR", founder_data.to_str().unwrap()),
        ("NEXUS_IDENTITY_DIR", founder_id.to_str().unwrap()),
        ("NEXUS_ADVERTISE_ADDR", founder_addr.as_str()),
        ("NEXUS_ACCEPT_ENROLLMENTS", "true"),
        ("RUST_LOG", LOG_FILTER),
    ];
    let (ok, token, _) = common::cli(&founder_env, &["enroll-token"]);
    assert!(ok, "founder could not issue a fixture enrollment token");
    let mut founder = Daemon::spawn(&["--bind-addr", &founder_addr], &founder_env);
    founder
        .wait_for_log("ZoneRuntimeService live", BUDGET)
        .await
        .unwrap();
    let mut issuer = tls_operator(founder_port, &founder_data).await;
    assert_journal(&mut issuer, contracts::CONTROL_ZONE_ID).await;
    let shared = issuer
        .zone_create("shared-catalog", COLLISION, "")
        .await
        .unwrap();
    assert_ne!(shared.zone_id, private.zone_id);
    let record = issuer.get_zone_operation(COLLISION, "").await.unwrap();
    assert_eq!(record.receipt.as_ref(), Some(&shared));

    let member_env = [
        ("NEXUS_DATA_DIR", member_data.to_str().unwrap()),
        ("NEXUS_IDENTITY_DIR", member_id.to_str().unwrap()),
        ("NEXUS_ADVERTISE_ADDR", member_addr.as_str()),
        ("NEXUS_PEERS", founder_addr.as_str()),
        ("RUST_LOG", LOG_FILTER),
    ];
    let (ok, _, _) = common::cli(&member_env, &["enroll", &founder_addr, token.trim()]);
    assert!(ok, "enrollment of the existing node failed");
    for _ in 0..2 {
        let mut member = Daemon::spawn(&["--bind-addr", &member_addr], &member_env);
        member
            .wait_for_log("ZoneRuntimeService live", BUDGET)
            .await
            .unwrap();
        assert_eq!(
            nexus_raft::distributed_coordinator::read_node_id(&member_data).unwrap(),
            Some(original_node)
        );
        let mut operator = tls_operator(member_port, &member_data).await;
        assert_journal(&mut operator, contracts::CONTROL_ZONE_ID).await;
        for endpoint in [&mut operator, &mut issuer] {
            assert_eq!(
                endpoint.get_zone_operation(COLLISION, "").await.unwrap(),
                record
            );
            assert_eq!(
                endpoint
                    .get_zone_operation(PRIVATE_ONLY, "")
                    .await
                    .unwrap_err()
                    .code(),
                Code::NotFound
            );
        }
    }

    // Restore the pre-enrollment data and identity together, using the released binary.
    drop((issuer, founder));
    let restored = env(
        prior_data.to_str().unwrap(),
        prior_id.to_str().unwrap(),
        &member_addr,
    );
    let mut original = Daemon::spawn_binary(
        &released,
        &["--bind-addr", &member_addr, "--no-tls"],
        &restored,
    );
    original
        .wait_for_log("ZoneRuntimeService live", BUDGET)
        .await
        .unwrap();
    let mut operator = ZoneRuntime::dial_ready(member_port, BUDGET).await;
    assert_journal(&mut operator, contracts::ROOT_ZONE_ID).await;
    for receipt in [private, private_mount] {
        assert_eq!(
            operator
                .get_zone_operation(&receipt.operation_id, "")
                .await
                .unwrap()
                .receipt,
            Some(receipt)
        );
    }
}
