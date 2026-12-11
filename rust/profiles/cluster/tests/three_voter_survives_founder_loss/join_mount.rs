use super::{
    await_voting_majority, common, founder_env, joiner_env, Daemon, Vfs, BUDGET, MOUNT, ZONE,
};
use nexus_raft::transport::call_discover_zones_rpc;
use std::path::Path;

struct Member {
    data: String,
    identity: String,
    port: u16,
    address: String,
}

impl Member {
    fn new(root: &Path, name: &str) -> Self {
        let port = common::free_port_pair();
        Self {
            data: root.join(format!("{name}-data")).to_str().unwrap().into(),
            identity: root
                .join(format!("{name}-identity"))
                .to_str()
                .unwrap()
                .into(),
            port,
            address: format!("127.0.0.1:{port}"),
        }
    }

    fn join(&self, peers: &str) -> Daemon {
        Daemon::spawn(
            &["--bind-addr", &self.address],
            &joiner_env(&self.data, &self.identity, &self.address, peers),
        )
    }

    fn stopped_links(&self) -> i64 {
        let id = nexus_raft::distributed_coordinator::read_node_id(Path::new(&self.data))
            .unwrap()
            .unwrap();
        let manager = nexus_raft::ZoneManager::with_node_id(
            "inspect",
            id,
            &self.data,
            vec![],
            "127.0.0.1:0",
            None,
            None,
            None,
        )
        .unwrap();
        let count = manager.get_links_count(ZONE).unwrap().unwrap();
        manager.shutdown();
        count
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admitted_voter_finishes_its_mounts_when_the_founder_stops() {
    verify_mounts_after_founder_loss(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serving_voter_keeps_its_mount_references_across_founder_loss_and_restart() {
    verify_mounts_after_founder_loss(true).await;
}

async fn verify_mounts_after_founder_loss(wait_until_serving: bool) {
    let directory = tempfile::tempdir().unwrap();
    let [founder, second, joining] =
        ["founder", "second", "joining"].map(|name| Member::new(directory.path(), name));
    let mut first = Daemon::spawn(
        &["--bind-addr", &founder.address],
        &founder_env(
            &founder.data,
            &founder.identity,
            &founder.address,
            &format!("{MOUNT}={ZONE}"),
        ),
    );
    first.wait_ready(BUDGET).await.unwrap();
    let exports = call_discover_zones_rpc(&format!("http://{}", founder.address), None, 10)
        .await
        .unwrap();
    let paths = exports.iter().filter(|entry| entry.zone_id == ZONE).count();
    assert!(paths > 0);
    for member in [&second, &joining] {
        common::declare_voter(Path::new(&member.identity), ZONE);
    }
    let mut other = second.join(&founder.address);
    other.wait_ready(BUDGET).await.unwrap();
    let peers = format!("{},{}", founder.address, second.address);
    let mut third = joining.join(&peers);
    third
        .wait_for_log("ConfState naming this node installed", BUDGET)
        .await
        .unwrap();
    if wait_until_serving {
        third.wait_ready(BUDGET).await.unwrap();
    }
    drop(first);

    let all = [
        founder.address.as_str(),
        second.address.as_str(),
        joining.address.as_str(),
    ];
    let survivors = &all[1..];
    let expected = i64::try_from(3 * paths).unwrap();
    let mut first_boot_error = None;
    for restart in [false, true] {
        if let Err(error) = third.wait_ready(BUDGET).await {
            assert!(!restart, "{error}");
            first_boot_error = Some(error);
            drop(third);
            third = joining.join(&second.address);
            third.wait_ready(BUDGET).await.unwrap();
        }
        await_voting_majority(all, survivors).await;
        let mut files = Vfs::dial_ready(joining.port, BUDGET).await;
        let mailbox = format!("{MOUNT}/join-mount-test");
        files.create_stream(&mailbox, "").await.unwrap();
        if !restart {
            assert_eq!(
                files
                    .stream_write(&mailbox, b"joined after election", "")
                    .await
                    .unwrap(),
                0
            );
        }
        let record = files.stream_read_at(&mailbox, 0, "").await.unwrap();
        assert!(!record.is_error && record.data == b"joined after election");
        assert_eq!(files.stat_zone(&mailbox, "").await.as_deref(), Some(ZONE));
        drop(files);
        drop(third);
        let count = tokio::task::block_in_place(|| joining.stopped_links());
        assert_eq!(
            count, expected,
            "one reference per published path on each root"
        );
        if restart {
            break;
        }
        // Reopen this same voter after inspecting its stopped state.
        third = joining.join(&second.address);
    }
    assert!(
        first_boot_error.is_none(),
        "admitted voter exited during mount installation: {first_boot_error:?}"
    );
}
