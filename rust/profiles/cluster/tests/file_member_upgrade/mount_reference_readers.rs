//! The same configured learner and Node certificate return from both sides of an upgrade.
use super::*;
use nexus_raft::{raft::ReplicaPreparationError, transport::call_join_zone_rpc};
use std::path::Path;

fn copy_stopped_data(from: &Path, to: &Path) {
    std::fs::create_dir(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            copy_stopped_data(&entry.path(), &target);
        } else {
            assert!(kind.is_file());
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[test]
#[ignore = "requires the previous release executable in NEXUS_FILE_PRIOR_BINARY"]
fn mount_reference_reader_rechecks_a_returning_learner_on_its_original_network_identity() {
    let previous = std::env::var("NEXUS_FILE_PRIOR_BINARY").unwrap();
    let root = tempfile::tempdir().unwrap();
    let (ca, key) = generate_zone_ca("root").unwrap();
    let founder = Member::new(root.path(), 41, &ca, &key);
    let rolling = Member::new(root.path(), 43, &ca, &key);
    let leader = founder.open_manager();
    let group = leader.create_zone(ZONE).unwrap();
    assert!(group.wait_for_leader(TIMEOUT));
    let node = group.consensus_node();
    let config = ClientConfig {
        tls: leader.registry().shared_tls(),
        ..Default::default()
    };
    let old_disk = root.path().join("retained-learner");
    let prepared_disk = root.path().join("prepared-learner");
    leader.runtime_handle().block_on(async {
        let leader_url = founder.endpoint();
        let learner_url = rolling.endpoint();
        let mut writer = client(&leader_url, &config).await;
        let old = rolling.start(&previous, BOOT_ZONE, TIMEOUT).await;
        rolling.join(&leader_url, ZONE, true, TIMEOUT).await;
        let mut learner = client(&learner_url, &config).await;
        write_marker(&mut writer, "old-member").await;
        await_local_marker(&mut learner, "old-member").await;
        let cause = node.prepare_mount_reference_members().await.unwrap_err();
        assert!(matches!(&cause, ReplicaPreparationError::Member { member: 43, error }
            if matches!(error.as_ref(), TransportError::Status(s) if s.code() == tonic::Code::Unimplemented)), "{cause}");
        write_marker(&mut writer, "mixed-still-serving").await;
        await_local_marker(&mut learner, "mixed-still-serving").await;
        drop(learner);
        drop(old);
        copy_stopped_data(&rolling.data, &old_disk);

        let current = rolling.start(common::bin(), BOOT_ZONE, TIMEOUT).await;
        let mut learner = client(&learner_url, &config).await;
        await_local_marker(&mut learner, "mixed-still-serving").await;
        assert_eq!(node.prepare_mount_reference_members().await.unwrap(), [41, 43]);
        rolling.join(&leader_url, ZONE, true, TIMEOUT).await;
        write_marker(&mut writer, "qualified").await;
        await_local_marker(&mut learner, "qualified").await;
        drop(learner);
        drop(current);
        std::fs::rename(&rolling.data, &prepared_disk).unwrap();
        std::fs::rename(&old_disk, &rolling.data).unwrap();
        let stale = rolling.start(&previous, BOOT_ZONE, TIMEOUT).await;
        let answer = call_join_zone_rpc(&leader_url, ZONE, rolling.id,
            learner_url.strip_prefix("https://").unwrap(), true, Some(rolling.tls.clone()), 8).await.unwrap();
        assert!(!answer.success, "{answer:?}");
        let error = answer.error.unwrap();
        assert!(error.contains("43") && error.contains(&tonic::Code::Unimplemented.to_string()), "{error}");
        assert!(node.membership().await.unwrap().is_learner(rolling.id));
        write_marker(&mut writer, "leader-still-serving").await;
        drop(stale);
        std::fs::rename(&rolling.data, &old_disk).unwrap();
        std::fs::rename(&prepared_disk, &rolling.data).unwrap();
        let recovered = rolling.start(common::bin(), BOOT_ZONE, TIMEOUT).await;
        rolling.join(&leader_url, ZONE, true, TIMEOUT).await;
        let mut learner = client(&learner_url, &config).await;
        await_local_marker(&mut learner, "leader-still-serving").await;
        drop(recovered);
    });
    drop(group);
    leader.shutdown();
    let disk = RaftStorage::open(rolling.data.join(ZONE).join("raft")).unwrap();
    assert!(disk.mount_reference_reader_required().unwrap());
    assert!(!disk.file_reader_required().unwrap());
}
