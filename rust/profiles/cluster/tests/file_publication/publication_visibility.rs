use super::*;
use kernel::kernel::KernelError;
use kernel::meta_store::{MetadataVisibility, VisibilityError};
use tokio::{net, sync::watch};

// Only the leader-to-learner Raft transport uses this address. Forwarded proposals
// and their replies travel on the learner's separate connection to the leader.
async fn serve_link(listener: TcpListener, target: String, mut open: watch::Receiver<bool>) {
    listener.set_nonblocking(true).unwrap();
    let listener = net::TcpListener::from_std(listener).unwrap();
    loop {
        tokio::select! {
            change = open.changed() => if change.is_err() { return; },
            next = listener.accept() => {
                let (mut downstream, _) = next.unwrap();
                let mut connection = open.clone();
                if !*connection.borrow_and_update() {
                    continue;
                }
                let target = target.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        _ = connection.changed() => {},
                        _ = async {
                            if let Ok(mut upstream) = net::TcpStream::connect(target).await {
                                let _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await;
                            }
                        } => {}
                    }
                });
            }
        }
    }
}

#[test]
fn mounted_overwrite_reports_its_committed_revision_while_learner_replication_is_cut() {
    let zone = "publication-receipts";
    let listeners: Vec<_> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addresses: Vec<_> = listeners
        .iter()
        .map(|l| l.local_addr().unwrap().to_string())
        .collect();
    let mut listeners = listeners;
    let link = listeners.pop().unwrap();
    drop(listeners);
    let disks: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    let tls = member_credentials(zone, &disks);
    let leader = start(41, disks[0].path(), &addresses[0], Some(tls[0].clone()));
    let founding = leader.create_zone(zone).unwrap();
    assert!(founding.wait_for_leader(DEADLINE));
    select_empty_zone(&leader, zone);
    let (open, gate) = watch::channel(true);
    let proxy = leader
        .runtime_handle()
        .spawn(serve_link(link, addresses[1].clone(), gate));
    let learner = start_at(
        42,
        disks[1].path(),
        &addresses[1],
        Some(tls[1].clone()),
        &addresses[2],
    );
    let seed = NodeAddress::parse(&format!("41@{}", addresses[0]), true).unwrap();
    bootstrap_or_join_zone(
        &learner,
        zone,
        42,
        &addresses[2],
        &[seed],
        false,
        Some(3),
        true,
    )
    .unwrap();
    for manager in [&leader, &learner] {
        manager
            .mount_subtree("root", "/docs", zone, "/", false)
            .unwrap();
    }
    let authoritative = mount_kernel(&leader, &addresses[0], None);
    let origin = mount_kernel(&learner, &addresses[1], None);
    let ctx = OperationContext::new("owner", "root", true, None, true);
    let path = "/docs/ledger";
    let old = authoritative.write(path, &ctx, b"old", 0).unwrap();
    let follower = learner.get_zone(zone).unwrap().consensus_node();
    let wait_for = |index| {
        learner
            .runtime_handle()
            .block_on(follower.await_applied(index, tokio::time::Instant::now() + DEADLINE))
            .unwrap()
    };
    let leader_node = founding.consensus_node();
    wait_for(leader_node.commit_index());
    assert_eq!(
        origin.read(path, &ctx, 0, 0).unwrap().data.as_deref(),
        Some(b"old".as_slice())
    );

    // Cut replication once the learner has the first provisional page. The caller
    // still submits the final Publish to the authenticated leader.
    let signal = open.clone();
    let observation = follower
        .subscribe_apply_observer(move |entry| {
            if matches!(entry.command, Command::FileVersion(Operation::Start(_))) {
                signal.send_replace(false);
            }
        })
        .unwrap();
    let body = b"one confirmed replacement";
    let err = origin
        .write(path, &ctx, body, 0)
        .err()
        .expect("local replication is cut");
    let KernelError::MetadataVisibility(VisibilityError {
        reason:
            MetadataVisibility::CommittedNotVisible {
                committed: Some(index),
                applied,
            },
        ..
    }) = err
    else {
        panic!("expected the file publication receipt, got {err:?}")
    };
    assert!(applied < index && index <= leader_node.applied_index());
    let read = authoritative.read(path, &ctx, 0, 0).unwrap();
    assert_eq!(read.data.as_deref(), Some(body.as_slice()));
    assert_eq!(read.gen, old.gen + 1);

    drop(observation);
    open.send_replace(true);
    wait_for(index);
    let caught_up = origin.read(path, &ctx, 0, 0).unwrap();
    assert_eq!(caught_up.content_id, read.content_id);
    assert_eq!(caught_up.gen, read.gen);
    assert_eq!(caught_up.data, read.data);
    learner.shutdown();
    proxy.abort();
    leader.shutdown();
}
