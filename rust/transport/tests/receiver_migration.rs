//! Frozen legacy exports to a fresh isolated Raft WAL. No running daemon or
//! user workspace is consulted.
use a2a::migration::{FrozenStream, History, Import, Positions, Reader};
use a2a::{conversation_id, conversation_reader_path, conversation_transcript_path, Receiver};
use kernel::kernel::conditional_content::ConditionalContentError::Failed;
use kernel::kernel::convenience::KernelConvenience;
use kernel::kernel::stream_delivery::stream_ticket;
use kernel::kernel::{Kernel, KernelError, OperationContext};
use std::sync::Arc;
use std::time::Duration;

const ONE: &[u8] = br#"{"from":"b","to":"a","kind":"message","body":"hello","send_id":"same"}"#;
const TWO: &[u8] = br#"{"from":"a","to":"b","body":"reply","send_id":"same"}"#;
const THREE: &[u8] = br#"{"from":"b","to":"a","body":"hello","send_id":"third"}"#;
const OLD: &[u8] = br#"{"from":"b","to":"a","body":"before IDs"}"#;

fn side<'a>(actor: &'a str, register: Option<&'a [u8]>) -> Reader<'a> {
    Reader {
        actor,
        register,
        seen: None,
    }
}

fn wal<'a>(frames: &'a [&'a [u8]]) -> History<'a> {
    History::Wal {
        original_path: conversation_transcript_path(&conversation_id("a", "b")),
        frames,
    }
}

fn sides() -> [Reader<'static>; 2] {
    [
        Reader {
            actor: "a",
            register: Some(br#"{"holder":"old-a","read_offset":3,"epoch":51}"#),
            seen: Some(br#"{"ids":[["b","same"]]}"#),
        },
        side("b", Some(br#"{"holder":"old-b","read_offset":1}"#)),
    ]
}

fn actor(name: &str) -> OperationContext {
    let mut ctx = OperationContext::new("owner", "root", false, Some(name), false);
    ctx.subject_type = "agent".into();
    ctx.subject_id = Some(name.into());
    ctx
}

fn with_storage(test: impl FnOnce(&Arc<Kernel>)) {
    let directory = tempfile::tempdir().unwrap();
    let manager = nexus_raft::ZoneManager::isolated(directory.path().to_str().unwrap()).unwrap();
    let zone = manager.create_zone("root").unwrap();
    assert!(zone.wait_for_leader(Duration::from_secs(10)));
    manager.allow_storage_upgrade();
    let kernel = Arc::new(Kernel::new());
    let ops = Arc::new(transport::federation::FederationClient::new(
        kernel.runtime().handle().clone(),
        None,
    ));
    Arc::new(nexus_raft::distributed_coordinator::RaftDistributedCoordinator::new())
        .install_with_kernel(
            manager.clone(),
            manager.runtime_handle(),
            "127.0.0.1:0",
            &kernel,
            ops,
        );
    kernel.vfs_router_arc().add_mount("/", "root", None, false);
    test(&kernel);
}

fn install(kernel: &Arc<Kernel>) {
    kernel
        .bring_up_services(vec![a2a::service_decl(true)])
        .unwrap();
}

fn with_zone(test: impl FnOnce(&Arc<Kernel>)) {
    with_storage(|kernel| {
        install(kernel);
        test(kernel);
    });
}

fn with_wal(test: impl FnOnce(&Kernel, &str)) {
    with_zone(|kernel| {
        let ctx = OperationContext::new("owner", "root", true, None, true);
        a2a::ensure_durable_conversation(kernel.as_ref(), &ctx, "a", "b").unwrap();
        let cid = conversation_id("a", "b");
        test(kernel, &conversation_transcript_path(&cid));
        assert_no_sidecars(kernel, &cid);
    });
}

fn assert_no_sidecars(kernel: &Kernel, cid: &str) {
    for name in ["a", "b"] {
        let register = conversation_reader_path(cid, name);
        for file in [
            format!("{register}.seen"),
            register,
            format!("/agents/{name}/receiver.lock"),
        ] {
            assert!(kernel.try_stat(&file, "root").unwrap().is_none(), "{file}");
        }
    }
}

#[test]
fn offline_consumers_keep_the_first_cold_frame_across_reopen() {
    const NAME: &str = "offline_consumers_keep_the_first_cold_frame_across_reopen";
    const CHILD: &str = "NEXUS_OFFLINE_DELIVERY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        // Only this child shrinks the production seal thresholds.
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture"])
            .env(CHILD, NAME)
            .env("NEXUS_STREAM_HOT_WINDOW", "1")
            .env("NEXUS_STREAM_SEAL_BATCH", "2")
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && log.contains("offline cold replay passed"),
            "{log}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    assert_eq!(std::env::var(CHILD).unwrap(), NAME);
    with_zone(cold_replay);
    println!("offline cold replay passed");
}

fn cold_replay(kernel: &Arc<Kernel>) {
    use backends::storage::path_local::PathLocalBackend;
    use kernel::core::stream::wal::wal_stream_prefix;

    let storage = tempfile::tempdir().unwrap();
    let cache = Arc::new(PathLocalBackend::new(storage.path(), false).unwrap());
    let coordinator = kernel.distributed_coordinator();
    let store = coordinator.metastore_for_zone(kernel, "root").unwrap();
    kernel.install_mount_metastore(Kernel::canonical_mount_key("/", "root"), store.clone());
    kernel.set_federation_cache(cache.clone());
    let ctx = OperationContext::new("owner", "root", true, None, true);
    a2a::ensure_durable_conversation(kernel.as_ref(), &ctx, "a", "b").unwrap();
    a2a::ensure_conversation(kernel.as_ref(), &ctx, "a", "c").unwrap();
    let path = conversation_transcript_path(&conversation_id("a", "b"));
    let finite = conversation_transcript_path(&conversation_id("a", "c"));
    let (a, b) = (actor("a"), actor("b"));
    // The legacy stream is empty. A stat of its tail cannot prove retention.
    assert!(a2a::ensure_durable_conversation(kernel.as_ref(), &ctx, "a", "c").is_err());
    let alice = Receiver::claim(kernel, &a, 60).unwrap().unwrap();
    assert!(matches!(
        alice.next("c", 0),
        Err(kernel::kernel::KernelError::NotCommitted(_))
    ));
    let body = "x".repeat(40_000);
    for (target, peer) in [(&path, "b"), (&finite, "c")] {
        for i in 0..3 {
            let id = format!("id-{i}");
            let bytes = serde_json::to_vec(&serde_json::json!({
                "from": "a", "to": peer, "body": body, "send_id": id
            }))
            .unwrap();
            let offset = kernel
                .write_stream_once(target, &a, &bytes, id.as_bytes())
                .unwrap();
            assert_eq!(offset, i);
            if target == &path && i == 0 {
                alice.next("b", 0).unwrap().unwrap().commit().unwrap();
            }
        }
    }
    let prefix = wal_stream_prefix(&path);
    let control = wal_stream_prefix(&finite);
    let until = std::time::Instant::now() + Duration::from_secs(10);
    let sealed = || store.stream_floor(&prefix).unwrap() >= 2;
    let trimmed = || store.stream_earliest(&control).unwrap() >= 2;
    while !sealed() || !trimmed() {
        assert!(std::time::Instant::now() < until, "expected seal and trim");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(store.stream_earliest(&prefix).unwrap(), 0);
    // A retained suffix cannot masquerade as the whole legacy source.
    assert!(FrozenStream::capture(kernel, [&a, &actor("c")], 3).is_err());
    alice.release().unwrap();

    // A ready prefix cannot hide a bounded log in the next batch. Exercise
    // the kernel directly. The contact service separately rejects duplicates.
    let lease = kernel
        .claim_stream_consumer(&a2a::receiver_resource("a"), &a, 60)
        .unwrap()
        .unwrap();
    let mut group = vec![path.clone(); 256];
    assert!(kernel.streams_ready(&group, &a, &lease).unwrap());
    group.push(finite);
    assert!(matches!(
        kernel.streams_ready(&group, &a, &lease),
        Err(KernelError::NotCommitted(_))
    ));
    lease.release().unwrap();

    let reopen = |backend: Arc<PathLocalBackend>| {
        let k = Arc::new(Kernel::new());
        k.set_distributed_coordinator(coordinator.clone());
        k.set_self_address("127.0.0.1:0");
        k.arm_stream_materializer();
        k.vfs_router_arc().add_mount("/", "root", None, false);
        k.install_mount_metastore(Kernel::canonical_mount_key("/", "root"), store.clone());
        k.set_federation_cache(backend);
        k
    };

    // Reopen against the same applied metadata but an empty content cache.
    // The armed check must find Bob's unread cold frame without fetching it.
    // A real read still has to fetch the bytes and cannot consume the hint.
    {
        let empty = tempfile::tempdir().unwrap();
        let blank = PathLocalBackend::new(empty.path(), false).unwrap();
        let missing = reopen(Arc::new(blank));
        missing
            .bring_up_services(vec![a2a::service_decl(true)])
            .unwrap();
        a2a::ensure_durable_conversation(missing.as_ref(), &ctx, "a", "b").unwrap();
        let mut inbox = a2a::RemoteReceiver::claim_with(|method, data| {
            let (service, method) = method.split_once('.').unwrap();
            missing
                .dispatch_rust_call_ctx(&b, service, method, data)
                .unwrap()
                .map_err(|_| ())
        })
        .unwrap()
        .into_inbox();
        let peers = inbox.peers(&[], 0).unwrap();
        assert_eq!(peers, ["a"]);
        let wait = inbox.prepare_wait(peers.clone(), peers, 5000).unwrap();
        assert!(wait.wait().unwrap());
        assert_eq!(missing.armed_watch_count(), 0);
        inbox.release().unwrap();
        let seat = Receiver::claim(&missing, &b, 60).unwrap().unwrap();
        assert!(matches!(
            seat.next("a", 0),
            Err(KernelError::IOError(reason)) if reason.contains("cold segment")
        ));
        seat.release().unwrap();
    }

    // Rebuild the handles from replicated inodes. A legacy opener's
    // different byte budget must not change the durable WAL's policy.
    let fresh = reopen(cache.clone());
    assert!(!fresh.has_stream(&path));
    a2a::ensure_mailbox_stream(fresh.as_ref(), &ctx, &path).unwrap();
    a2a::ensure_durable_conversation(fresh.as_ref(), &ctx, "b", "a").unwrap();
    assert!(a2a::ensure_durable_conversation(fresh.as_ref(), &ctx, "a", "c").is_err());
    let alice = Receiver::claim(&fresh, &a, 60).unwrap().unwrap();
    let bob = Receiver::claim(&fresh, &b, 60).unwrap().unwrap();
    for (seat, peer, start) in [(&alice, "b", 1), (&bob, "a", 0)] {
        for i in start..3 {
            let frame = seat.next(peer, 0).unwrap().unwrap();
            assert_eq!(frame.offset(), i);
            let data: serde_json::Value = serde_json::from_slice(frame.data()).unwrap();
            assert_eq!(data["body"], body);
            assert_eq!(data["send_id"], format!("id-{i}"));
            frame.commit().unwrap();
        }
        assert!(seat.next(peer, 0).unwrap().is_none());
    }
    alice.release().unwrap();
    bob.release().unwrap();

    // Bob consumed his entire log. The same grant cannot speak for Alice,
    // and a replacement receiver fences even a metadata-only observation.
    let claim = || {
        fresh
            .claim_stream_consumer(&a2a::receiver_resource("b"), &b, 60)
            .unwrap()
            .unwrap()
    };
    let first = claim();
    let paths = std::slice::from_ref(&path);
    assert!(!fresh.streams_ready(paths, &b, &first).unwrap());
    assert!(matches!(
        fresh.streams_ready(paths, &a, &first),
        Err(KernelError::PermissionDenied(_))
    ));
    first.clone().release().unwrap();
    let next = claim();
    assert!(matches!(
        fresh.streams_ready(paths, &b, &first),
        Err(KernelError::NotCommitted(_))
    ));
    assert!(!fresh.streams_ready(paths, &b, &next).unwrap());
    next.release().unwrap();
}

#[test]
fn passive_watch_includes_idle_contacts_beyond_the_pending_proof_limit() {
    use a2a::{ReceiveError, RemoteReceiver};
    with_wal(|kernel, path| {
        let ctx = OperationContext::new("owner", "root", true, None, true);
        for i in 0..128 {
            a2a::ensure_durable_conversation(kernel, &ctx, "a", &format!("idle-{i}")).unwrap();
        }
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
        let a = actor("a");
        let calls = AtomicUsize::new(0);
        let unavailable = AtomicBool::new(false);
        let lose_commit = AtomicBool::new(false);
        let foreign = AtomicBool::new(false);
        let mut inbox = RemoteReceiver::claim_with(|method, data| {
            calls.fetch_add(1, SeqCst);
            let request: serde_json::Value = serde_json::from_slice(data).unwrap();
            let action = &request["use"]["action"];
            if action.get("idle").is_some() {
                if unavailable.load(SeqCst) {
                    return Err(());
                }
                if foreign.load(SeqCst) {
                    return Ok(br#"{"Ok":{"idle":{"positions":[["outside",0]]}}}"#.to_vec());
                }
            }
            let (service, method) = method.split_once('.').unwrap();
            let result = kernel
                .dispatch_rust_call_ctx(&a, service, method, data)
                .unwrap()
                .map_err(|_| ())?;
            if action.get("commit").is_some() && lose_commit.swap(false, SeqCst) {
                assert!(String::from_utf8_lossy(&result).contains("committed"));
                return Err(());
            }
            Ok(result)
        })
        .unwrap()
        .into_inbox();
        let peers = inbox.peers(&[], 0).unwrap();
        assert_eq!(peers.len(), 129);
        let names: Vec<_> = peers.iter().map(String::as_str).collect();
        let before = calls.load(SeqCst);
        let empty = inbox.idle_positions(&names).unwrap();
        assert_eq!(calls.load(SeqCst) - before, 1);
        assert_eq!(empty.len(), 129);
        assert!(empty.values().all(|&position| position == 0));
        assert!(!inbox.commit("b", 0..1, None).unwrap());
        unavailable.store(true, SeqCst);
        assert!(inbox.idle_positions(&names).unwrap().is_empty());
        unavailable.store(false, SeqCst);
        foreign.store(true, SeqCst);
        assert_eq!(inbox.idle_positions(&names), Err(ReceiveError::Unknown));
        foreign.store(false, SeqCst);
        for invalid in [vec!["b".into(), "b".into()], vec!["unknown".into()]] {
            let wait = inbox.prepare_wait(peers.clone(), invalid, 100).unwrap();
            assert_eq!(wait.wait(), Err(ReceiveError::Refused));
            assert_eq!(kernel.armed_watch_count(), 0);
        }
        let mut idle = peers.clone();
        idle.retain(|name| name != "b");
        let subset = inbox.prepare_wait(peers.clone(), idle.clone(), 1).unwrap();
        idle.push("b".into());
        assert_eq!(inbox.head("b", 0).unwrap(), (0..0, None));
        let full = inbox.prepare_wait(peers.clone(), idle, 5000).unwrap();
        // Race a committed append against registration. With the old
        // truncation both waits observed exactly the same 128 empty heads.
        kernel
            .write_stream_once(path, &actor("b"), ONE, b"same")
            .unwrap();
        assert!(!subset.wait().unwrap());
        assert!(full.wait().unwrap());
        assert_eq!(kernel.armed_watch_count(), 0);
        let empty = inbox.idle_positions(&names).unwrap();
        assert_eq!(empty.len(), 128);
        assert!(!empty.contains_key("b"));
        let (interval, head) = inbox.head("b", 0).unwrap();
        assert_eq!(interval, 0..1);
        assert!(head.is_some());
        let offer = head.unwrap();
        assert_eq!(offer.bytes, ONE);
        assert_eq!(offer.record.envelope().body, "hello");
        let message = a2a::PeerEnvelope::from_bytes(ONE).unwrap();
        let legacy = a2a::PeerRecord::json_line(message, path, 83);
        assert_eq!(offer.record, legacy);
        let receipt = offer.receipt;
        let proof = Some(&receipt);
        assert!(!inbox.commit("b", 0..0, proof).unwrap());
        assert!(!inbox.commit("b", 0..2, proof).unwrap());
        // The server advanced but the reply never reached this inbox.
        // A hint for the now empty stream must not bypass reconciliation.
        lose_commit.store(true, SeqCst);
        let attempt = inbox.commit("b", interval.clone(), proof);
        assert_eq!(attempt, Err(ReceiveError::Unknown));
        let empty = inbox.idle_positions(&names).unwrap();
        assert_eq!(empty.len(), 128);
        assert!(!empty.contains_key("b"));
        assert!(inbox.commit("b", interval, proof).unwrap());
        assert_eq!(inbox.idle_positions(&names).unwrap().get("b"), Some(&1));
        assert_eq!(inbox.head("b", 0).unwrap(), (1..1, None));
        inbox.release().unwrap();
    });
}

#[test]
fn passive_wait_covers_first_contact_and_tail_without_blocking_receipt_or_renewal() {
    use a2a::{ReceiveError, RemoteReceiver};
    with_wal(|kernel, path| {
        let a = actor("a");
        let b = actor("b");
        let cancellations = std::sync::atomic::AtomicUsize::new(0);
        let mut inbox = RemoteReceiver::claim_with_cancellation(|method, data, cancel| {
            if cancel.is_some() {
                cancellations.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return Err(());
            }
            let (service, method) = method.split_once('.').unwrap();
            kernel
                .dispatch_rust_call_ctx(&a, service, method, data)
                .unwrap()
                .map_err(|_| ())
        })
        .unwrap()
        .into_inbox();
        let peers = inbox.peers(&[], 0).unwrap();
        assert_eq!(peers, ["b"]);
        assert_eq!(inbox.head("b", 0).unwrap(), (0..0, None));
        let stopped = inbox
            .prepare_wait(peers.clone(), peers.clone(), 5000)
            .unwrap();
        assert_eq!(stopped.wait_until(async {}), Err(ReceiveError::Unknown));
        assert_eq!(cancellations.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(inbox.head("b", 0).unwrap(), (0..0, None));
        assert_eq!(kernel.armed_watch_count(), 0);
        // The tail advanced before registration. The armed recheck must
        // catch it without waiting for a second publication.
        let before = inbox
            .prepare_wait(peers.clone(), peers.clone(), 5000)
            .unwrap();
        kernel.write_stream_once(path, &b, ONE, b"same").unwrap();
        assert!(before.wait().unwrap());
        let (interval, head) = inbox.head("b", 0).unwrap();
        assert_eq!(interval, 0..1);
        assert!(head.is_some());
        let receipt = head.unwrap().receipt;
        let armed = || {
            let until = std::time::Instant::now() + Duration::from_secs(3);
            while kernel.armed_watch_count() == 0 {
                assert!(std::time::Instant::now() < until, "wait was never armed");
                std::thread::yield_now();
            }
        };
        let directory = inbox.prepare_wait(peers.clone(), vec![], 5000).unwrap();
        std::thread::scope(|scope| {
            let parked = scope.spawn(move || directory.wait());
            armed();
            let other = inbox.prepare_wait(peers.clone(), vec![], 1).unwrap();
            assert_eq!(other.wait(), Err(ReceiveError::Busy));
            inbox.renew().unwrap();
            assert!(inbox.commit("b", interval, Some(&receipt)).unwrap());
            assert!(!parked.is_finished());
            let ctx = OperationContext::new("owner", "root", true, None, true);
            a2a::ensure_durable_conversation(kernel, &ctx, "a", "c").unwrap();
            assert_eq!(parked.join().unwrap(), Ok(true));
        });
        let peers = inbox.peers(&[], 0).unwrap();
        assert_eq!(peers, ["b", "c"]);
        let tail = inbox
            .prepare_wait(peers.clone(), vec!["b".into()], 5000)
            .unwrap();
        std::thread::scope(|scope| {
            let parked = scope.spawn(move || tail.wait());
            armed();
            kernel.write_stream_once(path, &b, THREE, b"third").unwrap();
            assert_eq!(parked.join().unwrap(), Ok(true));
        });
        assert_eq!(kernel.armed_watch_count(), 0);
        let (interval, offer) = inbox.head("b", 0).unwrap();
        let receipt = offer.unwrap().receipt;
        assert_eq!(interval, 1..2);
        assert!(inbox.commit("b", interval, Some(&receipt)).unwrap());
        assert!(!inbox
            .prepare_wait(peers.clone(), vec!["b".into()], 1)
            .unwrap()
            .wait()
            .unwrap());
        let retired = inbox.prepare_wait(peers, vec![], 100).unwrap();
        inbox.release().unwrap();
        assert_eq!(retired.wait(), Err(ReceiveError::Lost));
        assert_eq!(kernel.armed_watch_count(), 0);
    });
}

#[test]
fn legacy_registers_cannot_restart_an_empty_or_consumed_peer_stream() {
    with_wal(|kernel, path| {
        let (a, b) = (actor("a"), actor("b"));
        let register = conversation_reader_path(&conversation_id("a", "b"), "a");
        let blocked = |tail| {
            let stat = kernel.stat_for_peer(path, "root").unwrap().unwrap();
            assert_eq!(stat.stream_capacity, Some(0));
            assert_eq!(stat.size, tail);
            for file in [&register, &format!("{register}.seen")] {
                assert!(matches!(
                    kernel.read(file, &a, 0, 0),
                    Err(KernelError::PermissionDenied(_))
                ));
                assert!(matches!(
                    kernel.write(file, &a, b"old", 0),
                    Err(KernelError::PermissionDenied(_))
                ));
                assert!(matches!(
                    kernel.read_versioned_content(file, &a),
                    Err(Failed(KernelError::PermissionDenied(_)))
                ));
                assert!(matches!(
                    kernel.replace_content_if_version(file, &a, b"old", None),
                    Err(Failed(KernelError::PermissionDenied(_)))
                ));
                assert!(kernel.try_stat(file, "root").unwrap().is_none());
            }
        };
        blocked(0);
        // A legacy log can have exactly the same tail. Its register still
        // works, and user files with a similar suffix stay outside the guard.
        let old = conversation_id("a", "c");
        let cursor = conversation_reader_path(&old, "a");
        assert!(matches!(
            kernel.apply_mutating_write_hooks(&cursor, &a, b"old"),
            Err(KernelError::PermissionDenied(_))
        ));
        a2a::ensure_conversation(kernel, &a, "a", "c").unwrap();
        let log = conversation_transcript_path(&old);
        let stat = kernel.stat_for_peer(&log, "root").unwrap().unwrap();
        assert_eq!(stat.size, 0);
        let capacity = a2a::MAILBOX_STREAM_CAPACITY as u64;
        assert_eq!(stat.stream_capacity, Some(capacity));
        for file in [cursor, format!("/workspace{register}")] {
            assert!(kernel.apply_mutating_write_hooks(&file, &a, b"old").is_ok());
        }

        kernel.write_stream_once(path, &b, ONE, b"same").unwrap();
        let reader = Receiver::claim(kernel, &a, 60).unwrap().unwrap();
        reader.next("b", 0).unwrap().unwrap().commit().unwrap();
        reader.release().unwrap();
        blocked(1);
        let next = Receiver::claim(kernel, &a, 60).unwrap().unwrap();
        assert!(next.next("b", 0).unwrap().is_none());
        next.release().unwrap();
    });
}

#[test]
fn legacy_writers_cannot_bypass_receipts_on_durable_peer_streams() {
    with_wal(|kernel, path| {
        let b = actor("b");
        let alias = a2a::agent_conversation_link_path("b", "a") + a2a::TRANSCRIPT_LEAF;
        let refuse = |target: &str| {
            // A plausible send_id in the payload is not an append receipt.
            for error in [
                kernel
                    .write(target, &b, ONE, 0)
                    .map(|r| r.size)
                    .unwrap_err(),
                kernel.stream_write_nowait(target, ONE, &b).unwrap_err(),
            ] {
                let KernelError::PermissionDenied(why) = error else {
                    panic!("{error:?}");
                };
                assert!(
                    why.contains("stream requires an idempotent append"),
                    "{why}"
                );
            }
        };
        refuse(path);
        refuse(&alias);
        assert_eq!(kernel.stream_tail(path).unwrap(), 0);
        assert_eq!(kernel.write_stream_once(path, &b, ONE, b"same").unwrap(), 0);
        refuse(path);
        refuse(&alias);
        assert_eq!(
            kernel.write_stream_once(&alias, &b, ONE, b"same").unwrap(),
            0
        );
        assert_eq!(kernel.stream_tail(path).unwrap(), 1);

        // Same namespace, different retention. Then same retention and
        // suffix, but outside the canonical pair namespace.
        a2a::ensure_conversation(kernel, &b, "b", "c").unwrap();
        let rolling = conversation_transcript_path(&conversation_id("b", "c"));
        let unrelated = format!("/workspace{path}");
        kernel
            .sys_setattr(
                &unrelated,
                &b,
                i32::from(kernel::meta_store::DT_STREAM),
                "",
                None,
                None,
                None,
                "wal",
                "root",
                false,
                0,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap();
        for target in [rolling, unrelated] {
            assert_eq!(kernel.stream_write_nowait(&target, ONE, &b).unwrap(), 0);
            assert_eq!(kernel.write(&target, &b, ONE, 0).unwrap().size, 1);
            assert_eq!(kernel.stream_tail(&target).unwrap(), 2);
        }
    });
}

#[test]
fn durable_admission_checks_the_stamped_pair_before_spending_the_key() {
    with_wal(|kernel, path| {
        let (a, b, c) = (actor("a"), actor("b"), actor("c"));
        let alias = a2a::agent_conversation_link_path("b", "a") + a2a::TRANSCRIPT_LEAF;
        let session = br#"{"to":"a","kind":"session","body":"control"}"#;
        let shutdown = br#"{"to":"a","kind":"shutdown_request","body":"stop"}"#;
        let wrong = br#"{"to":"c","body":"wrong pair"}"#;
        let invalid = br#"{"to":"a","body":"hello","delivery":"unknown"}"#;
        let positional = br#"["queue","b","a","hello",null,1,null,"message",null,"same"]"#;
        let batch = [ONE, b"\n", THREE].concat();
        let refuse = |target: &str, ctx: &OperationContext, bytes: &[u8]| {
            assert!(matches!(
                kernel.write_stream_once(target, ctx, bytes, b"same"),
                Err(Failed(KernelError::PermissionDenied(_)))
            ));
            assert_eq!(kernel.stream_tail(path).unwrap(), 0);
            let receipt = kernel.stream_append_offset(path, ctx, b"same").unwrap();
            assert_eq!(receipt, None);
        };
        for target in [path, alias.as_str()] {
            for bytes in [
                session.as_slice(),
                shutdown,
                wrong,
                invalid,
                positional,
                br#"{"to":"a","body":"hello","summary":5}"#,
                br#"{"to":"a","body":"hello","timestamp":-1}"#,
                br#"{"to":"a","body":"hello","color":false}"#,
                br#"{"to":"a","body":"hello","request_id":{}}"#,
                &batch,
                b"not JSON",
                THREE,
            ] {
                refuse(target, &b, bytes);
            }
            // The submitted sender matches the pair, the stamped one does not.
            refuse(target, &c, ONE);
        }
        // The body may discuss a control request without becoming one.
        let data = br#"{"to":"a","from":"c","body":"shutdown_request","send_id":"same"}"#;
        for target in [&alias, path] {
            let offset = kernel.write_stream_once(target, &b, data, b"same").unwrap();
            assert_eq!(offset, 0);
        }
        assert_eq!(kernel.stream_tail(path).unwrap(), 1);
        let reader = Receiver::claim(kernel, &a, 60).unwrap().unwrap();
        let frame = reader.next("b", 0).unwrap().unwrap();
        let actual: serde_json::Value = serde_json::from_slice(frame.data()).unwrap();
        assert_eq!(actual["from"], "b");
        assert_eq!(actual["body"], "shutdown_request");
        frame.commit().unwrap();
        assert!(reader.next("b", 0).unwrap().is_none());
        check_peer_wire(kernel, path, &b, &reader);
        reader.release().unwrap();
    });
}

fn check_peer_wire(kernel: &Kernel, path: &str, writer: &OperationContext, reader: &Receiver<'_>) {
    // Old three-field and full SudoCode encodings both have stable bytes.
    let old = a2a::PeerEnvelope::from_bytes(OLD).unwrap();
    assert!(old.delivery.is_steer());
    assert_eq!(old.to_bytes(), OLD);
    let full = concat!(
        r#"{"delivery":"queue","from":"b","to":"a","body":"你好","summary":"s","#,
        r#""timestamp":12,"color":"red","kind":"message","request_id":"q","send_id":"full"}"#,
    );
    let message = a2a::PeerEnvelope::from_bytes(full.as_bytes()).unwrap();
    assert_eq!(message.delivery, a2a::PeerDeliveryMode::Queue);
    assert_eq!(message.to_bytes(), full.as_bytes());
    let projected = a2a::MailboxEnvelope::from_bytes(full.as_bytes()).unwrap();
    assert_eq!(projected.body, message.body);
    // Incoming bytes with an unknown extension must survive admission and
    // replay verbatim, even though the typed projection omits that field.
    let extended = full.replacen('{', " {\"extension\":true,", 1);
    for _ in 0..2 {
        let offset = kernel
            .write_stream_once(path, writer, extended.as_bytes(), b"full")
            .unwrap();
        assert_eq!(offset, 1);
    }
    let frame = reader.next("b", 0).unwrap().unwrap();
    assert_eq!(frame.data(), extended.as_bytes());
    assert_eq!(a2a::PeerEnvelope::from_bytes(frame.data()), Some(message));
    frame.commit().unwrap();
    assert!(reader.next("b", 0).unwrap().is_none());
}

#[test]
fn control_mailboxes_cannot_claim_an_empty_or_populated_peer_stream() {
    use a2a::session::{SessionEndpoint, SessionSide};
    use a2a::session_io::SessionMailbox;

    with_zone(|kernel| {
        let (a, b) = (actor("a"), actor("b"));
        a2a::ensure_durable_conversation(kernel.as_ref(), &a, "a", "b").unwrap();
        let endpoint = SessionEndpoint::new("a".into(), "b".into(), "control".into());
        let refuse = || {
            for (ctx, side) in [(&a, SessionSide::Agent), (&b, SessionSide::Controller)] {
                let result =
                    SessionMailbox::open(kernel.clone(), ctx.clone(), endpoint.clone(), side);
                assert!(matches!(result, Err(reason) if reason.contains("finite stream")));
            }
        };
        refuse();
        kernel
            .write_stream_once(&endpoint.transcript, &b, ONE, b"same")
            .unwrap();
        refuse();
        let reader = Receiver::claim(kernel, &a, 60).unwrap().unwrap();
        let frame = reader.next("b", 0).unwrap().unwrap();
        assert_eq!((frame.offset(), frame.data()), (0, ONE));
        frame.commit().unwrap();
        assert!(reader.next("b", 0).unwrap().is_none());
        reader.release().unwrap();
    });
}

#[test]
fn detached_receipt_commits_only_its_original_read_across_tail_growth_and_handoff() {
    with_wal(|kernel, path| {
        let (a, b) = (actor("a"), actor("b"));
        let alice = Receiver::claim(kernel, &a, 60).unwrap().unwrap();
        let bob = Receiver::claim(kernel, &b, 60).unwrap().unwrap();
        kernel.write_stream_once(path, &b, ONE, b"same").unwrap();
        let (body, first) = alice.next("b", 0).unwrap().unwrap().into_parts();
        assert_eq!(body, ONE);
        kernel.write_stream_once(path, &b, THREE, b"third").unwrap();
        bob.next("a", 0).unwrap().unwrap().commit().unwrap();
        assert!(first.commit(kernel, &b).is_err());
        assert_eq!(alice.next("b", 0).unwrap().unwrap().offset(), 0);
        first.commit(kernel, &a).unwrap();
        first.commit(kernel, &a).unwrap();
        let (body, outstanding) = alice.next("b", 0).unwrap().unwrap().into_parts();
        assert_eq!(body, THREE);
        alice.release().unwrap();
        let replacement = Receiver::claim(kernel, &a, 60).unwrap().unwrap();
        assert!(first.commit(kernel, &a).is_err());
        assert!(outstanding.commit(kernel, &a).is_err());
        let next = replacement.next("b", 0).unwrap().unwrap();
        assert_eq!((next.offset(), next.data()), (1, THREE));
        next.commit().unwrap();
        assert!(replacement.next("b", 0).unwrap().is_none());
        assert_eq!(bob.next("a", 0).unwrap().unwrap().offset(), 1);
        replacement.release().unwrap();
        bob.release().unwrap();
    });
}

#[test]
fn receiver_requires_write_on_its_own_seat_even_after_reading_a_frame() {
    use kernel::vfs_router::RouteResult;
    use kernel::{Permission, PermissionProvider};

    struct SeatPolicy {
        writable: bool,
        revoked_source: Option<String>,
    }
    impl PermissionProvider for SeatPolicy {
        fn check(
            &self,
            path: &str,
            route: Option<&RouteResult>,
            permission: Permission,
            ctx: &OperationContext,
        ) -> Result<(), KernelError> {
            if permission == Permission::Read && self.revoked_source.as_deref() == Some(path) {
                return Err(KernelError::PermissionDenied("log read revoked".into()));
            }
            if permission == Permission::Write {
                assert_eq!(ctx.agent_id.as_deref(), Some("a"));
                assert_eq!(route.unwrap().zone_id, "root");
                assert_eq!(path, a2a::receiver_resource("a"));
                if !self.writable {
                    return Err(KernelError::PermissionDenied("seat write revoked".into()));
                }
            }
            Ok(())
        }
    }

    fn denied<T>(result: Result<T, KernelError>) {
        let Err(KernelError::PermissionDenied(reason)) = result else {
            panic!("expected the seat write policy to refuse the operation");
        };
        assert_eq!(reason, "seat write revoked");
    }

    with_wal(|kernel, path| {
        let (a, b) = (actor("a"), actor("b"));
        kernel.write_stream_once(path, &b, ONE, b"same").unwrap();
        let allow_seat = |writable| {
            kernel.set_permission_provider(Arc::new(Box::new(SeatPolicy {
                writable,
                revoked_source: None,
            })));
        };
        allow_seat(false);
        denied(Receiver::claim(kernel, &a, 60));
        allow_seat(true);
        let reader = Receiver::claim(kernel, &a, 60).unwrap().unwrap();
        let frame = reader.next("b", 0).unwrap().unwrap();
        assert_eq!((frame.offset(), frame.data()), (0, ONE));
        allow_seat(false);
        denied(reader.renew(60));
        denied(reader.next("b", 0));
        denied(frame.commit());
        assert!(reader.release().unwrap());

        allow_seat(true);
        let replacement = Receiver::claim(kernel, &a, 60).unwrap().unwrap();
        let pending = replacement.next("b", 0).unwrap().unwrap();
        assert_eq!((pending.offset(), pending.data()), (0, ONE));
        // A live lease cannot stand in for continued access to the source.
        kernel.set_permission_provider(Arc::new(Box::new(SeatPolicy {
            writable: true,
            revoked_source: Some(path.to_owned()),
        })));
        assert!(replacement.renew(60).unwrap());
        assert!(matches!(
            pending.commit(),
            Err(KernelError::PermissionDenied(reason)) if reason == "log read revoked"
        ));
        allow_seat(true);
        let pending = replacement.next("b", 0).unwrap().unwrap();
        assert_eq!((pending.offset(), pending.data()), (0, ONE));
        pending.commit().unwrap();
        assert!(replacement.next("b", 0).unwrap().is_none());
        assert!(replacement.release().unwrap());
    });
}

#[test]
fn frozen_capture_requires_both_readers_and_the_exact_original_tail() {
    use kernel::vfs_router::RouteResult;
    use kernel::{Permission, PermissionProvider};

    struct DenyRegister(String);
    impl PermissionProvider for DenyRegister {
        fn check(
            &self,
            path: &str,
            _route: Option<&RouteResult>,
            permission: Permission,
            ctx: &OperationContext,
        ) -> Result<(), KernelError> {
            if path == self.0
                && matches!(permission, Permission::Read)
                && ctx.agent_id.as_deref() == Some("b")
            {
                return Err(KernelError::PermissionDenied("private register".into()));
            }
            Ok(())
        }
    }

    let (a, b) = (actor("a"), actor("b"));
    with_zone(|kernel| {
        let cid = conversation_id("a", "b");
        let path = conversation_transcript_path(&cid);
        let read = |tail| FrozenStream::capture(kernel, [&a, &b], tail);
        assert!(read(0).is_err());
        a2a::ensure_conversation(kernel.as_ref(), &a, "a", "b").unwrap();
        assert_eq!(read(0).unwrap().prepare().unwrap().positions().frames, 0);
        kernel.stream_write_nowait(&path, ONE, &b).unwrap();
        kernel.stream_write_nowait(&path, TWO, &a).unwrap();
        assert!(read(1).is_err());
        assert!(read(3).is_err());
        assert!(FrozenStream::capture(kernel, [&a, &a], 2).is_err());
        let snapshot = read(2).unwrap();
        let import = snapshot.prepare().unwrap();
        assert_eq!(import.positions().next, [0, 0]);
        assert_eq!(import.positions().frames, 2);
        assert_no_sidecars(kernel, &cid);
        let register = conversation_reader_path(&cid, "b");
        kernel.set_permission_provider(Arc::new(Box::new(DenyRegister(register))));
        assert!(matches!(read(2), Err(KernelError::PermissionDenied(_))));
        assert_eq!(kernel.stream_tail(&path).unwrap(), 2);
    });
    with_wal(|kernel, _| {
        assert!(FrozenStream::capture(kernel, [&a, &b], 0).is_err());
    });
}

#[test]
fn restore_resumes_an_exact_prefix_then_reconciles_outbox_and_both_cursors() {
    let source = [ONE, TWO, ONE, THREE];
    let import = Import::prepare(wal(&source), sides()).unwrap();
    let expected = Positions {
        frames: 3,
        next: [2, 1],
    };
    assert_eq!(import.positions(), expected);
    with_wal(|kernel, path| {
        let (a, b) = (actor("a"), actor("b"));
        let alice = Receiver::claim(kernel, &a, 60).unwrap().unwrap();
        let bob = Receiver::claim(kernel, &b, 60).unwrap().unwrap();
        assert!(import.restore([&bob, &alice]).is_err());
        assert_eq!(kernel.stream_tail(path).unwrap(), 0);

        // Crash after the first durable append and only one side's commit.
        let service: &dyn KernelConvenience = kernel;
        let first = service.write_stream_once(path, &b, ONE, b"same").unwrap();
        assert_eq!(first, 0);
        assert_eq!(
            kernel.stream_append_offset(path, &a, b"same").unwrap(),
            None
        );
        assert_eq!(
            kernel.stream_append_offset(path, &b, b"same").unwrap(),
            Some(0)
        );
        alice.next("b", 0).unwrap().unwrap().commit().unwrap();
        alice.release().unwrap();
        bob.release().unwrap();
        let legacy = "/agents/a/receiver.lock";
        let holder = kernel
            .sys_lock(legacy, "", 1, 60, "legacy")
            .unwrap()
            .unwrap();
        assert!(Receiver::claim(kernel, &a, 60).unwrap().is_none());
        assert!(kernel.sys_unlock(legacy, &holder, false).unwrap());
        let alice = Receiver::claim(kernel, &a, 60).unwrap().unwrap();
        // Keep the old writer's literal address independent of the new
        // resolver. Both acquisition orders must exclude the other holder.
        let contender = kernel.sys_lock(legacy, "", 1, 60, "legacy").unwrap();
        assert!(contender.is_none());
        let bob = Receiver::claim(kernel, &b, 60).unwrap().unwrap();
        assert_eq!(import.restore([&alice, &bob]).unwrap(), expected);
        // An ambiguous completion must be safely repeatable.
        assert_eq!(import.restore([&alice, &bob]).unwrap(), expected);
        assert_eq!(kernel.stream_tail(path).unwrap(), 3);
        assert_eq!(
            service.write_stream_once(path, &a, TWO, b"same").unwrap(),
            1
        );
        assert_eq!(
            service.write_stream_once(path, &b, ONE, b"same").unwrap(),
            0
        );
        assert!(service.write_stream_once(path, &b, THREE, b"same").is_err());
        // A matching key with changed bytes reaches the storage check.
        let changed = br#"{"from":"b","to":"a","body":"changed","send_id":"same"}"#;
        assert!(matches!(
            service.write_stream_once(path, &b, changed, b"same"),
            Err(Failed(KernelError::NotCommitted(why))) if why.contains("reused with different data")
        ));
        let next = alice.next("b", 0).unwrap().unwrap();
        assert_eq!(next.offset(), 2);
        assert_eq!(next.data(), THREE);
        assert_eq!(bob.next("a", 0).unwrap().unwrap().data(), TWO);
        next.commit().unwrap();
        // Never roll a live cursor back to an older export.
        assert!(import.restore([&alice, &bob]).is_err());
        assert!(alice.next("b", 0).unwrap().is_none());
        assert_eq!(kernel.stream_tail(path).unwrap(), 3);
        alice.release().unwrap();
        bob.release().unwrap();
    });
}

#[test]
fn restore_refuses_a_one_sided_index_before_spending_a_send_or_a_cursor() {
    let source = [ONE, TWO, ONE, THREE];
    let import = Import::prepare(wal(&source), sides()).unwrap();
    for (owner, peer) in [("a", "b"), ("b", "a")] {
        with_wal(|kernel, path| {
            let (a, b) = (actor("a"), actor("b"));
            let admin = OperationContext::new("owner", "root", true, None, true);
            let alias = a2a::agent_conversation_link_path(owner, peer);
            assert!(kernel.unlink(&alias, &admin, false).unwrap().hit);
            let alice = Receiver::claim(kernel, &a, 60).unwrap().unwrap();
            let bob = Receiver::claim(kernel, &b, 60).unwrap().unwrap();
            assert_eq!(alice.peers(&[], 0).unwrap().is_empty(), owner == "a");
            assert_eq!(bob.peers(&[], 0).unwrap().is_empty(), owner == "b");
            assert!(matches!(
                import.restore([&alice, &bob]),
                Err(KernelError::NotCommitted(why)) if why.contains("not discoverable")
            ));
            assert_eq!(kernel.stream_tail(path).unwrap(), 0);
            for ctx in [&a, &b] {
                let receipt = kernel.stream_append_offset(path, ctx, b"same").unwrap();
                assert_eq!(receipt, None);
            }
            assert!(kernel.try_stat(&alias, "root").unwrap().is_none());
            alice.release().unwrap();
            bob.release().unwrap();
        });
    }
}

#[test]
fn restore_rechecks_discovery_and_leaves_both_pending_heads_unspent() {
    use kernel::vfs_router::RouteResult;
    use kernel::{Permission, PermissionProvider};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Visibility {
        first_write: AtomicBool,
        hidden: Arc<AtomicBool>,
    }
    impl PermissionProvider for Visibility {
        fn check(
            &self,
            path: &str,
            _route: Option<&RouteResult>,
            permission: Permission,
            ctx: &OperationContext,
        ) -> Result<(), KernelError> {
            if matches!(permission, Permission::Write)
                && path.ends_with("/transcript")
                && self.first_write.swap(false, Ordering::SeqCst)
            {
                self.hidden.store(true, Ordering::SeqCst);
            }
            if path == "/agents/b/conversations/a"
                && ctx.agent_id.as_deref() == Some("b")
                && self.hidden.load(Ordering::SeqCst)
            {
                return Err(KernelError::PermissionDenied("hidden contact".into()));
            }
            Ok(())
        }
    }

    let source = [ONE, TWO, ONE, THREE];
    let import = Import::prepare(wal(&source), sides()).unwrap();
    with_wal(|kernel, path| {
        let (a, b) = (actor("a"), actor("b"));
        let alice = Receiver::claim(kernel, &a, 60).unwrap().unwrap();
        let bob = Receiver::claim(kernel, &b, 60).unwrap().unwrap();
        let hidden = Arc::new(AtomicBool::new(false));
        kernel.set_permission_provider(Arc::new(Box::new(Visibility {
            first_write: AtomicBool::new(true),
            hidden: hidden.clone(),
        })));
        assert_eq!(bob.peers(&[], 0).unwrap(), ["a"]);
        assert!(matches!(
            import.restore([&alice, &bob]),
            Err(KernelError::OutcomeUnknown(why)) if why.contains("not discoverable")
        ));
        assert!(bob.peers(&[], 0).unwrap().is_empty());
        assert_eq!(kernel.stream_tail(path).unwrap(), 3);
        let pending = || {
            let left = alice.next("b", 0).unwrap().unwrap();
            let right = bob.next("a", 0).unwrap().unwrap();
            assert_eq!((left.offset(), left.data()), (2, THREE));
            assert_eq!((right.offset(), right.data()), (1, TWO));
        };
        pending();
        hidden.store(false, Ordering::SeqCst);
        assert_eq!(bob.peers(&[], 0).unwrap(), ["a"]);
        assert_eq!(import.restore([&alice, &bob]).unwrap(), import.positions());
        assert_eq!(kernel.stream_tail(path).unwrap(), 3);
        pending();
        alice.release().unwrap();
        bob.release().unwrap();
    });
}

#[test]
fn a_refused_second_append_leaves_a_recoverable_prefix_and_no_false_clean_refusal() {
    use kernel::core::dispatch::{HookContext, HookOutcome, NativeInterceptHook};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct RefuseAliceOnce(AtomicBool);
    impl NativeInterceptHook for RefuseAliceOnce {
        fn name(&self) -> &str {
            "refuse_alice_once"
        }
        fn on_pre(&self, ctx: &HookContext) -> Result<HookOutcome, String> {
            if let HookContext::Write(write) = ctx {
                if write.path.ends_with("/transcript")
                    && write.identity.agent_id == "a"
                    && self.0.swap(false, Ordering::SeqCst)
                {
                    return Err("fixture refused second writer".into());
                }
            }
            Ok(HookOutcome::Pass)
        }
    }

    let source = [ONE, TWO, ONE, THREE];
    let import = Import::prepare(wal(&source), sides()).unwrap();
    with_wal(|kernel, path| {
        let service = kernel.enlist_hook_only_service("fixture").unwrap();
        kernel.register_service_hook(&service, Box::new(RefuseAliceOnce(AtomicBool::new(true))));
        let (a, b) = (actor("a"), actor("b"));
        let alice = Receiver::claim(kernel, &a, 60).unwrap().unwrap();
        let bob = Receiver::claim(kernel, &b, 60).unwrap().unwrap();
        let err = import.restore([&alice, &bob]).unwrap_err();
        assert!(
            matches!(err, KernelError::OutcomeUnknown(ref reason)
            if reason.contains("fixture refused second writer")),
            "{err}"
        );
        assert_eq!(kernel.stream_tail(path).unwrap(), 1);
        assert_eq!(alice.next("b", 0).unwrap().unwrap().offset(), 0);
        assert_eq!(bob.next("a", 0).unwrap().unwrap().offset(), 0);
        assert_eq!(import.restore([&alice, &bob]).unwrap(), import.positions());
        assert_eq!(kernel.stream_tail(path).unwrap(), 3);
        assert_eq!(alice.next("b", 0).unwrap().unwrap().data(), THREE);
        assert_eq!(bob.next("a", 0).unwrap().unwrap().data(), TWO);
        alice.release().unwrap();
        bob.release().unwrap();
    });
}

#[test]
fn mixed_newlines_use_source_bytes_and_never_split_utf8_or_pending_messages() {
    let first = r#"{"from":"b","to":"a","body":"你好","send_id":"first"}"#;
    let bytes = format!("{first}\r\n{}\n", std::str::from_utf8(TWO).unwrap());
    let prepare = |end| {
        let register = format!(r#"{{"read_offset":{end}}}"#);
        Import::prepare(
            History::JsonLines(bytes.as_bytes()),
            [side("a", Some(register.as_bytes())), side("b", None)],
        )
        .map(|m| m.positions())
    };
    assert_eq!(
        prepare(first.len() + 2).unwrap(),
        Positions {
            frames: 2,
            next: [1, 0]
        }
    );
    for end in [
        first.chars().count() + 2,
        first.len() + 1,
        bytes.len() + 1,
        1,
    ] {
        assert!(prepare(end).is_err());
    }
    let register = format!(r#"{{"read_offset":{}}}"#, first.len() + 2);
    let import = Import::prepare(
        History::JsonLines(bytes.as_bytes()),
        [side("a", Some(register.as_bytes())), side("b", None)],
    )
    .unwrap();
    with_wal(|kernel, path| {
        let (a, b) = (actor("a"), actor("b"));
        let alice = Receiver::claim(kernel, &a, 60).unwrap().unwrap();
        let bob = Receiver::claim(kernel, &b, 60).unwrap().unwrap();
        assert_eq!(import.restore([&alice, &bob]).unwrap().next, [1, 0]);
        assert_eq!(
            kernel.stream_append_offset(path, &b, b"first").unwrap(),
            Some(0)
        );
        assert_eq!(alice.next("b", 0).unwrap().unwrap().data(), TWO);
        assert_eq!(bob.next("a", 0).unwrap().unwrap().data(), first.as_bytes());
        alice.release().unwrap();
        bob.release().unwrap();
    });
}

#[test]
fn identical_but_unkeyed_prefix_is_never_adopted_or_appended_twice() {
    let source = [ONE, TWO, ONE, THREE];
    let import = Import::prepare(wal(&source), sides()).unwrap();
    with_storage(|kernel| {
        let (a, b) = (actor("a"), actor("b"));
        // Seed genuine pre-upgrade bytes before the service is installed.
        a2a::ensure_durable_conversation(kernel.as_ref(), &a, "a", "b").unwrap();
        let path = &conversation_transcript_path(&conversation_id("a", "b"));
        assert!(kernel.write(path, &b, ONE, 0u64).unwrap().hit);
        install(kernel);
        let alice = Receiver::claim(kernel, &a, 60).unwrap().unwrap();
        let bob = Receiver::claim(kernel, &b, 60).unwrap().unwrap();
        assert!(import.restore([&alice, &bob]).is_err());
        assert_eq!(kernel.stream_tail(path).unwrap(), 1);
        assert_eq!(
            kernel.stream_append_offset(path, &b, b"same").unwrap(),
            None
        );
        assert_eq!(alice.next("b", 0).unwrap().unwrap().offset(), 0);
        alice.release().unwrap();
        bob.release().unwrap();
        assert_no_sidecars(kernel, &conversation_id("a", "b"));
    });
}

#[test]
fn untrusted_or_ambiguous_history_cannot_become_verified_peer_input() {
    let empty = [side("a", None), side("b", None)];
    for bad in [
        &b"invalid"[..],
        br#"{"from":"c","to":"b","body":"wrong"}"#,
        br#"{"from":"a","to":"a","body":"wrong"}"#,
        br#"{"from":"a","to":"b","body":"p","kind":"session"}"#,
        br#"{"from":"a","to":"b","body":"p","kind":"shutdown_request"}"#,
        br#"{"from":"a","to":"b","body":"p","delivery":"unknown"}"#,
        br#"{"from":"b","to":"a","body":"changed","send_id":"same"}"#,
        br#"{"from":"a","from":"b","to":"a","body":"wrong"}"#,
    ] {
        assert!(Import::prepare(wal(&[ONE, bad]), empty).is_err());
    }
    assert!(Import::prepare(
        History::Wal {
            original_path: "/elsewhere/transcript".into(),
            frames: &[ONE]
        },
        empty
    )
    .is_err());
    assert!(Import::prepare(History::JsonLines(ONE), empty).is_err());
    assert!(Import::prepare(wal(&[ONE]), [empty[0], empty[0]]).is_err());
    for bad in [
        &b""[..],
        b"{}",
        br#"{"read_offset":2}"#,
        br#"{"read_offset":-1}"#,
    ] {
        assert!(Import::prepare(wal(&[ONE]), [side("a", Some(bad)), empty[1]]).is_err());
    }
    for bad in [
        &b"not-json"[..],
        br#"{"ids":[["b","same"]]}"#,
        br#"{"ids":[["a","same"]]}"#,
    ] {
        let mut sides = empty;
        sides[0].seen = Some(bad);
        assert!(Import::prepare(wal(&[ONE]), sides).is_err());
    }
    // A stale seen file is optional. The entire transcript still identifies
    // committed retransmissions beyond its original 512-entry window.
    let mut no_seen = sides();
    no_seen[0].seen = None;
    assert_eq!(
        Import::prepare(wal(&[ONE, TWO, ONE, THREE]), no_seen)
            .unwrap()
            .positions(),
        Positions {
            frames: 3,
            next: [2, 1]
        }
    );
}

#[test]
fn legacy_history_cannot_activate_the_receipt_window() {
    let empty = [side("a", None), side("b", None)];
    let message = |from: &str, to: &str, id: &str| {
        serde_json::to_vec(&serde_json::json!({
            "from": from, "to": to, "body": "hello", "send_id": id
        }))
        .unwrap()
    };
    let ticket = stream_ticket(0, 7);
    for id in [&ticket, &stream_ticket(42, 7), &format!("{ticket}x")] {
        for (from, to) in [("a", "b"), ("b", "a")] {
            let reserved = message(from, to, id);
            let source = [ONE, reserved.as_slice(), THREE];
            let lines = [ONE, b"\n", &reserved, b"\r\n", THREE, b"\n"].concat();
            for history in [wal(&source), History::JsonLines(&lines)] {
                assert!(matches!(
                    Import::prepare(history, empty),
                    Err(KernelError::NotCommitted(reason)) if reason.contains("ticket")
                ));
            }
            // Even a pair of fully advanced cursors cannot make it safe.
            let consumed = Some(br#"{"read_offset":3}"#.as_slice());
            let readers = [side("a", consumed), side("b", consumed)];
            assert!(Import::prepare(wal(&source), readers).is_err());
        }
    }

    // Similar opaque IDs retain their original bytes and writer receipts.
    let opaque = format!("old-{ticket}");
    let old = message("a", "b", &opaque);
    let source = [ONE, old.as_slice(), THREE, old.as_slice()];
    let readers = [empty[0], side("b", Some(br#"{"read_offset":1}"#))];
    let import = Import::prepare(wal(&source), readers).unwrap();
    with_wal(|kernel, path| {
        let (a, b) = (actor("a"), actor("b"));
        let alice = Receiver::claim(kernel, &a, 60).unwrap().unwrap();
        let bob = Receiver::claim(kernel, &b, 60).unwrap().unwrap();
        for _ in 0..2 {
            assert_eq!(import.restore([&alice, &bob]).unwrap().frames, 3);
        }
        // The same well-formed ticket remains valid for a live write.
        let live = message("b", "a", &ticket);
        for (ctx, bytes, key, offset) in [
            (&b, &live, &ticket, 3),
            (&a, &old, &opaque, 1),
            (&b, &live, &ticket, 3),
        ] {
            let actual = kernel
                .write_stream_once(path, ctx, bytes, key.as_bytes())
                .unwrap();
            assert_eq!(actual, offset);
        }
        assert_eq!(kernel.stream_tail(path).unwrap(), 4);
        assert_eq!(alice.next("b", 0).unwrap().unwrap().data(), ONE);
        assert_eq!(bob.next("a", 0).unwrap().unwrap().data(), old.as_slice());
        alice.release().unwrap();
        bob.release().unwrap();
    });
}

#[test]
fn retransmission_outside_the_legacy_512_entry_window_is_counted_once() {
    let original: Vec<_> = (0..513)
        .map(|i| format!(r#"{{"from":"b","to":"a","body":"repeated text","send_id":"{i}"}}"#))
        .collect();
    let mut log: Vec<_> = original.iter().map(|s| s.as_bytes()).collect();
    log.push(original[0].as_bytes());
    log.push(THREE);
    let ids: Vec<_> = (1..513).map(|i| ("b", i.to_string())).collect();
    let seen = serde_json::to_vec(&serde_json::json!({"ids":ids})).unwrap();
    let a = Reader {
        actor: "a",
        register: Some(br#"{"read_offset":513}"#),
        seen: Some(&seen),
    };
    let import = Import::prepare(wal(&log), [a, side("b", None)]).unwrap();
    assert_eq!(
        import.positions(),
        Positions {
            frames: 514,
            next: [513, 0]
        }
    );
}

#[test]
fn mismatched_keyed_content_or_an_extra_tail_refuses_before_any_cursor_moves() {
    let source = [ONE, TWO, ONE, THREE];
    let import = Import::prepare(wal(&source), sides()).unwrap();
    with_storage(|kernel| {
        let (a, b) = (actor("a"), actor("b"));
        // Only a pre-upgrade writer can produce a key and send ID mismatch.
        a2a::ensure_durable_conversation(kernel.as_ref(), &a, "a", "b").unwrap();
        let path = &conversation_transcript_path(&conversation_id("a", "b"));
        kernel.write_stream_once(path, &b, THREE, b"same").unwrap();
        install(kernel);
        let alice = Receiver::claim(kernel, &a, 60).unwrap().unwrap();
        let bob = Receiver::claim(kernel, &b, 60).unwrap().unwrap();
        assert_eq!(
            kernel.stream_append_offset(path, &b, b"same").unwrap(),
            Some(0)
        );
        assert!(matches!(
            kernel.write_stream_once(path, &b, THREE, b"same"),
            Err(Failed(KernelError::PermissionDenied(why))) if why.contains("peer send ID differs")
        ));
        assert!(matches!(
            import.restore([&alice, &bob]),
            Err(KernelError::NotCommitted(why)) if why.contains("not the exact keyed prefix")
        ));
        let empty = Import::prepare(wal(&[]), [side("a", None), side("b", None)]).unwrap();
        assert!(matches!(
            empty.restore([&alice, &bob]),
            Err(KernelError::NotCommitted(why)) if why.contains("unexpected trailing records")
        ));
        assert_eq!(kernel.stream_tail(path).unwrap(), 1);
        assert_eq!(alice.next("b", 0).unwrap().unwrap().offset(), 0);
        assert_eq!(bob.next("a", 0).unwrap().unwrap().offset(), 0);
        alice.release().unwrap();
        bob.release().unwrap();
        assert_no_sidecars(kernel, &conversation_id("a", "b"));
    });
}

#[test]
fn position_bound_sends_are_distinct_and_pending_identities_cannot_move() {
    // Original SudoCode host receipts. Keep the exact pre-migration domain,
    // field order, storage discriminator and byte/stream position semantics.
    let env = a2a::PeerEnvelope::from_bytes(OLD).unwrap();
    let log = "/archive/conversation";
    assert_eq!(
        a2a::PeerRecord::stream(env.clone(), log, 1, 0).delivery_id(),
        "fbd7551652ab3e39961dd9dcebbc21afe9d16b0bf5da89f4cb905e81c60ea26a"
    );
    assert_eq!(
        a2a::PeerRecord::stream(env.clone(), log, 1, 19).delivery_id(),
        "2eac71f58e35e9956861b49c4e4433a9ad7a7c49f547abb27e99dc318e933760"
    );
    assert_eq!(
        a2a::PeerRecord::json_line(env, log, 19).delivery_id(),
        "701d524e3ccb2043275bdb0e62bfe83be752f87e894c05862908c4df2d71752a"
    );
    let empty = [side("a", None), side("b", None)];
    let bytes = [OLD, b"\n"].concat();
    assert!(Import::prepare(History::JsonLines(&bytes), empty).is_err());
    assert!(Import::prepare(wal(&[ONE, ONE, OLD]), empty).is_err());
    let source = [OLD, OLD];
    let import = Import::prepare(wal(&source), empty).unwrap();
    assert_eq!(
        import.positions(),
        Positions {
            frames: 2,
            next: [0, 0]
        }
    );
    with_wal(|kernel, path| {
        let (a, b) = (actor("a"), actor("b"));
        let alice = Receiver::claim(kernel, &a, 60).unwrap().unwrap();
        let bob = Receiver::claim(kernel, &b, 60).unwrap().unwrap();
        assert_eq!(import.restore([&alice, &bob]).unwrap().frames, 2);
        assert_eq!(import.restore([&alice, &bob]).unwrap().frames, 2);
        for expected in 0..2 {
            let next = alice.next("b", 0).unwrap().unwrap();
            assert_eq!(next.data(), OLD);
            assert_eq!(next.offset(), expected);
            next.commit().unwrap();
        }
        assert_eq!(kernel.stream_tail(path).unwrap(), 2);
        alice.release().unwrap();
        bob.release().unwrap();
    });
}
