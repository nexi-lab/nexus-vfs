use super::*;
use crate::import_origin::{import_manifest, single_page};

#[derive(Clone, Copy)]
enum FirstCommit {
    Publication,
    NativeOverwrite,
}

#[test]
fn activation_fences_the_delayed_native_head_after_disk_io() {
    with_volume_restart(|data, phase| check_cutover(data, phase, FirstCommit::Publication));
}

#[test]
fn a_committed_native_overwrite_invalidates_the_prepared_manifest() {
    with_volume_restart(|data, phase| check_cutover(data, phase, FirstCommit::NativeOverwrite));
}

fn check_cutover(data: &Path, phase: VolumePhase, first: FirstCommit) {
    const PUBLIC: &str = "/shared/ledger";
    const KEY: &str = "/first/ledger";
    const INITIAL: &[u8] = b"original";
    const NATIVE: &[u8] = b"native-2";
    const PUBLISHED: &[u8] = b"raft-new";
    let addr = "127.0.0.1:0";
    let disk = data.join("disk");
    let manager = start(41, &data.join("raft"), addr, None);
    let ctx = OperationContext::new("owner", "root", true, None, true);
    match phase {
        VolumePhase::Publish => {
            std::fs::create_dir(&disk).unwrap();
            assert!(manager
                .create_zone("library")
                .unwrap()
                .wait_for_leader(DEADLINE));
            manager
                .mount_subtree("root", "/shared", "library", "/first", false)
                .unwrap();
        }
        VolumePhase::Reopen => {
            for zone in ["root", "library"] {
                assert!(manager.get_zone(zone).unwrap().wait_for_leader(DEADLINE));
            }
        }
    }
    let host = mount_kernel(&manager, addr, Some(&disk));
    let expected = match first {
        FirstCommit::Publication => PUBLISHED,
        FirstCommit::NativeOverwrite => NATIVE,
    };
    let read = |host: &Kernel| host.read(PUBLIC, &ctx, 0, 0).unwrap().data.unwrap();
    let route = host
        .vfs_router_arc()
        .try_route(PUBLIC, "root")
        .unwrap()
        .unwrap();
    let physical = disk.join(route.backend_path.trim_start_matches('/'));
    if let VolumePhase::Publish = phase {
        let initial = host.write(PUBLIC, &ctx, INITIAL, 0).unwrap();
        assert!(initial.hit && initial.is_new);
        assert_eq!(initial.gen, 1);
        let node = manager.get_zone("library").unwrap().consensus_node();
        let rt = manager.runtime_handle();
        rt.block_on(node.enable_file_format()).unwrap();
        let propose = |op| rt.block_on(node.propose(Command::FileVersion(op))).unwrap();
        let stage = |expected_bytes: &[u8]| {
            let raw = rt
                .block_on(node.read_linearizable(|sm| sm.get_metadata(KEY)))
                .unwrap()
                .unwrap()
                .unwrap();
            let source = std::fs::read(&physical).unwrap();
            assert_eq!(source, expected_bytes);
            let page = single_page(KEY, raw, source);
            let manifest = import_manifest(std::slice::from_ref(&page));
            assert!(matches!(
                propose(Operation::ImportPage(page)),
                CommandResult::Success
            ));
            manifest
        };
        let activate = |manifest| propose(Operation::activate_publication(manifest));
        let original = stage(INITIAL);
        let (finished, waiting) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let writer = mount_kernel_with_backend(
            &manager,
            addr,
            Some(Arc::new(PausedDisk {
                pause_after: DiskOperation::Write,
                disk: PathLocalBackend::new(&disk, true).unwrap(),
                finished,
                resume: Mutex::new(Some(resume)),
            })),
        );
        std::thread::scope(|scope| {
            let pending = scope.spawn(|| writer.write(PUBLIC, &ctx, NATIVE, 0));
            waiting
                .recv_timeout(DEADLINE)
                .expect("ordinary overwrite reached the native disk");
            assert_eq!(std::fs::read(&physical).unwrap(), NATIVE);
            match first {
                FirstCommit::Publication => {
                    assert!(matches!(activate(original), CommandResult::Success));
                    assert_eq!(read(&host), INITIAL);
                    let accepted = host.write(PUBLIC, &ctx, PUBLISHED, 0).unwrap();
                    assert!(accepted.hit && !accepted.is_new);
                    assert_eq!(accepted.old_version, Some(initial.version));
                    assert_eq!(accepted.gen, initial.gen + 1);
                    release.send(()).unwrap();
                    let err = pending
                        .join()
                        .unwrap()
                        .err()
                        .expect("late native overwrite was acknowledged");
                    assert!(
                        err.to_string()
                            .contains("requires replicated file publication"),
                        "{err}"
                    );
                }
                FirstCommit::NativeOverwrite => {
                    release.send(()).unwrap();
                    let accepted = pending.join().unwrap().unwrap();
                    assert!(accepted.hit && !accepted.is_new);
                    assert_eq!(accepted.gen, initial.gen + 1);
                    let stale = activate(original);
                    assert!(matches!(stale, CommandResult::Error(_)), "{stale:?}");
                    let current = stage(NATIVE);
                    assert!(matches!(activate(current), CommandResult::Success));
                    assert!(matches!(activate(original), CommandResult::Error(_)));
                }
            }
        });
        assert_eq!(read(&writer), expected);
        assert_eq!(std::fs::read(&physical).unwrap(), NATIVE);
        std::fs::write(&physical, b"detached").unwrap();
    }
    assert_eq!(read(&host), expected);
    assert_eq!(host.try_stat(PUBLIC, "root").unwrap().unwrap().gen, 2);
    assert_eq!(std::fs::read(&physical).unwrap(), b"detached");
    manager.shutdown();
}
