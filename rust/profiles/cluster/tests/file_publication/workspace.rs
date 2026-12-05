use super::*;
use kernel::meta_store::FileMetadata;
use nexus_raft::raft::file_publication_trials::ReplicatedFiles;
use nexus_raft::raft::StateMachine;
use nexus_raft::storage::RedbStore;

use nexus_raft::raft::file_publication_trials::journal::Id;

pub(super) struct Workspace {
    pub(super) manager: Arc<ZoneManager>,
    pub(super) disk: tempfile::TempDir,
    pub(super) caller: Arc<Kernel>,
    pub(super) observer: Arc<Kernel>,
    pub(super) files: ReplicatedFiles,
}

impl Workspace {
    pub(super) fn new() -> Self {
        let disk = tempfile::tempdir().unwrap();
        let address = "127.0.0.1:0";
        let manager = start(83, disk.path(), address, None);
        let zone = manager.create_zone("documents").unwrap();
        assert!(zone.wait_for_leader(DEADLINE));
        select_empty_zone(&manager, "documents");
        for mount in ["/left", "/right"] {
            manager
                .mount_subtree("root", mount, "documents", "/archive", false)
                .unwrap();
        }
        let files = ReplicatedFiles(Arc::new(ZoneMetaStore::new_with_subtree(
            zone.consensus_node(),
            manager.runtime_handle(),
            "/left".into(),
            "/archive".into(),
        )));
        let caller = mount_kernel(&manager, address, None);
        let observer = mount_kernel(&manager, address, None);
        Self {
            manager,
            disk,
            caller,
            observer,
            files,
        }
    }

    pub(super) fn new_owner(&self) -> Id {
        let id = *uuid::Uuid::now_v7().as_bytes();
        assert!(matches!(
            self.apply(Command::FileVersion(Operation::OpenParticipant(id))),
            CommandResult::Success
        ));
        id
    }

    pub(super) fn apply(&self, command: Command) -> CommandResult {
        let node = self.manager.get_zone("documents").unwrap().consensus_node();
        self.manager
            .runtime_handle()
            .block_on(node.propose(command))
            .unwrap()
    }

    pub(super) fn track(&self, owner: Id, path: &str, bytes: &[u8]) -> String {
        self.files
            .replace_file(
                FileMetadata {
                    path: path.into(),
                    ..Default::default()
                },
                bytes,
                0,
                Some(owner),
            )
            .unwrap()
            .selected
            .content_id
            .unwrap()
    }

    pub(super) fn cold_image(&self) -> nexus_raft::raft::FullStateMachine {
        let node = self.manager.get_zone("documents").unwrap().consensus_node();
        let snapshot = self
            .manager
            .runtime_handle()
            .block_on(node.read_linearizable(|s| s.snapshot().unwrap()))
            .unwrap();
        let db = RedbStore::open(self.disk.path().join(uuid::Uuid::now_v7().to_string())).unwrap();
        let mut restored = nexus_raft::raft::FullStateMachine::new(&db).unwrap();
        restored.restore_snapshot(&snapshot).unwrap();
        restored
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        self.manager.shutdown();
    }
}

pub(super) fn set_mime(kernel: &Kernel, ctx: &OperationContext, path: &str, mime: &str) -> bool {
    kernel
        .sys_setattr(
            path,
            ctx,
            0,
            "",
            None,
            None,
            None,
            "memory",
            "root",
            false,
            0,
            None,
            None,
            Some(mime),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .is_ok()
}
