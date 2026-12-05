//! Storage controls and pinned observations for cross-crate file publication tests.

use super::{FullStateMachine, Result};

pub use super::file_versions::{
    journal, FileAttributePatch, FileView, ImportManifest, ImportPage, NativeEntry, NativeExport,
    NativeExportState, NativeSelection, Operation, PAGE,
};
pub use crate::zone_meta_store::files::ReplicatedFiles;
pub use raft::Storage as RaftStorageTrait;

impl FullStateMachine {
    pub fn published_file_view(&self) -> Result<Option<FileView>> {
        self.selected_file_view()
    }
}
