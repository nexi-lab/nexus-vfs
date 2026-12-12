//! Publish the verified file heads through their original target group.
use super::{
    file_versions::{ImportPage, Operation},
    Command, CommandResult, FileBackupPublication, FullStateMachine, RaftError, Result,
};
use std::fs::File;
use uuid::Uuid;

impl FileBackupPublication {
    /// Run on the stopped-node operator's blocking thread. Replication and elections
    /// run on the group's runtime while the caller reads a single backup file at a time.
    pub fn publish(
        &self,
        group: &crate::ZoneHandle,
        target: Uuid,
        runtime: &tokio::runtime::Handle,
        mut open: impl FnMut(&str) -> std::io::Result<File>,
    ) -> Result<Uuid> {
        if target.is_nil() || group.zone_id() != self.zone {
            return Err(RaftError::InvalidState(
                "backup and working volume must identify the same zone and a nonzero target".into(),
            ));
        }
        let node = group.consensus_node();
        if let Some(lineage) =
            runtime.block_on(node.confirmed_read(|sm| self.selection(sm, target)))?
        {
            return Ok(lineage);
        }
        // Release the pinned quorum snapshot before submitting pages. The state
        // machine rechecks these rows on import and the full manifest at activation.
        let view = runtime.block_on(node.confirmed_read(FullStateMachine::namespace_view))?;
        let heads = self.working_heads(view)?;
        runtime.block_on(node.lead_original_recovery())?;
        success(runtime.block_on(node.enable_file_format())?)?;
        for (path, attributes) in heads {
            let record = &self.files[&path];
            let file = open(&path).map_err(|error| {
                RaftError::Storage(format!("open backup for '{path}': {error}"))
            })?;
            record.visit_pages(file, |offset, next_page_hash, bytes| {
                let page = ImportPage {
                    key: path.clone(),
                    attributes: attributes.clone(),
                    source_root: record.root,
                    next_page_hash,
                    offset,
                    bytes,
                    created_at_ms: None,
                    modified_at_ms: None,
                };
                success(
                    runtime.block_on(
                        node.propose(Command::FileVersion(Operation::ImportPage(page))),
                    )?,
                )
            })?;
        }
        success(runtime.block_on(node.propose(Command::FileVersion(
            Operation::activate_publication(self.manifest_digest()),
        )))?)?;
        runtime
            .block_on(node.confirmed_read(|sm| self.selection(sm, target)))?
            .ok_or_else(|| {
                RaftError::ProposalOutcomeUnknown(
                    "file publication unavailable after activation".into(),
                )
            })
    }
}

fn success(result: CommandResult) -> Result<()> {
    match result {
        CommandResult::Success => Ok(()),
        CommandResult::Error(reason) => Err(RaftError::InvalidState(reason)),
        other => Err(RaftError::ProposalOutcomeUnknown(format!(
            "unexpected file publication result: {other:?}"
        ))),
    }
}
