//! Bind one opened native filesystem to its member and canonical data-zone root.
use super::{
    bridge_block_on, proposal_error, Command, CommandResult, MetaStoreError, RaftError,
    ZoneMetaStore,
};
use kernel::abc::meta_store::NativeMountReceipt;
use std::sync::Arc;

pub(super) fn read_sources(
    store: &ZoneMetaStore,
    path: &str,
    lookup: kernel::abc::meta_store::NativeLookup,
) -> Result<Option<kernel::abc::meta_store::NativeReadSources>, MetaStoreError> {
    let node = store.node()?;
    if !node.file_reader_prepared() {
        return Ok(None);
    }
    let zone_path = store.to_zone_key(path);
    let selected = bridge_block_on(
        &store.runtime,
        node.native_sources_covering(&zone_path, lookup),
    )
    .map_err(|error| match error {
        RaftError::ReadBarrierTimeout => {
            super::read_barrier_timeout("native source read barrier timed out")
        }
        RaftError::Storage(_) => MetaStoreError::IOError(error.to_string()),
        _ => MetaStoreError::Unavailable(error.to_string()),
    })?;
    Ok(
        selected.map(|selected| kernel::abc::meta_store::NativeReadSources {
            local_member: node.config().id,
            zone_path,
            selected,
        }),
    )
}

pub(super) struct Registration {
    store: Arc<ZoneMetaStore>,
    root: String,
    request: [u8; 16],
}

impl Registration {
    pub(super) fn new(store: Arc<ZoneMetaStore>, path: &str) -> Self {
        Self {
            root: store.to_zone_key(path),
            store,
            request: *uuid::Uuid::new_v4().as_bytes(),
        }
    }
}

impl kernel::abc::meta_store::NativeMountRegistration for Registration {
    fn confirm(
        &self,
        source: &kernel::abc::meta_store::NativeMountLifetime,
    ) -> Result<Option<NativeMountReceipt>, MetaStoreError> {
        use crate::raft::file_versions::{NativeExport, NativeSelection, Operation};
        let node = self.store.node()?;
        if !node.file_reader_prepared() {
            return Ok(None);
        }
        let export = NativeExport {
            member: node.config().id,
            root: self.root.clone(),
        };
        bridge_block_on(&self.store.runtime, async {
            let predecessor = node
                .with_state_machine(|sm| sm.native_mount_predecessor(&export))
                .await?;
            let Some(expected_revision) = predecessor else {
                return Ok(None);
            };
            // After observing the predecessor, a retired opener cannot retry against
            // its replacement. A proposal already in flight must still win the compare.
            if source.is_retired() {
                return Ok(None);
            }
            let request = self.request;
            let command = Command::FileVersion(Operation::SelectNativeExport {
                export,
                expected_revision,
                request,
                attached: true,
            });
            let result = match node.propose(command).await {
                Ok(result) => result,
                Err(RaftError::CommittedNotVisible { result, .. }) => *result,
                Err(error) => return Err(error),
            };
            match result {
                CommandResult::Value(bytes) => {
                    let receipt: NativeSelection = bincode::deserialize(&bytes)
                        .map_err(|e| RaftError::Serialization(e.to_string()))?;
                    let installed = receipt
                        .attached_receipt()?
                        .filter(|r| r.installation == request)
                        .ok_or_else(|| {
                            RaftError::InvalidState(
                                "native installation receipt does not match the request".into(),
                            )
                        })?;
                    Ok(Some(installed))
                }
                CommandResult::Error(reason) => Err(RaftError::ProposalRejected(reason)),
                _ => Err(RaftError::InvalidState(
                    "native installation has no committed receipt".into(),
                )),
            }
        })
        .map_err(|e| proposal_error(format!("confirm native mount at {}", self.root), &e))
    }
}
