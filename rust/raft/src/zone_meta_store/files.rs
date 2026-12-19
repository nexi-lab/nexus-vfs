use super::{bridge_block_on, kernel_to_proto, ZoneMetaStore};
use crate::raft::{
    file_versions::{Operation, Receipt, PAGE},
    Command, CommandResult, RaftError,
};
use kernel::abc::object_store::{
    FilePublication, FilePublisher, FileReadView, ObjectStore, StorageError, WriteResult,
};
use kernel::kernel::OperationContext;
use kernel::meta_store::{FileMetadata, MetaStore, MetaStoreError};
use std::sync::Arc;

pub(super) mod receipts;

pub struct ReplicatedFiles(pub Arc<ZoneMetaStore>);

fn err(message: impl std::fmt::Display) -> MetaStoreError {
    MetaStoreError::IOError(message.to_string())
}

fn publication_unavailable() -> MetaStoreError {
    MetaStoreError::Unavailable("replicated file publication is not active".into())
}

impl ReplicatedFiles {
    fn propose(&self, operation: Operation) -> Result<CommandResult, RaftError> {
        let node = self
            .0
            .node()
            .map_err(|error| RaftError::ProposalRejected(error.to_string()))?;
        bridge_block_on(
            &self.0.runtime,
            node.propose(Command::FileVersion(operation)),
        )
    }

    fn bytes(&self, id: &str) -> Result<Vec<u8>, MetaStoreError> {
        let view = bridge_block_on(
            &self.0.runtime,
            self.0
                .node()?
                .with_state_machine(|sm| sm.selected_file_view()),
        )
        .map_err(err)?
        .ok_or_else(publication_unavailable)?;
        view.file_body(id, 0, None).map_err(err)
    }

    fn pinned_view(&self) -> Result<Option<PublishedView>, MetaStoreError> {
        let node = self.0.node()?;
        let view =
            bridge_block_on(&self.0.runtime, node.confirmed_file_view()).map_err(|error| {
                match error {
                    crate::raft::RaftError::ReadBarrierTimeout => {
                        super::read_barrier_timeout("file namespace read barrier timed out")
                    }
                    crate::raft::RaftError::Storage(_) => err(error),
                    _ => {
                        MetaStoreError::Unavailable(format!("file namespace read barrier: {error}"))
                    }
                }
            })?;
        Ok(view.map(|view| PublishedView {
            mount: self.0.clone(),
            view,
        }))
    }

    fn stage(&self, data: &[u8]) -> Result<u64, MetaStoreError> {
        let mut pages = data.chunks(PAGE);
        let first = pages.next().unwrap_or_default();
        let CommandResult::Value(raw) =
            receipts::provisional(self.propose(Operation::Start(first.to_vec())))?
        else {
            return Err(MetaStoreError::NotCommitted("stage receipt missing".into()));
        };
        let stage = u64::from_be_bytes(
            raw.try_into()
                .map_err(|_| MetaStoreError::NotCommitted("invalid stage receipt".into()))?,
        );
        let mut offset = first.len() as u64;
        for bytes in pages {
            if !matches!(
                receipts::provisional(self.propose(Operation::Extend {
                    stage,
                    offset,
                    bytes: bytes.to_vec()
                }))?,
                CommandResult::Success
            ) {
                return Err(MetaStoreError::NotCommitted(
                    "missing extent acknowledgement".into(),
                ));
            }
            offset += bytes.len() as u64;
        }
        Ok(stage)
    }

    pub fn replace_file(
        &self,
        mut attributes: FileMetadata,
        input: &[u8],
        offset: u64,
        transaction: Option<crate::raft::file_versions::journal::Id>,
    ) -> Result<FilePublication, MetaStoreError> {
        let key = self.0.to_zone_key(&attributes.path);
        let path = std::mem::replace(&mut attributes.path, key.clone());
        let attributes = kernel_to_proto(&attributes)?;
        let mut merged;
        let mut expected = None;
        let bytes = if offset == 0 {
            input
        } else {
            let view = self.pinned_view()?.ok_or_else(publication_unavailable)?;
            let old = view
                .metadata(&path)?
                .and_then(|m| m.content_id)
                .ok_or_else(|| err("partial write requires a published file"))?;
            let old = view.view.body_ref(&key, old).map_err(err)?;
            merged = view
                .view
                .version_body(&old.id, old.imported.as_ref(), 0, None)
                .map_err(err)?;
            let start = usize::try_from(offset).map_err(err)?;
            let end = start
                .checked_add(input.len())
                .ok_or_else(|| err("file exceeds addressable range"))?;
            merged
                .try_reserve(end.saturating_sub(merged.len()))
                .map_err(err)?;
            merged.resize(merged.len().max(end), 0);
            merged[start..end].copy_from_slice(input);
            expected = Some(old);
            merged.as_slice()
        };
        let stage = self.stage(bytes)?;
        self.publish(Operation::Publish {
            change: crate::raft::file_versions::journal::Change::proposed(transaction),
            key,
            stage,
            size: bytes.len() as u64,
            attributes,
            expected,
        })
    }

    fn publish(&self, operation: Operation) -> Result<FilePublication, MetaStoreError> {
        receipts::namespace(
            "file publication",
            self.propose(operation),
            |bytes| {
                let receipt: Receipt = receipts::decode(bytes)?;
                let selected = self.decode_row(&receipt.selected)?;
                if selected.content_id.as_deref().is_none_or(str::is_empty) {
                    return Err(MetaStoreError::OutcomeUnknown(
                        "published file has no content identity".into(),
                    ));
                }
                Ok(FilePublication {
                    previous: receipt
                        .previous
                        .as_deref()
                        .map(|raw| self.decode_row(raw))
                        .transpose()?,
                    selected,
                })
            },
            |_| true,
        )
    }

    fn decode_row(&self, bytes: &[u8]) -> Result<FileMetadata, MetaStoreError> {
        self.0
            .decode_metadata(bytes)
            .map_err(|error| MetaStoreError::OutcomeUnknown(error.to_string()))
    }

    /// Restore a recorded regular-file body as a new version of the live file.
    #[cfg(feature = "file-publication-test-support")]
    pub fn restore_recorded_body(
        &self,
        path: &str,
        participant: crate::raft::file_versions::journal::Id,
        position: crate::raft::file_versions::journal::JournalPosition,
        side: crate::raft::file_versions::journal::VersionSide,
    ) -> Result<FilePublication, MetaStoreError> {
        let key = self.0.to_zone_key(path);
        let pinned = self.pinned_view()?.ok_or_else(publication_unavailable)?;
        let now = time::OffsetDateTime::now_utc()
            .unix_timestamp_nanos()
            .div_euclid(1_000_000);
        let op = pinned
            .view
            .prepare_body_restore(
                &key,
                participant,
                position,
                side,
                i64::try_from(now).map_err(err)?,
            )
            .map_err(err)?
            .ok_or_else(|| MetaStoreError::NotFound(path.into()))?;
        drop(pinned);
        self.publish(op)
    }

    pub fn unlink_file(
        &self,
        path: &str,
        transaction: Option<crate::raft::file_versions::journal::Id>,
    ) -> Result<Option<FileMetadata>, MetaStoreError> {
        let key = self.0.to_zone_key(path);
        receipts::namespace(
            "file unlink",
            self.propose(Operation::Unlink {
                key,
                change: crate::raft::file_versions::journal::Change::proposed(transaction),
            }),
            |bytes| {
                let previous: Option<Vec<u8>> = receipts::decode(bytes)?;
                previous
                    .as_deref()
                    .map(|row| self.decode_row(row))
                    .transpose()
            },
            Option::is_some,
        )
    }
}

struct PublishedView {
    mount: Arc<ZoneMetaStore>,
    view: crate::raft::file_versions::FileView,
}

impl FileReadView for PublishedView {
    fn metadata(&self, path: &str) -> Result<Option<FileMetadata>, MetaStoreError> {
        self.view
            .metadata(&self.mount.to_zone_key(path))
            .map_err(err)?
            .as_deref()
            .map(|bytes| self.mount.decode_metadata(bytes))
            .transpose()
    }

    fn list(&self, prefix: &str) -> Result<Vec<FileMetadata>, MetaStoreError> {
        let rows = self
            .view
            .list_metadata(&self.mount.to_zone_key(prefix))
            .map_err(err)?;
        self.mount.decode_listing(rows)
    }

    fn is_implicit_directory(&self, path: &str) -> Result<bool, MetaStoreError> {
        self.view
            .has_children(&self.mount.to_zone_key(path))
            .map_err(err)
    }

    fn content(
        &self,
        path: &str,
        id: &str,
        range: contracts::FileRange,
    ) -> Result<Vec<u8>, StorageError> {
        self.view
            .head_body(&self.mount.to_zone_key(path), id, range)
            .map_err(|error| StorageError::IOError(std::io::Error::other(error)))
    }
}

impl FilePublisher for ReplicatedFiles {
    fn rename(
        &self,
        from: &str,
        to: &str,
    ) -> Result<kernel::abc::object_store::RenameOutcome<FileMetadata>, MetaStoreError> {
        use kernel::abc::object_store::RenameOutcome;
        receipts::namespace(
            "file rename",
            self.propose(Operation::Rename {
                from: self.0.to_zone_key(from),
                to: self.0.to_zone_key(to),
                event: *uuid::Uuid::now_v7().as_bytes(),
            }),
            |bytes| {
                let result: RenameOutcome<Vec<u8>> = receipts::decode(bytes)?;
                Ok(match result {
                    RenameOutcome::Moved(row) => RenameOutcome::Moved(
                        row.as_deref().map(|raw| self.decode_row(raw)).transpose()?,
                    ),
                    RenameOutcome::Missing => RenameOutcome::Missing,
                    RenameOutcome::DestinationConflict => RenameOutcome::DestinationConflict,
                })
            },
            |outcome| matches!(outcome, RenameOutcome::Moved(_)),
        )
    }
    fn selected(&self) -> Result<bool, MetaStoreError> {
        self.0.selects_file_publication(self.0.node()?.as_ref())
    }
    fn namespace(&self) -> &dyn MetaStore {
        self.0.as_ref()
    }

    fn read_view(&self) -> Result<Option<Arc<dyn FileReadView>>, MetaStoreError> {
        Ok(self
            .pinned_view()?
            .map(|view| Arc::new(view) as Arc<dyn FileReadView>))
    }

    fn replace(
        &self,
        attributes: FileMetadata,
        input: &[u8],
        offset: u64,
    ) -> Result<FilePublication, MetaStoreError> {
        self.replace_file(attributes, input, offset, None)
    }
    fn unlink(&self, path: &str) -> Result<Option<FileMetadata>, MetaStoreError> {
        self.unlink_file(path, None)
    }
}

impl ObjectStore for ReplicatedFiles {
    fn name(&self) -> &str {
        "replicated-files"
    }
    fn file_publisher(&self) -> Option<&dyn FilePublisher> {
        Some(self)
    }
    fn write_content(
        &self,
        _data: &[u8],
        _id: &str,
        _ctx: &OperationContext,
        _offset: u64,
    ) -> Result<WriteResult, StorageError> {
        Err(StorageError::NotSupported(
            "file publication requires a path",
        ))
    }
    fn read_content(&self, id: &str, _ctx: &OperationContext) -> Result<Vec<u8>, StorageError> {
        self.bytes(id)
            .map_err(|e| StorageError::IOError(std::io::Error::other(e.to_string())))
    }
}

#[cfg(test)]
mod tests;
