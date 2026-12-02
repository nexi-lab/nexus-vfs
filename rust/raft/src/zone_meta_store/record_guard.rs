//! Qualified record controls. Metadata qualification remains the caller's job,
//! as for ConditionalMetadata; these operations do not stage or reclaim blobs.

use super::conditional::{decode_result, map_error};
use super::{bridge_block_on, kernel_to_proto, ZoneMetaStore};
use crate::raft::{Command, CommandResult, GuardedRecordMutation};
use kernel::meta_store::{
    ConditionalMetadataError, ConditionalMetadataResult, FileMetadata, MetaStoreError,
    StreamSegment,
};

mod io;

fn refused(message: String) -> ConditionalMetadataError {
    ConditionalMetadataError::Failed(MetaStoreError::IOError(message))
}

impl ZoneMetaStore {
    fn commit_record(&self, command: Command) -> Result<CommandResult, ConditionalMetadataError> {
        let node = self.conditional_node()?;
        bridge_block_on(&self.runtime, node.commit_record_storage(command)).map_err(map_error)
    }

    /// Bind an exact qualified metadata image to a protected owner. Repeating
    /// the same binding is safe; a record can never be assigned to another owner.
    /// Paths, including aliases, are projected into this store's owning zone.
    pub fn bind_record_guard(
        &self,
        path: &str,
        expected_image: Option<&FileMetadata>,
        guard_path: &str,
        guard_version: &[u8],
    ) -> Result<(), ConditionalMetadataError> {
        let key = self.to_zone_key(path);
        let expected_image = expected_image
            .map(|metadata| {
                let mut metadata = metadata.clone();
                metadata.path = key.clone();
                kernel_to_proto(&metadata)
            })
            .transpose()
            .map_err(ConditionalMetadataError::Failed)?;
        match self.commit_record(Command::BindRecordGuard {
            key,
            expected_image,
            guard_key: self.to_zone_key(guard_path),
            guard_version: guard_version.to_vec(),
            incarnation: rand::random(),
        })? {
            CommandResult::Success => Ok(()),
            CommandResult::Error(message) => Err(refused(message)),
            _ => Err(ConditionalMetadataError::Unknown(
                "unexpected record admission result".into(),
            )),
        }
    }

    /// Publish immutable content metadata only while both the record revision
    /// and its admitted owner's handle still match at final apply.
    pub fn replace_guarded_record(
        &self,
        path: &str,
        mut metadata: FileMetadata,
        expected_version: Option<&[u8]>,
        guard_version: &[u8],
    ) -> Result<ConditionalMetadataResult, ConditionalMetadataError> {
        let key = self.to_zone_key(path);
        metadata.path = key.clone();
        decode_result(self.commit_record(Command::GuardedRecord {
            guard_version: guard_version.to_vec(),
            mutation: GuardedRecordMutation::ReplaceMetadata {
                key,
                value: kernel_to_proto(&metadata).map_err(ConditionalMetadataError::Failed)?,
                expected: expected_version.map(<[u8]>::to_vec),
                incarnation: rand::random(),
            },
        })?)
    }

    /// Append through the same owner fence as files. The store, rather than
    /// the caller, assigns the committed sequence in the Raft apply transaction.
    pub fn append_guarded_record(
        &self,
        path: &str,
        data: &[u8],
        guard_version: &[u8],
    ) -> Result<u64, ConditionalMetadataError> {
        let prefix = kernel::core::stream::wal::wal_stream_prefix(&self.to_zone_key(path));
        match self.commit_record(Command::GuardedRecord {
            guard_version: guard_version.to_vec(),
            mutation: GuardedRecordMutation::Append {
                stream_prefix: prefix,
                data: data.to_vec(),
            },
        })? {
            CommandResult::Value(bytes) => <[u8; 8]>::try_from(bytes.as_slice())
                .map(u64::from_be_bytes)
                .map_err(|_| {
                    ConditionalMetadataError::Unknown("committed record has no sequence".into())
                }),
            CommandResult::Error(message) => Err(refused(message)),
            _ => Err(ConditionalMetadataError::Unknown(
                "unexpected record append result".into(),
            )),
        }
    }

    fn commit_guarded_stream(
        &self,
        mutation: GuardedRecordMutation,
        guard_version: &[u8],
    ) -> Result<(), ConditionalMetadataError> {
        match self.commit_record(Command::GuardedRecord {
            guard_version: guard_version.to_vec(),
            mutation,
        })? {
            CommandResult::Success => Ok(()),
            CommandResult::Error(message) => Err(refused(message)),
            _ => Err(ConditionalMetadataError::Unknown(
                "unexpected guarded stream mutation result".into(),
            )),
        }
    }

    /// Publish a terminal owner image and irrevocably retire its handles in one
    /// commit. This retains cleanup intent; it does not reclaim physical data.
    pub fn retire_record_guard(
        &self,
        path: &str,
        mut terminal_image: FileMetadata,
        expected_version: &[u8],
    ) -> Result<ConditionalMetadataResult, ConditionalMetadataError> {
        let key = self.to_zone_key(path);
        terminal_image.path = key.clone();
        decode_result(self.commit_record(Command::RetireRecordGuard {
            key,
            expected_version: expected_version.to_vec(),
            value: kernel_to_proto(&terminal_image).map_err(ConditionalMetadataError::Failed)?,
            incarnation: rand::random(),
        })?)
    }
}

impl kernel::meta_store::GuardedRecords for ZoneMetaStore {
    fn record_storage_key(&self, path: &str) -> String {
        self.to_zone_key(path)
    }

    fn check_unscoped_io(&self, storage_key: &str) -> Result<(), ConditionalMetadataError> {
        Self::check_unscoped_record_io(self, storage_key)
    }

    fn record_owner_state(
        &self,
        storage_key: &str,
    ) -> Result<kernel::extensions::guarded_records::RecordOwnerState, ConditionalMetadataError>
    {
        Self::record_io_owner_state(self, storage_key)
    }

    fn admit_record_io_owner(
        &self,
        path: &str,
        expected_version: &[u8],
    ) -> Result<(), ConditionalMetadataError> {
        Self::admit_record_io_owner(self, path, expected_version)
    }

    fn begin_record_io(
        &self,
        path: &str,
        guard_version: &[u8],
    ) -> Result<Box<dyn kernel::extensions::guarded_records::RecordIoGuard>, ConditionalMetadataError>
    {
        Self::begin_record_io(self, path, guard_version)
    }

    fn check_record_owner_binding(
        &self,
        path: &str,
        owner_path: &str,
        owner_version: &[u8],
    ) -> Result<(), ConditionalMetadataError> {
        Self::check_record_owner_binding(self, path, owner_path, owner_version)
    }

    fn try_exclude_retired_record_io(
        &self,
        path: &str,
        terminal_version: &[u8],
    ) -> Result<
        Option<Box<dyn kernel::extensions::guarded_records::RecordIoGuard>>,
        ConditionalMetadataError,
    > {
        Self::try_exclude_retired_record_io(self, path, terminal_version)
    }

    fn bind_record_guard(
        &self,
        path: &str,
        expected_image: Option<&FileMetadata>,
        guard_path: &str,
        guard_version: &[u8],
    ) -> Result<(), ConditionalMetadataError> {
        Self::bind_record_guard(self, path, expected_image, guard_path, guard_version)
    }

    fn replace_guarded_record(
        &self,
        path: &str,
        metadata: FileMetadata,
        expected_version: Option<&[u8]>,
        guard_version: &[u8],
    ) -> Result<ConditionalMetadataResult, ConditionalMetadataError> {
        Self::replace_guarded_record(self, path, metadata, expected_version, guard_version)
    }

    fn append_guarded_record(
        &self,
        path: &str,
        data: &[u8],
        guard_version: &[u8],
    ) -> Result<u64, ConditionalMetadataError> {
        Self::append_guarded_record(self, path, data, guard_version)
    }

    fn seal_guarded_record(
        &self,
        path: &str,
        segment: &StreamSegment,
        guard_version: &[u8],
    ) -> Result<(), ConditionalMetadataError> {
        self.commit_guarded_stream(
            GuardedRecordMutation::Seal {
                stream_prefix: kernel::core::stream::wal::wal_stream_prefix(
                    &self.to_zone_key(path),
                ),
                base: segment.base,
                end: segment.end,
                content_id: segment.content_id.clone(),
                origin: segment.origin.clone(),
                size: segment.size,
            },
            guard_version,
        )
    }

    fn trim_guarded_record(
        &self,
        path: &str,
        up_to_seq: u64,
        trimmed: Vec<(String, String)>,
        guard_version: &[u8],
    ) -> Result<(), ConditionalMetadataError> {
        self.commit_guarded_stream(
            GuardedRecordMutation::Trim {
                stream_prefix: kernel::core::stream::wal::wal_stream_prefix(
                    &self.to_zone_key(path),
                ),
                up_to_seq,
                trimmed,
            },
            guard_version,
        )
    }

    fn retire_record_guard(
        &self,
        path: &str,
        terminal_image: FileMetadata,
        expected_version: &[u8],
    ) -> Result<ConditionalMetadataResult, ConditionalMetadataError> {
        Self::retire_record_guard(self, path, terminal_image, expected_version)
    }
}
