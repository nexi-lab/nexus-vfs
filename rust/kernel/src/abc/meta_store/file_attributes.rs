//! Fields explicitly supplied by a regular-file Setattr call.

use super::{FileMetadata, MetaStore, MetaStoreError};

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FileAttributeUpdate {
    pub mime_type: Option<String>,
    pub modified_at_ms: Option<i64>,
    pub content_id: Option<String>,
    pub size: Option<u64>,
    pub version: Option<u32>,
    pub created_at_ms: Option<i64>,
}

impl FileAttributeUpdate {
    pub fn fields(&self) -> Vec<String> {
        [
            ("mime_type", self.mime_type.is_some()),
            ("modified_at_ms", self.modified_at_ms.is_some()),
            ("content_id", self.content_id.is_some()),
            ("size", self.size.is_some()),
            ("version", self.version.is_some()),
            ("created_at_ms", self.created_at_ms.is_some()),
        ]
        .into_iter()
        .filter(|(_, present)| *present)
        .map(|(name, _)| name.to_owned())
        .collect()
    }

    fn apply(&self, row: &mut FileMetadata) {
        if self.mime_type.is_some() {
            row.mime_type.clone_from(&self.mime_type);
        }
        if self.modified_at_ms.is_some() {
            row.modified_at_ms = self.modified_at_ms;
        }
        if self.content_id.is_some() {
            row.content_id.clone_from(&self.content_id);
        }
        if let Some(size) = self.size {
            row.size = size;
        }
        if let Some(version) = self.version {
            row.version = version;
        }
        if self.created_at_ms.is_some() {
            row.created_at_ms = self.created_at_ms;
        }
    }

    /// A store using separate get/put operations preserves failures of both operations.
    pub fn apply_to_store<S: MetaStore + ?Sized>(
        &self,
        store: &S,
        defaults: FileMetadata,
    ) -> Result<Option<u8>, MetaStoreError> {
        let path = defaults.path.clone();
        let current = store.get(&path)?;
        let previous_type = current.as_ref().map(|row| row.entry_type);
        if previous_type.is_some() && *self == Self::default() {
            return Ok(previous_type);
        }
        let mut row = current.unwrap_or(defaults);
        self.apply(&mut row);
        store.put(&path, row)?;
        Ok(previous_type)
    }
}
