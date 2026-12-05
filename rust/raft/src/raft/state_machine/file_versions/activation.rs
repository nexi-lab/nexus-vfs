use super::super::file_format::FileActivation;
use super::{
    body, failed, refuse, CommandResult, FullStateMachine, Object, Result, ZONE_PUBLICATION,
};
use crate::transport::proto::nexus::core::FileMetadata;
use prost::Message;
use redb::{ReadableTable, Table, TableDefinition, WriteTransaction};
use sha2::{Digest, Sha256};

/// Fingerprint of the sorted regular-file heads and the complete content selected for each.
pub struct ImportManifest(Sha256);

impl Default for ImportManifest {
    fn default() -> Self {
        let mut hash = Sha256::new();
        hash.update(b"nexus.zone.file-import.v1");
        Self(hash)
    }
}

impl ImportManifest {
    pub fn add(&mut self, path: &[u8], attributes: &[u8], source_root: &[u8; 32]) {
        for part in [path, attributes] {
            self.0.update((part.len() as u64).to_be_bytes());
            self.0.update(part);
        }
        self.0.update(source_root);
    }

    pub fn digest(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

impl FullStateMachine {
    pub(super) fn activate_files(
        &self,
        txn: &WriteTransaction,
        objects: &mut Table<'_, &[u8], &[u8]>,
        activation: &FileActivation,
    ) -> Result<CommandResult> {
        if let Some(previous) = objects.get(ZONE_PUBLICATION).map_err(failed)? {
            let previous: FileActivation =
                bincode::deserialize(previous.value()).map_err(failed)?;
            return Ok(if previous.manifest == activation.manifest {
                CommandResult::Success
            } else {
                refuse("publication already selects another manifest")
            });
        }
        if super::native_export::has_attachment(objects)? {
            return Ok(refuse("native exports are still attached"));
        }
        let namespace = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(self.metadata.name()))
            .map_err(failed)?;
        let mut retired = Vec::new();
        match inspect_manifest(&namespace, objects, |key| retired.push(key.to_vec()))? {
            ManifestInspection::Complete(actual) if actual == activation.manifest => {}
            ManifestInspection::Complete(_) => return Ok(refuse("regular file inventory changed")),
            ManifestInspection::Incomplete(reason) => return Ok(refuse(reason)),
        }
        for key in retired {
            objects.remove(key.as_slice()).map_err(failed)?;
        }
        objects
            .insert(
                ZONE_PUBLICATION,
                bincode::serialize(activation).map_err(failed)?.as_slice(),
            )
            .map_err(failed)?;
        Ok(CommandResult::Success)
    }
}

pub(crate) enum ManifestInspection {
    Complete([u8; 32]),
    Incomplete(&'static str),
}

fn inspect_manifest(
    namespace: &impl ReadableTable<&'static [u8], &'static [u8]>,
    objects: &impl ReadableTable<&'static [u8], &'static [u8]>,
    mut retired: impl FnMut(&[u8]),
) -> Result<ManifestInspection> {
    let mut actual = ImportManifest::default();
    let mut previous = String::new();
    let mut bindings = objects
        .range(body::HEAD_PREFIX..b"h0".as_slice())
        .map_err(failed)?;
    let mut binding = bindings.next().transpose().map_err(failed)?;
    for row in namespace
        .range(b"/".as_slice()..b"0".as_slice())
        .map_err(failed)?
    {
        let (key, value) = row.map_err(failed)?;
        let Ok(file) = FileMetadata::decode(value.value()) else {
            return Ok(ManifestInspection::Incomplete(
                "unrecognized namespace record during file activation",
            ));
        };
        let Ok(path) = std::str::from_utf8(key.value()) else {
            return Ok(ManifestInspection::Incomplete(
                "invalid namespace path during activation",
            ));
        };
        if (path == "/" && !super::namespace::can_have_children(file.entry_type))
            || !super::namespace::can_traverse(namespace, path, &previous, |_, _| true)?
        {
            return Ok(ManifestInspection::Incomplete(
                "a leaf occupies a directory in the namespace",
            ));
        }
        previous.clear();
        previous.push_str(path);
        if file.entry_type != kernel::meta_store::DT_REG as i32 {
            continue;
        }
        if file.path.as_bytes() != key.value() || file.content_id.is_empty() {
            return Ok(ManifestInspection::Incomplete(
                "unrecognized regular file during activation",
            ));
        }
        // Both cursors are in canonical path order. A completed import for a
        // path removed before selection cannot become the head of a future file.
        while let Some((bound, _)) = &binding {
            if &bound.value()[body::HEAD_PREFIX.len()..] >= key.value() {
                break;
            }
            retired(bound.value());
            binding = bindings.next().transpose().map_err(failed)?;
        }
        let Some((bound, proof)) = binding.take() else {
            return Ok(ManifestInspection::Incomplete(
                "regular file has no complete verified import",
            ));
        };
        if &bound.value()[body::HEAD_PREFIX.len()..] != key.value() {
            return Ok(ManifestInspection::Incomplete(
                "regular file has no complete verified import",
            ));
        }
        let root = body::Root::try_from(proof.value()).map_err(failed)?;
        binding = bindings.next().transpose().map_err(failed)?;
        let address = body::imported(&file.content_id, &root);
        let body = objects.get(address.as_slice()).map_err(failed)?;
        let prepared = body.map(|v| Object::decode(v.value())).transpose()?;
        let Some(Object::Published { size, .. }) = prepared else {
            return Ok(ManifestInspection::Incomplete(
                "regular file has no complete verified import",
            ));
        };
        if Some(size) != u64::try_from(file.size).ok() {
            return Ok(ManifestInspection::Incomplete(
                "imported file size differs from current head",
            ));
        }
        actual.add(key.value(), value.value(), &root);
    }
    for row in binding.into_iter().map(Ok).chain(bindings) {
        retired(row.map_err(failed)?.0.value());
    }
    Ok(ManifestInspection::Complete(actual.digest()))
}

#[cfg(test)]
impl super::FileView {
    /// Inspect the heads and their imported object descriptors in one immutable snapshot.
    pub(crate) fn inspect_manifest(&self) -> Result<ManifestInspection> {
        let namespace = self
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.metadata))
            .map_err(failed)?;
        let objects = self
            .txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(&self.table_name))
            .map_err(failed)?;
        inspect_manifest(&namespace, &objects, |_| {})
    }
}

#[cfg(test)]
mod qualification;
