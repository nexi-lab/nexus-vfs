//! Copy namespace entries and publish nested mounts in the destination zone.
use super::*;
use crate::raft::mount_parent::{NamespaceView, Selection, Status};
use crate::transport::proto::nexus::core::FileMetadata;
use prost::Message;

struct CopiedMount {
    row: FileMetadata,
    selection: Option<Selection>,
}

struct SubtreeCopy {
    rows: Vec<(String, Vec<u8>)>,
    mounts: Vec<CopiedMount>,
    count: usize,
}

fn subtree_entries(view: &NamespaceView, prefix: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let scan = if prefix.is_empty() { "/" } else { prefix };
    Ok(view
        .entries(scan)?
        .into_iter()
        .filter(|(key, _)| path_matches_prefix(key, prefix))
        .collect())
}

impl SubtreeCopy {
    fn from_views(
        source: NamespaceView,
        dest: NamespaceView,
        source_zone: &str,
        dest_zone: &str,
        prefix: &str,
    ) -> Result<Self> {
        let mut copy = Self {
            rows: Vec::new(),
            mounts: Vec::new(),
            count: 0,
        };
        let mut root_written = false;
        for (path, original) in subtree_entries(&source, prefix)? {
            let mut row = match decode_file_metadata(&original) {
                Ok(row) => row,
                Err(error) => {
                    tracing::warn!(%source_zone, %path, %error, "skipping undecodable subtree entry");
                    continue;
                }
            };
            let relative = &path[prefix.len()..];
            row.path = if relative.is_empty() {
                "/".into()
            } else {
                relative.into()
            };
            row.zone_id = dest_zone.into();
            if row.path == "/" {
                row.entry_type = DT_DIR;
                root_written = true;
            }
            let bytes = row.encode_to_vec();
            let needs_copy = dest.needs_copy(&row.path, &bytes)?;
            if row.entry_type == DT_MOUNT {
                if row.target_zone_id.is_empty() {
                    return Err(RaftError::InvalidState(format!(
                        "source mount '{source_zone}:{path}' has no target"
                    )));
                }
                let selection = source.mount_selection(source_zone, &path, &row.target_zone_id)?;
                if let Some(selected) = &selection {
                    if original
                        != encode_mount_metadata(
                            &path,
                            source_zone,
                            &selected.zone,
                            &selected.subtree,
                        )
                    {
                        return Err(RaftError::InvalidState(format!("source mount '{source_zone}:{path}' differs from its selected routing image")));
                    }
                }
                copy.mounts.push(CopiedMount { row, selection });
            } else if needs_copy {
                copy.rows.push((row.path, bytes));
            }
            copy.count += 1;
        }
        if !root_written {
            let bytes = encode_file_metadata("/", DT_DIR, dest_zone, "");
            if dest.needs_copy("/", &bytes)? {
                copy.rows.push(("/".into(), bytes));
            }
        }
        Ok(copy)
    }
}

impl ZoneManager {
    /// Count source rows at this replica for the CLI's advisory preflight.
    pub fn subtree_entry_count(&self, parent_zone_id: &str, prefix: &str) -> Result<usize> {
        let prefix = normalize_subtree_prefix(prefix)?;
        let source = self.share_zone(parent_zone_id)?.consensus_node();
        let view = bridge_block_on(
            self.rt().handle(),
            source.with_state_machine(FullStateMachine::namespace_view),
        )?;
        Ok(subtree_entries(&view, &prefix)?.len())
    }

    fn share_zone(&self, zone: &str) -> Result<Arc<ZoneHandle>> {
        self.try_get_zone(zone)?
            .ok_or_else(|| RaftError::InvalidState(format!("zone '{zone}' is not hosted here")))
    }

    /// Copy the selected subtree. Each nested mount acquires a destination
    /// reference to the same target before its routing row becomes visible.
    pub fn share_subtree_core(
        &self,
        parent_zone_id: &str,
        prefix: &str,
        new_zone_id: &str,
    ) -> Result<usize> {
        let source = self.share_zone(parent_zone_id)?.consensus_node();
        let dest = self.share_zone(new_zone_id)?;
        let node = dest.consensus_node();
        if !node.wait_for_leader(std::time::Duration::from_secs(10)) {
            return Err(RaftError::Raft(format!(
                "destination zone '{new_zone_id}' has no leader"
            )));
        }
        let prefix = normalize_subtree_prefix(prefix)?;
        let rt = self.rt().handle();
        let copy = SubtreeCopy::from_views(
            bridge_block_on(rt, source.confirmed_read(FullStateMachine::namespace_view))?,
            bridge_block_on(rt, node.confirmed_read(FullStateMachine::namespace_view))?,
            parent_zone_id,
            new_zone_id,
            &prefix,
        )?;
        for (path, bytes) in copy.rows {
            propose_set_metadata(rt, &node, &path, bytes)?;
        }
        for mount in copy.mounts {
            self.copy_nested_mount(&dest, mount)?;
        }
        Ok(copy.count)
    }

    fn copy_nested_mount(&self, dest: &ZoneHandle, mount: CopiedMount) -> Result<()> {
        let CopiedMount { row, selection } = mount;
        let target = self.share_zone(&row.target_zone_id)?;
        let rt = self.rt().handle();
        if self.deleted_newer_than_disk(target.zone_id()) {
            return Err(RaftError::InvalidState(format!(
                "nested mount target '{}' was retired",
                target.zone_id()
            )));
        }
        match bridge_block_on(
            rt,
            dest.publish_copied_mount(&row.path, &target, selection.as_ref()),
        )? {
            Some(Status::Mounted) => Ok(()),
            Some(status) => Err(RaftError::InvalidState(format!(
                "could not publish nested mount '{}': {status:?}",
                row.path
            ))),
            None => {
                self.mount_flat_subtree(
                    dest,
                    &target,
                    &row.path,
                    &row.target_subtree,
                    row.encode_to_vec(),
                    true,
                )?;
                if plain_mount_entry(rt, &dest.consensus_node(), &row.path)?.as_ref() != Some(&row)
                {
                    return Err(RaftError::InvalidState(format!(
                        "destination mount '{}:{}' changed during share",
                        dest.zone_id(),
                        row.path
                    )));
                }
                Ok(())
            }
        }
    }
}
