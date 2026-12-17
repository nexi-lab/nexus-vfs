//! Copy namespace entries and publish nested mounts in the destination zone.
use super::*;
use crate::raft::metadata_image::overlay_fields;
use crate::raft::mount_parent::{SelectedMount, Status};
use crate::raft::NamespaceView;

struct CopiedMount {
    path: String,
    target: String,
    subtree: String,
    bytes: Vec<u8>,
    selection: Option<SelectedMount>,
}

struct SubtreeCopy {
    rows: Vec<(String, Vec<u8>)>,
    mounts: Vec<CopiedMount>,
    count: usize,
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
        source.visit_subtree(prefix, |path, original| {
            let row = decode_file_metadata(original).map_err(|error| {
                RaftError::Storage(format!(
                    "decode source entry '{source_zone}:{path}': {error}"
                ))
            })?;
            let relative = &path[prefix.len()..];
            let destination = if relative.is_empty() { "/" } else { relative };
            let root = destination == "/";
            root_written |= root;
            let patch = encode_file_metadata(
                destination,
                if root { DT_DIR } else { DT_REG },
                dest_zone,
                "",
            );
            let bytes = overlay_fields(original, &patch)?;
            let needs_copy = dest.needs_copy(destination, &bytes)?;
            if !root && row.entry_type == DT_MOUNT {
                let selection =
                    source.published_slot(source_zone, path, &row.target_zone_id, original)?;
                copy.mounts.push(CopiedMount {
                    path: destination.into(),
                    target: row.target_zone_id,
                    subtree: row.target_subtree,
                    bytes,
                    selection,
                });
            } else if needs_copy {
                copy.rows.push((destination.into(), bytes));
            }
            copy.count += 1;
            Ok(())
        })?;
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
        let mut count = 0;
        view.visit_subtree(&prefix, |_, _| {
            count += 1;
            Ok(())
        })?;
        Ok(count)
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
        // The copy skips what the destination already holds and then writes
        // to it, so the destination is read at a quorum-confirmed point.
        let copy = SubtreeCopy::from_views(
            bridge_block_on(
                rt,
                source.confirmed_unless_released(FullStateMachine::namespace_view),
            )?,
            bridge_block_on(rt, node.confirmed_read(FullStateMachine::namespace_view))?,
            parent_zone_id,
            new_zone_id,
            &prefix,
        )?;
        for (path, bytes) in copy.rows {
            propose_set_metadata(rt, &node, &path, bytes)?;
        }
        for mount in copy.mounts {
            self.copy_nested_mount(parent_zone_id, &dest, mount)?;
        }
        Ok(copy.count)
    }

    fn copy_nested_mount(
        &self,
        source_zone: &str,
        dest: &ZoneHandle,
        mount: CopiedMount,
    ) -> Result<()> {
        let target = self.share_zone(&mount.target)?;
        let rt = self.rt().handle();
        if self.deleted_newer_than_disk(target.zone_id()) {
            return Err(RaftError::InvalidState(format!(
                "nested mount target '{}' was retired",
                target.zone_id()
            )));
        }
        match bridge_block_on(
            rt,
            dest.publish_copied_mount(&mount.path, &target, source_zone, mount.selection.as_ref()),
        )? {
            Some(Status::Mounted) => Ok(()),
            Some(status) => Err(RaftError::InvalidState(format!(
                "could not publish nested mount '{}': {status:?}",
                mount.path
            ))),
            None => {
                self.mount_flat_subtree(
                    dest,
                    &target,
                    &mount.path,
                    &mount.subtree,
                    mount.bytes.clone(),
                    true,
                )?;
                if plain_mount_image(rt, &dest.consensus_node(), &mount.path)? != Some(mount.bytes)
                {
                    return Err(RaftError::InvalidState(format!(
                        "destination mount '{}:{}' changed during share",
                        dest.zone_id(),
                        mount.path
                    )));
                }
                Ok(())
            }
        }
    }
}
