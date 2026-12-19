//! Custody of retained parent rows and their original encoded routing images.
use super::*;

impl FullStateMachine {
    pub(in crate::raft) fn original_parent_matches(
        &self,
        parent: &Parent,
        backup: [u8; 32],
    ) -> Result<Option<bool>> {
        let txn = self.control_state.raw_db().begin_read().map_err(failed)?;
        let rows = txn
            .open_table(TableDefinition::new(self.control_state.name()))
            .map_err(failed)?;
        Self::original_parent_matches_in(&rows, parent, backup)
    }

    pub(in crate::raft::state_machine) fn original_parent_matches_in(
        rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
        parent: &Parent,
        backup: [u8; 32],
    ) -> Result<Option<bool>> {
        let Some(owner) = read::<Parent>(rows, &identity_key())? else {
            return Ok(None);
        };
        Ok(Some(
            &owner == parent && read::<[u8; 32]>(rows, &original_backup_key())? == Some(backup),
        ))
    }

    pub(in crate::raft) fn original_mount_outcome(
        &self,
        original: &OriginalMount,
    ) -> Result<Option<Outcome>> {
        let OriginalMount {
            parent,
            backup,
            path,
            selection,
            image,
        } = original;
        let txn = self.control_state.raw_db().begin_read().map_err(failed)?;
        let rows = txn
            .open_table(TableDefinition::new(self.control_state.name()))
            .map_err(failed)?;
        match Self::original_parent_matches_in(&rows, parent, *backup)? {
            None => return Ok(None),
            Some(false) => return Ok(Some(Outcome::new(Status::WrongParent))),
            Some(true) => {}
        }
        let Some(id) = read::<u64>(&rows, &slot_key(path))? else {
            return Ok(None);
        };
        let fact = generation(&rows, id)?;
        Ok(Some(if fact.matches_original(path, selection, *image) {
            let bytes = txn
                .open_table(TableDefinition::<&[u8], &[u8]>::new(self.metadata.name()))
                .map_err(failed)?;
            let current = bytes.get(path.as_bytes()).map_err(failed)?;
            selection.require_image(
                &parent.zone,
                path,
                current.as_ref().map(|v| v.value()),
                Some(*image),
            )?;
            fact.outcome(id, Action::Mount)
        } else {
            Outcome::new(Status::Occupied)
        }))
    }

    pub(super) fn adopt_original(
        &self,
        txn: &WriteTransaction,
        mut rows: Rows<'_>,
        index: u64,
        existing: Option<Parent>,
        original: &OriginalMount,
    ) -> Result<Outcome> {
        let OriginalMount {
            parent,
            backup,
            path,
            selection,
            image,
        } = original;
        if !valid_zone(&parent.zone)
            || parent.id == [0; 16]
            || path == "/"
            || contracts::validate_zone_wire_path(path).is_err()
            || selection.target == [0; 16]
            || !valid_zone(&selection.zone)
            || contracts::validate_zone_wire_path(&selection.subtree).is_err()
        {
            return Ok(Outcome::new(Status::Invalid));
        }
        let established = existing.is_some();
        if established
            && (existing.as_ref() != Some(parent)
                || read::<[u8; 32]>(&rows, &original_backup_key())? != Some(*backup))
        {
            return Ok(Outcome::new(Status::WrongParent));
        }
        let Some(bytes) = self.metadata_in_txn(txn, path)? else {
            return Ok(Outcome::new(Status::Missing));
        };
        if blake3::hash(&bytes).as_bytes() != image
            || !crate::zone_manager::decode_file_metadata(&bytes)
                .ok()
                .is_some_and(|row| {
                    row.path == *path
                        && row.zone_id == parent.zone
                        && crate::zone_manager::mount_points_to(
                            &row,
                            &parent.zone,
                            &selection.zone,
                            &selection.subtree,
                        )
                })
            || !self.mount_ancestors_available(txn, path)?
        {
            return Ok(Outcome::new(Status::Occupied));
        }
        if let Some(id) = read::<u64>(&rows, &slot_key(path))? {
            let fact = generation(&rows, id)?;
            return Ok(if fact.matches_original(path, selection, *image) {
                fact.outcome(id, Action::Mount)
            } else {
                Outcome::new(Status::Occupied)
            });
        }
        if crate::raft::state_machine::mount_parent::guard::overlaps_slot(&rows, path)?
            || crate::raft::state_machine::protected_metadata::protected_in_table(&rows, path)?
        {
            return Ok(Outcome::new(Status::Occupied));
        }
        if !established {
            put(&mut rows, &identity_key(), parent)?;
            put(&mut rows, &original_backup_key(), backup)?;
        }
        let fact = Generation {
            path: path.clone(),
            selection: selection.clone(),
            origin: Origin::Original(*image),
            grant: None,
            release: Release::Idle,
        };
        reserve_generation(&mut rows, parent.id, index, &fact)?;
        drop(rows);
        if !established {
            self.require_parent_reader(txn)?;
            self.require_mount_receipts(txn)?;
            self.require_original_mount_parent(txn)?;
            self.mount_parent_active
                .store(true, std::sync::atomic::Ordering::Release);
        }
        Ok(fact.outcome(index, Action::Mount))
    }

    pub(in crate::raft::state_machine) fn validate_original_mount_rows(
        snapshot: &crate::raft::state_machine::SnapshotView<'_>,
        enrolled: bool,
    ) -> Result<()> {
        let prefix = key("generation/");
        for (name, bytes) in &snapshot.control_state {
            let Some(suffix) = name.as_bytes().strip_prefix(prefix.as_slice()) else {
                continue;
            };
            if !bytes.starts_with(ORIGINAL_GENERATION) {
                continue;
            }
            if !enrolled {
                return Err(failed("original mount generation has no parent provenance"));
            }
            let id = std::str::from_utf8(suffix)
                .ok()
                .and_then(|s| u64::from_str_radix(s, 16).ok())
                .filter(|id| generation_key(*id) == name.as_bytes())
                .ok_or_else(|| failed("invalid original mount generation key"))?;
            let fact = decode_generation(bytes)?;
            if fact.release == Release::Idle
                && matches!(fact.grant, None | Some(Decision::Accepted))
            {
                let slot = slot_key(&fact.path);
                let assigned = snapshot
                    .control_state
                    .get(std::str::from_utf8(&slot).map_err(failed)?)
                    .map(|raw| bincode::deserialize::<u64>(raw))
                    .transpose()?;
                if assigned != Some(id)
                    || snapshot
                        .metadata
                        .get(&fact.path)
                        .map(|raw| *blake3::hash(raw).as_bytes())
                        != fact.origin.original_image()
                {
                    return Err(failed("snapshot changes a reserved original mount row"));
                }
            }
        }
        Ok(())
    }
}
