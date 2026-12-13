mod original;
mod replacement;
use replacement::Replacement;

use super::super::{
    control_key,
    mount_references::{Change, Effect, Operation as TargetOp},
    mount_rows::{failed, put, read, Rows},
    FullStateMachine,
};
use super::*;
use crate::raft::Result;
use redb::{ReadableDatabase, ReadableTable, TableDefinition, WriteTransaction};

#[derive(Clone, Copy, Serialize, Deserialize)]
enum Action {
    Mount,
    Unmount,
}

#[derive(Serialize, Deserialize)]
enum Binding {
    Accepted { generation: u64, action: Action },
    Refused { intent: Intent, status: Status },
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Release {
    Idle,
    Pending,
    Accepted,
    UnlinkPending,
    Unlinked,
    Replaced,
}

impl Release {
    fn pending(self) -> Option<Disposition> {
        match self {
            Self::Pending => Some(Disposition::RestoreDirectory),
            Self::UnlinkPending => Some(Disposition::Unlink),
            _ => None,
        }
    }

    fn settled(self) -> Option<Disposition> {
        match self {
            Self::Accepted => Some(Disposition::RestoreDirectory),
            Self::Unlinked => Some(Disposition::Unlink),
            _ => None,
        }
    }
}

enum Source<'a> {
    Journal(&'a str),
    Declaration,
    Founder,
    Withdrawal(Disposition),
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Origin {
    #[default]
    Ordinary,
    Founder,
    Original([u8; 32]),
}

impl Origin {
    fn original_image(self) -> Option<[u8; 32]> {
        if let Self::Original(hash) = self {
            Some(hash)
        } else {
            None
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Generation {
    path: String,
    selection: Selection,
    grant: Option<Decision>,
    release: Release,
    #[serde(skip)]
    origin: Origin,
}

impl Selection {
    fn mount_image(&self, parent: &str, path: &str) -> Vec<u8> {
        crate::zone_manager::encode_mount_metadata(path, parent, &self.zone, &self.subtree)
    }

    fn require_image(
        &self,
        parent: &str,
        path: &str,
        image: Option<&[u8]>,
        original: Option<[u8; 32]>,
    ) -> Result<()> {
        let matches = match original {
            Some(expected) => {
                image.is_some_and(|bytes| blake3::hash(bytes).as_bytes() == &expected)
            }
            None => image == Some(self.mount_image(parent, path).as_slice()),
        };
        if !matches {
            return Err(crate::raft::RaftError::InvalidState(format!(
                "mount '{parent}:{path}' differs from its selected routing image"
            )));
        }
        Ok(())
    }
}

impl Generation {
    fn matches_original(&self, path: &str, selection: &Selection, image: [u8; 32]) -> bool {
        self.path == path
            && &self.selection == selection
            && self.origin.original_image() == Some(image)
            && self.release == Release::Idle
    }

    fn selected(self, parent: Id, generation: u64, readers: ReaderFeatures) -> SelectedMount {
        SelectedMount {
            parent,
            generation,
            target: self.selection,
            pending: self.release.pending(),
            enabled: readers.withdrawals,
            original_image: self.origin.original_image(),
        }
    }

    fn matches(&self, id: u64, intent: &Intent, action: Action) -> bool {
        match (intent, action) {
            (Intent::Mount { path, selection }, Action::Mount) => {
                self.path == *path && self.selection == *selection
            }
            (Intent::UnmountAt { path, generation }, Action::Unmount) => {
                self.path == *path && *generation == Some(id)
            }
            (Intent::Unmount { path }, Action::Unmount) => self.path == *path,
            _ => false,
        }
    }

    fn outcome(&self, generation: u64, action: Action) -> Outcome {
        let status = match action {
            Action::Mount => match self.grant {
                Some(Decision::Accepted) => Status::Mounted,
                Some(refusal) => Status::TargetRefused(refusal),
                None => Status::Pending,
            },
            Action::Unmount if self.release.settled().is_some() => Status::Unmounted,
            Action::Unmount => Status::Pending,
        };
        Outcome {
            status,
            generation: Some(generation),
            row: None,
            removed: None,
        }
    }
}

fn key(name: &str) -> Vec<u8> {
    control_key(NAMESPACE, name)
}
fn generation_key(index: u64) -> Vec<u8> {
    key(&format!("generation/{index:016x}"))
}
fn count_key(generation: u64, action: Action) -> Vec<u8> {
    let prefix = match action {
        Action::Mount => "granted",
        Action::Unmount => "released",
    };
    key(&format!("{prefix}/{generation:016x}"))
}

fn queue_prefix(target: Id) -> String {
    format!("queue/{}/", uuid::Uuid::from_bytes(target).simple())
}
fn queue_key(target: Id, seq: u64) -> Vec<u8> {
    key(&format!("{}{seq:016x}", queue_prefix(target)))
}

fn generation(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    id: u64,
) -> Result<Generation> {
    let row = rows
        .get(generation_key(id).as_slice())
        .map_err(failed)?
        .ok_or_else(|| failed("missing mount generation"))?;
    decode_generation(row.value())
}

fn decode_generation(bytes: &[u8]) -> Result<Generation> {
    if let Some(body) = bytes.strip_prefix(ORIGINAL_GENERATION) {
        let (hash, fields) = body
            .split_first_chunk::<32>()
            .ok_or_else(|| failed("missing original mount row digest"))?;
        let mut fact: Generation = bincode::deserialize(fields)?;
        fact.origin = Origin::Original(*hash);
        Ok(fact)
    } else if let Some(fields) = bytes.strip_prefix(FOUNDER_GENERATION) {
        let mut fact: Generation = bincode::deserialize(fields)?;
        fact.origin = Origin::Founder;
        Ok(fact)
    } else {
        Ok(bincode::deserialize(bytes)?)
    }
}

// A generated record starts with the little-endian length of a validated path.
const FOUNDER_GENERATION: &[u8; 8] = b"NXMFND01";
const ORIGINAL_GENERATION: &[u8; 8] = b"NXMROW01";

fn put_generation(rows: &mut Rows<'_>, id: u64, fact: &Generation) -> Result<()> {
    let key = generation_key(id);
    let mut bytes = match fact.origin {
        Origin::Ordinary => return put(rows, &key, fact),
        Origin::Founder => FOUNDER_GENERATION.to_vec(),
        Origin::Original(hash) => {
            let mut bytes = ORIGINAL_GENERATION.to_vec();
            bytes.extend_from_slice(&hash);
            bytes
        }
    };
    bincode::serialize_into(&mut bytes, fact)?;
    rows.insert(key.as_slice(), bytes.as_slice())
        .map_err(failed)?;
    Ok(())
}

fn reserve_generation(
    rows: &mut Rows<'_>,
    parent: Id,
    index: u64,
    fact: &Generation,
) -> Result<()> {
    enqueue(
        rows,
        parent,
        index,
        &fact.selection,
        if fact.origin.original_image().is_some() {
            Effect::Adopt
        } else {
            Effect::Grant {
                publication: fact.selection.publication,
            }
        },
    )?;
    put_generation(rows, index, fact)?;
    put(rows, &slot_key(&fact.path), &index)
}

fn enqueue(
    rows: &mut Rows<'_>,
    parent: Id,
    index: u64,
    selection: &Selection,
    effect: Effect,
) -> Result<()> {
    let tail = key(&format!(
        "tail/{}",
        uuid::Uuid::from_bytes(selection.target).simple()
    ));
    let next = read::<u64>(rows, &tail)?
        .unwrap_or(0)
        .checked_add(1)
        .ok_or_else(|| failed("mount sequence exhausted"))?;
    let change = Change {
        parent,
        generation: index,
        sequence: next,
        effect,
    };
    put(rows, &queue_key(selection.target, next), &change)?;
    put(rows, &tail, &next)
}

fn head(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    target: Id,
) -> Result<Option<TargetOp>> {
    let prefix = key(&queue_prefix(target));
    let first = rows
        .range(prefix.as_slice()..)
        .map_err(failed)?
        .next()
        .transpose()
        .map_err(failed)?;
    first
        .filter(|(k, _)| k.value().starts_with(&prefix))
        .map(|(_, v)| {
            Ok(TargetOp::Transfer {
                target,
                change: bincode::deserialize(v.value())?,
            })
        })
        .transpose()
}

fn require_parent(
    rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    parent: Id,
) -> Result<()> {
    if read::<Parent>(rows, &identity_key())?.is_some_and(|p| p.id == parent) {
        Ok(())
    } else {
        Err(crate::raft::RaftError::InvalidState(
            "original mount parent is unavailable".into(),
        ))
    }
}

/// A pinned view of unsettled work. Scanning it does not hold the state-machine lock.
pub(crate) struct ReleaseQueue(redb::ReadOnlyTable<&'static [u8], &'static [u8]>);

impl ReleaseQueue {
    pub(crate) fn targets(self) -> Result<std::collections::BTreeMap<Id, String>> {
        let mut found = std::collections::BTreeMap::new();
        let prefix = key("queue/");
        for item in self.0.range(prefix.as_slice()..).map_err(failed)? {
            let (k, value) = item.map_err(failed)?;
            if !k.value().starts_with(&prefix) {
                break;
            }
            let change: Change = bincode::deserialize(value.value())?;
            if change.effect == Effect::Release {
                let selected = generation(&self.0, change.generation)?.selection;
                found.insert(selected.target, selected.zone);
            }
        }
        Replacement::add_targets(&self.0, &mut found)?;
        Ok(found)
    }
}

impl FullStateMachine {
    pub(crate) fn release_queue(&self) -> Result<Option<ReleaseQueue>> {
        let txn = self.control_state.raw_db().begin_read().map_err(failed)?;
        let rows = txn
            .open_table(TableDefinition::new(self.control_state.name()))
            .map_err(failed)?;
        let readers = Self::mount_readers_in(&rows)?;
        Ok((readers.withdrawals || readers.replacements).then_some(ReleaseQueue(rows)))
    }

    pub(crate) fn mount_generation_at(&self, parent: Id, path: &str) -> Result<Option<u64>> {
        let txn = self.control_state.raw_db().begin_read().map_err(failed)?;
        let rows = txn
            .open_table(TableDefinition::new(self.control_state.name()))
            .map_err(failed)?;
        require_parent(&rows, parent)?;
        read(&rows, &slot_key(path))
    }

    pub(crate) fn select_withdrawal(
        &self,
        zone: &str,
        path: &str,
        expected_target: Option<&str>,
    ) -> Result<Option<SelectedMount>> {
        let txn = self.control_state.raw_db().begin_read().map_err(failed)?;
        Self::selected_mount_in(&txn, zone, path, expected_target)
    }

    pub(super) fn selected_mount_in(
        txn: &redb::ReadTransaction,
        zone: &str,
        path: &str,
        expected_target: Option<&str>,
    ) -> Result<Option<SelectedMount>> {
        let rows = txn
            .open_table(TableDefinition::new(super::super::TREE_CONTROL_STATE))
            .map_err(failed)?;
        let Some(owner) = read::<Parent>(&rows, &identity_key())? else {
            return Ok(None);
        };
        let changed =
            || crate::raft::RaftError::InvalidState(format!("mount {zone}:{path} changed"));
        if owner.zone != zone {
            return Err(changed());
        }
        let id = read(&rows, &slot_key(path))?.ok_or_else(changed)?;
        let fact = generation(&rows, id)?;
        if fact.path != path
            || fact.grant != Some(Decision::Accepted)
            || fact.release.settled().is_some()
            || expected_target.is_some_and(|name| name != fact.selection.zone)
        {
            return Err(changed());
        }
        Ok(Some(fact.selected(
            owner.id,
            id,
            Self::mount_readers_in(&rows)?,
        )))
    }

    pub(crate) fn mount_release_settled(
        &self,
        parent: Id,
        id: u64,
        disposition: Disposition,
    ) -> Result<bool> {
        let txn = self.control_state.raw_db().begin_read().map_err(failed)?;
        let rows = txn
            .open_table(TableDefinition::new(self.control_state.name()))
            .map_err(failed)?;
        require_parent(&rows, parent)?;
        Ok(generation(&rows, id)?.release.settled() == Some(disposition))
    }

    pub(crate) fn declared_slot(
        &self,
        zone: &str,
        path: &str,
        selection: &Selection,
    ) -> Result<DeclaredSlot> {
        let txn = self.control_state.raw_db().begin_read().map_err(failed)?;
        let rows = txn
            .open_table(TableDefinition::new(self.control_state.name()))
            .map_err(failed)?;
        let Some(owner) = read::<Parent>(&rows, &identity_key())? else {
            return Ok(DeclaredSlot::Unenrolled(guard::MountInventory::open(&txn)?));
        };
        if owner.zone != zone {
            return Err(crate::raft::RaftError::InvalidState(
                "wrong parent zone".into(),
            ));
        }
        let Some(id) = read(&rows, &slot_key(path))? else {
            return Ok(DeclaredSlot::Owned(owner.id, None));
        };
        if let Some(switch) = Replacement::at(&rows, path)? {
            return Ok(if switch.successor(&rows)?.selection == *selection {
                DeclaredSlot::Replacing {
                    parent: owner.id,
                    successor: switch.successor,
                }
            } else {
                DeclaredSlot::Owned(owner.id, Some(Status::Occupied))
            });
        }
        let fact = generation(&rows, id)?;
        if fact.origin == Origin::Founder
            && fact.path == path
            && fact.release == Release::Idle
            && fact.grant == Some(Decision::Accepted)
            && selection.different_subtree_of(&fact.selection)
        {
            return Ok(DeclaredSlot::DifferentSubtree {
                parent: owner.id,
                generation: id,
            });
        }
        let status =
            if fact.path == path && fact.selection == *selection && fact.release == Release::Idle {
                fact.outcome(id, Action::Mount).status
            } else {
                Status::Occupied
            };
        if status == Status::Mounted {
            let metadata = txn
                .open_table(TableDefinition::<&[u8], &[u8]>::new(
                    super::super::TREE_METADATA,
                ))
                .map_err(failed)?;
            let row = metadata.get(path.as_bytes()).map_err(failed)?;
            selection.require_image(
                zone,
                path,
                row.as_ref().map(|value| value.value()),
                fact.origin.original_image(),
            )?;
            return Ok(DeclaredSlot::Published(fact.selected(
                owner.id,
                id,
                Self::mount_readers_in(&rows)?,
            )));
        }
        Ok(DeclaredSlot::Owned(owner.id, Some(status)))
    }

    pub(crate) fn recorded_mount(
        &self,
        parent: Id,
        id: &str,
        intent: &Intent,
    ) -> Result<Option<RecordedMount>> {
        let txn = self.control_state.raw_db().begin_read().map_err(failed)?;
        let rows = txn
            .open_table(TableDefinition::new(self.control_state.name()))
            .map_err(failed)?;
        require_parent(&rows, parent)?;
        match read::<Binding>(&rows, &key(&format!("request/{id}")))? {
            Some(Binding::Accepted {
                generation: id,
                action,
            }) => {
                let fact = generation(&rows, id)?;
                Ok(Some(RecordedMount {
                    status: if fact.matches(id, intent, action) {
                        fact.outcome(id, action).status
                    } else {
                        Status::RequestConflict
                    },
                    selection: Some(fact.selection),
                    links: read(&rows, &count_key(id, action))?,
                }))
            }
            Some(Binding::Refused {
                status,
                intent: original,
            }) => Ok(Some(RecordedMount {
                status: if original == *intent {
                    status
                } else {
                    Status::RequestConflict
                },
                selection: None,
                links: None,
            })),
            None => Ok(None),
        }
    }

    pub(crate) fn pending_mount_transfer(
        &self,
        target: Id,
        zone: &str,
    ) -> Result<Option<TargetOp>> {
        let txn = self.control_state.raw_db().begin_read().map_err(failed)?;
        let rows = txn
            .open_table(TableDefinition::new(self.control_state.name()))
            .map_err(failed)?;
        let operation = head(&rows, target)?;
        if let Some(TargetOp::Transfer { change, .. }) = &operation {
            if generation(&rows, change.generation)?.selection.zone != zone {
                return Err(crate::raft::RaftError::InvalidState(
                    "mount reservation belongs to a different target zone".into(),
                ));
            }
        }
        Ok(operation)
    }

    pub(in crate::raft::state_machine) fn apply_parent_mount(
        &self,
        txn: &WriteTransaction,
        index: u64,
        op: &Operation,
    ) -> Result<Outcome> {
        let def = TableDefinition::new(self.control_state.name());
        let mut rows = txn.open_table(def).map_err(failed)?;
        let identity = identity_key();
        let existing: Option<Parent> = read(&rows, &identity)?;
        match op {
            Operation::AdoptOriginal(original) => {
                self.adopt_original(txn, rows, index, existing, original)
            }
            Operation::Found(parent) => {
                if !valid_zone(&parent.zone) || parent.id == [0; 16] {
                    return Ok(Outcome::new(Status::Invalid));
                }
                if let Some(current) = existing {
                    return Ok(Outcome::new(if current == *parent {
                        Status::Founded
                    } else {
                        Status::WrongParent
                    }));
                }
                if self.has_existing_mount_in(txn)? {
                    return Ok(Outcome::new(Status::Occupied));
                }
                put(&mut rows, &identity, parent)?;
                drop(rows);
                self.require_parent_reader(txn)?;
                self.mount_parent_active
                    .store(true, std::sync::atomic::Ordering::Release);
                Ok(Outcome::new(Status::Founded))
            }
            Operation::Accept {
                parent,
                operation_id,
                intent,
            } => {
                let Some(owner) = existing.filter(|p| p.id == *parent) else {
                    return Ok(Outcome::new(Status::WrongParent));
                };
                if matches!(intent, Intent::UnmountAt { .. })
                    && !Self::mount_readers_in(&rows)?.receipts
                {
                    return Ok(Outcome::new(Status::Invalid));
                }
                self.accept_mount(
                    txn,
                    &mut rows,
                    &owner,
                    index,
                    Source::Journal(operation_id),
                    intent,
                )
            }
            Operation::Declare {
                parent,
                path,
                selection,
            } => {
                let Some(owner) = existing.filter(|p| p.id == *parent) else {
                    return Ok(Outcome::new(Status::WrongParent));
                };
                if !Self::mount_readers_in(&rows)?.declarations {
                    return Ok(Outcome::new(Status::Invalid));
                }
                let intent = Intent::Mount {
                    path: path.clone(),
                    selection: selection.clone(),
                };
                self.accept_mount(txn, &mut rows, &owner, index, Source::Declaration, &intent)
            }
            Operation::ReconcileDeclaration(request) => {
                let Some(owner) = existing.filter(|owner| owner.id == request.parent) else {
                    return Ok(Outcome::new(Status::WrongParent));
                };
                self.reconcile_declaration(txn, rows, index, &owner, request)
            }
            Operation::EnableDeclarations { parent } => {
                let Some(owner) = existing.filter(|owner| owner.id == *parent) else {
                    return Ok(Outcome::new(Status::WrongParent));
                };
                let root = contracts::VFS_ROOT;
                let mut outcome = Outcome::new(Status::Founded);
                if let Some(bytes) = self.metadata_in_txn(txn, root)? {
                    if crate::zone_manager::decode_file_metadata(&bytes)
                        .ok()
                        .is_none_or(|row| row.entry_type != crate::zone_manager::DT_DIR)
                    {
                        return Ok(Outcome::new(Status::Occupied));
                    }
                } else {
                    let bytes = crate::zone_manager::encode_file_metadata(
                        root,
                        crate::zone_manager::DT_DIR,
                        &owner.zone,
                        "",
                    );
                    if super::super::protected_metadata::protected_in_table(&rows, root)?
                        || self.requires_file_publisher(
                            txn,
                            &crate::raft::Command::SetMetadata {
                                key: root.into(),
                                value: bytes.clone(),
                            },
                        )?
                    {
                        return Ok(Outcome::new(Status::Occupied));
                    }
                    self.replace_parent_row(txn, root, &bytes)?;
                    outcome.row = Some((root.into(), bytes));
                }
                drop(rows);
                self.require_mount_declarations(txn)?;
                Ok(outcome)
            }
            Operation::Withdraw {
                parent,
                path,
                generation,
            }
            | Operation::Unlink {
                parent,
                path,
                generation,
            } => {
                let Some(owner) = existing.filter(|p| p.id == *parent) else {
                    return Ok(Outcome::new(Status::WrongParent));
                };
                if !Self::mount_readers_in(&rows)?.withdrawals {
                    return Ok(Outcome::new(Status::Invalid));
                }
                let disposition = if matches!(op, Operation::Unlink { .. }) {
                    Disposition::Unlink
                } else {
                    Disposition::RestoreDirectory
                };
                let intent = Intent::UnmountAt {
                    path: path.clone(),
                    generation: Some(*generation),
                };
                let result = self.accept_mount(
                    txn,
                    &mut rows,
                    &owner,
                    index,
                    Source::Withdrawal(disposition),
                    &intent,
                )?;
                if result.removed.is_some() {
                    drop(rows);
                    self.require_mount_unlink(txn)?;
                }
                Ok(result)
            }
            Operation::EnableWithdrawals { parent } => {
                if existing.is_none_or(|owner| owner.id != *parent) {
                    return Ok(Outcome::new(Status::WrongParent));
                }
                drop(rows);
                self.require_mount_withdrawals(txn)?;
                Ok(Outcome::new(Status::Founded))
            }
            Operation::EnableReceipts { parent } => {
                if existing.is_none_or(|owner| owner.id != *parent) {
                    return Ok(Outcome::new(Status::WrongParent));
                }
                drop(rows);
                self.require_mount_receipts(txn)?;
                Ok(Outcome::new(Status::Founded))
            }
            Operation::Settle(receipt) | Operation::SettleObserved { receipt, .. } => {
                let Some(owner) = existing else {
                    return Ok(Outcome::new(Status::WrongParent));
                };
                let reported = Self::mount_readers_in(&rows)?.receipts;
                let links = match op {
                    Operation::SettleObserved { links, .. } if reported && *links >= 0 => {
                        Some(*links)
                    }
                    Operation::Settle(_) if !reported => None,
                    _ => return Ok(Outcome::new(Status::Invalid)),
                };
                self.settle_mount(txn, &mut rows, &owner, receipt, links)
            }
        }
    }

    fn accept_mount(
        &self,
        txn: &WriteTransaction,
        rows: &mut Rows<'_>,
        parent: &Parent,
        index: u64,
        source: Source<'_>,
        intent: &Intent,
    ) -> Result<Outcome> {
        let id = match source {
            Source::Journal(id) => Some(id),
            _ => None,
        };
        let path = intent.path();
        if id.is_some_and(|id| contracts::validate_operation_id(id).is_err())
            || path == "/"
            || contracts::validate_zone_wire_path(path).is_err()
        {
            return Ok(Outcome::new(Status::Invalid));
        }
        if let Intent::Mount { selection, .. } = intent {
            if !valid_zone(&selection.zone)
                || selection.target == [0; 16]
                || contracts::validate_zone_wire_path(&selection.subtree).is_err()
            {
                return Ok(Outcome::new(Status::Invalid));
            }
        }
        let request = id.map(|id| key(&format!("request/{id}")));
        if let Some(binding) = request
            .as_ref()
            .map(|key| read::<Binding>(rows, key))
            .transpose()?
            .flatten()
        {
            return Ok(match binding {
                Binding::Accepted {
                    generation: id,
                    action,
                } => {
                    let fact = generation(rows, id)?;
                    if fact.matches(id, intent, action) {
                        fact.outcome(id, action)
                    } else {
                        Outcome::new(Status::RequestConflict)
                    }
                }
                Binding::Refused {
                    intent: old,
                    status,
                } if old == *intent => Outcome::new(status),
                _ => Outcome::new(Status::RequestConflict),
            });
        }
        let slot = slot_key(path);
        let occupied = read::<u64>(rows, &slot)?;
        let mut removed = None;
        let bound = match (intent, occupied) {
            _ if Replacement::at(rows, path)?.is_some() => Err(Status::Occupied),
            (Intent::UnmountAt { generation, .. }, actual) if *generation != actual => {
                Err(Status::Occupied)
            }
            (Intent::Mount { selection, .. }, None)
                if !super::super::protected_metadata::protected_in_table(rows, path)?
                    && self.mount_slot_available(txn, path)?
                    && !self.requires_file_publisher(
                        txn,
                        &crate::raft::Command::SetMetadata {
                            key: path.into(),
                            value: selection.mount_image(&parent.zone, path),
                        },
                    )?
                    && !super::guard::overlaps_slot(rows, path)? =>
            {
                let fact = Generation {
                    origin: if matches!(source, Source::Founder) {
                        Origin::Founder
                    } else {
                        Origin::Ordinary
                    },
                    path: path.to_owned(),
                    selection: selection.clone(),
                    grant: None,
                    release: Release::Idle,
                };
                reserve_generation(rows, parent.id, index, &fact)?;
                Ok((index, Action::Mount, fact, None))
            }
            (Intent::Mount { selection, .. }, Some(id)) => {
                let fact = generation(rows, id)?;
                if *selection == fact.selection && fact.release == Release::Idle {
                    Ok((id, Action::Mount, fact, None))
                } else {
                    Err(Status::Occupied)
                }
            }
            (Intent::Unmount { .. } | Intent::UnmountAt { .. }, Some(id)) => {
                let mut fact = generation(rows, id)?;
                let disposition = match source {
                    Source::Withdrawal(kind) => kind,
                    _ => Disposition::RestoreDirectory,
                };
                if fact.grant != Some(Decision::Accepted)
                    || fact
                        .release
                        .pending()
                        .is_some_and(|kind| kind != disposition)
                {
                    Err(Status::Occupied)
                } else {
                    let mut row = None;
                    if fact.release == Release::Idle {
                        if fact
                            .selection
                            .require_image(
                                &parent.zone,
                                path,
                                self.metadata_in_txn(txn, path)?.as_deref(),
                                fact.origin.original_image(),
                            )
                            .is_err()
                        {
                            return Ok(Outcome::new(Status::Occupied));
                        }
                        fact.release = match disposition {
                            Disposition::RestoreDirectory => {
                                let bytes = crate::zone_manager::encode_file_metadata(
                                    path,
                                    crate::zone_manager::DT_DIR,
                                    &parent.zone,
                                    "",
                                );
                                self.replace_parent_row(txn, path, &bytes)?;
                                row = Some((path.to_owned(), bytes));
                                Release::Pending
                            }
                            Disposition::Unlink => {
                                txn.open_table(TableDefinition::<&[u8], &[u8]>::new(
                                    self.metadata.name(),
                                ))
                                .map_err(failed)?
                                .remove(path.as_bytes())
                                .map_err(failed)?;
                                removed = Some(path.to_owned());
                                Release::UnlinkPending
                            }
                        };
                        enqueue(rows, parent.id, id, &fact.selection, Effect::Release)?;
                        put_generation(rows, id, &fact)?;
                    }
                    Ok((id, Action::Unmount, fact, row))
                }
            }
            (Intent::Mount { .. }, None) => Err(Status::Occupied),
            (Intent::Unmount { .. } | Intent::UnmountAt { .. }, None) => Err(Status::Missing),
        };
        match bound {
            Ok((id, action, fact, row)) => {
                if let Some(request) = request {
                    put(
                        rows,
                        &request,
                        &Binding::Accepted {
                            generation: id,
                            action,
                        },
                    )?;
                }
                let mut out = fact.outcome(id, action);
                out.row = row;
                out.removed = removed;
                Ok(out)
            }
            Err(status) => {
                if let Some(request) = request {
                    put(
                        rows,
                        &request,
                        &Binding::Refused {
                            intent: intent.clone(),
                            status,
                        },
                    )?;
                }
                Ok(Outcome::new(status))
            }
        }
    }

    fn settle_mount(
        &self,
        txn: &WriteTransaction,
        rows: &mut Rows<'_>,
        owner: &Parent,
        receipt: &Receipt,
        links: Option<i64>,
    ) -> Result<Outcome> {
        let TargetOp::Transfer { target, change } = receipt.operation else {
            return Ok(Outcome::new(Status::UnmatchedReceipt));
        };
        if change.parent != owner.id || head(rows, target)? != Some(receipt.operation) {
            return Ok(Outcome::new(Status::UnmatchedReceipt));
        }
        let mut fact = generation(rows, change.generation)?;
        let slot = slot_key(&fact.path);
        let visible = read::<u64>(rows, &slot)?;
        let replacement = Replacement::at(rows, &fact.path)?;
        let expected = replacement.map_or(visible == Some(change.generation), |r| {
            r.expects(visible, change)
        });
        if !expected || fact.selection.target != target {
            return Err(failed(
                "mount queue head and namespace reservation disagree",
            ));
        }
        let mut row = None;
        let action = match (change.effect, receipt.decision) {
            (Effect::Grant { .. } | Effect::Adopt, Decision::Accepted) => {
                if links == Some(0) {
                    return Ok(Outcome::new(Status::Invalid));
                }
                if fact.origin.original_image().is_some() {
                    fact.selection.require_image(
                        &owner.zone,
                        &fact.path,
                        self.metadata_in_txn(txn, &fact.path)?.as_deref(),
                        fact.origin.original_image(),
                    )?;
                } else {
                    if let Some(replacement) = replacement {
                        replacement.publish(self, txn, rows, owner, &fact.path)?;
                    } else if !self.mount_slot_available(txn, &fact.path)? {
                        return Ok(Outcome::new(Status::Occupied));
                    }
                    let bytes = fact.selection.mount_image(&owner.zone, &fact.path);
                    self.replace_parent_row(txn, &fact.path, &bytes)?;
                    row = Some((fact.path.clone(), bytes));
                }
                fact.grant = Some(Decision::Accepted);
                Action::Mount
            }
            (
                Effect::Grant { .. } | Effect::Adopt,
                d @ (Decision::Closed | Decision::PublicationMismatch | Decision::OriginMismatch),
            ) => {
                fact.grant = Some(d);
                if replacement.is_some() {
                    Replacement::finish(rows, &fact.path)?;
                } else {
                    rows.remove(slot.as_slice()).map_err(failed)?;
                }
                Action::Mount
            }
            (Effect::Release, Decision::Accepted) => {
                if replacement.is_some() {
                    if fact.release != Release::Replaced {
                        return Err(failed("predecessor release does not match its replacement"));
                    }
                    Replacement::finish(rows, &fact.path)?;
                } else {
                    fact.release = match fact.release {
                        Release::Pending => Release::Accepted,
                        Release::UnlinkPending => Release::Unlinked,
                        _ => return Ok(Outcome::new(Status::UnmatchedReceipt)),
                    };
                    rows.remove(slot.as_slice()).map_err(failed)?;
                }
                Action::Unmount
            }
            _ => return Ok(Outcome::new(Status::UnmatchedReceipt)),
        };
        if let Some(links) = links {
            put(rows, &count_key(change.generation, action), &links)?;
        }
        put_generation(rows, change.generation, &fact)?;
        rows.remove(queue_key(target, change.sequence).as_slice())
            .map_err(failed)?;
        let mut out = fact.outcome(change.generation, action);
        out.row = row;
        if change.effect == Effect::Release {
            out.status = Status::Unmounted;
        }
        Ok(out)
    }

    fn mount_ancestors_available(&self, txn: &WriteTransaction, path: &str) -> Result<bool> {
        for (end, _) in path.match_indices('/').skip(1) {
            if let Some(bytes) = self.metadata_in_txn(txn, &path[..end])? {
                if crate::zone_manager::decode_file_metadata(&bytes)
                    .ok()
                    .is_none_or(|m| m.entry_type != crate::zone_manager::DT_DIR)
                {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn mount_slot_available(&self, txn: &WriteTransaction, path: &str) -> Result<bool> {
        if !self.mount_ancestors_available(txn, path)? {
            return Ok(false);
        }
        let Some(bytes) = self.metadata_in_txn(txn, path)? else {
            return Ok(true);
        };
        Ok(crate::zone_manager::decode_file_metadata(&bytes)
            .ok()
            .is_some_and(|m| m.entry_type == crate::zone_manager::DT_DIR))
    }

    fn replace_parent_row(&self, txn: &WriteTransaction, path: &str, bytes: &[u8]) -> Result<()> {
        let mut metadata = txn
            .open_table(TableDefinition::<&[u8], &[u8]>::new(self.metadata.name()))
            .map_err(failed)?;
        metadata.insert(path.as_bytes(), bytes).map_err(failed)?;
        Ok(())
    }
}

impl super::super::namespace_view::NamespaceView {
    pub(crate) fn published_slot(
        &self,
        zone: &str,
        path: &str,
        target: &str,
        image: &[u8],
    ) -> Result<Option<SelectedMount>> {
        if target.is_empty() {
            return Err(crate::raft::RaftError::InvalidState(format!(
                "mount '{zone}:{path}' has no target"
            )));
        }
        let selected =
            FullStateMachine::selected_mount_in(self.transaction(), zone, path, Some(target))?;
        if let Some(slot) = &selected {
            slot.target
                .require_image(zone, path, Some(image), slot.original_image)?;
        }
        Ok(selected)
    }
}

fn valid_zone(zone: &str) -> bool {
    contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, zone).is_ok()
}
