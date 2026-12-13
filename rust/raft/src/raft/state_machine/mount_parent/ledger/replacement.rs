//! Keep the old route published until the successor's target grant commits.
use super::*;
use crate::raft::state_machine::SnapshotView;
use std::collections::HashSet;

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(super) struct Replacement {
    previous: u64,
    pub(super) successor: u64,
}

impl Replacement {
    fn key(path: &str) -> Vec<u8> {
        key(&format!("replacement{path}"))
    }

    pub(super) fn at(
        rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
        path: &str,
    ) -> Result<Option<Self>> {
        read(rows, &Self::key(path))
    }

    pub(super) fn successor(
        &self,
        rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
    ) -> Result<Generation> {
        generation(rows, self.successor)
    }

    pub(super) fn expects(&self, visible: Option<u64>, change: Change) -> bool {
        match change.effect {
            Effect::Grant { .. } => {
                visible == Some(self.previous) && change.generation == self.successor
            }
            Effect::Release => {
                visible == Some(self.successor) && change.generation == self.previous
            }
            Effect::Adopt => false,
        }
    }

    pub(super) fn publish(
        self,
        sm: &FullStateMachine,
        txn: &WriteTransaction,
        rows: &mut Rows<'_>,
        owner: &Parent,
        path: &str,
    ) -> Result<()> {
        let mut old = generation(rows, self.previous)?;
        old.selection.require_image(
            &owner.zone,
            path,
            sm.metadata_in_txn(txn, path)?.as_deref(),
            old.origin.original_image(),
        )?;
        old.release = Release::Replaced;
        put_generation(rows, self.previous, &old)?;
        enqueue(
            rows,
            owner.id,
            self.previous,
            &old.selection,
            Effect::Release,
        )?;
        put(rows, &slot_key(path), &self.successor)
    }

    pub(super) fn finish(rows: &mut Rows<'_>, path: &str) -> Result<()> {
        rows.remove(Self::key(path).as_slice()).map_err(failed)?;
        Ok(())
    }

    pub(super) fn add_targets(
        rows: &impl ReadableTable<&'static [u8], &'static [u8]>,
        targets: &mut std::collections::BTreeMap<Id, String>,
    ) -> Result<()> {
        let prefix = Self::key("/");
        for item in rows.range(prefix.as_slice()..).map_err(failed)? {
            let (k, v) = item.map_err(failed)?;
            if !k.value().starts_with(&prefix) {
                break;
            }
            let replacement: Self = bincode::deserialize(v.value())?;
            let target = replacement.successor(rows)?.selection;
            targets.insert(target.target, target.zone);
        }
        Ok(())
    }
}

fn snapshot_row<'a>(image: &SnapshotView<'a>, key: &[u8]) -> Result<&'a [u8]> {
    image
        .control_state
        .get(std::str::from_utf8(key).map_err(failed)?)
        .copied()
        .ok_or_else(|| failed("missing declared mount record in snapshot"))
}

impl Replacement {
    fn validate_image(&self, image: &SnapshotView<'_>, path: &str) -> Result<(Id, u64)> {
        if path == "/"
            || contracts::validate_zone_wire_path(path).is_err()
            || self.previous == 0
            || self.previous >= self.successor
            || self.successor > image.last_applied
        {
            return Err(failed("invalid mount replacement in snapshot"));
        }
        let parent: Parent = bincode::deserialize(snapshot_row(image, &identity_key())?)?;
        let visible: u64 = bincode::deserialize(snapshot_row(image, &slot_key(path))?)?;
        let old = decode_generation(snapshot_row(image, &generation_key(self.previous))?)?;
        let next = decode_generation(snapshot_row(image, &generation_key(self.successor))?)?;
        if old.origin != Origin::Founder
            || old.path != path
            || next.path != path
            || !old.selection.different_subtree_of(&next.selection)
            || old.grant != Some(Decision::Accepted)
            || next.origin != Origin::Founder
            || next.release != Release::Idle
        {
            return Err(failed(
                "inconsistent declared mount generations in snapshot",
            ));
        }
        let (published, queued) =
            if visible == self.previous && old.release == Release::Idle && next.grant.is_none() {
                (&old, self.successor)
            } else if visible == self.successor
                && old.release == Release::Replaced
                && next.grant == Some(Decision::Accepted)
            {
                (&next, self.previous)
            } else {
                return Err(failed(
                    "inconsistent declared mount publication in snapshot",
                ));
            };
        published.selection.require_image(
            &parent.zone,
            path,
            image.metadata.get(path).copied(),
            published.origin.original_image(),
        )?;
        Ok((parent.id, queued))
    }
}

impl FullStateMachine {
    pub(in crate::raft::state_machine) fn validate_declared_replacements(
        image: &SnapshotView<'_>,
        enabled: bool,
    ) -> Result<()> {
        let pairs = Replacement::key("");
        let queues = key("queue/");
        let generations = key("generation/");
        let mut expected = HashSet::new();
        let mut pending = HashSet::new();
        for (name, bytes) in &image.control_state {
            let k = name.as_bytes();
            if let Some(path) = k.strip_prefix(pairs.as_slice()) {
                if !enabled {
                    return Err(failed("mount replacement has no qualified reader"));
                }
                let pair: Replacement = bincode::deserialize(bytes)?;
                let tracked =
                    pair.validate_image(image, std::str::from_utf8(path).map_err(failed)?)?;
                if !expected.insert(tracked) {
                    return Err(failed("duplicate mount replacement in snapshot"));
                }
            } else if k.starts_with(&queues) {
                let change: Change = bincode::deserialize(bytes)?;
                let fact =
                    decode_generation(snapshot_row(image, &generation_key(change.generation))?)?;
                let visible: u64 =
                    bincode::deserialize(snapshot_row(image, &slot_key(&fact.path))?)?;
                if visible != change.generation {
                    let pair: Replacement =
                        bincode::deserialize(snapshot_row(image, &Replacement::key(&fact.path))?)?;
                    let effect = if change.generation == pair.successor {
                        Effect::Grant {
                            publication: fact.selection.publication,
                        }
                    } else {
                        Effect::Release
                    };
                    if !pair.expects(Some(visible), change)
                        || change.effect != effect
                        || k != queue_key(fact.selection.target, change.sequence)
                        || !pending.insert((change.parent, change.generation))
                    {
                        return Err(failed("inconsistent mount replacement queue in snapshot"));
                    }
                }
            } else if !enabled
                && k.starts_with(&generations)
                && bytes.starts_with(FOUNDER_GENERATION)
            {
                return Err(failed("replaced mount generation has no qualified reader"));
            }
        }
        if pending != expected {
            return Err(failed(
                "mount replacement has no matching transfer in snapshot",
            ));
        }
        Ok(())
    }
}

impl Selection {
    pub(super) fn different_subtree_of(&self, other: &Self) -> bool {
        self.target == other.target
            && self.zone == other.zone
            && self.publication == other.publication
            && self.subtree != other.subtree
    }
}

impl FullStateMachine {
    pub(super) fn reconcile_declaration(
        &self,
        txn: &WriteTransaction,
        mut rows: Rows<'_>,
        index: u64,
        owner: &Parent,
        request: &FounderDeclaration,
    ) -> Result<Outcome> {
        let FounderDeclaration {
            path,
            previous,
            selection,
            ..
        } = request;
        let path = path.as_str();

        if !Self::mount_readers_in(&rows)?.declarations
            || path == "/"
            || contracts::validate_zone_wire_path(path).is_err()
            || contracts::validate_zone_wire_path(&selection.subtree).is_err()
        {
            return Ok(Outcome::new(Status::Invalid));
        }
        let Some(previous) = *previous else {
            if let Some(current) = read::<u64>(&rows, &slot_key(path))? {
                let fact = generation(&rows, current)?;
                if fact.origin == Origin::Founder
                    && fact.path == path
                    && fact.selection == *selection
                    && fact.release == Release::Idle
                {
                    return Ok(fact.outcome(current, Action::Mount));
                }
                return Ok(Outcome::new(Status::Occupied));
            }
            let intent = Intent::Mount {
                path: path.to_owned(),
                selection: selection.clone(),
            };
            let out = self.accept_mount(txn, &mut rows, owner, index, Source::Founder, &intent)?;
            drop(rows);
            if out.status == Status::Pending {
                self.require_mount_replacement(txn)?;
            }
            return Ok(out);
        };
        if let Some(active) = Replacement::at(&rows, path)? {
            let same =
                active.previous == previous && active.successor(&rows)?.selection == *selection;
            return Ok(if same {
                Outcome {
                    generation: Some(active.successor),
                    ..Outcome::new(Status::Pending)
                }
            } else {
                Outcome::new(Status::Occupied)
            });
        }
        if read::<u64>(&rows, &slot_key(path))? != Some(previous) {
            return Ok(Outcome::new(Status::Occupied));
        }
        let old = generation(&rows, previous)?;
        if old.origin != Origin::Founder
            || old.path != path
            || old.grant != Some(Decision::Accepted)
            || old.release != Release::Idle
            || !selection.different_subtree_of(&old.selection)
        {
            return Ok(Outcome::new(Status::Occupied));
        }
        let image = self.metadata_in_txn(txn, path)?;
        old.selection.require_image(
            &owner.zone,
            path,
            image.as_deref(),
            old.origin.original_image(),
        )?;
        let next = Generation {
            origin: Origin::Founder,
            path: path.to_owned(),
            selection: selection.clone(),
            grant: None,
            release: Release::Idle,
        };
        enqueue(
            &mut rows,
            owner.id,
            index,
            selection,
            Effect::Grant {
                publication: selection.publication,
            },
        )?;
        put_generation(&mut rows, index, &next)?;
        put(
            &mut rows,
            &Replacement::key(path),
            &Replacement {
                previous,
                successor: index,
            },
        )?;
        drop(rows);
        self.require_mount_replacement(txn)?;
        Ok(next.outcome(index, Action::Mount))
    }
}
