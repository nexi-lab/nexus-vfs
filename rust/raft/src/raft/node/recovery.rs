//! Recover the committed application and membership before exposing a consensus handle.

use super::*;
use protobuf::Message as ProtoMessage;
use raft::storage::MemStorage;
use raft_proto::conf_state_eq;

pub(super) fn recover<S: StateMachine>(
    config: &RaftConfig,
    storage: &RaftStorage,
    state: &mut S,
    logger: &Logger,
) -> Result<u64> {
    let disk = storage.initial_state_impl()?;
    let persisted_commit = disk.hard_state.commit;
    let applied = state.last_applied_index();
    let snapshot = storage.recovery_snapshot()?;
    let (base, initial, remember_seed) = if let Some(image) = &snapshot {
        let meta = image.get_metadata();
        (meta.index, meta.get_conf_state().clone(), false)
    } else {
        let (initial, remember) = initial_membership(storage, &disk.conf_state, persisted_commit)?;
        (0, initial, remember)
    };
    let project = || {
        RawNode::new(
            &Config {
                id: config.id,
                ..Config::default()
            },
            MemStorage::new_with_conf_state(initial.clone()),
            logger,
        )
        .map_err(|e| RaftError::Raft(e.to_string()))
    };
    let mut projection = project()?;
    // The creator entry point must reject a different local identity before
    // mutating either store. A joining or resuming member can have any role.
    if !config.skip_bootstrap || applied > persisted_commit {
        let mut admission = project()?;
        if base < persisted_commit {
            storage.visit_entries(base + 1, persisted_commit, |entry| {
                match entry.get_entry_type() {
                    EntryType::EntryConfChange if entry.data.is_empty() => {}
                    EntryType::EntryConfChange | EntryType::EntryConfChangeV2 => {
                        let _ = admission.apply_conf_change(&configuration_change(entry)?);
                    }
                    EntryType::EntryNormal => {}
                }
                Ok(())
            })?;
        }
        let voters = admission.raft.prs().conf().to_conf_state().voters;
        if !config.skip_bootstrap && !voters.contains(&config.id) {
            return Err(RaftError::Storage(format!(
                "committed ConfState voters={voters:?} does not contain self id={} — partial wipe or removed member", config.id
            )));
        }
        if applied > persisted_commit {
            validate_applied_suffix(storage, &disk.hard_state, &admission, applied)?;
        }
    }
    let commit = persisted_commit.max(applied);
    let mut addresses = if let Some(image) = snapshot {
        config.membership_policy.validate_file_storage(
            config.is_witness,
            storage.file_reader_required()?,
            state.file_format_enabled()?
                || super::super::state_machine::file_snapshot_image(&image.data),
        )?;
        let records = state.recover_snapshot(
            &image,
            config.membership_policy,
            crate::raft::StorageReaders::for_member(
                storage.replica_control_reader_required()?,
                storage.member_reader_mask()?,
            ),
        )?;
        apply_witness_snapshot_cut(config.is_witness, state, base)?;
        if state.last_applied_index() < base {
            return Err(RaftError::InvalidState(format!(
                "snapshot did not restore application index {base}"
            )));
        }
        records
    } else {
        Default::default()
    };
    if remember_seed {
        storage.remember_membership_origin(&initial)?;
    }
    if commit == 0 {
        return Ok(0);
    }

    let rebuild_locks = state.advisory_handle().is_some();
    if base < commit {
        // Pending commands replay as the round applies them: in runs, each
        // one state-machine transaction, with membership entries between.
        fn replay<S: StateMachine>(run: &mut Run<()>, state: &mut S) -> Result<()> {
            run.apply(state).1
        }
        let mut run = Run::default();
        storage.visit_entries(base + 1, commit, |entry| {
            let pending = entry.index > applied;
            let command = match Committed::decode(entry)? {
                Committed::Empty => pending.then_some(Command::Noop),
                Committed::Command(command) => {
                    super::super::member_address::replay_record(&mut addresses, &command);
                    (pending || (rebuild_locks && command.is_lock_command())).then_some(command)
                }
                Committed::Membership(change) => {
                    if pending {
                        replay(&mut run, state)?;
                    }
                    if projection.apply_conf_change(&change).is_ok() {
                        let effects = super::super::member_address::transition_effects(&change);
                        for effect in &effects {
                            super::super::member_address::replay_record(&mut addresses, effect);
                        }
                        if pending {
                            state.apply_membership(entry.index, &effects)?;
                        }
                        None
                    } else {
                        pending.then_some(Command::Noop)
                    }
                }
            };
            if let Some(command) = command {
                let bytes = entry.data.len();
                if run.is_full_for(bytes) {
                    replay(&mut run, state)?;
                }
                run.push(entry.index, command, bytes, ());
            }
            Ok(())
        })?;
        replay(&mut run, state)?;
    }
    let applied = state.last_applied_index();
    if applied != commit {
        return Err(RaftError::InvalidState(format!(
            "recovered application index {applied} differs from durable commit {commit}"
        )));
    }
    state.recover_member_addresses(addresses)?;
    let recovered = projection.raft.prs().conf().to_conf_state();
    let mut hard = disk.hard_state;
    hard.commit = commit;
    storage.write(LogWrite {
        entries: &[],
        hard_state: (commit > persisted_commit).then_some(&hard),
        conf_state: (!conf_state_eq(&disk.conf_state, &recovered)).then_some(&recovered),
    })?;
    Ok(commit)
}

/// A witness acknowledges the snapshot cut without materializing its application data.
pub(super) fn apply_witness_snapshot_cut<S: StateMachine>(
    is_witness: bool,
    state: &mut S,
    index: u64,
) -> Result<()> {
    if is_witness && state.last_applied_index() < index {
        state.apply(index, &Command::Noop)?;
    }
    Ok(())
}

/// Older leaders could apply LightReady after flushing the entries and their
/// term/vote, without flushing its new commit index. Recover only the already
/// applied prefix for which this disk independently proves a current-term quorum.
fn validate_applied_suffix(
    storage: &RaftStorage,
    hard: &raft::eraftpb::HardState,
    membership: &RawNode<MemStorage>,
    applied: u64,
) -> Result<()> {
    let node = membership.raft.id;
    let tracker = membership.raft.prs();
    let refused = || {
        RaftError::InvalidState(format!(
            "application index {applied} exceeds durable commit {} without a verifiable local quorum. \
             Recover from a committed zone snapshot",
            hard.commit
        ))
    };
    if hard.term == 0
        || hard.vote != node
        || !tracker.conf().voters().contains(node)
        || !tracker.has_quorum(&std::iter::once(node).collect())
    {
        return Err(refused());
    }
    storage.visit_entries(hard.commit + 1, applied, |entry| {
        if entry.term != hard.term || entry.get_entry_type() != EntryType::EntryNormal {
            return Err(refused());
        }
        Ok(())
    })
}

fn initial_membership(
    storage: &RaftStorage,
    installed: &ConfState,
    commit: u64,
) -> Result<(ConfState, bool)> {
    if let Some(seed) = storage.membership_origin()? {
        return Ok((seed, false));
    }
    if commit == 0 {
        return Ok((installed.clone(), !installed.voters.is_empty()));
    }
    let founder = storage
        .get_entry(1)?
        .ok_or_else(|| RaftError::Storage("missing committed founding entry".into()))?;
    if founder.index == 1
        && founder.term == 1
        && founder.get_entry_type() == EntryType::EntryConfChange
    {
        let change = ConfChange::parse_from_bytes(&founder.data)
            .map_err(|e| RaftError::Serialization(e.to_string()))?;
        if change.node_id != 0 && change.get_change_type() == ConfChangeType::AddNode {
            return Ok((ConfState::default(), false));
        }
    }
    // Without a journaled founder, a history consisting entirely of normal
    // entries proves that the saved configuration is still the original seed.
    if installed.voters.is_empty() {
        return Err(RaftError::InvalidState(
            "committed history has no original voter configuration or indexed snapshot".into(),
        ));
    }
    storage.visit_entries(1, commit, |entry| {
        if entry.get_entry_type() != EntryType::EntryNormal
            && !(entry.get_entry_type() == EntryType::EntryConfChange && entry.data.is_empty())
        {
            return Err(RaftError::InvalidState(
                "membership history needs an indexed snapshot or its original voter configuration"
                    .into(),
            ));
        }
        Ok(())
    })?;
    Ok((installed.clone(), !installed.voters.is_empty()))
}
