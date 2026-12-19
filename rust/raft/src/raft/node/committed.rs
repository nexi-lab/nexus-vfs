//! Committed entries as the state machine takes them: runs of commands, each
//! one transaction, with the membership entries between them.

use super::{configuration_change, ProposalReply};
use crate::raft::state_machine::StateMachine;
use crate::raft::{Command, CommandResult, RaftError, Result};
use raft::eraftpb::{ConfChangeV2, ConfState, Entry, EntryType, HardState};

/// Command bytes a run holds before it is applied. The commands of a run are
/// decoded in memory together and commit in one transaction, and this bounds
/// both. An entry larger than the budget is a run of its own.
pub(super) const RUN_BYTES: usize = 4 * 1024 * 1024;

/// What a committed log entry asks of the state machine.
pub(super) enum Committed {
    /// An entry without a command: a leader's empty entry, or a V1
    /// membership entry, which raft-rs never writes empty.
    Empty,
    Command(Command),
    Membership(ConfChangeV2),
}

impl Committed {
    pub(super) fn decode(entry: &Entry) -> Result<Self> {
        Ok(match entry.get_entry_type() {
            EntryType::EntryNormal | EntryType::EntryConfChange if entry.data.is_empty() => {
                Self::Empty
            }
            EntryType::EntryNormal => Self::Command(Command::from_log_data(&entry.data)?.1),
            EntryType::EntryConfChange | EntryType::EntryConfChangeV2 => {
                Self::Membership(configuration_change(entry)?)
            }
        })
    }
}

/// Consecutive committed commands on their way into one state-machine
/// transaction, each with what its caller keeps for it.
pub(super) struct Run<T> {
    steps: Vec<(u64, Command, T)>,
    bytes: usize,
}

/// What the caller kept for a command of a run that applied, and its result.
pub(super) struct Applied<T> {
    pub(super) kept: T,
    pub(super) result: CommandResult,
}

impl<T> Default for Run<T> {
    fn default() -> Self {
        Self {
            steps: Vec::new(),
            bytes: 0,
        }
    }
}

impl<T> Run<T> {
    pub(super) fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Whether an entry of `bytes` starts the next run.
    pub(super) fn is_full_for(&self, bytes: usize) -> bool {
        !self.steps.is_empty() && self.bytes.saturating_add(bytes) > RUN_BYTES
    }

    pub(super) fn push(&mut self, index: u64, command: Command, bytes: usize, kept: T) {
        self.bytes = self.bytes.saturating_add(bytes);
        self.steps.push((index, command, kept));
    }

    /// Apply the run and empty it. Returns the commands that applied, in
    /// order, and the error that kept the rest of the run from applying.
    pub(super) fn apply<S: StateMachine>(
        &mut self,
        state: &mut S,
    ) -> (Vec<Applied<T>>, Result<()>) {
        self.bytes = 0;
        let steps = std::mem::take(&mut self.steps);
        let run: Vec<(u64, &Command)> = steps
            .iter()
            .map(|(index, command, _)| (*index, command))
            .collect();
        let (results, outcome) = state.apply_run(&run);
        drop(run);
        let applied = steps
            .into_iter()
            .zip(results)
            .map(|((_, _, kept), result)| Applied { kept, result })
            .collect();
        (applied, outcome)
    }
}

/// What the log store is owed before the state machine next commits.
#[derive(Default)]
pub(super) struct Owed {
    pub(super) hard_state: Option<HardState>,
    pub(super) conf_state: Option<ConfState>,
}

/// What the driver keeps for an entry while its run applies.
pub(super) struct Pending {
    pub(super) reply: Option<ProposalReply>,
    /// Why the proposal fails although its entry applies.
    pub(super) refusal: Option<RaftError>,
    pub(super) read_back: ReadBack,
}

/// The driver state a command's effect is read back into once it applied.
/// A command with any of these ends its run, so the read sees the state its
/// own entry left.
#[derive(Clone, Copy, Default)]
pub(super) struct ReadBack {
    pub(super) mount_target: bool,
    pub(super) member_readers: bool,
    pub(super) file_format: bool,
    pub(super) replica_control: bool,
}

impl ReadBack {
    pub(super) fn after(command: &Command) -> Self {
        Self {
            mount_target: matches!(command, Command::MountReference(op) if op.initializes_ledger()),
            member_readers: command.selects_member_reader(),
            file_format: matches!(command, Command::EnableFileFormat),
            replica_control: command.requires_activation_qualification(),
        }
    }

    pub(super) fn any(self) -> bool {
        self.mount_target || self.member_readers || self.file_format || self.replica_control
    }
}
