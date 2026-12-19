use super::{failed, key, FullStateMachine, Operation, Receipt, Result};
use crate::raft::state_machine::{TREE_CONTROL_STATE, TREE_METADATA};
use redb::{ReadOnlyTable, ReadTransaction, ReadableDatabase, TableDefinition};

/// Opening the MVCC snapshot under the applied-state lock fixes the read point.
/// A caller can then count references while Raft applies later entries.
pub(crate) struct MountReferenceView(ReadTransaction);

impl FullStateMachine {
    pub(crate) fn mount_reference_view(&self) -> Result<MountReferenceView> {
        self.control_state
            .raw_db()
            .begin_read()
            .map(MountReferenceView)
            .map_err(failed)
    }
}

impl MountReferenceView {
    fn rows(&self) -> Result<ReadOnlyTable<&'static [u8], &'static [u8]>> {
        self.0
            .open_table(TableDefinition::new(TREE_CONTROL_STATE))
            .map_err(failed)
    }

    pub(crate) fn receipt_with_links(
        &self,
        operation: Operation,
    ) -> Result<Option<(Receipt, i64)>> {
        let rows = self.rows()?;
        let Some(receipt) = FullStateMachine::receipt_in(&rows, operation)? else {
            return Ok(None);
        };
        Ok(Some((receipt, link_count_in(&self.0, &rows)?)))
    }

    pub(crate) fn link_count(&self) -> Result<i64> {
        link_count_in(&self.0, &self.rows()?)
    }
}

pub(in crate::raft::state_machine) fn link_count_in(
    txn: &ReadTransaction,
    rows: &ReadOnlyTable<&[u8], &[u8]>,
) -> Result<i64> {
    let prefix = key("grant/");
    let mut count = 0i64;
    for row in rows.range(prefix.as_slice()..).map_err(failed)? {
        if !row.map_err(failed)?.0.value().starts_with(&prefix) {
            break;
        }
        count = count
            .checked_add(1)
            .ok_or_else(|| failed("mount reference count overflow"))?;
    }
    count
        .checked_add(original_link_count_in(txn)?)
        .ok_or_else(|| failed("invalid mount reference count"))
}

pub(in crate::raft::state_machine) fn original_link_count_in(txn: &ReadTransaction) -> Result<i64> {
    let metadata = txn
        .open_table(TableDefinition::<&[u8], &[u8]>::new(TREE_METADATA))
        .map_err(failed)?;
    let raw = metadata
        .get(crate::zone_manager::I_LINKS_COUNT_KEY.as_bytes())
        .map_err(failed)?;
    crate::zone_manager::decode_links_count(raw.as_ref().map(|v| v.value()))
}
