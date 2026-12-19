//! Resolve a public operation ID to the physical namespace that owns its outcome.
use super::*;
use crate::raft::mount_parent::{Id, Intent, MountNamespace, RecordedMount, Selection, Status};
use crate::zone_manager::{decode_file_metadata, mount_points_to, DT_MOUNT};
use crate::zone_op_journal::{NamespaceMount, OperationClaim};
use crate::ZoneHandle;
use lib::rt::block_on_via;

fn unavailable(error: impl std::fmt::Display) -> ZoneRuntimeError {
    ZoneRuntimeError::Unavailable(error.to_string())
}

fn mount_uuid(value: &str, field: &str) -> Result<uuid::Uuid, ZoneRuntimeError> {
    uuid::Uuid::parse_str(value)
        .ok()
        .filter(|id| !id.is_nil())
        .ok_or_else(|| ZoneRuntimeError::Invalid(format!("{field} must be a non-nil UUID")))
}

#[derive(Clone, Copy)]
pub(super) struct MountGroup<'a> {
    pub zone: &'a str,
    physical: Option<uuid::Uuid>,
}

impl<'a> MountGroup<'a> {
    pub(super) fn parent((zone, id): (&'a str, Option<&str>)) -> Result<Self, ZoneRuntimeError> {
        Ok(Self {
            zone,
            physical: id.map(|s| mount_uuid(s, "parent_id")).transpose()?,
        })
    }

    pub(super) fn target(request: &'a ZoneMountRequest) -> Result<Self, ZoneRuntimeError> {
        use kernel::kernel::vfs_proto::zone_mount_request::Target;
        match request.target.as_ref() {
            Some(Target::TargetZoneId(zone)) => Ok(Self {
                zone,
                physical: None,
            }),
            Some(Target::TargetVolume(volume)) => Ok(Self {
                zone: &volume.zone_id,
                physical: Some(mount_uuid(&volume.target_id, "target_id")?),
            }),
            None => Err(ZoneRuntimeError::Invalid("missing mount target".into())),
        }
    }

    pub(super) fn request_hash(self, path: &str, target: Option<Self>) -> u64 {
        match (self.physical, target) {
            (None, None) => request_hash(b"unmount", &[self.zone, path]),
            (Some(id), None) => {
                request_hash(b"unmount-namespace", &[self.zone, &id.to_string(), path])
            }
            (None, Some(t)) => match t.physical {
                None => request_hash(b"mount", &[self.zone, path, t.zone]),
                Some(id) => {
                    request_hash(b"mount-volume", &[self.zone, path, t.zone, &id.to_string()])
                }
            },
            (Some(parent), Some(t)) => {
                let parent = parent.to_string();
                match t.physical {
                    None => request_hash(b"mount-namespace", &[self.zone, &parent, path, t.zone]),
                    Some(id) => request_hash(
                        b"mount-namespace-volume",
                        &[self.zone, &parent, path, t.zone, &id.to_string()],
                    ),
                }
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ParentSlot {
    Missing,
    Selected(Id, Option<u64>),
}

/// Capture the original namespace and slot at one quorum-confirmed read point.
pub(crate) async fn select_mount_parent(
    source: &ZoneHandle,
    unmount_path: Option<&str>,
    expected: Option<uuid::Uuid>,
) -> Result<ParentSlot, ZoneRuntimeError> {
    use std::ops::ControlFlow;
    let node = source.consensus_node();
    let observation = node
        .confirmed_read(|sm| match sm.mount_namespace(source.zone_id())? {
            MountNamespace::Established(parent) => {
                let generation = unmount_path
                    .map(|path| sm.mount_generation_at(parent.id, path))
                    .transpose()?
                    .flatten();
                Ok(ControlFlow::Break((parent.id, generation)))
            }
            MountNamespace::Unfounded(physical) => {
                Ok(ControlFlow::Continue((physical, sm.mount_inventory()?)))
            }
        })
        .await
        .map_err(unavailable)?;
    let (physical, inventory) = match observation {
        ControlFlow::Break((id, generation)) => {
            verify_parent(source.zone_id(), expected, Some(id))?;
            return Ok(ParentSlot::Selected(id, generation));
        }
        ControlFlow::Continue(unowned) => unowned,
    };
    verify_parent(source.zone_id(), expected, physical)?;
    // Scan a stable read view outside the apply lock. Found checks the live
    // namespace again in its own transaction if another publisher races this read.
    let enrollment = |path: &str| {
        ZoneRuntimeError::RecoveryRequired(format!(
            "zone '{}' requires enrollment of existing mount '{path}'",
            source.zone_id()
        ))
    };
    if let Some(path) = unmount_path {
        if inventory.is_mount_at(path).map_err(unavailable)? {
            return Err(enrollment(path));
        }
        return Ok(ParentSlot::Missing);
    }
    let existing = tokio::task::spawn_blocking(move || inventory.first_mount_path())
        .await
        .map_err(unavailable)?
        .map_err(unavailable)?;
    if let Some(path) = existing {
        return Err(enrollment(&path));
    }
    let parent = match physical {
        Some(id) => id,
        None => source.ensure_mount_parent().await.map_err(unavailable)?.id,
    };
    Ok(ParentSlot::Selected(parent, None))
}

fn verify_parent(
    zone: &str,
    expected: Option<uuid::Uuid>,
    observed: Option<Id>,
) -> Result<(), ZoneRuntimeError> {
    if let Some(expected) = expected {
        match observed.map(uuid::Uuid::from_bytes) {
            Some(actual) if actual == expected => {}
            Some(actual) => {
                return Err(ZoneRuntimeError::Conflict(format!(
                    "zone '{zone}' selects parent {actual}, expected {expected}"
                )))
            }
            None => {
                return Err(ZoneRuntimeError::RecoveryRequired(format!(
                    "zone '{zone}' has no physical mount namespace"
                )))
            }
        }
    }
    Ok(())
}

impl ZoneRuntimeBackend {
    /// Whether a request against `parent` is served as the previous release
    /// serves it. An owned mount takes this node's stores of the parent and of
    /// the target out of the format that release reads, so a node that may
    /// not do that keeps to the released form. So does its unmount of a flat
    /// mount whose target it may not enroll.
    ///
    /// A node that may leave the released format asks for the owned mount, as
    /// this release always has. Its groups decide then: the request waits
    /// while a member of either cannot follow.
    ///
    /// One zone in the newer form cannot take the other in its released form,
    /// and a caller that names a physical volume asks for the newer form. On a
    /// node that may not provide it, such a request is refused before anything
    /// is recorded, and says which zone it waits for.
    ///
    /// Whether a zone already is in the newer form is read from this
    /// replica's own store. A reader is on every member's store before the
    /// group commits anything that needs it, so the store never lags that.
    /// It can be ahead: a selection that a member on the previous release
    /// refused leaves the stores that were prepared before it. A request is
    /// then refused here although the group has committed nothing.
    fn keeps_released_mounts(
        &self,
        parent: MountGroup<'_>,
        path: &str,
        target: Option<MountGroup<'_>>,
    ) -> Result<bool, ZoneRuntimeError> {
        let names_volume =
            parent.physical.is_some() || target.is_some_and(|target| target.physical.is_some());
        let Some(source) = self.zm.try_get_zone(parent.zone).map_err(unavailable)? else {
            return Ok(false);
        };
        let upgradable = |group: &ZoneHandle| group.consensus_node().storage_upgradable();
        let parent_upgradable = upgradable(source.as_ref());
        let owns_namespace = source.consensus_node().parent_mount_reader_prepared();
        let Some(requested) = target else {
            if names_volume || owns_namespace {
                return Ok(false);
            }
            if !parent_upgradable {
                return Ok(true);
            }
            // A flat mount made while this node could not enroll its target.
            let mounted = source
                .get_metadata(path)
                .map_err(unavailable)?
                .and_then(|row| decode_file_metadata(&row).ok())
                .filter(|row| row.entry_type == DT_MOUNT);
            let Some(mounted) = mounted else {
                return Ok(false);
            };
            return match self
                .zm
                .try_get_zone(&mounted.target_zone_id)
                .map_err(unavailable)?
            {
                Some(target) => Ok(!upgradable(target.as_ref())),
                None => Ok(false),
            };
        };
        let Some(target) = self.zm.try_get_zone(requested.zone).map_err(unavailable)? else {
            return Ok(!names_volume && !parent_upgradable);
        };
        let needs_upgrade = |group: &str| {
            ZoneRuntimeError::RecoveryRequired(crate::zone_handle::mount_needs_store_upgrade(
                parent.zone,
                requested.zone,
                group,
            ))
        };
        if !parent_upgradable {
            if names_volume {
                // The owned path refuses this before it records anything:
                // it would have to found the parent's namespace first.
                return Ok(false);
            }
            // An enrolled target grants only to a parent that owns its namespace.
            if target.consensus_node().mount_reference_reader_prepared() {
                return Err(needs_upgrade(parent.zone));
            }
            return Ok(true);
        }
        if upgradable(target.as_ref()) {
            return Ok(false);
        }
        // Neither a parent that owns its namespace nor a caller that names a
        // volume takes a target this node may not enroll.
        if names_volume || owns_namespace {
            return Err(needs_upgrade(requested.zone));
        }
        Ok(true)
    }

    /// Mount as the previous release does: a mount row in the parent and one
    /// more link on the target, read back before the receipt.
    fn released_mount(
        &self,
        id: &str,
        hash: u64,
        parent_zone: &str,
        path: &str,
        target_zone: &str,
    ) -> Result<ZoneReceipt, ZoneRuntimeError> {
        if let Some(replay) = self.begin_or_replay(id, hash, "mount", target_zone)? {
            return Ok(replay);
        }
        // Replay first, then the time-varying deletion check: a mount onto a
        // deprovisioned target would outlive it and leave a dangling row.
        if self.zm.deleted_newer_than_disk(target_zone) {
            let refusal = ZoneRuntimeError::Conflict(format!(
                "zone '{target_zone}' was deprovisioned (the recorded deletion outranks its \
                 replica); mounting it is refused — re-founding requires the \
                 operator-supervised recovery (founder boot with --force)"
            ));
            return self.fail(id, refusal, "mount", target_zone);
        }
        if let Err(error) = self.zm.mount(parent_zone, path, target_zone, true) {
            return self.fail(id, map_raft_err(error), "mount", target_zone);
        }
        let parent = self
            .zm
            .get_zone(parent_zone)
            .ok_or_else(|| ZoneRuntimeError::Internal("parent zone vanished after mount".into()))?;
        let mounted = parent
            .get_metadata(path)
            .ok()
            .flatten()
            .and_then(|bytes| decode_file_metadata(&bytes).ok())
            .is_some_and(|row| {
                mount_points_to(&row, parent_zone, target_zone, contracts::VFS_ROOT)
            });
        if !mounted {
            // A concurrent unmount may have replaced the committed row. The
            // operation stays pending for reconciliation.
            return Err(ZoneRuntimeError::Internal(format!(
                "mount read-back: no DT_MOUNT → {target_zone} at '{path}' in '{parent_zone}' \
                 after the mount committed; query GetZoneOperation and inspect the current \
                 declaration"
            )));
        }
        let links = self.zm.get_links_count(target_zone).unwrap_or(None);
        let mut receipt = base_receipt(id, target_zone, "mount", OUTCOME_MOUNTED);
        receipt.mount = Some(MountFacts {
            mount_path: path.into(),
            target_zone_id: target_zone.into(),
            i_links_count: links.unwrap_or(0),
        });
        receipt.evidence = vec![format!(
            "DT_MOUNT entry re-read from parent '{parent_zone}' at '{path}' → '{target_zone}'"
        )];
        self.complete(id, target_zone, receipt)
    }

    /// Unmount as the previous release does: the mount row becomes a
    /// directory again and the former target loses a link.
    fn released_unmount(
        &self,
        id: &str,
        hash: u64,
        parent_zone: &str,
        path: &str,
    ) -> Result<ZoneReceipt, ZoneRuntimeError> {
        if let Some(replay) = self.begin_or_replay(id, hash, "unmount", parent_zone)? {
            return Ok(replay);
        }
        let former = match self.zm.unmount(parent_zone, path) {
            Ok(former) => former,
            Err(error) => return self.fail(id, map_raft_err(error), "unmount", parent_zone),
        };
        if former.is_some() {
            let still_mounted = self.zm.get_zone(parent_zone).is_none_or(|parent| {
                parent
                    .get_metadata(path)
                    .ok()
                    .flatten()
                    .and_then(|bytes| decode_file_metadata(&bytes).ok())
                    .is_some_and(|row| row.entry_type == DT_MOUNT)
            });
            if still_mounted {
                // A concurrent mount may have replaced the row after this
                // unmount committed. The operation stays pending.
                return Err(ZoneRuntimeError::Internal(format!(
                    "unmount read-back: '{path}' in '{parent_zone}' is a DT_MOUNT again after \
                     the unmount committed; query GetZoneOperation and inspect the current \
                     declaration"
                )));
            }
        }
        let links = former
            .as_deref()
            .and_then(|target| self.zm.get_links_count(target).unwrap_or(None));
        let mut receipt = base_receipt(id, parent_zone, "unmount", OUTCOME_UNMOUNTED);
        receipt.mount = Some(MountFacts {
            mount_path: path.into(),
            target_zone_id: former.clone().unwrap_or_default(),
            i_links_count: links.unwrap_or(0),
        });
        receipt.evidence = vec![format!(
            "mount point '{path}' in '{parent_zone}' restored to DT_DIR (former target: '{}')",
            former.as_deref().unwrap_or("<none>")
        )];
        self.complete(id, parent_zone, receipt)
    }

    fn mount_group(&self, zone: &str) -> Result<Arc<ZoneHandle>, ZoneRuntimeError> {
        self.zm
            .try_get_zone(zone)
            .map_err(unavailable)?
            .ok_or_else(|| ZoneRuntimeError::NotFound(format!("zone '{zone}' is not hosted here")))
    }

    fn select_mount_target(&self, requested: MountGroup<'_>) -> Result<Id, ZoneRuntimeError> {
        let target = requested.zone;
        let rt = self.zm.runtime_handle();
        let local = if self.zm.deleted_newer_than_disk(target) {
            None
        } else {
            self.zm.try_get_zone(target).map_err(unavailable)?
        };
        let Some(group) = local else {
            let expected = requested.physical.ok_or_else(|| {
                ZoneRuntimeError::NotFound(format!("zone '{target}' is not hosted here"))
            })?;
            let registry = self.zm.registry();
            block_on_via(
                &rt,
                crate::transport::MountAuthority::Target.locate(
                    &registry,
                    target,
                    expected,
                    registry.node_id(),
                    false,
                ),
            )
            .map_err(unavailable)?;
            return Ok(*expected.as_bytes());
        };
        let identity = block_on_via(
            &rt,
            group
                .consensus_node()
                .confirmed_read(|sm| sm.volume_identity()),
        )
        .map_err(unavailable)?;
        if let (Some(expected), Some(identity)) = (requested.physical, identity) {
            let observed = uuid::Uuid::from_bytes(identity.id());
            if observed != expected {
                return Err(ZoneRuntimeError::Conflict(format!(
                    "zone '{target}' selects physical volume {observed}, expected {expected}"
                )));
            }
        }
        match identity {
            Some(physical) => Ok(physical.id()),
            _ => Err(ZoneRuntimeError::RecoveryRequired(format!(
                "zone '{target}' requires mount reference enrollment"
            ))),
        }
    }

    pub(super) fn namespace_request(
        &self,
        id: &str,
        hash: u64,
        requested_parent: MountGroup<'_>,
        path: &str,
        target: Option<MountGroup<'_>>,
    ) -> Result<ZoneReceipt, ZoneRuntimeError> {
        let zone = requested_parent.zone;
        // A request seen before continues in the form it was recorded in,
        // whatever this node may do by now.
        let recorded = self.journal.lookup(id).map_err(unavailable)?;
        let released = match &recorded {
            Some(record) => record.namespace_mount.is_none(),
            None => self.keeps_released_mounts(requested_parent, path, target)?,
        };
        if released {
            return match target {
                Some(target) => self.released_mount(id, hash, zone, path, target.zone),
                None => self.released_unmount(id, hash, zone, path),
            };
        }
        let (kind, receipt_zone) = target.map_or(("unmount", zone), |t| ("mount", t.zone));
        if let Some(record) = recorded {
            return self.resume_namespace_request(id, hash, kind, receipt_zone, record);
        }
        let rt = self.zm.runtime_handle();
        let selection = if let Some(requested) = target {
            let target = requested.zone;
            if requested.physical.is_none() && self.zm.deleted_newer_than_disk(target) {
                if requested_parent.physical.is_some() {
                    let parent = self.mount_group(zone)?;
                    let selected = block_on_via(
                        &rt,
                        parent
                            .consensus_node()
                            .confirmed_read(|sm| Ok(sm.mount_namespace(zone)?.id())),
                    )
                    .map_err(unavailable)?;
                    verify_parent(zone, requested_parent.physical, selected)?;
                }
                return self.refuse_namespace(
                    id,
                    hash,
                    kind,
                    receipt_zone,
                    format!("zone '{target}' was deprovisioned"),
                );
            }
            let physical = self.select_mount_target(requested)?;
            Some(Selection {
                target: physical,
                zone: target.into(),
                subtree: contracts::VFS_ROOT.into(),
                publication: None,
            })
        } else {
            None
        };
        let release = target.is_none().then_some(path);
        let slot = if let Some(source) = self.zm.try_get_zone(zone).map_err(unavailable)? {
            block_on_via(
                &rt,
                select_mount_parent(&source, release, requested_parent.physical),
            )?
        } else {
            let expected = requested_parent.physical.ok_or_else(|| {
                ZoneRuntimeError::NotFound(format!("zone '{zone}' is not hosted here"))
            })?;
            block_on_via(
                &rt,
                self.zm
                    .registry()
                    .inspect_remote_slot(zone, expected, release),
            )?
        };
        let (parent, generation) = match slot {
            ParentSlot::Selected(parent, generation) => (parent, generation),
            ParentSlot::Missing => {
                return self.refuse_namespace(
                    id,
                    hash,
                    kind,
                    receipt_zone,
                    format!("namespace decision for '{id}': {:?}", Status::Missing),
                )
            }
        };
        let intent = if let Some(selection) = selection {
            Intent::Mount {
                path: path.into(),
                selection,
            }
        } else {
            Intent::UnmountAt {
                path: path.into(),
                generation,
            }
        };
        let binding = NamespaceMount {
            parent,
            zone: zone.into(),
            intent,
        };
        if let BeginOutcome::AlreadyInProgress(record) = self
            .journal
            .claim(
                id,
                hash,
                kind,
                receipt_zone,
                OperationClaim::Namespace(binding.clone()),
            )
            .map_err(journal_error)?
        {
            return self.resume_namespace_request(id, hash, kind, receipt_zone, *record);
        }
        self.drive_namespace(id, kind, receipt_zone, &binding, false)
    }

    fn refuse_namespace(
        &self,
        id: &str,
        hash: u64,
        kind: &str,
        zone: &str,
        reason: String,
    ) -> Result<ZoneReceipt, ZoneRuntimeError> {
        // Record the refusal in the first claim. A crash must not leave a
        // pending operation that could select a different slot on replay.
        match self
            .journal
            .claim(
                id,
                hash,
                kind,
                zone,
                OperationClaim::Rejected(reason.clone()),
            )
            .map_err(journal_error)?
        {
            BeginOutcome::Begin => Err(ZoneRuntimeError::Conflict(reason)),
            BeginOutcome::AlreadyInProgress(record) => {
                self.resume_namespace_request(id, hash, kind, zone, *record)
            }
        }
    }

    fn resume_namespace_request(
        &self,
        id: &str,
        hash: u64,
        kind: &str,
        zone: &str,
        record: JournalRecord,
    ) -> Result<ZoneReceipt, ZoneRuntimeError> {
        if !record.matches(id, kind, zone, hash) {
            return Err(ZoneRuntimeError::Conflict(format!(
                "operation_id '{id}' belongs to a different request"
            )));
        }
        if let Some(receipt) = terminal_receipt(&record)? {
            return Ok(receipt);
        }
        if let Some(owner) = &record.namespace_mount {
            return self.drive_namespace(id, kind, zone, owner, true);
        }
        self.resume_operation(id, zone, record)?.ok_or_else(|| {
            ZoneRuntimeError::RecoveryRequired(format!(
                "operation '{id}' has no recorded namespace owner"
            ))
        })
    }

    fn drive_namespace(
        &self,
        id: &str,
        kind: &str,
        zone: &str,
        binding: &NamespaceMount,
        replayed: bool,
    ) -> Result<ZoneReceipt, ZoneRuntimeError> {
        let mut source = self.zm.try_get_zone(&binding.zone).map_err(unavailable)?;
        if replayed {
            if let Some(local) = source.as_ref() {
                let observed = block_on_via(
                    &self.zm.runtime_handle(),
                    local.consensus_node().with_state_machine(|sm| {
                        sm.mount_namespace(&binding.zone)
                            .map(|namespace| namespace.id())
                    }),
                )
                .map_err(unavailable)?;
                if observed != Some(binding.parent) {
                    source = None;
                }
            }
        }
        let registry = self.zm.registry();
        let observed = block_on_via(&self.zm.runtime_handle(), async {
            let Some(source) = source else {
                return registry.advance_remote_namespace(id, binding).await;
            };
            let node = source.consensus_node();
            if let Some(leader) = node.leader_id().filter(|id| *id != node.id()) {
                let routed = node
                    .advance_mount_at_leader(leader, &binding.zone, binding.parent, id)
                    .await;
                if let Ok(Some(decision)) = routed {
                    return Ok(decision);
                }
                // An older leader can confirm without returning the applied decision.
                // A lost reply can also leave a terminal result visible on this member.
                if let Some(result) = source.journaled_mount_result(id, binding).await? {
                    if result.status != Status::Pending {
                        return Ok(result);
                    }
                }
                routed?;
                return Err(RaftError::ProposalOutcomeUnknown(
                    "original parent mount is still pending".into(),
                ));
            }
            source
                .drive_journaled_mount(&registry, id, binding, None)
                .await
        });
        // A concurrent executor may have recorded the outcome while this member was routing.
        if observed.is_err() {
            if let Some(record) = self.journal.lookup(id).map_err(unavailable)? {
                if let Some(receipt) = terminal_receipt(&record)? {
                    return Ok(receipt);
                }
            }
        }
        let decision = mount_decision(id, kind, zone, binding, observed.map_err(unavailable)?);
        let receipt = match decision {
            Err(err @ ZoneRuntimeError::Conflict(_)) => return self.fail(id, err, kind, zone),
            other => other?,
        };
        let mut receipt = self.complete(id, zone, receipt)?;
        receipt.replayed |= replayed;
        Ok(receipt)
    }
}

fn mount_decision(
    id: &str,
    kind: &str,
    zone: &str,
    binding: &NamespaceMount,
    observed: RecordedMount,
) -> Result<ZoneReceipt, ZoneRuntimeError> {
    let RecordedMount {
        status,
        selection,
        links,
    } = observed;
    let (outcome, count) = match status {
        Status::Mounted | Status::Unmounted => (
            if status == Status::Mounted {
                OUTCOME_MOUNTED
            } else {
                OUTCOME_UNMOUNTED
            },
            links.ok_or_else(|| {
                ZoneRuntimeError::RecoveryRequired(format!(
                    "operation '{id}' has no retained target count"
                ))
            })?,
        ),
        Status::Pending => return Err(unavailable("target transfer is pending")),
        Status::Missing | Status::Occupied | Status::TargetRefused(_) => {
            return Err(ZoneRuntimeError::Conflict(format!(
                "namespace decision for '{id}': {status:?}"
            )))
        }
        _ => {
            return Err(ZoneRuntimeError::RecoveryRequired(format!(
                "unresolved namespace decision: {status:?}"
            )))
        }
    };
    let target = selection.ok_or_else(|| {
        ZoneRuntimeError::RecoveryRequired(format!("operation '{id}' has no retained mount target"))
    })?;
    let consistent = match &binding.intent {
        Intent::Mount { selection, .. } => status == Status::Mounted && target == *selection,
        Intent::Unmount { .. } | Intent::UnmountAt { .. } => {
            status == Status::Unmounted
                && contracts::validate_zone_id_for(contracts::ZoneIdUse::ExistingRef, &target.zone)
                    .is_ok()
        }
    };
    if !consistent || count < 0 {
        return Err(unavailable(
            "original parent returned inconsistent mount facts",
        ));
    }
    let mut receipt = base_receipt(id, zone, kind, outcome);
    receipt.mount = Some(MountFacts {
        mount_path: binding.intent.path().into(),
        target_zone_id: target.zone,
        i_links_count: count,
    });
    receipt.evidence = vec![format!(
        "parent '{}' committed the {kind} outcome",
        binding.zone
    )];
    Ok(receipt)
}
