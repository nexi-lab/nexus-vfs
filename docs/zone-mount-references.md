# Zone mount references

Design proposal for #684 and the parent side of #680. Two private roots can mount the same target at the same path independently. The parent owns its namespace. The target decides when it can retire. Either can lose a reply after a commit.

## Observable behavior

A successful mount identifies a published parent declaration and its matching grant on the target. Two requests for the same selection converge on one declaration and one grant. A different selection at an occupied path receives a conflict. A selection includes the target zone and subtree, and includes the file publication UUID when the caller requires replicated file bodies. Every grant binds to the physical target incarnation that admitted it.

Unmount succeeds when the parent has unlinked that declaration and the target has released its grant. A target with outstanding grants refuses retirement. A timeout lets the caller query or resume the original operation. Its terminal receipt continues to describe the original operation after the path is reused.

## Committed facts

| Owner | Committed facts |
| --- | --- |
| Parent Raft group | Parent incarnation, namespace slots and their generations, the effect selected for each operation, and unsettled changes ordered separately for each target incarnation. |
| Target Raft group | Target incarnation and lifecycle, the set of granted references, and the last sequence, change identity and result accepted from each parent incarnation. |
| Operation lookup | A unique operation ID, immutable request identity and the parent incarnation that owns its result. The operator currently uses the control zone for lookup. Owner-local operation lookup uses its private root. |

A generation is unique within the parent's committed history. For example, the reservation's Raft index can identify it when each entry creates at most one reservation. The reference key consists of the parent incarnation and generation. Two groups named `root` have different incarnations. A physical group replacement also needs a fresh incarnation, including when it reuses the original name or host. Snapshot install and restart of the same history preserve the incarnation.

The target derives the reference count from its grant set. An index maintained in the same transaction can support cardinality and retirement. Connections, observed leadership, timeouts, retry schedules and worker ownership remain transient.

## Transfer one ordered change

Each parent numbers its grant and release requests consecutively for one physical target, starting at one. A change identifies both incarnations, its sequence, the generation and the requested effect. The internal executor must be authorized for this parent. A caller cannot choose the parent's sequence or present unchecked changes directly to a target.

1. **Accept in the parent.** In one Raft apply, check the operation identity and the actual namespace slot, bind the operation to its generation, and enqueue the required change with its sequence. The slot and work record commit together. A fresh mount reserves the slot with the selected target. Ordinary lookup sees its prior directory or absence until publication. An unmount unlinks the exact active generation and records the release. The initial design holds a releasing slot against reuse until settlement. A duplicate operation resumes or returns its original result, including after a different generation occupies the slot. A distinct operation selecting an identical reservation shares its outcome without adding another grant.
2. **Send the oldest unsettled change for this pair.** Concurrent executors may deliver the same change. Later work on another alias can be accepted and queued. Work involving a different parent/target pair can progress independently. An executor sends the successor only after the parent commits settlement of the earlier result.
3. **Apply in the target.** Check the target incarnation and the authenticated parent scope. Compare the source sequence with the receiver's last consumed sequence in the same transaction as the effect. For the next consecutive change, apply grant or release to the named generation, record its identity and definitive result, and advance the sequence. Grant admission checks the open lifecycle and any required target selection. Retirement and admission are serialized by the target group. A terminal business refusal for a change to this incarnation also consumes that sequence with its recorded refusal, so later requests can proceed. A transport or storage error cannot establish a terminal refusal.
4. **Settle in the parent.** Compare the target receipt with the actual queue head, both incarnations and the original generation. A matching accepted grant publishes only the corresponding reserved slot. A release settles the unlink. A definitive refusal resolves the original operation according to its recorded intent. Commit the namespace change and operation result, remove the completed transfer obligation, and advance to the next sequence in one apply. The caller can get a definitive receipt only after this transition.

At the target, an exact repeat of the last change returns the saved result. Different contents at that sequence produce a conflict. An older sequence is superseded and cannot mutate the set. A gap leaves the cursor and grants unchanged. A receipt describing another queue head cannot settle the parent's work. On a missing or mismatched target incarnation, recovery needs authoritative evidence that the old incarnation retired before an outstanding release can be considered settled. A new target cannot confirm a historical grant or release for its predecessor.

Both sides reconstruct their next action from committed state. Restoring a snapshot includes queued effects and original operation records at the parent and grants and source cursors at the target. Independent groups use their own Raft indices. Only the source-assigned sequence is consecutive for a pair. The target must persist its cursor even when that parent has zero live grants. Dropping it would allow an old sequence-one message to create a released grant again.

For a bound file mount, a read or mutation must also check the selected publication at the data-zone boundary. For an ordinary file operation there is no reference handshake. All namespace writers that can replace, remove or rename a reserved slot must honor the parent transaction.

## Retire a physical target

The current `ZoneRuntime::zone_deprovision` samples the reference count using ReadIndex and then calls `ZoneDeletionRegistry::mark_deleted` in the control group. A mount can commit between those steps. The registry stores a wall-clock deletion epoch under the zone name. Boot compares it with a local creation timestamp. A timestamp comparison cannot identify the physical target of a delayed request.

For qualified groups, the target's Raft apply checks for any grant and closes the incarnation to new grants in one transaction. A grant ordered first keeps the target open and retirement returns a conflict. Retirement ordered first closes the target durably. A later grant receives a definitive refusal for that incarnation. Replaying the closing operation returns the original decision. Losing the reply or restarting the target preserves the closed state.

The existing registry publishes the terminal decision for that exact incarnation before replicas are removed. Publication and retries must name the incarnation that closed. If the registry is unavailable, keep the target closed and its storage intact so publication can resume. A removal notification may remove only a matching local incarnation. A node returning with an older replica needs an authoritative incarnation check before serving it. Re-creating the logical name allocates a fresh incarnation. Replaying an old notification against it must preserve its data and grants.

#692 covers reconstruction of an operation receipt after the registry has published the deletion decision. The control group records the decision's original operation ID. On a pending retry it can confirm the epoch and original timestamp for that ID. An ambiguous pending removal remains unresolved. A pre-upgrade writer or a subsequent deletion can leave a record that no longer identifies the pending operation. Publication of a historical receipt and eligibility to tear down the currently hosted replica are distinct decisions.

Acceptance must drive both orders of a final grant racing retirement, lose each reply independently, and reopen after a crash between target closure and registry publication. Repeat delayed publication and replica removal after re-creating the same name, including a returning node with a skewed clock.

## Recovery and storage cost

The existing operation journal retains a request hash and timestamp. An old pending unmount identifies a path without identifying the declaration it removed. With no durable link to the original generation, preserve the unresolved operation and surface recovery-required. Expiry of execution grace cannot establish whether the old effect committed. #690 exercises the case where a replacement already occupies that path.

An operator lookup outside the parent can use its existing immutable claim to locate the original parent, including after the zone name is reassigned. The parent owns the result. An unavailable parent can make the result temporarily unavailable. Permanent retirement must preserve promised historical receipts before deleting their source. A private root can serve both lookup and execution without another group.

The unsettled queue grows with accepted topology changes whose target cannot be reached and drains after settlement. Retained operation receipts grow with replayable operation IDs. The receiver retains one cursor and last result per historical parent incarnation for the lifetime of this target. It can remove released grants. Reclaiming an empty parent's cursor requires authoritative retirement of that parent and admission that rejects every previously issued message from it. An offline parent supplies no such evidence. The target can discard its ledger on permanent retirement if every future recipient enforces the target incarnation. These costs matter for deployments that frequently replace their roots.

## Comparison and qualification

The target-wide revocation index in `scripts/tests/test_mount_reference_order.py` passes 3,498 bounded safety schedules. A different parent releasing an unrelated alias between every source confirmation and grant can invalidate every attempt. The three-voter comparison in `rust/raft/tests/test_mount_reference_progress.rs` forces six such releases. Two separately elected one-voter parents use the same alias generation. Only the first grant after the six releases can pass the global check. Both parent-scoped alternatives admitted the slow parent's grant after the first intervening release.

Sending a complete source image with its revision also tolerates lost, delayed and superseded messages. It transfers every live generation for that pair on each change. In the fixture's binary encoding, 4,096 generations require 32,784 payload bytes, and a single ordered change requires 17. Both omit the common addressing envelope. A complete image eventually reaches the existing Raft entry bound. The ordered transfer avoids that growing message. Its per-pair service rate is limited by settlement of each preceding change.

Run the comparison from a clean checkout:

```sh
python3 -m unittest discover -s scripts/tests -p test_mount_reference_order.py
cargo --config .github/ci/functional-tests.toml test --locked -p raft@0.1.0 --test test_mount_reference_progress -- --nocapture
```

The native comparison uses actual Raft commits, quorum reads, a target leader loss and a cold parent restart. It stores explicitly versioned fixture rows through stock conditional writes. The 150 ms delay is injected at a known message boundary. Wall times include the harness and the other experimental writes. The wire-size comparison does not measure disk or network overhead. The ordinary ZoneMount and ZoneUnmount RPCs still use their existing implementation. #685 supplies their independent-root and competing-alias acceptance.

Before activation, measure same-pair backlog, recovery after a long disconnection, per-change on-disk growth and ordinary metadata tail latency under topology load. Exercise target refusal followed by valid work, terminal retirement and re-creation, cancellation of a pending reservation, crashes at each durable boundary, snapshot install and membership changes. Qualify every applying member and namespace writer, including boot topology, join, share, generic writes, rollback binaries and returning offline nodes. The current version-zero metadata comparison conflates absence and an unversioned existing row. Its apply semantics cannot change in place across mixed binaries.

## Switch an existing deployment

A target may authorize physical removal only after two conditions hold. Every admitted publisher of an alias to this incarnation must obtain a grant before exposing the alias. Every executor that can delete the incarnation must require its committed retirement decision. The target member handshake in #694 covers readers of the target's Raft log. It cannot establish either condition for a private parent on another machine or an operator writing the control registry.

1. Fence the old commands at their durable owners before inventory. This includes parent namespace writes and publication of a deletion in the control registry. Boot topology, join, share, rollback binaries and returning replicas must encounter the same admission decision. A paused process that resumes after inventory cannot be allowed to complete an old write. Independent private roots can share a logical name and must be identified by physical history.
2. Reconcile the committed parent declarations with grants on that physical target while topology changes for the affected histories remain fenced. Recover a previously committed deletion before admitting a mount. Preserve an unresolved target if a possible parent is offline. Releasing protection requires recovery of that history or an explicit operator decision retiring it. The old reference count cannot identify the parent or the slot, including when its value is zero.
3. Once the authorities agree, all routine mount changes use the parent transaction and target grant. A public deprovision publishes only the exact target's committed retirement decision. Local cleanup consumes that publication. The one-time inventory adds no round trip to ordinary reads or writes.

Before enabling the public path, exercise these orders on disposable old and new stores:

| Order | Required outcome |
| --- | --- |
| A parent already has an ordinary alias when adoption starts | Retirement stays blocked until that declaration has a settled release. |
| A parent that can still use the old publisher resumes after retirement | The publisher refuses the old request before exposing an alias to that incarnation or its replacement. |
| A target with a committed grant cold-reopens and receives public deprovision | The public call refuses and the original data remains readable. After the grant is released, a fresh deprovision may close the target. |

At f266f3c32, a target-only rollout failed all three orders. The public deprovision test reopened the original store in the cluster daemon. The target had refused native retirement with an outstanding grant. The public endpoint subsequently recorded a deletion and removed the replica. Keep physical removal behind the rollout gate until the same test passes through the public API.

### Reconcile a boot declaration

A boot declaration describes a desired path, physical target and subtree. It has no caller waiting for a historical operation receipt. The parent should use its existing slot and generation to reconcile that declaration. If the same selection is already published, verifying the slot completes this boot step. If its grant is pending, resume the existing queue head. If the slot is vacant, reserve a new generation and use the same target grant and parent settlement as an operator mount. A different selection at an occupied slot requires the normal replacement decision. Repeated boots of an unchanged deployment should issue no new grant and retain no new operation IDs.

Resolve a nested declaration through its confirmed parent. When the outer grant is pending, leave the nested declaration pending too. A restart may rebuild the in-memory list of boot declarations. The durable parent reservation, target receipt and published path identify the work that survived the restart.

A parent can expose a subtree. For example, if `/desk` exposes `library:/public`, the slot for `/desk/team` belongs at `library:/public/team`. This remains true when a runtime operation created `/desk` before the current boot. If the next declaration exposes `teams:/east`, the slot for `/desk/team/docs` belongs at `teams:/east/docs`. A retry can reconstruct both locations from the committed directory entries. The boot batch can already have dropped both successful outer declarations.

During adoption, visit physical parent histories, including rows hidden by an outer mount. An earlier publisher could write `root:/desk/team` or `teams:/docs` while the intended slot was elsewhere. A public discovery walk can miss these rows. Preserve the evidence and hold retirement when an existing row and the intended slot disagree. Moving the name or enrolling another grant needs an explicit reconciliation of the two slots and their target references.

A two-binary upgrade reproduced that ambiguity on the same disk. On `92d7a312d`, `/desk` exposed `library:/public` and the boot declaration mapped `/desk/team` to `teams:/east`. The initial boot and a second boot both left the child at `root:/desk/team`, with one reference on `teams`. On the routing candidate at `10f221753`, the same declaration added `library:/public/team` and kept the old physical slot. Both slots still pointed to `teams:/east` after another restart. The reconciler reported completion and the target still counted one reference. The adoption check must identify which physical parent owns the reference and match its slot to the target grant before clearing the pending declaration or allowing retirement. [Routing candidate](https://github.com/nexi-lab/nexus-vfs/pull/706) · [Cold adoption acceptance](https://github.com/nexi-lab/nexus-vfs/pull/685).

The blocked declaration can also involve two slots in the same physical zone. Two old deployments produced byte-identical rows at the five relevant keys and the same target count. In one, the root declared `/desk/team` beneath an export of `library:/public`. In the other, the library independently declared `/team`. Both left a mount at `library:/team`, an empty slot at `library:/public/team` and one reference to `teams`. On `9de1cd717`, reapplying the root declaration published the second slot and still reported one reference in both histories. The earlier physical alias must survive an upgrade of the independent library. A successful second publication needs its own target grant. Until the parent can establish the original selection, the declaration can remain pending while the existing reference is preserved. [Cold-store acceptance](https://github.com/nexi-lab/nexus-vfs/pull/685).

During adoption, match each physical parent, slot and generation to a grant on the selected target incarnation. Use a recorded operation or an explicitly reconciled physical declaration when old rows omit that binding. Two independent declarations can legitimately select the same target and subtree. An aggregate count cannot identify which of them it covers. Keep legacy protection in force while admitted parent histories are being reconciled. Retire that protection in the owning target's committed cutover after all required grants and publisher fences have been confirmed. This lets a retry recover the same durable decisions after interruption and keeps the inventory off ordinary file reads and writes.

The boot and runtime entries must agree even in a single-voter deployment. In the regression on #685, a runtime mount survived a cold restart. Applying one new static declaration for the same target exposed two distinct paths through DiscoverZones. The target reported one reference. Removing the original path left the static path visible with a count of zero. The static reconciler computes a minimum from the declarations in its current batch, which omits already published runtime paths. Recounting the current boot batch cannot establish the complete set of grants. The test ends after reading the surviving path and its count.

For adoption, include this mixed history in each participating parent's inventory. Verify the result across a second boot with unchanged declarations, an interrupted target grant, an unavailable outer mount with a nested declaration, and a disappearing parent during inventory. The completion check compares the surviving parent paths and their exact target grants before permitting retirement.
