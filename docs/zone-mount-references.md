# Zone mount references

**Design proposal for #684 and the parent side of #680.** A parent zone owns its namespace. A target zone decides whether it may retire. A caller can lose a reply after either group commits. Private roots on different machines are independent parents, even when they mount the same target at the same path.

## Observable behavior

A successful mount identifies one published parent declaration and one matching target reference. Concurrent requests for the same selection converge on that declaration. Requests for a different selection at an occupied path receive a conflict. A mount of a logical zone selects its zone and subtree. A request that requires replicated file bodies additionally selects the specific file publication. Every reference binds to the physical target incarnation that granted it.

A successful unmount removes that declaration and releases its reference. A timeout leaves the caller able to query or resume the original operation. A target may conservatively refuse retirement while release is outstanding. A terminally retired target cannot grant new references. The journal for an old operation continues to describe that operation, including after the path has been reused.

## Durable state

| Authority | Facts it owns |
| --- | --- |
| Parent Raft group | An immutable parent incarnation and the occupied namespace slot. A reservation records its selection and generation. Publication makes it visible. Unlink removes it from ordinary namespace lookup and retains a release obligation until the target confirms. |
| Target Raft group | An immutable target incarnation, an open or retired lifecycle, the set of granted references, and the Raft index of its last reference revocation. |
| Operation lookup | A unique operation ID, its immutable request identity and the parent incarnation that owns its result. Today the operator uses the control zone for lookup. The owner-local runtime uses its private root. |

A freshly committed reservation gets a generation unique to that parent history, for example its Raft log index within the parent incarnation. The target reference key is the parent incarnation and this generation. Its metadata identifies the parent and path for recovery. Reusing a path allocates a new generation. Opening a snapshot of the same committed history preserves these facts. Founding a replacement group allocates a new incarnation.

The target obtains its reference count from its grant set. A storage-engine cardinality index maintained in the same transaction is suitable. A separate increment or decrement RPC cannot establish ownership. A target retains one index across revocations. Released reference keys can be deleted. Source read samples, connections, retry schedules and in-flight acknowledgements remain transient.

## Mount

1. The parent compares and reserves the actual namespace slot in a single Raft apply. An identical reservation or publication returns its existing generation. A conflict leaves the winning slot intact. Ordinary lookup exposes the prior directory or absence until publication. Every writer that can replace, remove or rename the reserved slot must honor the reservation.
2. An authorized executor reads the target incarnation and revocation index from a quorum-confirmed view. **After this read**, it obtains quorum confirmation from the parent that the precise generation still selects this target. The target sample and parent confirmation belong to the same attempt. A retry after a changed index must repeat both reads.
3. The target applies a conditional grant. It verifies the intended incarnation, open lifecycle and revocation index before inserting the reference. Duplicate grants for an existing generation have set semantics. The result comes from committed apply. Target retirement and grant admission are serialized by that same group.
4. The parent publishes only if the reservation still has the acknowledged generation and selection. Publication and its namespace image commit together. For a bound file mount, use-time reads and mutations must also check the selected publication at the data-zone boundary.

The internal grant authority owns the ordered observations. An ordinary client cannot supply an unchecked parent confirmation. The existing operator and owner-local permission boundaries apply to reservation, recovery and release.

## Retrying the original operation

The proposed parent transition compares the operation ID and request identity in the same apply transaction as the first reservation or unlink. It records which generation that operation selected. Another attempt with that ID resumes the original generation or returns its recorded result. The parent must consult this record even if a delayed executor arrives after the path has been reused. Identical selections with different operation IDs may share a declaration. Their operation results remain independently queryable.

For a private root, lookup and execution can share the same group. For a separately hosted operator journal, its existing claim can locate the original parent before the first effect. The parent owns the generation and result. A lookup follows that immutable location, including after a zone name is reassigned. When the parent is unavailable, the status query can report unavailability. Permanent retirement needs to preserve promised historical receipts before deleting their source. One retained record per operation has a storage cost for as long as callers may replay old IDs.

The existing journal records a request hash and a timestamp. A legacy pending unmount names a path without identifying the declaration it removed. A timeout or expired execution grace cannot establish whether the old effect committed. If recovery has no durable link to the original declaration, preserve the unresolved operation and surface recovery-required. Ordinary retry must leave a later declaration and its references intact. An upgrade also needs to reject an older executor that was already in flight before activation.

## Unmount and recovery

1. The parent atomically unlinks the selected generation and records its release obligation. A replay stays bound to that generation.
2. The target atomically removes that generation and advances its revocation index to this commit's index, **including when the grant is absent**. A successful release confirms the old incarnation or requires authoritative evidence that this incarnation has already retired.
3. The parent settles that generation's obligation after confirmation. Until settlement, a later request can resume the same release. The simplest initial implementation reserves the slot against a new mount until settlement.

An old grant that observed the parent before unlink must have sampled the target before revocation. Once revocation commits, that sample is stale. A new sample requires a new parent read, which can no longer confirm the old generation. An old publication receipt cannot publish a later generation. Advancing one target-wide index also fences unrelated pending *new grants*; these retry the two reads. Unrelated ordinary file I/O does not participate.

There is no bound on grant retries during sustained revocations. For example, another parent can release a different alias between every target sample and attempted grant. Both groups remain available throughout that schedule. Qualification must measure time to mount one alias while other parents repeatedly unmount on the same target, including over a slow link. The bounded safety check below cannot establish progress under this workload.

When the parent or target is offline, accepted work survives in the owning group's committed state. A reconciler must be able to enumerate the parent's unsettled reservations and releases after restart. It may re-drive these steps through the same admission checks. Recovery cannot infer absence from an unreachable parent. If the parent disappears permanently, retirement of its references requires a durable, authorized retirement of that parent identity.

## Upgrade and acceptance

The current counter contains no parent or generation. A count of one can describe a live offline parent or a duplicate charge for a removed declaration. Admission of the new protocol must qualify every applying member and every namespace writer, including future membership changes, snapshot readers, generic writes, boot topology, join, share and operator recovery. While a legacy writer can still change declarations, a scan cannot establish a stable inventory.

Migration requires a complete inventory of the participating parent histories or an explicit decision retiring histories that were lost. Reconcile legacy declarations and target references against that inventory before enabling automatic retirement. An unresolved legacy target stays protected. The existing version-zero metadata comparison cannot distinguish an absent slot from an unversioned existing directory or mount. Changing its apply semantics in place would give mixed Raft members different results for the same log.

The bounded model in `scripts/tests/test_mount_reference_order.py` enumerates the interleavings of an initial grant or retry, one duplicated grant message, a delayed receipt, an unlink and release, optional target retirement and recreation, and reuse of the parent slot. It assumes committed single-group steps, authenticated executors and linearizable reads. The second generation's grant is assumed successful. Request lookup, recovery of a legacy pending operation and liveness require separate tests. Its controls remove each ordering check separately. Run it with `python3 -m unittest discover -s scripts/tests -p test_mount_reference_order.py`.

The implementation also needs real multi-node acceptance for competing parent proposals, loss of each reply, restart at each durable boundary, snapshots, membership changes, mixed releases, migration with an offline parent, and root-only installations. Measure provisioning under simultaneous grants and releases and ordinary metadata latency under that load. The product regression in #685 already exercises two independent roots whose same-path references must coexist. Its competing-alias regression remains a release gate.
