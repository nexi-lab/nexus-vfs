# Federation Architecture Memo

**Date:** 2026-03-01 (Last updated)
**Status:** Design SSOT (Single Source of Truth)

> **Contributing**: Living design document. Prefer **in-place edits** over appending.
> Keep it concise — rationale > code. No task tracking here.

---

## 1. Architecture Components

### Raft Consensus Core (Rust)
- `ZoneConsensus` wrapping tikv/raft-rs `RawNode` with async propose API
- `RaftStorage` backed by redb (persistent log, hard state, snapshots, compaction)
- `FullStateMachine` (metadata + locks) and `WitnessStateMachine` (vote-only)

### gRPC Transport Bindings
`NexusVFSService` (`proto/nexus/grpc/vfs/vfs.proto`) is the client-facing surface:
metadata ops, lock ops (mutex + semaphore), snapshot/restore.

### Distributed Locks
`LockManager` (`rust/kernel/src/core/lock/`) — locks in the metastore (redb),
replicated via Raft (SC). Cross-zone locks route via gRPC.

### gRPC Transport
Inter-node Raft replication via `ZoneTransportService` + `ZoneApiService`.

---

## 2. Target Architecture (Production Federation)

```
              Zone: us-west-1
  ┌─────────────────────────────────────────────┐
  │ Node A (Leader)    Node B (Follower)  Node C│
  │ ┌──────────┐       ┌──────────┐     (Witness)
  │ │ NexusFS  │ gRPC  │ NexusFS  │  ┌────────┐│
  │ │ + Raft   │◄─────►│ + Raft   │──│Vote-only│
  │ │ + redb   │       │ + redb   │  │ redb(log)│
  │ └──────────┘       └──────────┘  └────────┘│
  └─────────────────────────────────────────────┘
                        │ (nexus-to-nexus mount)
              Zone: eu-central-1 (same structure)
```

**Node composition** (single process): NexusFS + gRPC + ZoneConsensus + redb. Leader/Follower run same binary (`nexusd-cluster`); role by Raft election. Witness: vote-only, no state machine, minimal footprint (`RaftConfig::witness(id, peers)`).

---

## 3. Data Architecture

### 3.1 Design Principles
Every data type justified across 8 property dimensions (R/W perf, consistency, query pattern, size, cardinality, durability, scope). Storage mediums must not overlap in purpose.

### 3.2 Storage Layer Decisions

#### **SQLAlchemy (PostgreSQL/SQLite) = RecordStore** — 22 types
Relational queries, FK, unique constraints, vector search, encryption, BRIN indexes.

| Category | Data Types |
|----------|-----------|
| Users & Auth | UserModel, UserOAuthAccountModel, OAuthCredentialModel |
| ReBAC | ReBACTupleModel, ReBACGroupClosureModel, ReBACChangelogModel |
| Memory | MemoryModel, MemoryConfig, TrajectoryModel, PlaybookModel |
| Versioning | VersionHistoryModel, WorkspaceSnapshotModel |
| Semantic Search | DocumentChunkModel (pgvector/sqlite-vec) |
| Workflows | WorkflowModel, WorkflowExecutionModel |
| Zones | ZoneModel, EntityRegistryModel, ExternalUserServiceModel |
| Audit | OperationLogModel |
| Other | SandboxMetadataModel, PathRegistrationModel |

#### **Metastore (Ordered KV — redb)** — 5 types
| Data Type | Rationale |
|-----------|-----------|
| FileMetadata (merged FilePathModel, DirectoryEntryModel) | Core metadata, KV by path, SC via Raft |
| FileMetadataModel (custom KV) | Arbitrary user-defined KV metadata |
| ReBACNamespaceModel | KV by namespace_id, low cardinality |
| SystemSettingsModel | KV by key, low cardinality |
| ContentChunkModel | CAS dedup index, KV by content_hash, immutable (local only) |

#### **CacheStore (Ephemeral KV + Pub/Sub)** — 4 types
PermissionCacheProtocol, TigerCacheProtocol (TTL), UserSessionModel (TTL), FileEvent (pub/sub).

**Full analysis**: `nexus:docs/architecture/data-storage-matrix.md`

---

## 4. Kernel Architecture

See **[Kernel Architecture](../README.md)** (SSOT) for the OS-inspired layered architecture.

### 4.1 Raft Dual Mode: Strong vs Eventual Consistency

| Mode | Writes | Reads | Latency | Use case |
|------|--------|-------|---------|----------|
| **SC** (default) | Raft consensus (majority ACK) | Linearizable | ~5-10ms intra-DC | sys_setattr / sys_unlink metadata, locks, CAS, stream WALs, control-plane |
| **EC** (opt-in via `zone_handle::set_metadata(.., Consistency::Ec)`) | Local WAL append + sync state-machine apply; async drain to peers | Eventual | ~5-50µs (local redb) | High-throughput callers that can tolerate async cross-node visibility (media-style workloads); **not yet wired into the kernel hot path** |

Per-call routing — same zone exposes both surfaces, the call site picks via the `Consistency` parameter on `zone_handle.rs::set_metadata` / `delete_metadata`.  Today the kernel hot path (`ZoneMetaStore::put` / `delete`, which `sys_setattr` / `sys_unlink` drive) hardcodes `Sc`; an attempt to route it through `Ec` is blocked on the EC drain hardening (see *EC kernel-hot-path activation* below).

#### EC kernel-hot-path activation (deferred)

nexi-lab/nexus-vfs PR #61 attempted to route `ZoneMetaStore::put` / `delete` through `propose_ec_local` so the cc-tasks-share Mac↔Win symmetric peer workflow could write metadata without quorum.  The activation exposed correctness / liveness issues in `transport_loop.rs::replicate_ec_entries` that only surface in a 1-voter + 1-learner topology: after a larger founder-side write attempt, subsequent founder→learner sys_setattr writes stop reaching the learner's local state machine within typical wait-budgets — per-peer exponential backoff accumulates without recovery.

The kernel write path uses Raft consensus. Both learners and voting followers can forward authorized writes to the leader. The leader needs a voting majority to commit.

---

## 5. Write Flow

```
5.1 Single-Node:        Client → NexusFS.write() → SQLAlchemyMetadataStore → Backend.write()
5.2 Raft Local:         Client → NexusFS.write() → RaftMetadataStore (gRPC ~1ms) → redb → Backend
5.3 Raft Distributed:   Client → NexusFS.write() → ZoneConsensus.propose() → gRPC replicate
                                                 → Majority ACK → StateMachine.apply() on all → redb
                                                 → per-voter dcache.evict(key)  ← cache coherence
```

raft-rs only handles consensus (log replication, election). Transport (gRPC) is our responsibility.

Cache coherence: every voter's `StateMachine.apply` fires the invalidation callback the kernel DLC installed at mount time (see [README](../README.md) §4 DLC row), so a leader-forwarded follower write — or any replicated mutation — evicts stale dcache entries on nodes that didn't originate the write. Without this step, `sys_stat` / `sys_read` on non-writer voters would keep returning the pre-write `etag` from local dcache even after raft applied the new state.

---

## 6. Zone Model

### 6.1 Core Decision: Zone = Consensus Domain

A Zone is both a **logical namespace** and a **consensus boundary**:
- Each Zone has its own **independent Raft group** with its own redb database
- Zones do NOT share metadata — separate, non-replicated redb stores
- Cross-zone access requires gRPC (DT_MOUNT resolution)

**Why not replicate all metadata to all nodes?**
Security (GDPR data sovereignty), space (millions of users), latency (cross-continent Raft).

**Spanner comparison**: Spanner Universe → Federation, Spanner Zone → Zone, Paxos Group → Raft group. Key difference: Spanner's Paxos Group and Zone are orthogonal; in NexusFS, Zone and Raft group are 1:1 (Multi-Raft sharding within a zone possible later).

#### A zone after its members restart

A member that restarts holds its Raft groups on disk and opens one when it is used: by a local operation, or by a message from another member of the group. Voters open each other's replicas with their vote requests. A learner sends no vote request and cannot campaign, so a learner that hears no leader in a group it has opened asks the group's voters to open their replicas. It hears no leader when the group names none, or when the one it names has sent nothing for the shortest election wait. What the voters committed while the learner was away reaches its replica only from a leader, so the learner asks for as long as it hears none.

The ask is `GetClusterInfo`, which a node answers from the group it opens for the answer. The learner uses nothing of the answer, and completes its callers by the ordinary Raft rules: leader observation, ReadIndex and apply. The ask goes over the connection the learner keeps to that member for Raft messages. The learner asks in rounds, one a second: each voter it has a route to, except a voter whose previous ask is outstanding, so a voter that does not answer delays no other. An ask is given two seconds. A round a second keeps the ask of a voter that returned inside the four to five seconds an operation on the learner waits for a leader. The rounds end when the learner hears a leader, or is no longer a learner of the group. A group the learner has not opened is not asked about. A witness does not serve `GetClusterInfo`; the vote request of a voter that was asked opens it.

#### A zone store lost under a kept node id

A node id is minted with the data directory and names the node in every zone it is a member of. A node that lost the store of one zone and kept its data directory still carries the id that zone's members know, and holds nothing of what the id acknowledged there: the log and, if it voted, its vote. The zone's leader still counts both. The node's vote counts toward a majority of the zone's voters, and the leader keeps the replication progress of the lost replica, by which it decides what to send the node next and whether the node has caught up. An empty replica under the id would stand for all of that: it would grant its vote to a candidate that lacks an entry the lost replica helped commit, an idle leader would send it nothing, and a learner that asked for a vote would be promoted as one that holds the log.

Each node records the ids of the zones it began a replica of in `.zones`, beside its node id, where the record lasts as long as the id. A start completes the record from the stores it finds, so a data directory written by a release without the record is covered from its first start. A zone the record names and the node holds no store of is a zone whose store it lost. For such a zone the node:

- founds nothing under the id, whoever asks. The other members hold replicas of the history the id was founded with, and a second founding would stand before them as the zone they follow.
- begins no replica from a peer's Raft message, so it grants no vote and acknowledges no entry.
- begins a replica again through its next join of the zone. The join first has the zone's leader take the node out of the membership (`RemoveVoter`). A quorum that does not count this node commits the removal, which ends the node's vote and the progress the leader kept for the lost replica. The node begins its empty replica on the leader's answer, and the join goes on as a first join does: the leader admits the node as a learner and, for a join that asks for a vote, promotes it once it holds the zone's log. The node kept no record of the votes it gave in the zone either, and a candidate of an earlier term may still count the id among its voters. So the replica starts in the term the leader reports after the removal (`GetClusterInfo`), with its vote of that term given to that leader, and grants no vote in a term it may have voted in.

Every join runs these steps: the rejoin at a start whose seed answers, `nexusd-cluster join`, `ZoneJoin`, and the pass that follows the home zones. A learner therefore holds the zone again after its next join, and so does a voter of a zone whose other voters are a majority of its voters. Two cases wait for an operator, as they do after the loss of a whole data directory ([Bootstrap](#631-bootstrap)): a zone's only voter, whose learners keep their replicas of what the zone held, and one of two voters, whose removal needs its own acknowledgement and stays proposed at the leader. A daemon serves the zones it holds: a start that did not join such a zone anew, because no seed answered or no leader took the node out, goes on without the zone, reports the loss before it announces readiness, and asks again at the next start. A path its root mounts the lost zone at stays that zone's, so an operation there is refused. `nexusd-cluster join` and `ZoneJoin` end with the failure, and so does a start that founds the zones it declares (`--cluster-init` on a node that knows no seed) when one of them is such a zone: a founding has nothing to wait for. A node that is to start over does so with an empty data directory, which gives it another id.

The same holds for a replica the node removed by itself (`ZoneRemoveReplica`) while other members hold the zone, because they still count the node. The record names a zone no longer once nothing counts the node in it: the zone's deletion is recorded or the zone is removed for every member, the node was the zone's only member when it removed its replica, or the replica was begun by a join and no leader reached it. A recorded deletion decides by its own rules what begins under the id.

This is the rule of a cluster node, which asks a zone's leader for its own membership. A user runtime holds a data zone by its owner's admission, and the owner alone changes the zone's membership for it, so the runtime keeps no such record and its return after a loss is as its owner arranges it.

#### A home zone for every node

In a cluster with a control zone (a TLS installation), every node owns one zone, its home zone. The node founds it with itself as the only voter, so it leads and writes that zone whatever happens to the other members, and every other member holds a learner replica of it: `JoinZone` admits learners to a home zone and refuses a request for a vote in one. The home zone of the node with id `N` is `home-N`, mounted at `/home/N` in each member's own root. A node derives ids of that form, `home-` followed by a number, and nobody chooses one: the zone-id contract (`contracts/zone-id/spec.json`) reserves the family, so `ZoneCreate`, `share`, and the `--cluster-init` and `--cluster-init-mount` of a first start refuse such an id. A restart keeps a declared id with a warning, as it does for every id rule, and the founding itself is held to the rule below: under a home id a node founds its own zone, once, whichever caller asks.

A node founds its own home zone during boot, once, and asks its root for the mount before it announces readiness. It follows the other members by itself, at any time after boot: every ten seconds it goes through the members of the control zone it has a route to. A member's home zone is settled once this node's replica of it names the node a member and the root mounts the zone at the owner's path; until then the node asks the owner for membership as a learner, unless its replica already names it a member, and makes the mount. A join that stopped before the owner answered leaves a replica that names nobody, so the owner is asked again. A home zone it could not settle is tried again after a wait that doubles from ten seconds to ten minutes; that is the zone of a member that is away, of one that left the cluster, of one that runs a release without home zones, or the node's own while its root takes no mount. An owner whose home zone has a voter beside it reports that in the same way, at boot and on the same schedule: this release grants no second vote, and one the released daemon granted while the owner ran it stays until an operator removes it. Readiness waits for the node's own attempt alone and follows it whatever the outcome: a node whose home zone did not settle reports that at boot and serves its other zones. A root that holds mounts of the released format, on a node started with `--allow-storage-upgrade`, takes its next mount once its operator has enrolled it as their parent ([Qualifying the replicated regular-file format](#qualifying-the-replicated-regular-file-format)). A home path is its owner's zone once the root mounts the zone there, and is a path of the root until then: what is written there earlier is kept in the root, on that node alone, and the mount hides it. The root makes a mount at a free path or over a directory, so a root that holds a file at a home path mounts nothing there until the file is moved. `Stat` names the zone that answers for a path, so a client that needs the home zone and not only the path asks it first.

Which home zones a node holds follows from its node id and the control zone's members, so a home zone is mounted without being published (`DiscoverZones` lists the other mounts of the root), a joiner takes the other zones from a peer's publication (the released daemon publishes every mount of its root), and `identity.json` records the other zones. A home zone that `identity.json` names all the same, as it does once the released daemon has opened the data directory, selects no rejoin. The zones a node chose narrow what it takes from a publication at a restart, and its home zones are no such choice: a node that holds no other zone takes the ones its seeds publish. A node id is minted with the data directory. A node that lost its data directory therefore returns as another node and founds another home zone, which the members follow. The zone of the lost id has no voter left; a member that held a replica keeps it and answers from it what a replica answers. A zone id is founded once, and its owner holds a home zone by that founding alone. An owner that lost the store of its home zone is the only voter of a zone whose store is lost ([A zone store lost under a kept node id](#a-zone-store-lost-under-a-kept-node-id)): it reports the loss at boot, serves its other zones, and begins no replica of that zone, neither by a join (the one a member's Raft message asks for included) nor by a founding. A restart founds the zones it declares only on a node that knows no seed; such a start ends with that refusal when `--cluster-init` names the lost id, and a node with seeds starts and reports the loss as above. Where its root mounts the lost zone, the home path stays that zone's, so a write there is refused, and the members keep their replicas of what the zone held. A member that lost its replica of another node's home zone joins that zone anew at its next pass.

From its replica of an absent owner's home zone a member reads what a zone replicates, metadata and stream entries. A regular file's contents follow the zone's file format ([7f](#7f-federation-content-crud-implementation--caveats)). Each node runs one Raft group per member, so a cluster of n nodes holds n² home-zone replicas.

**The agents' part of a home zone.** An agent keeps what it writes under `/home/<node id>/agents/<agent>/generation-<n>`, where `n` counts the nodes its name has been bound to ([`BindAgentNode`](node-control-authorization.md)). What it sends to one recipient is the stream `sent/<recipient>/transcript` in that directory. `rust/a2a/src/addresses.rs` defines these paths and how a name is spelled in one. A write below the zone's `agents` directory is accepted from that agent alone, at the node its name is bound to, in the directory of the current generation; the refusal names the node and the directory to write in. The node answers from its own replica of the control zone, so an agent keeps writing while its node is cut off. Until a node hears that a name has moved it still takes that agent's writes, and they stay in the directory of the generation they belong to. Reading there follows the same records: what a directory holds is served as the agent's only if the name was bound to the zone's node in that generation and the node has not been removed from the cluster. A home zone has one voter, so its node could store anything in it. A binding this node has not heard of yet is answered as unavailable, not as absent. `a2a::received_logs` finds the logs sent to an agent from the directories themselves; an administrator reads all of them. Callers with a Node certificate and a `--no-tls` daemon are outside these rules, as they are outside the permission check the rules are part of.

### 6.2 Mount = Create New Zone, Operator-Chosen Membership Role

**NFS-style UX:**
```bash
nexus mount /my-project bob:/my-project
```

Creates a **new independent zone**. VFS permissions govern access. Raft membership determines which nodes elect the leader and count toward the commit quorum.

| Role in an explicit `nexusd-cluster join` | Availability |
| --- | --- |
| Voter (CLI default) | Two voters require both online for a commit. Three voters can continue after one loss while the remaining two can communicate. |
| Learner | Receives replicated state and can forward authorized writes. Disconnecting or replacing a learner leaves the voting quorum unchanged. |

A newly enrolled daemon that discovers a zone through its seeds joins it as a learner. An explicit `nexusd-cluster join` uses the role in the table above. The daemon records that choice per zone and reuses it after restart.

| Aspect | Behavior |
|--------|----------|
| Read latency | ~5µs (local redb) — always local |
| Write latency | Raft propose → commit (~5–10ms intra-DC) |
| Consistency | Linearizable (kernel hot path is SC today; EC is per-call opt-in via `zone_handle::set_metadata(.., Consistency::Ec)` — see §4.1) |
| Data locality | Full metadata replica in local redb |

**Why not redirect + cache?** Redirect = gRPC every read (~200ms). Client cache = re-inventing weaker Raft. Raft already solves consistent multi-party views.

**Sharer side**: `nexusd-cluster share <path> --zone-id <id> [--mount-at <local-path>]` creates the new zone's raft group as the single founding voter + copies the subtree's metadata in; with `--mount-at` it also writes the DT_MOUNT entry under the parent zone in the same operation. A zone is *discoverable* only once a path is mounted at it: `DiscoverZones` answers from the root zone's DT_MOUNT entries, so a zone that exists but is unmounted publishes nothing, and a founder's own root zone is never discoverable. `share` is offline — it opens the data dir directly, so the daemon must be stopped; a running founder declares the same topology at boot instead (`--cluster-init <zone> --cluster-init-mount <path>=<zone>`). Either way each node states what it publishes once its data plane is ready, which is the log line to read when a joiner reports `discovered=0`.

**Joiner side.** `nexusd-cluster join <peer> <zone> <local-path> [--as voter|learner]` requests membership in that zone and mounts the whole zone at the requested path in the joiner’s parent zone. Keep this path distinct from published subtree mounts. Supply the intended role explicitly in deployment configuration.

If the shared subtree contains a nested mount, keep its target available to the sharing node. For a target with a physical identity, the destination obtains a reference to the original target and file publication before it exposes the copied path. The sharing node first checks the source parent and grant generation against the target’s active grants at a quorum-confirmed read point. A private root uses its authenticated replica identity for this check. An old parent backup whose grant has been released cannot publish a new alias. Sharing proceeds entry by entry. After an interruption, restore access to the original target and repeat the same command with the same destination zone. A settled managed mount keeps its single reference on retry.

Sharing preserves file attributes, including protobuf fields introduced by a newer writer. The copy sets the destination path and zone on each row and makes the shared root a directory. If a source path or metadata row cannot be decoded, the copy reports the error before writing subtree entries. An unreadable row at a destination path also requires repair before that path can be copied.

A founder can publish a specific subtree with `--cluster-init-subtree /shelf=library:/volumes/a`. The mount record carries the zone and source path. On an identified volume, the parent records whether the founder created the grant. To switch that grant to `library:/volumes/b`, restart the founder with the updated declaration. The old subtree remains published while the target confirms the successor grant. The parent then publishes B and queues the old grant for release in one Raft transaction. Switching back exposes the files already stored under A. Other aliases keep their own grants throughout.

Restating an operator or adopted mount with the same source preserves its ownership. A different source at that path requires an explicit unmount first. The same rule applies to an enrolled grant whose creating authority was never recorded. A managed parent qualifies every configured member before recording founder ownership. When rolling back an enrolled store, use a binary that supports its committed storage format. Keep the original arguments and a verified pre-upgrade backup for recovery with an earlier reader.

#### Create-only metadata during a rolling upgrade

A metadata comparison with expected version zero creates the row only when the key is absent. An existing row with version zero, including a file whose metadata omits the version, returns `(false, 0)` and keeps its bytes. The leader decides the comparison in the Raft apply transaction. A learner forwards the same request. A founder uses this comparison when it needs to create a missing mount directory.

Before a managed zone serves its first such request, the leader checks that every configured member can read the new log command and commits that reader requirement. An offline learner can delay this first use. Once the requirement is committed, a quorum can serve subsequent creates while the learner catches up. A new member must support the selected reader.

A group takes up the create-only command once every member's store may leave the rc.23 format. Until then, with a member on rc.23 or one that has not allowed the upgrade, a create uses the version comparison rc.23 makes, and a member forwards it to an rc.23 leader in that form. An rc.23 leader refuses a create-only command sent to it directly. Upgrade the group before relying on create-only behavior. Founding an otherwise flat volume and creating its initial `/` directory preserves rc.23 rollback. Once a disk requires the new reader, reopening it requires a compatible binary. Keep a verified pre-upgrade backup for recovery with rc.23.

#### Qualifying the replicated regular-file format

The owning data zone records two decisions. Enabling the file format permits its Raft members to apply and recover file commands. Selecting publication for a verified manifest makes ordinary regular-file writes use that format. A mount names the data zone and subtree. Its aliases share the zone's selection.

Format activation requires every configured member, including learners, to prepare its reader. The elected leader rechecks its term and configuration before submitting the change. A member can have prepared its disk when another member refuses. An operator planning a binary rollback must account for that durable reader requirement even if activation failed. Subsequent file publications use Raft's normal quorum rules.

To exercise a rolling upgrade, set `NEXUS_FILE_PRIOR_BINARY` to the extracted rc.23 daemon for the host and run the tests below in a clean checkout. The first command checks that the test coordinator refuses activation with an rc.23 member present and enables the format after the upgrade. The voter case also forces a new election. The second reads an acknowledged ordinary file from both surviving voters after losing the writer and after restarting the surviving pair.

```sh
cargo --config .github/ci/functional-tests.toml test --locked -p nexus-cluster --test file_member_upgrade -- --ignored --test-threads=1
cargo --config .github/ci/functional-tests.toml test --locked -p nexus-cluster --test three_voter_survives_founder_loss acknowledged_regular_file
```

A joining daemon completes its discovered mounts before opening the data plane. When an installation finds the parent or the target group without a leader (a quorum read expires, or the group changes its leader while the installation is in progress), the joiner keeps the original parent and target groups and asks for the same declaration again once the longest election wait has passed since its last ask. An answer both groups gave under leaders that held throughout the ask is the installation's result. The explicit `join` command waits 30 seconds for that answer. The command reports success after the mount settles.

To qualify independent machines, use a disposable group with three full-storage voters and addresses each pair can reach directly.

1. Query `GetClusterInfo` on each member for both the file zone and `__control__`. Wait for all three to report the same three voter IDs in each group.
2. Write a file through its ordinary mounted path. Keep the acknowledged content ID and size, and compute a hash of the submitted bytes. Stop the test daemon that accepted the write.
3. Read the file through each surviving daemon and compare the bytes and version. Overwrite it, retain the new acknowledgement, then stop both surviving daemons. Reopen those two members on their original disks with each other's addresses available for discovery. With the original writer still offline, read the new version on both.
4. Stop one more voter. Submit one overwrite to the remaining member with a bounded deadline. It must not acknowledge success while alone. If the request times out, restore a second voter and read the bytes and content ID through both members before retrying. A proposal accepted before the timeout can still commit when a majority returns.

For a cloud-only installation, initialize a fresh one-voter file zone, write a file, restart on the same disk, and verify the acknowledged bytes, content ID and generation. Repeat with an overwrite. Test recovery of an existing group's original data separately from provisioning a fresh file zone.

Use the installed daemon executable and the local Node credentials to inspect a running data zone. Supply the same node home and bind address used by the service. The command follows one leader hint and requires a quorum read.

```sh
nexusd-cluster --node-home ./file-node file-publication library
nexusd-cluster --node-home ./file-node file-publication library --expect "$ORIGINAL_PUBLICATION"
```

The first command prints the zone and its current publication UUID as JSON. A confirmed empty selection prints `null`. The second succeeds only when the UUID matches the one retained from provisioning. An unsupported daemon, an unavailable quorum and a missing result all exit with an error. The wire operation is the existing Node-authenticated `nexus.raft.ZoneApiService/Query` with `getFilePublication`.

To mount a particular physical volume, query its enrolled identity on a member of that volume's group. Use the same Node credentials and bind address as above.

```sh
nexusd-cluster --node-home ./file-node mount-target library
nexusd-cluster --node-home ./file-node mount-target library --expect "$ORIGINAL_TARGET"
```

The quorum-confirmed JSON field `target_id` identifies the physical volume across file publications. A confirmed `null` means this group has no known physical UUID. To publish a path to that volume, send `targetVolume` with its `zoneId` and `targetId`. The `targetZoneId` form selects a locally hosted volume by name. A known local namesake with a different UUID refuses the qualified request before claiming its operation ID. An anonymous target needs its original enrollment evidence. A volume with a recorded founding UUID can accept its first new grant once its leader qualifies every full member to read the grant format. The target commits the grant before the parent publishes the path. Retry with the same operation ID, selector and target.

The directory containing a mount also has a physical identity. Run `nexusd-cluster --node-home ./file-node mount-parent catalog` on a member of the parent group. The command reads the namespace through its quorum and reports `parent_id`. An established namespace can have an older ID than its target volume. Before the first outgoing mount, a volume with a founding or enrolled UUID reports that UUID as its prospective parent. Its incoming mounts retain their existing target enrollment requirements. An anonymous legacy volume reports `null` until its parent or target identity is known. If recovery establishes a historical parent, subsequent queries return that namespace’s ID.

For both `ZoneMount` and `ZoneUnmount`, supply `parentNamespace` with `zoneId` and the observed `parentId` to identify the parent. The existing `parentZoneId` form addresses a local parent by name. Keep the same form and IDs when retrying a request. A namesake parent rejects a new qualified operation before recording it. Once the original control journal records the outcome, another ingress sharing that journal can replay the receipt even if it hosts neither volume. A qualified request can resolve independently placed groups through their control members and quorums.

A successful comparison describes the volume at that read. A subsequent mount that accepts only a logical zone name can select a replacement if the zone is re-founded in between.

The lineage identifies the publication selected in that zone. It cannot certify the contents of a disk behind a mount. In particular, an ordinary file created directly on an attached disk can be readable through the VFS while the data-zone import inventory is empty. A driver attached at a parent-owned alias can leave the target zone with no corresponding mount row either. Initial provisioning must establish that it owns a fresh zone before exposing its mount. Adopting an existing mount requires identifying the physical sources and verifying their contents.

To found a separate node with replicated regular-file bodies, choose a new node home and a fresh identity directory. The following commands first create the single-voter data zone, then start the daemon and publish it at `/shared`.

```sh
nexusd-cluster --node-home ./file-node --identity-dir ./file-identity init-file-zone library
nexusd-cluster --node-home ./file-node --identity-dir ./file-identity --cluster-init library --cluster-init-mount /shared=library
```

The initializer prints the node ID, zone name and publication lineage as JSON. It commits the physical mount target, reader format and file publication on a private Raft group before exclusively installing the complete data directory. Declaring or sharing a fresh federation data zone in an authenticated `--node-home` installation also gives it a physical mount identity. Each published alias acquires its own grant. Reopening a zone preserves its original on-disk identity and reader requirements. A single voter has one physical copy. Admit additional data-bearing voters to cover loss of that machine. `init-file-zone` requires an absent destination even when an existing directory is empty. After an interrupted initialization with no destination, rerun the same command. If the receipt stream closes after installation, stderr identifies the installed Node and publication and reports the output error. Repeating initialization refuses the occupied destination. To recover the current publication, use the installed node home and its normal service configuration, then query the zone leader using the Node credentials above. The query identifies the current selection. If two callers competed for the same destination and neither kept a receipt, it cannot identify which caller installed it. The initializer uses an OS lock and a private, reusable staging slot beside the destination. The filesystem must support locking, hard links and exclusive directory rename.

A binary rollback must reopen each affected group, read the last acknowledged write and commit another write. Replaying a `ZoneCreate` receipt in the control group checks only the journal. On a flat installation, public `ZoneCreate` records the new volume UUID in a format rc.23 can reopen. During rollback, rc.23 can publish an alias and write files there. After upgrade, the original UUID, mount receipt and file contents remain available. A subsequent mount can use the recorded UUID. New grants coexist with the historical references. The target continues to refuse retirement because an offline parent may hold an old alias. A parent with unadopted historical mounts can require recovery before publishing a new slot. To bind an existing name-only alias to a specific target, use evidence from the original parent and target backups. When checking those backups, only historical references count toward the original routes.

For an originally unmounted rc.23 volume, the target-only procedure below establishes the original volume before its first public mount. After enrollment, a second member can join and read files through that path. A freshly created zone in an authenticated managed home supports the same public mount and remote read directly.

A managed home keeps each zone at `<home>/<zone>/` and the host filesystem, TLS credentials, agent bundles and local databases in `<home>/.node-state/`. `<home>/.node_id` records the managed layout. The stored Node ID is the eight-byte identity in the host directory. The same binary opens an existing flat installation with its ordinary `--data-dir` setting. Its original host files and replica paths stay in place.

Use `--node-home` in the service command and in `doctor`, including after a binary rollback. Releases predating this option refuse it during argument parsing. A fresh joining node uses `--node-home <new-home> --peers <founder-address> --token <join-token>` and follows normal membership admission. Its bootstrap creates the host identity without founding a local data-zone voter. An explicit `--root-path` may select an independent directory or the managed public filesystem. All other locations inside the node home belong to the node.

Before upgrading a stopped home, run `nexusd-cluster doctor --data-dir <dir> --mounts`, or supply `--node-home <dir>` for a managed installation. The JSON array lists the local replicas in zone-name order. Each entry identifies its own physical volume, if one was recorded, and the aliases it publishes. Each entry describes its own applied local commit. A zero commit means that replica has no committed history to inspect. For an established data volume reporting `"volume": null`, confirm the original volume at its serving quorum and retain the original backup before enrollment. A recorded volume has an `id` and a `retired` flag. A historical federation alias with `"grant": null` needs its original parent and target evidence for recovery. Driver declarations are identified separately. A matching zone name alone cannot establish the relationship between replicas. If an allocated replica cannot be inspected, the command names the failure and exits before emitting the array.

To inspect one stopped parent replica, run `nexusd-cluster doctor --data-dir <dir> --zone <parent> --mounts`. Use `--node-home <dir>` for a managed node. The JSON lists published paths, target zones and subtrees, and a BLAKE3 digest of each exact stored metadata row. A managed grant also identifies the physical target, generation and publication. Legacy rows have a null grant. For a same-zone row, `driver_declaration: true` identifies a disk driver declaration without an explicit target subtree. An explicit redirect to `/` reports `false`. The declaration survives detaching the disk. The inventory covers this disk through its local commit. If the state machine still has committed entries to apply, the command exits unsuccessfully with the applied and commit indices and emits no inventory. Recover the replica using its normal startup configuration. For an on-demand zone, an authorized `GetClusterInfo` request for that zone opens its store and runs recovery. Inspect it after shutdown. The log may contain later, uncommitted entries. A detached parent, a more current replica or a pending publication can carry additional information. Physical retirement still requires the target's retirement protocol and evidence covering its historical publishers.

Run `nexusd-cluster doctor --node-home <dir> --zone <zone> --file-records` on a stopped data zone to list the regular files at its local applied index. Use `--data-dir <dir>` for a flat installation. The JSON includes each path, content ID, recorded writer, size, version, generation and BLAKE3 digest of the stored metadata row. The source identifies the physical target and Raft file publication when recorded. Consume the inventory after a successful exit and a complete JSON document. To recover historical file contents, obtain independent evidence linking the candidate bytes to the recorded version.

For a stopped external-file volume, `nexusd-cluster doctor --data-dir <dir> --zone <zone> --verify-file-backup <manifest.json>` verifies the backup of every recorded regular-file head. Use `--node-home` for a managed installation. The manifest pairs each original metadata digest with the SHA-256 of the bytes known to belong to that version. Obtain these pairs from an independently trusted backup or write record. Computing both digests from a disputed copy cannot establish its origin.

```json
{
  "zone": "library",
  "physical_target": null,
  "files": [
    {
      "path": "/ledger",
      "file": "original/ledger",
      "metadata_blake3": "<64 hexadecimal digits from the original record>",
      "body_sha256": "<64 hexadecimal digits from the trusted body checksum>"
    }
  ]
}
```

Use the target UUID from the original volume inventory when one exists. Supply a regular file under the manifest directory for every head, including empty files. A successful JSON receipt identifies the source replica's local commit, the number of verified regular files and the `manifest_sha256` that Raft checks at publication. Missing, extra and mismatched versions fail before a receipt is emitted. The check reads the backups and stopped databases without changing either. Its scope is the recorded heads of that image. Native files present only on an attached disk require their own inventory, and a live cutover still requires control of the original writers.

To publish the verified heads, use a retained working voter of the original target volume. Stop its serving process and keep its identity, address and current databases. Keep the original zone archive and the manifest's body files separate from the working copy. For a backup whose `physical_target` is null, first enroll the target using the same original zone databases as described under `enroll-mount-target` below. A previously identified archive must name the working volume's physical UUID.

```sh
nexusd-cluster --data-dir <working-data> --identity-dir <node-identity> \
  --bind-addr <listen-address> --advertise-addr <original-address> \
  publish-file-backup <files.json> --backup-dir <original-zone-archives> --target-id <uuid>
```

If you retained the `manifest_sha256` from an independently verified backup, pass it to `publish-file-backup --expect-manifest-sha256 <digest>`. The command checks the original file versions and bodies against that receipt before starting the working node. This also detects a same-length replacement whose checksum was recomputed after the overwrite.

Keep the original writers quiescent through cutover. A native overwrite that commits a new file head before activation invalidates the old manifest. If activation commits first, the zone rejects the delayed native head and serves the imported version and subsequent replicated writes. The delayed writer may already have changed the physical file visible to applications that open the old disk path directly.

The command verifies the bodies against the archive, checks the deletion registry and target through their quorums, and compares the working regular-file heads before preparing the file reader on the volume's members. Initial reader preparation contacts every configured member, including learners. This volume requires full members that store file contents. A vote-only witness cannot satisfy the file reader requirement. Preparation can raise the minimum compatible binary even if a later step fails. Once prepared, the target Raft group commits each bounded page through its voting quorum. Activation checks the complete inventory and publishes the versions together. Retry an interrupted run with the same files and working databases. Successful replay reports the same publication UUID and manifest digest. Restart the serving process with its normal configuration and verify the original versions and bytes through the mounted paths. Continued service after losing a writer requires the surviving members to form the quorum needed for those reads and subsequent writes.

A parent that hosts only the mount can see a legacy file's version and size while its Read returns Unavailable. This can happen with the writer online when the member serving the mounted volume holds the metadata and another member holds the bytes. To recover this layout with a trusted backup, publish on the original terminal volume. After restart, read the file through the original parent alias with the writing member offline. Check both the bytes and the recorded generation. If the parent also hosts a same-name volume, verify its separate alias still returns its own contents.

For a historical nested mount, inspect the target zone and each parent on the original path. For example, if `catalog:/books` mounts `library:/`, a file once accessed as `/catalog/books/ledger` can have a recorded version at `catalog:/books/ledger` as well as a different version at `library:/ledger`. The currently visible version can hide the other. Use `--file-records` on both stopped groups, then verify each backup against its own zone, stored path, metadata digest and trusted body checksum. If exposing a covered file requires withdrawing a mount, do it on an isolated copy disconnected from the original cluster. Keep both verified versions available for the operator's choice of destination.

A mounted path selects the live target instance and gets its metadata and file publisher from that instance. Retiring the target invalidates its cached storage views. A later request can select a reopened target. Restoring a parent from backup also requires checking the durable grant described below.

A legacy disk overlay can leave a mount in the original parent after the disk moves. Keep the original file group and give the disk a separate target. For example, with an ordinary file at `library:/files/ledger` and a disk exported at `media:/files`, declare each alias with its own `--cluster-init-subtree` argument. Check the original file through both its public path and an alias to `library:/files`. Check the disk bytes through an alias to `media:/files` and on the disk itself. Confirm the independent versions again after restart. A binary rollback after reader preparation requires a release that supports the selected on-disk format. Qualify that binary with a copy containing writes acknowledged after cutover.

When restoring a parent backup, inspect it before exposing its paths. For a legacy row with a null grant, two physical targets with the same zone name and subtree can produce the same metadata digest. Recover the original target identity from a record that links this alias to a particular physical target. For a copied alias, a backup of the source grant identifies its target when the copy history also establishes the source path and generation. If `ZoneMount` reports that the returned zone requires mount reference enrollment, preserve both stores for reconciliation. Existing managed routes can continue to serve their files.

Two members of the same parent group can return different files through an original name-only mount if each hosts an independent target with that name. Both members can show the same completed mount receipt. Use the recorded parent and target backups to adopt the route before serving it from those members. After adopting a subset of paths, `doctor --mounts` on the stopped working parent lists the adopted grants and shows `grant: null` for original rows that still have no reservation. Retain the pre-adoption backup for the remaining paths.

Stage the stopped parent and target zone directories under one backup root, retaining their zone names. Run `nexusd-cluster doctor --data-dir <backup> --zone catalog --verify-mount-backup <manifest.json>`. A backup custodian must already have recorded which parent and target images belonged together when these paths were mounted. The SHA-256 values in this example stand for the 64 hexadecimal digits recorded for each zone's `raft/raft.redb` and `sm` files.

```json
{
  "parent": {"zone": "catalog", "raft_sha256": "<catalog log digest>", "state_sha256": "<catalog state digest>"},
  "target": {"zone": "library", "raft_sha256": "<library log digest>", "state_sha256": "<library state digest>"},
  "paths": ["/east", "/west"]
}
```

For a previously unmounted volume, record its stopped target image alone.

```json
{
  "target": {"zone": "library", "raft_sha256": "<library log digest>", "state_sha256": "<library state digest>"}
}
```

Run `nexusd-cluster doctor --data-dir <backup> --zone library --verify-mount-backup <manifest.json>` before staging. The command verifies both digests and reads the target at its local commit. The recovery commands reuse the UUID in the verified target or in the original enrollment receipt for these exact database digests. An explicit `--target-id` must agree with that evidence. For a previously anonymous target with no matching enrollment, supply one UUID for the first enrollment and retain the receipt with the manifest. Use this manifest with `stage-mount-backup` and `enroll-mount-target` for the subsequent first mount.

For a zone with historical aliases, preserve their original parent images and paired manifests before enrollment. Each `recover-mounts` operation requires the corresponding pair. The target image identifies its own volume. Retirement also requires evidence about historical parents.

For a paired manifest, the doctor verifies the four database files, then checks the specified routes at the parent's local commit and the target's applied history. Its JSON report contains both image identities, each route's original metadata digest, the target's recorded reference count and its physical ID if already recorded. Verification stops if the selected routes outnumber the target's recorded references. Other parents may contribute to that count. A passing check establishes whether the recorded total can cover the selected paths. Individual ownership requires the original route and grant evidence. A digest mismatch, missing route or unapplied commit also stops verification. Reserve temporary space for the database copies. The operating system releases those files when the command exits, including after forced termination. The report describes that backup cut. Even the original target can have different database digests after a normal Raft election or restart. Registering a live mount and retiring an old target are separate operations.

A target can have two original aliases and a recorded total of one when an older founder combined a runtime mount with a boot declaration. For recovery, keep the stopped images that prove each original route and its target. When all current target members support reconciliation, Raft can select that reader for the group. Each verified original route then takes one anonymous reference if available, or establishes its own grant when the count is zero. The grant and the target receipt commit together. Resuming the same route returns the recorded grant. A previously committed refusal keeps its original outcome. Invalid counter bytes and negative counts require separate investigation. A recovered target still requires evidence about its other historical parents before retirement. Binary rollback must support the reader selected on that target.

For the first recovery, stop the original voter and fence other processes that could serve its Node identity. Take the final stopped cut of its Raft log and state. An old backup cannot replace the hard state of a voter that has continued participating. Keep that cut offline. Before starting a recovery voter, prepare its original zones in a new directory. Supply the same custodian manifest for each parent and target pair to everyone performing the restore. By default the command requires every zone in the supplied manifests. When custodians hold separate archives, each selects the zones on its node with a repeatable `--zone` option.

```sh
nexusd-cluster stage-mount-backup <manifest.json> [<other-manifest.json> ...] \
  --backup-dir <stopped-backup> --output <new-directory>
```

The command copies the complete directories for the named zones, verifies the original database digests, records their origin in the working copies and publishes the directory in one rename. It requires room for those zones and temporary database verification. Keep any external file backends available separately. As part of the normal restore of the stopped node, install those prepared zone directories alongside its retained Node ID, TLS configuration and other data. Keep the usual bind, advertise, identity and peer settings. Use one UUID per physical target and retain it with the manifest.

```sh
nexusd-cluster --data-dir <working-node> --identity-dir <working-identity> \
  recover-mounts <manifest.json> --backup-dir <stopped-backup> --target-id <uuid>
```

When the target archive is on a different original voter, stage and install it on that voter first. Run the following command there with its retained Node identity, original network settings and access to the control and target quorums.

```sh
nexusd-cluster --data-dir <target-node> --identity-dir <target-identity> \
  enroll-mount-target <manifest.json> --backup-dir <target-backup> --target-id <uuid>
```

This command reports the target UUID, zone and backup commitment after Raft confirms enrollment. Return that voter to service. On the parent voter, run `recover-mounts` with the same manifest and the directory containing the original parent archive. The parent voter needs a working member of the target group that has applied this enrollment. The command reads the UUID from the matching receipt and checks the receipt again through the target quorum before publishing a grant. If the parent custodian also supplies a target archive, its digests must match the manifest. A target enrollment alone leaves all paths awaiting parent recovery.

During a staged recovery, enrolling the target changes what it can serve through a historical alias. Until `recover-mounts` establishes the matching parent grant, `Stat` and `Read` through that alias return `Unavailable`, even on a member that hosts both healthy groups. Plan for this interruption on the affected paths. After recovery, verify the original version and bytes through each public path.

Before restarting a founder, compare its configured startup mounts with the original parent's stopped inventory from `doctor --mounts`. Include the default agent, conversation and session paths when the founder declares them. Once the parent has a physical identity, an outstanding startup declaration to an anonymous target can hold the whole file service unready. Preserve the original parent cut and the verified target pairing for each affected declaration. Supply their manifests together to `stage-mount-backup` and complete the corresponding `recover-mounts` operations. On a deferred boot, the topology progress log includes the first mount error when one was reported.

If creating a second alias returned `recovery-required` before the operation was recorded, retry the original request with its original operation ID against the same operation journal after recovery. Verify the acknowledged file through both aliases after a cold restart.

An installation started with `--no-tls` keeps its zone operation journal and deletion registry in its local root. A TLS founder keeps them in the control zone. When the same Node enables TLS and votes in the control zone, each TLS start copies the records its root holds and the control zone lacks before the Node serves zone operations, so `GetZoneOperation` returns the original receipts and earlier deletions stay in force. Where both hold an operation, the control zone's record stands. One exception: a pending operation takes a completion the root recorded for the same request, unless it is a create or join that does not name this Node as its member. A refusal recorded by the root is not taken. The root keeps its records, so the Node can return to `--no-tls`; operations recorded under TLS are not visible while it runs that way. A Node that enrolls into an existing cluster keeps its earlier operations private. The offline replica recovery command reads only the control zone's deletion registry, so start the Node once with TLS before using it. The mount recovery commands require the working Node's TLS identity.

A Node keeps every Raft store in the format rc.23 reads until it is started with `--allow-storage-upgrade` (`NEXUS_ALLOW_STORAGE_UPGRADE=true`; the witness binary reads the variable). Both refuse to start on a value that is neither a yes nor a no. The option covers the offline commands as well: without it, `enroll-mount-target`, `recover-mounts` and any other command that would take a store of a flat installation out of that format are refused. Without it the Node creates directories, compares versions, mounts zones and deletes zones the way rc.23 does, and rc.23 can reopen the home. Every store in a `--node-home` installation may leave that format without the option, because rc.23 cannot open a managed home, and so may a store that has already left it. A zone takes up a newer format only when every member can read it, witnesses included. Members of this release are asked before any store changes, so a member without the option stops the change for all of them. A member that still runs rc.23 cannot be asked: stores of members with the option can be prepared before it refuses, and they stay prepared. Until every member can follow, creates in that zone use the released commands, also on a member that may upgrade. Mounts follow the Node that serves the request. A Node without the option mounts and unmounts flat, as rc.23 does, between stores that are in the released format. A Node with it asks for an owned mount, as this release always has, and the request fails while a member of either zone runs rc.23 or lacks the option; repeat it once every member has the option. On a Node without the option, a mount that would need one zone in the newer form and the other in the released form is refused and names the store it would have to change. The option is read at start and is not recorded, so removing it does not return a store to the released format. There is no downgrade: rc.23 refuses a store that requires a newer reader with `unsupported Raft log-boundary format`. Keep a verified backup taken before the first start with the option. Allow the upgrade on TLS installations. A zone that owns mounts or holds file versions prepares a new member's store over an authenticated Node channel, so a `--no-tls` zone in that state refuses the join and says that it needs TLS.

Recovery verifies each original route even when the historical reference count is low. Initial enrollment requires the original voting member, a quorum and preparation of the current members for the required readers. The working node must host the parent, target and deletion registry. Recovery confirms the deletion record for each distinct zone through the control quorum and checks any recorded deletion against the working replica. Restore the original control replica and its quorum if the registry is unavailable. For a new enrollment or an unsettled adoption, a verified original voter can ask the current leader for a normal Raft leadership transfer. The leader catches up the requesting voter before handing off. Writes to that group can pause briefly during the election. Reading back a completed grant uses the existing quorum and preserves leadership. Each target grant and parent publication is confirmed through the appropriate group. After an interruption, run `recover-mounts` on the same working databases with the same manifest and UUID. Keeping the current working files preserves every election and committed grant, including an election that completed before the first enrollment. A successful JSON result maps each path to its committed generation. For a previously enrolled intermediate parent, supply its incoming target UUID with `--parent-target-id`. Validate the original operation receipts and reads through every recovered path before serving users.

A stopped audit opens the source databases read-only. After an unclean shutdown, it can need temporary disk space to recover a private copy of a database. Stop the daemon before inspecting its files.

Existing mount reconciliation and populated-volume migration remain under design. A freshly executed `ZoneCreate` confirms the addressed data group through a Raft quorum. When the group has a physical UUID, the receipt includes it in the human-readable evidence. The original operation ID retrieves the same receipt from the control journal, including while the data quorum is offline. A fresh request against an existing volume needs that volume’s quorum and stays pending if confirmation times out. Older servers accept unknown protobuf fields on `ZoneCreate` and can return `CREATED` for an ordinary zone. For a managed parent and target, `ZoneMount` binds its operation ID to the physical parent and target. The parent publishes the alias after the target quorum confirms its grant. `ZoneUnmount` captures the selected path generation. A target quorum outage can leave either request pending. Query `GetZoneOperation` or repeat the same request with its original ID. A completed receipt includes the target link count observed for that operation, even after the path is reused. An unmount that selects no mount is recorded as a refusal. Replaying its operation ID preserves that refusal if the path is later mounted.

A shared-journal `ZoneCreate` or `ZoneJoin` selects its executing member when it claims the operation ID. A client can query the ID from any ingress. To retry a pending mutation, address the original member. After it completes, every ingress can replay the same receipt. This applies even when two members host independent volumes with the same zone name. An older service can inspect a pending claim but cannot execute the member-scoped request. During that interval it shows the member-specific fingerprint. Its ordinary receipt replay works after completion. Pending membership records written before the member was recorded require reconciliation with the original deployment. Private-root operations remain confined to their owning node.

A new `ZoneDeprovision` takes the form that the serving Node's store of the zone allows. A Node that keeps that store in the released format deletes the zone as rc.23 does: it records a deletion for every replica in that format that was created before it, asks each member it can reach to drop its replica, and removes its own. rc.23 reads that record and replays its receipt. A member that was not reached removes its replica from the control zone's deletion registry, within a minute while it runs and at its start otherwise; a `--no-tls` installation keeps that registry on each Node, so there the member has to be reached. The released record leaves in place a replica whose store is prepared for owned mounts. The Node therefore asks the other members first and returns `RecoveryRequired`, before claiming the request ID, while one of them reports such a store; that zone takes the retirement form below once every member may upgrade. A member that cannot be connected to is not asked and the deletion proceeds, as under rc.23. If that member's store was prepared, its replica stays without a quorum until `ZoneRemoveReplica` removes it there. A member that is connected to and fails to report its store returns `Unavailable`, also before the request ID is claimed, and the same request can be retried. The released form relies on the target's reference count as rc.23 does, so it also deletes a target whose remaining original mount is on an offline parent that the count missed. A Node whose store of the zone has left the released format, or that may take it out, requires a retirement decision committed by the target group for its physical mount identity. The control group records that decision before teardown. On such a Node a flat target with a zero count returns `RecoveryRequired` before claiming the request ID. A parent can be offline with an original mount that the target count missed. The operator can reuse the ID after reference enrollment. Previously published deletions retain their original replay semantics. An older operator service can still accept a flat count. Upgrade all operator endpoints before enabling retirement. An earlier subtree share could also publish an alias while its target was offline, even when that target had a grant ledger. For a target exposed to such a writer, preserve the target and all original parent stores, including disconnected parents. Retirement requires evidence that every publisher now uses the grant protocol and that all historical aliases have been reconciled.

Before taking a new operator mount or unmount request, a parent without a recorded namespace identity checks its committed directory entries. If an existing mount needs enrollment, the request returns `RecoveryRequired` with the mount path and leaves the operation ID available for retry. A request already in the operation journal resumes from its recorded selection.

Owner-local mounts on an existing flat target and on a newly founded managed target are both release criteria. On the flat target, existing aliases must keep their references through migration and replay. A flat target stores a scalar count. Its boot reconciler raises the count to the number of declared mounts. If a runtime mount already contributes one reference, declaring one more alias to that target can leave two surviving paths with a count of one. Migration needs evidence for each original reference and its parent. The scalar alone cannot establish that all parents have been found. On the managed target, the group’s committed format determines which readers the learner needs. The joining disk supplies evidence of its own reader preparation. Admission must bind that evidence to the intended member and role before the current leader submits the Raft membership change.

For a managed data zone, an owner starts its local `ZoneJoin` as a learner. This opens the selected store with an empty Raft configuration. A cluster Node requests admission at the leader while that store is available. If the controller tried before the owner selected the zone, it can repeat its request. The leader asks the exact authenticated learner to prepare the required on-disk readers. The controller must receive the preparation receipt even when the learner reports the reader in its status. Disk preparation can survive a cold restart before Raft membership is committed. The owner's successful join receipt confirms the applied learner membership.

The cluster Node controls the membership decision. Preparing a selected data learner can use its signed replication identity. Voters, reserved zones and groups using the Node-only control transport require the exact Node role. The leader rechecks its configuration and transport before it submits a member or data format change.

A signed data learner mounts its fixed local root through `ApplyPrivateRootMount`. The target voter takes the replica ID from the authenticated connection, checks its current data-group membership, and contacts that exact owner over a replica-only TLS channel. The owner confirms its committed queue head at a quorum read of the private root. The target voter rechecks the original term and configuration at submission. Certificate renewal for the same allocated replica preserves its grants. A replacement storage allocation receives a different reserved ID.

The first confirmed private transfer selects the private-mount reader through Raft after each configured full member has prepared its own disk. Preparation requires upgraded readers on all of those members, including learners. A failed first attempt can leave an individual disk requiring the new binary. The existing group can continue using the previous target ledger until the selection commits. Subsequent transfers use the elected voter's normal majority. The target indexes both its grant and its last transfer by the allocated replica and the private parent incarnation. Shared-parent records retain their existing keys. Retrying a private transfer reads the receipt from its original allocation. Settling one owner's release cannot change another owner's grant.

The local log boundary and the compacted group selection use a versioned, two-byte reader set when a wider capability is needed. Earlier reader sets retain their byte encoding. Cold reopen, snapshot installation and admission apply the same committed requirement. An old member that cannot acknowledge the new capability prevents its selection.


An ingress that hosts both zone groups can accept the request as a learner. Routing through a remote parent voter requires Node mTLS, a shared control journal, and sufficiently current readers on the parent members. A learner may need to catch up before its confirmed read can return the outcome.

For a kernel unlink of a managed mount, the ingress checks the caller's write permission and selects the physical parent, path and generation through a quorum read. When the ingress is a learner, the elected parent obtains that selection from the live call over Node mTLS. The call ID exists only in memory. Once the parent accepts the release, its Raft queue survives a client disconnect or restart. The target commits its decision and the parent records the matching receipt. The ingress reports success after applying settlement for the selected generation. A later mount at the same path keeps its own grant.

If the parent leader does not host the target, a parent member that also hosts the target can confirm the queued transfer. Recovery rediscovers that member from the current parent membership. A target outage can therefore leave the directory visible on the parent while release of the target reference remains pending.

#### Qualifying a native source replacement

Changing the directory behind a connector can leave its entire configuration identical. A peer can finish reading directory A after the mount has selected B and returned to A. The old read may return its captured bytes. Publishing a new shared index row requires the data zone to compare the selection revision captured by that read with the current selection, check the destination and its reservations, and commit the result together. A successful create must survive snapshot transfer and reopen. A previously published row also needs provenance so a later selection can replace its observations while preserving files authored through the VFS.

The storage comparison can be exercised independently with the `reselecting_the_same_owner_image` test in `test_protected_zone_metadata`. Protected records already compare a revision during apply and preserve it in the snapshot. Their permanent per-file enrollment in a fixed-local zone also changes who may write that file. Shared native directory discovery needs to admit previously unknown names in a managed zone and preserve ordinary file writes.

The data-zone qualification exercises an installation independently of the public mount. Its address is the exporting member and a canonical root within that data zone. A committed selection has an applied revision and a caller-generated operation ID. Repeating the current selection returns its receipt. A change compares the previous selection during apply. A retired installation retains its revision until its last catalog rows are reclaimed. Removing that selection advances a single data-zone revision for vacant roots in the same transaction. A first-time installation compares the revision it read for the empty root. An unrelated retirement can require the current mount operation to read again. A superseded mount drops its request. Existing installations continue to compare their own revisions. A lost transport reply can be reconciled by reading the current selection through the leader.

Each discovery names that selection and a child. The data zone accepts directories or a file’s backend-relative name and size. It checks the selection, the authored namespace including intervening mount declarations, and path reservations in the same transaction that inserts the catalog entry. A second discovery returns the existing entry. Files from two exporters at the same zone path have separate source records. Each selection has its own key range, so switching the source immediately hides the old range. A reclamation command releases at most 64 old entries per commit; repeating it advances from the first remaining key. After a retired root is fully reclaimed, even a delayed first-time installation must obtain a fresh revision before it can select that root. A zone with no remaining exports retains one eight-byte vacancy revision.

The qualification uses the v7 file-reader handshake, durable log boundary and snapshot format. Only a zone whose complete membership qualified for this format can accept these commands. A quorum read of an exact canonical root returns its attached members and installation revisions from one contiguous range in the data zone. Detach removes that member from the result. An attached native source prevents the zone from activating replicated-body publication. A read or stat of an externally managed regular file uses the same registered sources at either endpoint. A single matching file supplies its contents. If two sources claim the name, the operation reports a conflict. A file and directory at the same name also conflict. Directories of the same name can be listed together. When a registered disk is unreachable the shared lookup reports an error, since that disk may also hold the file. Removing one of two namesakes from its reachable disk makes the other file readable at either endpoint. Mount installation, cleanup scheduling and conversion of a populated native source remain open.

An agent can use `ReadFromDevice` at either endpoint to read an external file from a particular Node. Supply the exporting Node's data-zone member ID and one or more visible paths. An authorized caller can obtain the ID from `GetRuntimeCapabilities.node_id` on that Node. Each path keeps the caller's grants and resolves against the installation currently registered for that path and member. Only the selected disk is contacted for file observations. A reachable source can confirm absence. Loss of that source returns an error, even if another disk has the same name. An unregistered device or a path owned by the VFS namespace cannot supply a native file through this operation. The endpoint holds the file's data zone: a path it reaches through a published mount on another member is refused as an invalid path. Each range in the request receives its own result in input order. An older server returns gRPC UNIMPLEMENTED for the method.

```sh
cargo test --locked -p nexus-cluster --test file_publication native_export_reselection
```

The process tests build the local connector from a Nexus checkout and load it through the daemon's signature check. With Rust and protoc installed, set `NEXUS_TEST_NEXUS_SOURCE` to the absolute path of that checkout and run the following in the Nexus VFS checkout. To qualify a previously built connector, supply its absolute library path in `NEXUS_TEST_LOCAL_CONNECTOR`.

```sh
cargo test --locked -p nexus-cluster --features driver-cas-local --test founder_resume_founds_declared_topology volumes:: -- --ignored
cargo test --locked -p nexus-cluster --features driver-cas-local --test owned_wal_storage returning_to_a_disk
```

The first suite starts fresh daemons, swaps directories and inspects the closed zone database. The second holds a peer read across A → B → A, compares both read results and opens a separate database restored from the data zone's snapshot.

### 6.3 Peer Discovery: No Custom DNS

Standard OS DNS + bootstrap + Raft membership exchange covers all scenarios.

| Layer | Mechanism | When |
|-------|-----------|------|
| Bootstrap | `NEXUS_BOOTSTRAP_NEW=1` (founder) or JoinZone RPC against `NEXUS_PEERS` (joiner) | First cluster formation |
| First contact | OS DNS (hostname → IP) | JoinZone against a seed `host:port` |
| After join | Leader snapshot installs authoritative `ConfState` and member addresses | After AddNode commits |
| Ongoing | Raft `ConfChange` and member-address records | Automatic membership and address propagation |

Path resolution across zones is **all local** (~5us per hop) because mounting = Voter = full local replica. No network hops on the read path.

#### 6.3.1 Bootstrap

Etcd / TiKV-style opaque IDs + leader-driven `AddNode`.

Automatic enrollment and the explicit `enroll` command certify the same Node ID
that daemon startup loads from the data directory. A node generates its own key
and sends JoinCluster a CSR for it; the founder certifies that key for the
token-authorized Node ID, so no private key crosses the enrollment channel.
Restart retains the issued certificate and Raft membership. Startup verifies the
certificate's Node ID before opening zone storage. The operator renews a
mismatched or expired certificate with `enroll <founder-address> <join-token>`
using the existing data directory; the persisted Node ID and consensus state
remain authoritative. For a rolling upgrade, renew mismatched certificates on
the sending nodes before updating receivers that enforce the
certificate-to-sender binding.

Node certificates live 90 days and renew themselves. The daemon checks its leaf
at start and hourly (plus up to 15 minutes of jitter); once less than a third of
the lifetime remains it generates a new key and calls `RenewNodeCertificate`
with a CSR, authenticated by its current leaf. The CA holder alone signs, taking
the Node ID and zone from that leaf — current, chained to the cluster CA, not
revoked — and only the public key from the CSR. A node finds the CA holder
exactly as an agent mint does: its own daemon first (the founder answers itself
over loopback), then its seed peers; a node that does not hold the CA says so
and the next candidate is asked. The daemon replaces `node.pem` and
`node-key.pem` as a pair (staged, then published; an interrupted publication is
completed or discarded at the next boot) and installs the new identity live: new
handshakes to its gRPC server present it, pooled Raft clients reconnect with it,
and every other outbound client of the node identity is handed it, with no
restart. `nexusd-cluster renew-certificate` asks the running daemon to do the
same renewal now. An expired leaf can no longer authenticate a renewal; it needs
`enroll`. An operator grant binds the Node identity the certificate names, never
one leaf, so renewals keep it valid.

Every certificate opens its validity window up to one minute before the issuer's
clock (at most a quarter of its lifetime), so a node whose clock trails its
issuer's boots on a fresh certificate while verification stays exact.
`nexusd-cluster doctor --data-dir <dir>` reports the certificate's Node identity
against the persisted Node ID, its validity window and its CA: a mismatched or
expired certificate names `enroll` as the remedy, and one expiring within 14
days — its automatic renewal has been failing — names `renew-certificate`.

- **Identity** — `node_id` is an opaque random `u64` minted at first daemon boot, persisted as an eight-byte big-endian value in the host directory’s `.node_id`.  Decoupling identity from hostname lets a wiped follower rejoin under a fresh ID; the leader's `Progress[new_id]` is created with `matched=0` by `AddNode`, so the first heartbeat carries `m.commit=0` — within `RaftLog::commit_to`'s safe range on a fresh follower (`last_index=0`).  Pinned by [`test_handle_heartbeat_on_empty_follower_with_stale_commit_panics`](../../rust/raft/src/raft/storage.rs).  `<NEXUS_DATA_DIR>` wipe MUST rotate `node_id` — reusing the old id against a leader that still remembers `Progress[old_id].matched > 0` trips exactly this panic (heartbeat commit lands above the fresh follower's `last_index=0`).
- **Seed addresses** — `NEXUS_PEERS` (or `--peers`) lists `"host:port"` addresses of OTHER nodes.  Seeds are RPC targets: JoinZone, DiscoverZones and member-address self-registration dial them.  An operator's `ZoneJoin` asks the seeds first and then the members of the control zone, each address once: the node that founded its cluster has no seed, and a seed holds only the zones it is a member of, so the member that holds the zone is found among the cluster's members, as a mount finds the member that holds its target.  Peer `node_id` is opaque, random per boot, and never carried in a seed.  Seeds persist at node-bound `identity.json` (Windows `%LOCALAPPDATA%\Nexus\identity.json`, macOS `~/Library/Application Support/Nexus/identity.json`, Linux `$XDG_DATA_HOME/nexus/identity.json`) so a cache-cleaner removing `<NEXUS_DATA_DIR>` does not force the operator to re-specify `--peers` on next boot.  Boot merges CLI/env peers with identity's persisted `peers[]` and rewrites identity monotonically when the CLI set widens.  Self joins the cluster through `create_zone(self)` (founder) or `AddNode(self)` on the leader (joiner).  A self-entry in the merged list is excluded with a warning.  `ConfState` lives in raft storage and is mutated only by `ConfChange` (AddNode / RemoveNode) driven by JoinZone.
- **Member addresses** — every zone member's dial address is a record in that zone's replicated state machine, written by the committed membership change that adds the member and by the member's own self-registration, and deleted by RemoveNode.  The transport peer map is derived from those records plus the `sender_address` of authenticated inbound messages; a restarted node therefore reaches every member its ConfState names.  See [Member addresses](member-address.md).

- **Advertise address — `--advertise-addr` decoupled from `--hostname`** — `--hostname` / `NEXUS_HOSTNAME` is the display label only (ZoneManager registry + TLS cert SANs).  The reachable network endpoint this node broadcasts to peers as `StepMessage.sender_address` comes from `--advertise-addr` / `NEXUS_ADVERTISE_ADDR` instead, defaulting to `<hostname>:<bind_port>` for backward compatibility.  Cross-machine federation over overlay networks (Tailscale, WireGuard, VPN) MUST pin `--advertise-addr` to the overlay IP — the OS hostname does not resolve through the overlay, so the joiner's initial `JoinZone` RPC succeeds (the caller passed the peer addr directly) but subsequent raft heartbeats / log replication target `http://<peer-hostname>:2126` and fail at the DNS layer, surfacing minutes later as silent "ConfState install timeout". Boot logs a warning when the resolved advertise address looks unreachable (`0.0.0.0:*`, loopback with peers, or bare hostname with peers configured on a remote machine) so the misconfiguration surfaces immediately rather than after long timeouts.
- **Boot action** — the operator declares *role*, not *mode*: `--cluster-init` (+ `--accept-enrollments`) to found, `--peers` (+ `--token`) to join, and the two are mutually exclusive at boot. The daemon derives the action from `(data_dir state, identity, --peers, --cluster-init)` and dispatches through [`plan_boot_action`](../../rust/raft/src/bootstrap.rs); misconfiguration surfaces before the gRPC server starts rather than as a silent stall later. There is no mode flag to set — `--bootstrap-mode` / `NEXUS_BOOTSTRAP_MODE` were deleted in S3 Phase G, and `nexusd-cluster` now refuses to boot if the retired env var is still set rather than ignoring it.

  | Mode | Required state | Required flags | Forbidden flags | Bootstrap dispatch |
  |------|---------------|----------------|-----------------|---------------------|
  | `static` | Empty data dir | `NEXUS_BOOTSTRAP_NEW=1` (founder) | `NEXUS_PEERS` non-empty (root is per-node SOLO — see below) | Founder: `create_zone("root")` 1-voter |
  | `dynamic` | Empty data dir | — | `NEXUS_BOOTSTRAP_NEW`, `NEXUS_PEERS` | Daemon comes up rootless; runtime API (`nexusd-cluster share`/`join`, Python `federation_create_zone`) drives zone formation |
  | `restart` | Data dir holds `<dir>/root/raft/` | — | `NEXUS_BOOTSTRAP_NEW`, `NEXUS_PEERS` | Resume from persisted ConfState — state on disk is the SSOT, env flags would be ambiguous |

- **Root is per-node SOLO** — every nexus daemon owns its OWN 1-voter `root` zone.  Federation between independent nodes happens through NAMED zones (e.g. `sharedzone`), joined via the `nexusd-cluster join` sidecar — NEVER by adding another node into a peer's root cluster.  `NEXUS_PEERS` is reserved for in-cluster transport seeding; setting it at boot time on a fresh data dir is rejected with a clear error (`bootstrap_or_join_zone` SOLO-invariant gate) so the operator-facing misconfig "I want to federate with `<peer>`, so I set `NEXUS_PEERS=<peer>`" surfaces at boot rather than cascading through ConfChange / heartbeat / cross-federation pollution.  HA scenarios use named zones: 3 nodes wanting shared data create + join `dc1-namespace`; their per-node roots stay independent.  Pinned by [the root-zone SOLO contract tests](../../rust/raft/tests/test_root_zone_solo_contract.rs).

- **`nexusd-cluster join` auto-bootstraps the parent zone** — the join sidecar writes a DT_MOUNT entry into `<parent_zone>` (defaults to root) to stitch the remote zone into local namespace at `<local_path>`.  That DT_MOUNT propose lands in the parent zone's raft log, so the parent zone MUST be loaded locally before the mount step.  Pre-this-contract behaviour assumed the operator had bootstrapped the parent zone via a prior step (a prior `nexusd-cluster` boot that founded the parent zone, then `join`); the sidecar would silently no-op on the mount propose when called against a fresh data dir, producing an empty `<local_path>` namespace and the "wire_mount: root zone not loaded — distributed locks NOT installed" warn that wedged the Mac↔Win cc-tasks-share L1 smoke.  The sidecar now SOLO-bootstraps the parent zone (empty peers, matching the per-node SOLO contract above) when `<data_dir>/<parent_zone>/raft/` is missing — idempotent (no-op when the zone already exists), so the join CLI runs end-to-end against a brand-new data dir without an operator pre-step.

- **`join <peer_addr>` — `host:port` is the ONLY accepted form** — operators DO NOT sync opaque `node_id` between peers.  `nexusd-cluster join 100.64.0.27:2126 sharedzone /shared` is the shape; the joiner's JoinZone carries its advertise address, which the leader's `AddLearnerNode` / `AddNode` records as the joiner's member address, and the joiner replicates every member's record with the zone.  The `<id>@host:port` form is rejected at parse time with a message pointing at the bare form (see `PeerAddress::parse_operator_addr`).  Operational implication: cross-peer coordination for `join` reduces to sharing the leader's TCP endpoint plus the zone name, matching the Docker Swarm `docker swarm join <addr>` / Consul `consul join <addr>` UX curve.

- **Wipe-rejoin** — wiping `<NEXUS_DATA_DIR>` mints a fresh `node_id` on the next boot; the daemon JoinZones, the leader commits `AddNode(new_id)`.  The seed addresses in `identity.json` survive, so `--peers` does not need re-specifying at wipe-rejoin.  Identity-and-data-dir both wiped is equivalent to a first-time install; identity survives and data_dir wiped is the routine cache-loss recovery.

##### S3 完全体 — Unified bring-up decision layer

The daemon reads `(identity.peers, --peers, NEXUS_CLUSTER_INIT)` at boot and dispatches deterministically via [`nexus_raft::bootstrap::plan_boot_action`](../../rust/raft/src/bootstrap.rs).  Six-row matrix; two rows fail loud (both-founder / ambiguous-fresh-founder), three rows drive the pre-refactor primitives (`bootstrap_static_async` for the founder, `bootstrap_or_join_zone` for the joiner), one row is a no-op.  Replaces three separate operator ceremonies (daemon founder, daemon joiner, offline `join` sidecar) with one command.

| # | `identity.peers` | CLI `--peers` | `NEXUS_CLUSTER_INIT` | Action |
|---|---|---|---|---|
| 0 | any       | any       | any     | `Resume` — `data_dir` already holds state; flags are advisory |
| 1 | empty     | empty     | set     | `StaticFounder` — auto-create SOLO |
| 2 | empty     | empty     | unset   | `StaticFounder` with EMPTY zones/mounts/peers — founds its own `root` and nothing else |
| 3 | empty     | non-empty | unset   | `JoinFederationZones` — joiner (fresh) |
| 4 | non-empty | any       | unset   | `JoinFederationZones` — joiner (return) |
| 5 | non-empty | any       | set     | `FailLoud` — split-brain trap |
| 6 | empty     | non-empty | set     | `FailLoud` — ambiguous |

Row 0 is checked first and short-circuits the rest. Row 2 is NOT a separate
variant and NOT a "no zone" boot: `root` is the node's own SOLO one-voter group
and the kernel owns it unconditionally, so everything raft-backed has a home
whether or not the operator ever federates — DT_MOUNT entries, the share
registry, WAL streams and pipes, credential records. It costs a local redb and
a tick loop; it does NOT put file syscalls through consensus (`/` keeps its
local metastore), so the hot path is unaffected.

##### S3 Phase B — Identity carries per-zone role intent

`identity.json`'s `zones` array (see [`Identity`](../../rust/raft/src/identity.rs)) records each zone this node participates in, written when the zone is set up here:

- `zone_id` — the zone this node participates in
- `as_role` — the role this node asked for at join (`voter` / `learner`)

Boot dispatch consumes this: matrix row 4 (returning joiner) becomes `JoinFederationZones { zones: identity.zones[*].zone_id }` with each zone's `as_role`, dialing CLI `--peers`, else `identity.peers`.  Member addresses live in each zone's replicated state, not in `identity.json`.

Coverage today (S3 Phase A + B + C-lite + D + F + G):
- **Learner wipe-rejoin — auto-heals** under the existing rotate-on-wipe rule.  Wiped learner boots with fresh `node_id`, `plan_boot_action` returns `JoinFederationZones{zones=[…]}` from identity, `bootstrap_or_join_zone` sends JoinZone as learner.  The AddLearnerNode ConfChange on the leader does NOT require the wiped node's ack (learners never count toward quorum), so it commits with just the live voter side.  Old learner id lingers in ConfState as a ghost (harmless — no quorum contribution).
- **Voter wipe-rejoin — genuinely NOT covered by S3 A-G.**  Correcting an earlier over-claim in this memo (2026-07-05): the claim "cluster expands to `[A, B_old_ghost, B_new]` and quorum stays 2-of-3" was **wrong**.  Reaching a 3-voter state requires committing `AddNode(B_new)`, and that ConfChange needs a quorum of the CURRENT voters `[A, B_old]`.  With B_old dead post-wipe, A alone is 1-of-2 — no majority — the AddNode cannot commit and the cluster wedges.
  * **`remove-voter` (Phase C-lite) does not rescue this case either** — RemoveNode(B_old) is also a ConfChange requiring the same broken quorum.  The tool is useful for pruning dead voters when quorum IS intact (e.g., healthy 3-voter cluster where one dies → RemoveNode commits via A + C without B's ack).
  * **Operator escape hatch for a wedged 2-voter cluster is external state surgery** — restore from backup, or delete the failed node's data on the surviving side and re-form as SOLO founder (loses uncommitted state but recovers the cluster).
- **Ghost cleanup on healthy 3+-voter clusters** — `nexusd-cluster remove-voter <peer> <zone> --target <old_id>` prunes a genuinely-dead voter when quorum is intact.  Straight `RemoveNode` ConfChange through raft-rs's public API; no protocol surgery.
- For bidirectional clients, choose the voting quorum by the failures the deployment must survive (see §6.2). With one voter and several learners, every authorized client can submit a write while the voter is reachable. With three independent voters, a connected majority can commit after one voter goes offline.

##### S3 Phase C — Same-id wipe recovery (deferred design)

The current implementation (S3 Phase A + B + Phase C-lite) uses **rotate-on-wipe**: every wiped daemon mints a fresh `node_id`.  That preserves the `RaftLog::commit_to` safety invariant (`commit = min(Progress[peer].matched, leader_committed)` starts at 0 for freshly added peers) and allows both learner and voter wipe-rejoin without protocol changes.  Cluster hygiene (dropping the ghost id from `ConfState`) is an operator-triggered `RemoveVoter` RPC.

The one property rotate-on-wipe does NOT deliver is **stable node identity across wipes** — useful for tracing, cross-machine correlation, and Task #69's "same node_id across wipe cycles" property.  Delivering that requires reusing the id after a wipe.  The membership side of a same-id return is in place: a node that holds no store of a zone its id began takes no Raft message for the zone, and its next join has the leader commit `RemoveNode(id)` before the id is admitted again, so the leader's `Progress` for it starts at zero ([A zone store lost under a kept node id](#a-zone-store-lost-under-a-kept-node-id)).  What a wipe removes today is the identity the node would return under:

1. **Move `.node_id` into `identity.json`** — schema v3 adds `pub node_id: Option<u64>`.  A wiped node reboots with the SAME id (identity survives).
2. **Keep the record of the zones begun under the id beside it** — `.zones` lies in the data directory, and that record is what tells a return under the id from a first join.

Both move together, in a dedicated PR.

Cross-refs (raft-rs 0.7 source at `~/.cargo/registry/src/index.crates.io-*/raft-0.7.0/src/`): `commit_to` invariant at `raft_log.rs:286`; leader-side heartbeat commit computation at `raft.rs:868`; `ProgressTracker::apply_conf` drop+insert at `tracker.rs:370` and `Progress::new` matched-zero init at `tracker/progress.rs:60-72`.

##### Diagnosing a peer that cannot be reached

Earned during a Win↔Mac bring-up, where the joining side spent a round trip on
two wrong hypotheses because the right evidence only exists on the other machine.

**`timeout` and `refused` are different findings, and the difference is the
first thing to establish.** `Connection refused` means the filter let the SYN
through and nothing was listening — a dead or wrong-port daemon. A `timeout`
with no RST means the packet was dropped — a firewall or overlay ACL. Reaching
for the wrong half of that split is most of the wasted time.

**From the far side, "the process is gone" and "the daemon bound the wrong
address" are the SAME signature**: ICMP answers (the host IP stack is alive),
TCP times out, no RST. Neither `tailscale ping --icmp` nor `--tsmp` distinguishes
them, because both are answered by `tailscaled`, not by the daemon. So the
machine that OWNS the daemon has to produce two facts before the remote side
hypothesises anything:

```sh
# is it alive, and what did it actually bind?
netstat -ano | grep -E ':2126|:2127'    # want 0.0.0.0:2126, not 127.0.0.1:2126
```

A daemon started from a shell can also be reaped with that shell — on Windows a
detached `Start-Process` is still subject to the parent's job object, which
silently kills it with an empty stderr and a last log line that reads like a
healthy boot. Launch anything that must outlive the session from the Task
Scheduler (or an equivalent service manager) rather than a shell.

**Windows: a per-program Block rule beats a port Allow rule.** Windows
accumulates one inbound rule per *binary path*, so a daemon that is reachable
from one location becomes silently unreachable after it is rebuilt or unpacked
somewhere else — the port rule still says Allow, and a Block for the new path
wins. Check both before blaming the network:

```powershell
Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True |
  ForEach-Object { $_ | Get-NetFirewallApplicationFilter } |
  Where-Object Program -match 'nexusd'
```

The enrollment listener needs its own inbound opening: it rides a fixed offset
above the data-plane port, so allowing `2126` alone leaves `2127` closed and
enrollment hangs rather than failing. Scope that opening to the overlay range
(`100.64.0.0/10` for Tailscale) — the listener is plaintext by design and its
safety argument is that it only rides the encrypted overlay.

##### Witness

The standalone witness binary derives `node_id = hostname_to_node_id(hostname)` (SHA-256 of hostname).  Witnesses live at well-known addresses, so binding identity to hostname is sufficient for them.  A witness never founds a zone: it joins each boot zone (root and `NEXUS_FEDERATION_ZONES`) on its own through JoinZone against `NEXUS_PEERS`, resumes a zone it holds on disk from its stored ConfState, and opens any other zone when a member's message reaches it.

A witness reports the highest committed index it has applied. Installing a snapshot advances that position even when no later entry arrives. A full application image must describe the same index as its Raft snapshot envelope. A witness can also install its native empty-body snapshot. After restart it recovers the installed position and applies the committed suffix. Newer entries already on disk remain pending until Raft commits them. A snapshot from a volume with Raft file publication requires a full managed member prepared for the file format. Members check this requirement before queuing a received snapshot and when opening stored state.

#### 6.3.2 Federation Control-Plane API Surface

The federation control plane has two layers; they are NOT shortcuts for each other and live at different trust boundaries.

| Operation | Syscall path (preferred) | RPC path (legacy / pending migration) | Notes |
|-----------|--------------------------|----------------------------------------|-------|
| **Create zone (mount-tied)** | `sys_setattr(path, DT_MOUNT, zone_id, source=None)` | `federation_create_zone(zone_id)` + `federation_mount(parent, path, zone)` | Syscall is the architectural target — service tier should always go through syscall. The two-step RPC pattern remains for legacy callers. |
| **Join zone (mount-tied)** | `sys_setattr(path, DT_MOUNT, zone_id, source="http://leader:2126")` | `federation_join(peer_addr, remote_path, local_path)` (share-registry-based) | Syscall covers raw cluster join via leader address; the RPC covers subtree share/join via the raft-replicated share registry — two distinct workflows. |
| **Release a mount** | `sys_unlink(mount_path)` | `ZoneUnmount` | Unlink removes the name from the parent. ZoneUnmount leaves a directory at the path. Both release the selected mount and preserve the target files. |
| **Remove zone (standalone)** | (no syscall — zone removal without a path has no filesystem analog) | — | Cluster-control plane only; the Python `federation_remove_zone` shortcut that occupied this cell has been deleted. |
| **Read replicated state** | `sys_read(path)` / `sys_stat(path)` / `sys_readdir(path)` | — | Filesystem syscalls reach federated zones via the mount table; no special federation API needed. |

The `_nr.federation_*` PyO3 shortcuts that used to sit beside these syscalls are GONE, along with the Python service tier that called them. The syscall column is the whole surface now.

Architectural principle: service tier (`@rpc_expose` methods in `nexus.server.rpc.services.*`) interacts with the kernel **only** through syscalls — same trust boundary as any external user. Direct PyO3 trait shortcuts collapse the boundary and make permission / audit / hook injection harder to reason about.

### 6.4 DT_MOUNT Entry Structure

```python
class DT_MOUNT:
    name: str               # Mount point name in parent directory
    entry_type: "DT_MOUNT"  # Alongside DT_DIR, DT_REG
    target_zone_id: str     # Target zone UUID (no address: Voter has local replica)
```

Mount shadows existing DT_DIR (NFS-compliant). DT_REG conflict rejected.
Zone lifecycle uses hard-link model with `i_links_count` (shared_ptr semantics).
Orphaned zones → `/nexus/trash/`, explicit `nexus zone destroy` to delete.

### 6.5 Inter-Zone Architecture

Zones are physically flat and isolated. The global namespace tree is an illusion of DT_MOUNT entries:

```
Physical (what Raft sees):              Logical (what users see):
  Zone_A: /, docs/, hr/                  /company/
  Zone_B: /, code/, design/                ├── engineering/ → [Zone_B]
  Zone_C: /, photos/                       └── ceo_wife/    → [Zone_C]
```

Mixed consistency: Zone A (EC), Zone B (SC) — each Raft group independent.

**Permissions**: Parent zone controls mount point visibility; target zone controls entry (ReBAC at boundary). **User-centric root**: Each user's `/` determined by zone registry scan — no complex ACL to hide upper directories.

### 6.6 Federation as Optional DI Subsystem

Federation is **NOT kernel**. NexusFS without federation degrades to remote mode (`nexus.connect()`) or standalone.

```
NexusFS (kernel)           Federation (optional subsystem)
NexusFilesystem (ABC)      — (inherently asymmetric)
NexusFS                    NexusFederation (orchestration)
MetastoreABC               ZoneManager (wraps gRPC client)
RaftMetadataStore          PyZoneManager (Rust/redb/Raft)
```

**API Privilege Levels**: File I/O (agents/users) → Federation ops (`share/join`) → Zone lifecycle (admin). Agents do NOT get mount/unmount APIs.

### 6.7 Cross-Node Read Paths — Two Modes, One Routing Pointer

A cross-node `sys_read` on a federated path resolves through one of two paths.  Both consult the same SSOT (`FileMetadata.last_writer_address`) so the metadata-driven fast path and the cold fan-out path stay aligned on which peer holds the bytes.

**Mode A — `try_remote_fetch` (metadata-driven fast path).**  The reader's local metastore has a `FileMetadata` entry for the path.  `last_writer_address` names the node that wrote it.  `sys_read` sends `ReadBlob(content_id)` directly to that peer; the peer's `BlobFetcher::read` path-routes through its own VFSRouter (CAS hash or backend path, opaque to the kernel) and returns bytes.  One round-trip, no peer enumeration.

This is the path Federation E2E's L1 cross-machine read uses: every `sys_write` carries `last_writer_address` set from the writer's `self_address`, so subsequent peer reads have a routing pointer baked in.

**Mode B — `zone_peers` fan-out (cold cross-node first read).**  There is no metadata yet — typical when a workflow writes bytes directly to host fs outside Nexus (Claude Code dropping `~/.claude/tasks/<n>.json`).  The reader's metastore miss falls through to its local backend (miss — bytes are on a peer's host fs); the kernel fans out via `DistributedCoordinator::zone_peers(zone_id)` and dials each non-self, non-witness peer's `BlobFetcher::read`.  The peer that hits its own backend serves the bytes and runs `observe_backend_content`, which:

  1. **Sets `last_writer_address = self_address`** on the synthesised metadata, materialising the routing pointer that Mode A consumes on every subsequent read.
  2. **Leaves `content_id` empty** — the substrate explicitly does not assume any local addressing scheme.  The reader-side path handles this by treating empty `content_id` as a "no local addressing key" signal and letting control flow fall through to `try_remote_fetch`, which uses the global VFS path as the peer fetch key (`unwrap_or(path)` fallback).

Cold fan-out cost is paid **once** per `(path, reader)` pair: the second read on the same path takes Mode A.

**Wiring invariants** (production failures here surface as `peer_count=0` empty fan-out or `FileNotFound` on metadata-present reads):

  * `RaftDistributedCoordinator::install_with_kernel` wires the kernel's `DistributedCoordinator` slot via `Kernel::set_distributed_coordinator(Arc::clone(self))`.  Without this, `kernel.distributed_coordinator().zone_peers(...)` returns `NoopDistributedCoordinator`'s default empty `Vec`, and Mode B's fan-out enumerates zero peers — silently broken regardless of how many peers ConfState actually contains.  Federation E2E (Mode A only) sails past this; cc-tasks-share (Mode B) is the canonical regression catcher.
  * `--mount-driver` attaches a backend to a hosted zone. If the zone is absent at boot, the daemon defers the attachment. A same-zone backend inherits the parent’s mounted subtree, including through an alias. Creating or joining a zone uses the normal mount or zone-management operation.
  * A driver mounted across a zone boundary serves the subtree named by that declaration, including its other public aliases on the same host. Removing or retargeting the declaring row detaches the disk. Cross-zone disk attachments on one host must have disjoint target subtrees. An active Raft file publisher serves the published version through every alias. The root zone owns a cross-zone declaration even when the boot filesystem stores its ordinary files locally. During adoption, a matching plain routing pointer in the boot store is removed after the root declaration is verified. A local pointer carrying independent file attributes requires reconciliation.
  * Driver mounts inside a federated zone inherit the federation mount's `Arc<dyn MetaStore>` via `MountOptions::with_metastore`.  Two `ZoneMetaStore` instances rooted at different mount points (one at `/<zone_id>` from `metastore_for_zone`, one at the federation's global path from `wire_mount_core::install_metastore`) translate the same VFS path to *different* state-machine keys — writes through one anchor live under keys reads through the other never look up.  Single SSOT eliminates that.

The Docker-compose cc-tasks-share E2E (`nexus:tests/e2e/docker/test_cc_tasks_share_e2e.py`) pins Mode B end-to-end against this invariant set; the cross-machine federation runbook (`nexus:docs/architecture/federation-cross-machine-runbook.html`) continues to pin Mode A as the L1 byte-exact target.

---

## 7. Extended Design Topics

### 7a. Write Performance (~30ms/op)

redb is ~0.014ms/op; 99.95% overhead is Python/NexusFS (CAS hash, cache invalidation, SQLAlchemy, permission checks, directory indexing). Future: batch API, async checks, redb-native metadata.

### 7b. Multi-Node Deployment

Full Node Docker image: single container runs `nexusd-cluster` (NexusFS + gRPC + ZoneConsensus + redb). Same image for dev and production; the compose files live in the `nexus` repo under `dockerfiles/`.

### 7c. Dragonfly Role Post-Raft

Redis deprecated → Dragonfly only. Distributed locks → Raft. Permission/Tiger caches, FileEvent pub/sub, UserSession → CacheStore (Dragonfly prod / In-Memory dev). Dragonfly is optional (NullCacheStore fallback).

### 7d. Cross-Zone 2PC (Plan B)

If atomic cross-zone writes needed: coordinator runs 2PC across zone leaders (prepare → commit). Plan A (nexus-to-nexus mount) covers most cases.

### 7e. Future Design Topics

Documented in `document-ai/notes/` discussions; brief summary for reference:

- **Microkernel extraction**: Kernel = local RPC router (VFS + IPC + Raft + Permission Gate). Storage/Timer/HTTP/Auth = user-mode drivers.
- **Memory/Cache tiering**: L0 kernel (redb ~50ns), L1 Dragonfly (~1ms), L2 PostgreSQL (~5ms). L0 stays in kernel; L1/L2 hot-pluggable.
- **Identity: PCB-based binding**: Immutable identity at process spawn. Progressive isolation: Host Process → Docker → Wasm.
- **Auth: Verify/Sign split**: Kernel = `verify_token()` ~50ns. Driver = `login()` ~50-500ms (DB + OAuth).
- **Container I/O monopoly**: `--network none`, single mount `/mnt/nexus`, `--read-only`.
- **Runtime hot-swapping**: Linux `modprobe`/`rmmod` semantics for drivers. Phases: Constructor DI → DriverRegistry → state migration.

### 7f. Federation Content CRUD: Implementation & Caveats

This section describes mounts that write file contents on the originating host and fetch them from that host on a peer read. For path-addressed files, keep the writer reachable at its recorded advertised address across restarts. Changing that address can leave Stat reporting the original version while Read still contacts the old endpoint. A zone initialized with `init-file-zone` serves its regular files from the Raft publication. A surviving single voter can reopen the same disk at a new endpoint and read the original version. [Writer address tracking](https://github.com/nexi-lab/nexus-vfs/issues/743).

#### Architecture Alignment: HDFS/GFS, Not UNIX ext4

Nexus's metadata/content separation (Metastore + ObjectStore) aligns with distributed filesystem
best practices, not traditional single-machine OS design:

| System | Metadata Plane | Content Plane | Separation |
|--------|---------------|---------------|------------|
| **HDFS** | NameNode (ClientProtocol) | DataNode (DataTransferProtocol) | Two independent RPC protocols |
| **GFS** | Master | ChunkServer | Two independent services |
| **Nexus** | Metastore (redb/Raft) | ObjectStore (CAS/S3/GCS) | Two independent pillar ABCs |
| Linux ext4 | inode | data blocks | Same driver (single machine) |

HDFS exposes metadata-only and content-only interfaces as **separate first-class protocols** at
the kernel primitive level — not just a convenience layer. Our Metastore + ObjectStore split
follows this same pattern. Consequences:
- `sys_write` orchestrates both planes (like HDFS DFSClient), but the planes are independent
- Cross-plane coordination (orphan cleanup) is async, not synchronous (see Caveat 4)
- Content never flows through the metadata plane (like HDFS: "user data never flows through NameNode")

Federation has two I/O planes. Both route through the ONE router; they differ in
what the router hands back.

| Plane | Mechanism |
|-------|-----------|
| **Metadata** | The mount carries `target_zone_id` + `target_subtree`; `VFSRouter::try_route` resolves to the target zone and the mount's per-zone `ZoneMetaStore` keys the entry raft-replicated. |
| **Content** | `RouteResult.backend_path` addresses bytes in the mount's backend. When metadata selects another byte host, `Kernel::try_remote_fetch` requests the canonical zone path from the recorded writer with `ReadZoneBlob`. |

**One rule for both.** `vfs_router::zone_relative_path(path, mount_point,
target_subtree)` is the single definition of where a path sits inside its zone,
and the metadata key and the content address are both derived from it. They were
once computed separately, and that is precisely how three prefixes mounted on one
zone came to alias each other while their metadata keys looked disjoint
(nexi-lab/nexus-vfs#361): the keys separated and the shared backend kept
colliding. A second implementation of this rule is the bug, not an optimization.

**A declared subtree is what lets ONE zone back SEVERAL mounts.** Stripping the
mount prefix alone maps `/agents/win-ai` and `/conversations/win-ai` to the same
place. The subtree is declared per mount (`add_federation_mount(..,
target_subtree, ..)`), never derived from the local mount path — two nodes may
mount one zone at different local paths and must still agree on its keys.

**Cross-node content fetch.** `try_remote_fetch` sends the owning zone and
its canonical backing path. The peer resolves that pair through its own mount
and metadata to obtain the backend's `content_id`. Peers can therefore publish
the same target subtree under different local path names.

**Zone-backed A2A mailboxes.** The mounted metadata store proposes directory
updates and WAL stream appends through Raft. A mailbox append needs a
committing majority. Callers of the Rust zone API can explicitly select
`Consistency::Ec` for ordinary metadata sets and deletes. Those calls
acknowledge a local write and replicate it asynchronously.
[Mounted metadata and streams](../rust/raft/src/zone_meta_store.rs) ·
[Rust zone API](../rust/raft/src/zone_handle.rs).

#### CAS Semantics in Federation

CAS stores each file as **one immutable blob keyed by SHA-256 hash**. "Modifying" a file (including `append()`) creates a **new blob with a new hash**. Properties: no partial reads, safe remote read (hash-verified), conflicts only at metadata level.

#### Caveat 1: Concurrent Multi-Node Write (Last-Writer-Wins)

Two nodes writing to the same path: Raft totally orders the two metadata proposals. Last committed write wins; losing node's CAS blob becomes orphaned (see Caveat 4).

**Mitigation**: `MetaStore::put_if_version(path, expected_version, ..)` provides OCC, returning a `PutIfVersionResult` carrying the `current_version` on mismatch. Because metadata is Raft-replicated every node sees the same version, so the check detects conflicts cluster-wide rather than per-node.

#### Caveat 2: Cross-Node Append = Full Read-Modify-Write

`append()` = `sys_read()` + concatenate + `sys_write()`. In federation, appending 1 byte to a 100MB file on another node transfers the entire file over the network, creates a new complete blob, and orphans the old blob.

Acceptable for v1: most federation is read-heavy; frequent cross-node appends are rare.

#### Caveat 3: Content Availability on Writer Node Failure

Content exists only on writer's CAS until another node reads it. Writer failure before any read ⇒ the read fails not-found. Future: eager replication, CacheStore L2, WAL read-repair.

#### Caveat 4: CAS Orphan Accumulation (Standard Pattern — Needs GC)

`sys_write` does NOT release old blobs on overwrite. This is **not a bug** — it follows the
HDFS/GFS standard pattern where metadata changes are synchronous and content cleanup is
asynchronous via background GC.

**HDFS/GFS precedent**:
- GFS (paper §4.4): delete renames file to hidden name; background scan removes metadata after 3 days;
  ChunkServer heartbeat reports chunks; Master identifies orphans and instructs deletion.
- HDFS: NameNode adds blocks to `invalidateBlocks` queue; DataNode heartbeat picks up delete commands;
  BlockManager periodically reconciles blocks against namespace references.

Both systems explicitly accept temporary orphans as a design choice. Synchronous cross-plane
cleanup (releasing content during metadata write) is NOT how distributed filesystems work.

**Nexus behavior**:
```
write("Hello")  → store(hash_A) on ObjectStore, metadata.put(etag=hash_A) on Metastore
write("World")  → store(hash_B) on ObjectStore, metadata.put(etag=hash_B) on Metastore
                   hash_A: no metadata reference, still in ObjectStore → orphan (temporary)
```

**Federation amplifies**: cross-node writes leave orphans on the original writer's ObjectStore.
The writing node's Raft follower receives metadata updates but does not trigger ObjectStore cleanup.

**Resolution: ContentGarbageCollector** (like HDFS BlockManager):
```
referenced_hashes = metastore.all_etags()          # metadata plane
existing_hashes   = objectstore.all_content_hashes() # content plane
orphans           = existing - referenced
for hash in orphans: objectstore.delete_content(hash) # async cleanup
```

Single-node GC is straightforward (scan local ObjectStore vs local Metastore).
Federation GC requires node-level reconciliation: each node scans its local ObjectStore
against the Raft-replicated Metastore to find locally-held orphans.

### 7g. Client Boot-Serving Invariant

`nexusd-cluster` opens its co-hosted VFS + raft gRPC port inside
`ZoneManager::with_node_id` (spawned by `open_zone_manager` in
`rust/profiles/cluster/src/lib.rs::run_daemon`), which happens BEFORE
`RaftDistributedCoordinator::install_with_kernel` runs its atomic
"install + catch up on past DT_MOUNT entries" pass. Concretely:

1. `open_zone_manager` — VFS routes + raft server go live (~seconds into boot)
2. `plan_boot_action` + `bootstrap_or_join_zone` — root zone reaches quorum
3. `install_with_kernel` — coordinator wired, DT_MOUNT replay walks every zone,
   `federation_client` + peer-blob fetcher bound to the kernel
4. `transport::transport_observer::install(&kernel)` — post-transport observability armed

**The port answers as soon as (1) completes.** A VFS request that arrives
before the declared topology is applied is held, for up to 60 seconds, and
refused if the node is not ready by then (`DataPlaneReady` in
`rust/transport/src/grpc.rs`). A write admitted earlier could land on the
parent mount's backend (typically `data_dir/root_fs/…`) instead of the
sub-mount's (typically `data_dir/<zone>/…`), where a read through the
sub-mount route does not find it.

**Readiness** is announced with the log line `VFS data plane ready` when the
root exists and every declared mount is applied. That is what a node decides
by itself, so a node cut off from the other members becomes ready and serves
every zone it leads.

**A zone's availability is answered by each operation.** A zone this node
only learns, or votes in with others, has no leader while those members are
unreachable, at boot and at any time after it. An operation that needs the
leader is answered unavailable within a bound, and is served again from the
moment the zone's voters elect, without a restart. Ahead of the readiness
line the node names each resident zone that has no leader (`serving without a
leader for this zone`, with the zone, its voter count and whether this node
votes in it). A client waits for readiness once and handles an unavailable
zone on every operation.

### 7j. DT_PIPE / DT_STREAM Federation Design

Both IPC primitives have Raft-replicated metadata but in-process heap data
(MemoryPipeBackend for DT_PIPE, StreamBuffer for DT_STREAM). Federation extends
IPC I/O transparently via origin-aware routing. DT_STREAM uses the same
`stream@host:port` pattern as DT_PIPE's `pipe@host:port`.

#### Metadata: `backend_name` Encoding

PipeManager embeds the creator node's advertise address in `backend_name`:

| Mode | `backend_name` | Meaning |
|------|---------------|---------|
| Single-node | `pipe` / `stream` | No origin, always local |
| Federated | `pipe@host:port` / `stream@host:port` | Origin node address for remote proxy |

#### Read/Write Routing

`BackendAddress.parse(backend_name)` extracts the origin. NexusFS dispatches:

- **Local** (`origin == self` or no origin): Direct MemoryPipeBackend via PipeManager (~0.5us)
- **Remote** (`origin != self`): gRPC `Call` RPC to origin node, which executes
  `sys_read`/`sys_write` locally and returns the result

The remote path reuses existing gRPC auth/zone/error infrastructure — no new proto RPCs.

#### sys_write: Always Local (Design Decision)

`sys_write` is always local by design. The writer node becomes the content origin:
- Regular files: the write stamps `FileMetadata.last_writer_address` with this node's advertise address; a remote reader uses it as the `ReadBlob` origin
- Pipes: PipeManager embeds `self_address` in `backend_name` at creation time

Remote nodes read from the origin. There is no write-forwarding or write-proxying.
This is consistent with HDFS/GFS where writes go to a local DataNode/ChunkServer.

---

## 8. Key Files Reference

Every path below is checked to exist. The table this replaced listed sixteen,
of which fifteen were dead — the `rust/nexus_raft/` crate had become
`rust/raft/`, and the `src/nexus/**.py` half named a Python implementation that
has been deleted. A navigation table that points at absent files is worse than
no table: it is the first thing a newcomer (or an agent) uses to orient.

| Component | File |
|-----------|------|
| Boot dispatch (`BootAction`, `plan_boot_action`) | `rust/raft/src/bootstrap.rs` |
| Raft node | `rust/raft/src/raft/node.rs` |
| Member-address record + self-registration | `rust/raft/src/raft/member_address.rs`, `rust/raft/src/raft/node/member_registration.rs` |
| Transport route book (`PeerMap`) | `rust/raft/src/transport/mod.rs` |
| Raft storage (redb) | `rust/raft/src/raft/storage.rs` |
| State machine | `rust/raft/src/raft/state_machine.rs` |
| Zone lifecycle + topology apply | `rust/raft/src/zone_manager.rs` |
| Per-mount replicated metastore | `rust/raft/src/zone_meta_store.rs` |
| Federation coordinator / mount wiring | `rust/raft/src/distributed_coordinator.rs` |
| Peer-served content fetch (`ReadBlob`) | `rust/raft/src/blob_fetcher_handler.rs` |
| Mount table + path translation | `rust/kernel/src/core/vfs_router.rs` |
| Distributed locks | `rust/kernel/src/core/lock/mod.rs` |
| Syscalls incl. `try_remote_fetch` | `rust/kernel/src/kernel/syscall_impl.rs` |
| Daemon composition root / CLI | `rust/profiles/cluster/src/lib.rs` |
| Raft + enrollment transport proto | `proto/nexus/raft/transport.proto` |
| `FileMetadata` proto | `proto/nexus/core/metadata.proto` |
| VFS gRPC proto | `proto/nexus/grpc/vfs/vfs.proto` |
