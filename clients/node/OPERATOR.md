# Node deployment operations

`NexusNodeOperatorClient` uses the same generated protocol, TLS dialing and
typed transport errors as the existing clients. It exposes Node-gated
session-minter and replica controller RPCs. A JS class
does not prove Node authority; the real daemon authenticates and authorizes
the current credential on each operation. No admin methods were added to the
agent-facing client and no server permission was widened.

Keep the operator configuration and Node key on the device, outside the Moss
process. Moss continues using its own low-privilege controller credential and
the native owner-bound session-mint/renew path. This command configures an
existing minter; it issues no certificate, creates no Agent and changes no model.

```sh
nexus-node-operator list-session-minters /private/operator.json
nexus-node-operator ensure-session-minter /private/operator.json edge-moss
```

The private JSON has `endpoint` and the ordinary `tls` config (`ca`, `cert`,
`key`, optional `serverName`), as existing paths or in-memory PEM values. The
CLI requires an owner-only configuration on Unix. Never put credentials in
arguments, logs or deployment receipts. Obtain native binary/client artifacts
from a pinned source and bind the deployment receipt to their hashes.

Ensure first reads the current list. If present, no mutation is sent. Otherwise
it makes one allow attempt and reads again. A lost response followed by observed
presence records the original mutation response as `unknown`, including its
diagnostic; the read proves the current state, not which writer established it.
Missing state or failed reconciliation throws `NexusOperatorOutcomeUnknown`
with both available errors. No mutation is automatically retried. Revocation
is an explicit separate operator decision; never remove a preexisting grant as
an automatic deployment rollback.

Scripted mTLS tests exercise the client transport and reconciliation behavior.
The existing `test:zone-api-live` CI route builds the current daemon and checks
Node-versus-Agent authorization through its actual control store. Product
acceptance also exercises controller installation and session recovery.

## Observe runtime presence on selected nodes

`list-runtime-presence` takes the operator configuration above, a zone ID, and
optionally other Node endpoints in the same cluster. A single-node deployment
needs only the first two arguments.

```sh
nexus-node-operator list-runtime-presence /private/operator.json sharedzone
nexus-node-operator list-runtime-presence /private/operator.json sharedzone peer.example:2126
```

Each selected endpoint receives one read of its local runtime registry. Each
successful row identifies the responding registry, the time the operator
received its reply, and the agents observed there. An agent is `online` if
any of its local instances reported online. An agent with only `unknown`
observations stays `unknown`. An empty array means that registry returned no
instances for the zone. Agents can hold an identity or receive mailbox
messages without publishing runtime presence.

An unavailable node, incomplete scope or incompatible reply gets an error
row and a nonzero process exit. Successful rows remain in the JSON report.
Repeated observations from the same registry can be identified by `registryId`.
The report reads current observations without enrolling agents, acquiring
receiver seats or sending messages. Receiver attachment and running builds
require evidence from the receiver's host.

To look up permanent name registrations across the cluster, run:

```sh
nexus-node-operator list-registered-agents /private/operator.json
```

A successful result contains the endpoint and every registered name at one
control-zone ReadIndex. The same command works on a voter or learner that can
reach quorum and apply that index. An empty list means the snapshot contained
no registered names. An older endpoint or an unavailable quorum returns an
error and a nonzero exit. Keep the registration result unknown in that case.
A name remains registered through certificate expiry, disconnection and any
unfinished credential delivery. Check the original issuance receipt to confirm
a particular enrollment operation.

When inspecting the local replica, record which Node served `nexusd-cluster auth list`.
Its live daemon reads its locally applied control-zone records. A disconnected
learner can return a successful list that omits an actor already issued on the
voter. If that is the only observation, leave the actor's enrollment unknown.
For an operator-issued binding, present the original claim on stdin to
`nexus-agent-enroll --receipt-only --grant /private/node-grant.json` on the
enrollment host. A matching receipt verifies issuance for that actor and
operation. [Enrollment command and receipt format](https://github.com/nexi-lab/nexus-vfs/blob/main/docs/operator-agent-enrollment.md).

## Observe advisory lock occupancy

Supply a zone and 1 through 256 exact lock keys in its namespace. For a mounted
directory, use the deployment's mount target subtree when translating its paths
to zone keys. For example, if `/agents` mounts the zone's root, the receiver
seat at `/agents/sample/receiver.lock` has the zone key `/sample/receiver.lock`.

```sh
nexus-node-operator observe-locks /private/operator.json sharedzone /sample/receiver.lock /other/receiver.lock
```

The response identifies the serving endpoint, zone, leader clock sample in
Unix seconds, and unexpired holder count for each requested key in order.
Zero means the key had no unexpired lease at that sample. A count of one for
an exclusive receiver seat confirms occupancy at that time. Identifying the
connected process and its running build requires the receiver's own evidence.

The operator follows one authenticated leader redirect using the same cluster
TLS settings and deadline. The leader confirms a Raft ReadIndex and samples
the whole batch under one lock. An older node, unavailable quorum, incomplete
reply or leadership change can leave the observation unknown. The command
then exits with an error. Query again for a later observation.

## Replica controller calls

The trusted controller uses `controlReplica`, `issueReplicaCsr` and
`queryReplicaCsr` on `NexusNodeOperatorClient`. Each invocation makes one RPC.
Requests and responses retain the native field names. JSON contract fields are
opaque `Uint8Array` bytes, and renewal proof timestamps are canonical decimal
strings spanning the full native `uint64` range. The client copies request bytes
before waiting for a connection and returns the complete native outcome state.

Before submitting a mutation, the controller durably retains the original
request, operation IDs, CSR proof and authenticated storage association. An
uncertain CSR attempt is queried with the same request. Control mutations are
reconciled by selecting `reconcile_binding_json` or `reconcile_issuer_json`
with the original JSON bytes. `Unknown`, `NotObserved` and `Refused` preserve
that original operation for recovery. Current native authorization and durable
binding checks govern readiness; the controller verifies returned credentials
before installation.

`nexus-node-operator list-zone-mounts CONFIG` reads the seed's existing
`DiscoverZones` manifest. Each entry identifies the public mount path, its
zone, and the target subtree within that zone. An empty list means the queried
endpoint publishes no entries. The response describes that endpoint's namespace.

`npm run package:operator -- /absolute/new-runtime.tgz` builds a portable
runtime archive from clean producer source. It includes the normal compiled
SDK, canonical CLI and exact lockfile-installed production dependencies, with
per-file/source hashes and an adjacent archive receipt. The target runs
`node runtime/bin/nexus-node-operator.mjs ...` without npm or a compiler. Its
private operator config stays outside the archive. This packaging selects no
service, changes no grants and publishes nothing to an npm registry.
