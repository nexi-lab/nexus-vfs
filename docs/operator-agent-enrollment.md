# Operator-granted Agent enrollment

`nexus-agent-enroll` is a single-destination client of the
existing Node-mTLS-gated `nexus.raft.ZoneApiService/MintAgent` RPC. It can use an
older daemon that already exposes that RPC. It neither starts a daemon nor
opens its data store, loads a CA private key, signs offline, searches peers or
uses `allow_existing`. The existing server verifier, minter and replicated name
claim stay authoritative. This is not the experimental managed-CSR lifecycle.
The operator-only entry cannot start a daemon. Build it with
`cargo build --release -p nexus-cluster --bin nexus-agent-enroll --features operator-agent-enrollment`.
Default daemon builds exclude the operator module; both entries still reuse the
same existing TLS loader, RPC client and bundle writer. CI publishes the client
separately with its feature in the artifact name and applies the same unchanged
per-platform size cap. It does not replace the running Node executable.
Future normal release archives carry both distinctly named executables under
the existing archive checksum; a client-only installation copies only the
operator entry and leaves the selected running Node intact.

The real-process journey in `scripts/e2e/operator_agent_enrollment.py` is shared
by Cargo's all-features integration test and the optimized Windows binary CI
job. It exercises actual Node-mTLS MintAgent issuance, persisted credentials,
exact local receipt replay, concurrent requests, preflight refusals, an
unreachable issuer reported as not submitted and then issued, a refusal after
reservation staying Unknown across a private Node restart, a grant surviving
Node certificate renewal while refusing another Node or another cluster's CA,
and `doctor` diagnosing a certificate that names another Node. Windows runs the
built release executables and retains a source/binary-hashed receipt and raw
logs. Build/`--help` checks alone do not qualify that journey. The runner
requires Python 3.9 or newer and removes its own private Node keys/database on
either outcome.

An operator prepares policy explicitly, without minting:

```sh
nexus-agent-enroll --data-dir /absolute/existing-box \
  --initialize --grant /absolute/private/node-grant.json \
  --endpoint https://selected-issuer:2126 --workspace-root /absolute/workspaces
```

Repeat `--workspace-root` for additional authorized subtrees. Paths use native
platform syntax, including absolute Windows drive paths. The selected data
directory supplies the existing Node mTLS identity. Policy pins the Node that
leaf names (`ownerNodeIdentity`, its `nexus://zone/<zone>/node/<id>` URI read
through the same check daemon boot applies) and the cluster CA SHA-256 DER
fingerprint, the exact HTTPS destination, the allowed workspace subtrees and a
private client-state directory. The pins name the Node and its cluster, not one
leaf: the daemon's automatic certificate renewal, `renew-certificate` and
`enroll` all keep the grant valid. There is no default wildcard grant. Existing
files are never overwritten.
Store the grant/state beneath an operator-controlled private directory, not a
repository or a peer-writable mount. The common owner-only persistence helper
protects new records on Unix and Windows. Possession of the Node credential is
verified by the server; a caller-supplied owner name is never authentication.

The command accepts one JSON claim on stdin, bounded to 8 KiB:

```json
{"version":1,"actor":"codex-0123456789abcdef0123456789abcdef","operationId":"00000000-0000-4000-8000-000000000001","threadId":"00000000-0000-4000-8000-000000000002","workspace":"/absolute/workspaces/project"}
```

Invoke `nexus-agent-enroll --grant /absolute/private/node-grant.json`. Only
`codex-` (a Codex thread) or `claude-` (a Claude Code session) followed by
either 32 lowercase hex digits, or a readable workspace slug (at most 24 of
`[a-z0-9-]`, starting with a letter or digit), `-` and 8 lowercase hex digits,
is permitted; for example `codex-sudocode-4-1a2b3c4d`. The canonical workspace must lie beneath an
explicitly granted canonical subtree. The local Node leaf must be current, chain
to the pinned cluster CA and name the pinned Node. Endpoint, key paths and
authority are never accepted from the claim. Changing an owner/CA or grant is an
explicit operator action; this command does not discover or adopt a replacement.

In ordinary enrollment, an actor with an attempt record only replays it, without opening a channel.
Otherwise the command first establishes the channel to the one endpoint, which
sends no request; then, before sending MintAgent, an exclusive owner-only synced
attempt record reserves the original actor/operation/request/target. At most one
invocation can submit MintAgent for that actor. A completed local result replays
the original bundle reference; another operation or an incomplete attempt
requires operator recovery. Concurrency never enables another RPC. RPC failure,
refusal, response loss, persistence failure or a crash after reservation is
**Unknown**, even when the error appears to precede submission. No retry,
fallback, new actor or new operation is elected. Absence of a result does not
prove that the replicated name claim was not committed.

### Recovering an original reservation

For an interrupted enrollment, supply the exact original claim on stdin to
`nexus-agent-enroll --grant /absolute/private/node-grant.json --recover-unissued`.
Run this explicitly for the selected operation. Keep the bridge's automatic
enrollment command in its ordinary mode.

Recovery requires the existing reservation to match the actor, operation,
thread, workspace, canonical path, issuer endpoint, cluster CA and owning
Node. A legacy reservation pins the exact Node leaf by SHA-256. It can replay
under the current grant when that same validated leaf is still installed.
A changed legacy leaf requires separate ownership evidence.

A valid local receipt replays offline. Mint responses and restored credentials
must name the expected Agent in their signed certificate, match its private
key and use the Node's pinned issuing CA. The issued trust bundle may carry
only roots the Node already trusts. A mismatch leaves the operation pending
for reconciliation. When both the receipt and bundle path
are absent, the client asks the selected issuer for its applied name records
using `ListKeys`. A reported name, a refused listing or partial local
material leaves the operation Unknown. Following an empty observation, the
operator can issue only through `MintAgent` with `allow_existing=false`.
Raft's conditional insertion of the permanent name decides the outcome even
if a concurrent or previously delayed request commits. Repeating an explicit
recovery after success returns the same receipt. A lost reply after commit
with no recoverable local bundle leaves the name occupied and requires
separate operator handling. The original reservation stays in place throughout.

### Issuer-authorized handoff

An interrupted local operation can outlive its owning Node credential. For example, a software upgrade can correct the Node ID in a certificate while retaining the original data directory. Identity continuity requires an explicit decision by the original cluster issuer when the saved Node identity or legacy certificate fingerprint changes.

The receiving operator checks its normal grant, current Node certificate, cluster CA, endpoint, native workspace and original claim. For an owner change it also verifies an issuer decision in the existing private operation directory, alongside the original attempt, using the filename `<actor>.handoff.sig`. The decision contains one DER-encoded P-256 ECDSA/SHA-256 signature. Its signed input consists of these byte strings in order.

1. ASCII `nexus/operator-enrollment/handoff/v1` and one NUL byte.
2. The 32-byte SHA-256 digest of the issuer CA's DER certificate pinned by the grant.
3. The 32-byte SHA-256 digest of the exact original attempt file.
4. The UTF-8 encoding of the destination Node identity URI obtained from the validated current certificate.

The issuer administrator obtains the digest from an independently retained copy of the original reservation, after checking its actor, native thread, operation, workspace, original owner and cluster. The administrator separately confirms the full destination Node identity. Both approved values are inputs to a local command run under the issuer account. The command reads the destination's public Node certificate from stdin, validates it against the issuer CA, and checks that it names the approved destination. It uses the existing CA in the selected data directory. The issuer can be stopped throughout.

```sh
nexusd-cluster --data-dir "$ISSUER_DATA" endorse-enrollment-handoff \
  --approved-reservation-sha256 "$APPROVED_DIGEST" \
  --approved-destination "$APPROVED_NODE_URI" \
  --output "$EXPORT_DIR/decision.sig" < destination-node.pem
```

Use an issuer account whose signing key, executable, configuration and parent directories are controlled independently of desktop operators. The authenticated administrator supplies the two approved values. The destination certificate can arrive with the transfer request. A requester who can dictate the approved values to a privileged launcher can authorize transfers. Keep the command local to the administrator.

The export directory must already exist. The command publishes a complete signature at a new path. Repeating a matching decision verifies the existing signature. A conflicting or malformed output blocks publication. Install the exported bytes in the receiving operator's private operation directory as `<actor>.handoff.sig`. The operator hashes its actual reservation and validates the signature against that hash and its own Node identity. The original reservation and grant remain authoritative. The issuer's atomic name creation still decides conflicts with an earlier or concurrent request.

Explicit recovery continues through the existing conditional mint. An occupied name and an ambiguous response without a usable local receipt retain the original operation for reconciliation. A verified handoff stays scoped to that one operation across destination certificate renewals. Normal enrollment remains on the existing path. A frontend completing an already-issued operation can select `--receipt-only` on the fixed operator command. This mode validates the reservation, decision when required, saved receipt and credential through the existing replay path. It opens no network channel and creates no operation record. The frontend must still validate its own original enrollment intent before creating or loading the ACP session.

On success stdout contains only a bounded public receipt:

```json
{"version":1,"actor":"codex-0123456789abcdef0123456789abcdef","operationId":"00000000-0000-4000-8000-000000000001","credentialDirectory":"/absolute/existing-box/agents/codex-0123456789abcdef0123456789abcdef"}
```

The standard credential writer persists the existing bundle layout; leaf keys
remain in its existing owner-only credential store. No Node/CA private key or
PEM is returned. Before reservation, local validation or an endpoint that cannot
be reached returns `{"outcome":"not_submitted","detail":"..."}`: nothing was
reserved or sent, so the same operation may run again. After reservation it
returns `{"outcome":"unknown","detail":"..."}` on failure. These outcomes
concern the current invocation and never erase an earlier Unknown operation.

The SDK operator adapter owns the subsequent private ACP workspace/profile and
one saved SID. It receives a leaf-bundle reference, not issuance authority. Its
multi-stage recovery remains conservative even if this inner command refuses
before an RPC. Current server authorization/revocation still governs use of
the leaf; a replayed local receipt is not proof of current authorization.
