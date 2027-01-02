# `rust/profiles/` — deployment binary crates

Each subdirectory here builds one production binary. The profiles are structured
as a **library plus thin binaries** so binary variants can add per-deployment
features without duplicating dependency declarations.

## Layout

```
profiles/
├── cluster/                # nexusd-cluster — the base runtime
│   ├── Cargo.toml          # [lib] name = "nexus_cluster"
│   │                       # [[bin]] name = "nexusd-cluster"
│   └── src/
│       ├── lib.rs          # pub fn run() — clap parsing, tokio runtime,
│       │                   #   subcommand dispatch, all wiring code
│       ├── main.rs         # 3 lines: nexus_cluster::run()
│       └── auth_posture.rs # sk- credential policy (with unit tests)
└── full/                   # nexusd-full — cluster + S3/R2 object-store driver
    ├── Cargo.toml          # depends on nexus-cluster; opts backends into driver-s3
    └── src/
        └── main.rs         # 3 lines: nexus_cluster::run()
```

## Confined user runtime

`nexusd-cluster --data-dir <user-volume> --bind-addr <address> serve-user
--owner <owner-id> --credential <bundle-directory>
(--crl-endpoint <issuer-enroll-address> | --crl-file <signed-crl.pem>)` runs the
same Kernel and service declarations under one fixed owner's delegated mTLS
identity. The external issuer supplies the standard `AgentCredential` bundle.
The certificate must have the owner's runtime server name and a lifetime of at
most 300 seconds.

The runtime opens a local root Raft zone without a peer/control-plane listener.
Namespace metadata, WAL transcripts, files and the owner/volume binding are
durable. Raft keeps its normal persisted node ID and ConfState. Credentials,
channels and execution state are not saved in the VFS metastore. The process has
no cluster CA private key, signing service, enrollment listener or operator token.

The issuer coordinator replaces the mounted bundle using an atomic directory
projection. The runtime validates the unchanged trust root and owner before
installing a new TLS identity. Requests on established connections and new TLS
connections stop when the current credential expires; a later valid replacement
restores service. This mode is also available to binaries composing
`run_with_services`, including the in-process SudoCode adapter. Pod placement,
credential delivery and renewal remain the control plane's responsibility.

The runtime admits agents only against a current revocation list signed by the
credential bundle's CA. It reads the list every 10 seconds, either from the
issuer's enrollment endpoint (`GetCrl`, the founder's `--accept-enrollments`
port) or from a file another component keeps current. It installs a list only
if the signature verifies, the list is fresh, and its number does not go
backwards. A revoked agent is refused within one refresh. Until the first list
arrives, and whenever the one in force is older than 300 seconds, every request
is refused as unavailable, including on established connections. One of the two
sources is required; without one the runtime does not start.

### Startup backends

`serve-user --backend-config <local-json-file>` installs the runtime's backends
before admitting requests. It uses the same `ObjectStoreProvider` and mount
primitive as the cluster. The file contains no zone membership or remote-kernel
configuration; each mount belongs to the runtime's existing local root zone.

```json
{
  "mounts": [{
    "path": "/models/anthropic",
    "backend_type": "anthropic",
    "backend_name": "user-model",
    "backend_params": {
      "base_url": "https://api.sudorouter.ai",
      "blob_root": "/data/model-blobs"
    }
  }]
}
```

Model backends require a `driver-ai` build. Provider credentials supplied in the
local constructor parameters remain in the backend's process memory; the runtime
does not save these parameters in metadata or Raft. The coordinator should deliver
this file and the runtime credential through volatile storage. Reapply the same
configuration on restart to reopen durable model content. Ordinary delegated
callers remain unable to create mounts through the administrator RPC.

### Vault use

When `--plugin-dir` loads a signed Vault, the Vault's own services answer only
the runtime's own credential. An agent of the owner cannot read, write or list
a secret, either through the plugin's gRPC services or through the generic
`Call` RPC. Secrets are stored with the runtime credential.

An agent uses a secret through an operation the owner granted it.
`serve-user --vault-grants <local-json-file>` names the owner's file of
operations and grants:

```json
{
  "version": 1,
  "owner": "alice",
  "operations": [{
    "kind": "http",
    "id": "create-charge",
    "ref": "payments/api-key",
    "method": "POST",
    "origin": "https://api.example.com",
    "path": "/v1/charges",
    "header": "Authorization",
    "scheme": "Bearer",
    "redirect": "deny",
    "body": {"amount": "^[0-9]{1,6}$", "currency": "^(usd|eur)$"},
    "response": {"headers": ["Request-Id"], "jsonFields": ["/id"], "maxBytes": 16384}
  }],
  "grants": [
    {"agent": "session-7", "operation": "create-charge", "expiresAt": "2027-01-01T00:00:00Z"}
  ]
}
```

An operation is one HTTP request with one secret (`ref` is `namespace/key`): a
fixed method, origin and path, and the header that carries the secret, after
`scheme` when one is given. The origin uses https, or http only to a loopback
host, and an ASCII host name. The path is sent as written, so characters a
request line cannot carry (a space, non-ASCII) are percent-encoded. `body` names the JSON string fields the agent supplies, each with a
pattern its whole value must match. `response` names what a use returns:
headers and fields of a JSON body of at most `maxBytes` (65,536 by default and
at most), never the body itself.

Agents call `nexus.vault.v1.VaultUseService`
(`rust/proto/nexus/vault/v1/use.proto`):

- `ListOperations` returns the caller's unexpired operations, without secrets.
- `Use` checks the caller's grant and the body, reads the secret inside the
  runtime, sends the request without following redirects and returns the
  status and the named parts of the response. A named part in which the target
  returned the secret is withheld.

`Use` answers `PERMISSION_DENIED`, `INVALID_ARGUMENT` or `FAILED_PRECONDITION`
only when it sent nothing. `OK` means the target answered. Any other outcome
means the request may have been performed.

The runtime reads the file again for every call, so a grant removed from it
refuses the next call; replace the file atomically. A file that is not valid
stops the runtime at startup. While the option is absent, or the file is
missing or no longer valid, nothing is granted. The request is HTTP/1.1 on a
connection of its own, never through a proxy. An https target is verified
against the platform's trusted root certificates, or against those in
`SSL_CERT_FILE` and `SSL_CERT_DIR` when either is set.

### Binary measurements

The standalone binary includes the confined profile alongside the cluster CLI.
With the same pinned Rust 1.99.0 toolchain, the profile and its storage/TLS wiring
add 349–408 KB over the latest cluster baseline:

| Target | Baseline bytes | Confined runtime bytes | Increase |
| --- | ---: | ---: | ---: |
| Linux x86_64 | 19,107,128 | 19,515,016 | 407,888 |
| macOS ARM64 | 16,426,560 | 16,804,432 | 377,872 |
| macOS x86_64 | 17,576,720 | 17,947,120 | 370,400 |
| Windows x86_64 | 18,223,104 | 18,572,288 | 349,184 |

These are CI measurements from baseline `09d75a4bf` (PR #427, merged as `4dc4c8bda`; [run 38209505701](https://github.com/nexi-lab/nexus-vfs/actions/runs/38209505701))
and runtime `fcb877273` ([run 38231386244](https://github.com/nexi-lab/nexus-vfs/actions/runs/38231386244)).
The runtime measurement follows a route factory split that removes 558–764 KB
of unneeded remote gateway code from the local binary. The workflow retains
approximately 3% headroom around the measured artifact. Its per-target limits
remain the source of truth in `.github/workflows/cluster-binary-build.yml`.

### Runtime observation contract

With the same pinned Rust 1.99.0 toolchain, the initial runtime observation
candidate adds 265–315 KB (1.4–1.6%) over protected main. The earlier fixed
caps had only 576–166,816 bytes left on these targets; their documented
approximately 3% headroom had already been consumed by subsequent changes.

| Target | Protected main bytes | Initial observation bytes | Increase | Refreshed cap bytes |
| --- | ---: | ---: | ---: | ---: |
| Linux x86_64 | 20,764,096 | 21,079,232 | 315,136 | 21,757,952 |
| macOS ARM64 | 17,921,120 | 18,186,000 | 264,880 | 18,743,296 |
| macOS x86_64 | 19,116,120 | 19,419,520 | 303,400 | 20,054,016 |
| Windows x86_64 | 19,893,248 | 20,176,896 | 283,648 | 20,840,448 |

Protected main is `d31d41926` ([run 42607500666](https://github.com/nexi-lab/nexus-vfs/actions/runs/42607500666)).
The initial observation source is `288e5f9a3`, tested in merge source `53e301661`
([run 42612820952](https://github.com/nexi-lab/nexus-vfs/actions/runs/42612820952)).
These are measurements of that initial candidate, not a claim that a later
revision has the same bytes or that its functional checks passed. Every new
revision still builds and measures all four native artifacts in source CI.
Caps are fixed at 103% of these observations, rounded up to 64 KiB; the compiler,
optimization flags, required runtime behavior and size-failure checks remain
part of the same measurement policy. The workflow limits above remain the SSOT.

### Managed-agent cleanup latch and bootstrap

With the same pinned Rust 1.99.0 toolchain, the managed-agent candidate adds
40–56 KB (0.2–0.3%) over protected main. That candidate is the host cleanup
latch, the shared bootstrap frame and the pending-stop response. Protected main
had 12,288–131,576 bytes left under the previous caps (0.06–0.6%), so the
documented approximately 3% headroom had again been consumed by subsequent
changes.

| Target | Protected main bytes | Managed-agent candidate bytes | Increase | Refreshed cap bytes |
| --- | ---: | ---: | ---: | ---: |
| Linux x86_64 | 21,626,376 | 21,670,904 | 44,528 | 22,347,776 |
| macOS ARM64 | 18,637,232 | 18,693,392 | 56,160 | 19,267,584 |
| macOS x86_64 | 19,928,704 | 19,968,320 | 39,616 | 20,578,304 |
| Windows x86_64 | 20,828,160 | 20,879,360 | 51,200 | 21,561,344 |

Protected main is `b8cb48403` ([run 43808625881](https://github.com/nexi-lab/nexus-vfs/actions/runs/43808625881)).
The candidate source is `0a05ccc10` ([run 43812542070](https://github.com/nexi-lab/nexus-vfs/actions/runs/43812542070)).
These are measurements of that candidate, not a claim that a later revision has
the same bytes. Every new revision still builds and measures all four native
artifacts in source CI. Caps are fixed at 103% of these observations, rounded up
to 64 KiB. The workflow limits above remain the SSOT.

On Windows x86_64, enabling the authenticated managed-child startup increased
the pinned-toolchain artifact from 21,480,960 bytes on `23c46f9a0` to 21,565,952
bytes on `d0c524b9a`. The candidate exceeded the previous cap by 4,608 bytes.
The linker maps show the increase primarily in code and unwind metadata. The
Windows workflow reapplies the existing 103% policy with 64 KiB rounding and
still qualifies the resulting executable.
[Protected main build](https://github.com/nexi-lab/nexus-vfs/actions/runs/49382468669/job/151984545513) ·
[Measured candidate build](https://github.com/nexi-lab/nexus-vfs/actions/runs/49486160471/job/152341284672)

### Stripped release binaries

The release profile strips the cluster package's binaries: `strip = "symbols"`
in `[profile.release.package.nexus-cluster]` of the workspace `Cargo.toml`. The
executable Cargo links is the one the workflow measures and packages. The
workflow holds the profile to it on both platforms that carry a symbol table:
the Linux binary has no `.symtab` section, and the Linux and macOS caps are 103%
of the stripped measurements, rounded up to 64 KiB.

| Target | Stripped bytes | Cap bytes |
| --- | ---: | ---: |
| Linux x86_64 | 18,028,480 | 18,612,224 |
| macOS ARM64 | 14,544,160 | 15,007,744 |
| macOS x86_64 | 16,451,568 | 16,973,824 |

The measured source is `5e233d98f` ([run 50273810464](https://github.com/nexi-lab/nexus-vfs/actions/runs/50273810464)).
The Windows cap is the managed-child measurement above.

### Vault use service

With the same pinned Rust 1.99.0 toolchain, the Vault use service, its grants
file and its HTTP/1.1 client add 316–476 KB (1.9–2.2%) over protected main.
The client runs on the hyper and rustls the binary already links for gRPC;
linking reqwest for the same requests had cost 1,274,776 bytes on a Linux
release build. The Windows candidate exceeded its cap by 287,232 bytes, and the
other three would have kept 47,664–121,176 bytes (0.3–0.7%), so all four caps
are refreshed. They replace the caps given in the two sections above.

| Target | Protected main bytes | Vault use candidate bytes | Increase | Refreshed cap bytes |
| --- | ---: | ---: | ---: | ---: |
| Linux x86_64 | 18,142,728 | 18,491,048 | 348,320 | 19,070,976 |
| macOS ARM64 | 14,643,728 | 14,960,080 | 316,352 | 15,466,496 |
| macOS x86_64 | 16,558,408 | 16,905,032 | 346,624 | 17,432,576 |
| Windows x86_64 | 22,028,288 | 22,503,936 | 475,648 | 23,199,744 |

Protected main is `5d8f09b50` ([run 51778350368](https://github.com/nexi-lab/nexus-vfs/actions/runs/51778350368))
for Linux and Windows. No runner picked up that run's macOS jobs, so the macOS
rows use `dd6fbe2db` ([run 51325723170](https://github.com/nexi-lab/nexus-vfs/actions/runs/51325723170)),
where Linux measured 5,264 bytes less than on `5d8f09b50`. The candidate source
is `5e657da6a` ([run 51843576781](https://github.com/nexi-lab/nexus-vfs/actions/runs/51843576781)).
Caps are fixed at 103% of these observations, rounded up to 64 KiB. The
workflow limits above remain the SSOT.

### Growth since the Vault use service

What has merged since the Vault use candidate, the home zones and the placement
of agents among it, added 332–539 KB (2.2–2.4%) and left 149,552–174,544 bytes
(0.7–1.1%) under the caps. All four are refreshed and replace those of the
section above.

| Target | Vault use candidate bytes | Measured bytes | Increase | Refreshed cap bytes |
| --- | ---: | ---: | ---: | ---: |
| Linux x86_64 | 18,491,048 | 18,897,072 | 406,024 | 19,464,192 |
| macOS ARM64 | 14,960,080 | 15,291,952 | 331,872 | 15,794,176 |
| macOS x86_64 | 16,905,032 | 17,283,024 | 377,992 | 17,825,792 |
| Windows x86_64 | 22,503,936 | 23,042,560 | 538,624 | 23,789,568 |

The measured tree is `2fd1a580f` ([run 53305557479](https://github.com/nexi-lab/nexus-vfs/actions/runs/53305557479)).
Caps are fixed at 103% of these observations, rounded up to 64 KiB. The
workflow limits above remain the SSOT.

## Adding a new dependency

Add it to **`profiles/cluster/Cargo.toml`** only. It flows to every binary
that consumes `nexus-cluster` transitively (currently just `full`, but any
future profile like `nexusd-edge` would inherit automatically).

Do **not** add the dep to `profiles/full/Cargo.toml`. If you find yourself
mirroring a dep between the two, stop and treat it as a signal that the
`nexus_cluster::run` seam is wrong — extend the seam or move the dep to
cluster.

## Adding a new deployment variant (e.g. `nexusd-edge`)

1. `mkdir rust/profiles/edge/src`
2. `rust/profiles/edge/Cargo.toml`:
   ```toml
   [package]
   name = "nexus-edge"
   ...

   [[bin]]
   name = "nexusd-edge"
   path = "src/main.rs"

   [dependencies]
   nexus-cluster = { path = "../cluster" }
   # Delta from cluster — e.g. an alternative backends set:
   backends = { workspace = true, default-features = false,
                features = ["driver-in-memory"] }
   anyhow = "1"
   ```
3. `rust/profiles/edge/src/main.rs`:
   ```rust
   fn main() -> anyhow::Result<()> {
       nexus_cluster::run()
   }
   ```
4. Add `"rust/profiles/edge"` to the workspace `members` in the root
   `Cargo.toml`.

## Adding a new `backends` driver used only by `full` (not `cluster`)

Because Cargo unifies features across the workspace per-crate-invocation, the
delta lives in `profiles/full/Cargo.toml` alone:

```toml
[dependencies]
nexus-cluster = { path = "../cluster" }
backends = { workspace = true, default-features = false,
             features = ["driver-s3", "driver-<new-driver>"] }
```

`cargo tree -p nexus-cluster | grep backends` should still show only the
drivers cluster's own Cargo.toml lists. `cargo tree -p nexus-full | grep
backends` should show the union.

Do **not** add a `driver-<name>` feature to `profiles/cluster/Cargo.toml`
just because full needs it — that would leak "cluster knows about this
driver" into every reader of cluster's manifest.

## Non-goals

- **This is not a plugin loader boundary.** dylib plugins ship via
  `--plugin-dir` at runtime; per-binary Cargo features are compile-time.
- **Do not add per-tenant configuration here.** Runtime posture (auth
  policy, mount config, federation topology) is env-var / CLI-driven —
  see `profiles/cluster/src/lib.rs`.
