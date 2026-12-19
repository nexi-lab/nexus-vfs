# Mounted native filesystems

A file created directly on a mounted filesystem can be read, listed and inspected through VFS as soon as the filesystem exposes it. The mounted disk supplies the current bytes, file type and length. A read, including a read served for a peer, does not create a catalog entry or emit a file-write event. A write through VFS follows the mount's normal write contract.

## Local queries and recovery

Ordinary filesystem queries combine the durable namespace with the installed filesystem at the routed path. An existing native regular-file row can refer to a disk path. For a local reference, the current inode supplies its attributes. A reachable directory can establish that a child is absent. A failure to reach the source can make a checked query fail.

A raw metastore listing returns durable rows. Use the filesystem directory API to enumerate external files. Editing or deleting a file outside VFS does not rewrite an existing row. Earlier catalogs can contain observed file rows indistinguishable from authored metadata. Opening the catalog preserves them. Mounting a standalone disk requires no background inventory, and a cold reopen reads changes made while VFS was stopped.

## Shared mounts

The cluster composition root calls `Kernel::arm_metadata_sync` for native connectors. The owning zone can register the installation and return a committed receipt. Registration belongs to the mounted installation. Its worker retries while the installation is live, then finishes on confirmation or retirement. A peer serving a registered observation checks the captured installation and revision. Namespace and file metadata authored through VFS remain subject to the zone's normal commit and visibility rules.

Registration identifies a place to query. It stores no replica of the native file contents. A file held only by an unavailable source can therefore be unavailable to its peers.

Registration begins when the zone's file format is enabled. A member joins such a zone over TLS, where the leader prepares its store for the format. In a zone whose file format is not enabled, each exporter answers a query from the zone's rows and its own filesystem: a file created directly on one exporter's disk is listed and read at that exporter, and a member without a disk of its own lists the directory through the exporter.

## Verification

From a clean checkout, run the kernel tests and the cluster integration suites with the filesystem features enabled.

```sh
cargo test --locked -p kernel --lib
cargo test --locked -p nexus-cluster --features driver-cas-local,http-api \
  --test native_observation_publication --test owned_wal_storage --test nested_zone_views
```

The standalone tests use temporary disks and reopen the catalog. The mount retirement tests pause a real content read across a change in installation and check both the in-flight bytes and the following read.
