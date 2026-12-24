# VM Migration

> **Status: REFERENCE** · Last verified: 2026-12-23
> Deep dive on cold and live VM migration: modes, transport security and the inter-daemon handshake.

Live and cold VM migration move a running guest from one `platformd` (the
**source**) to a peer `platformd` (the **destination**) over a mutually
authenticated, CA-secured channel. Migration is available only on the local
QEMU/KVM provider (`compute.provider: local-qemu`); container and cloud
providers reject the operation with a typed capability error.

## Modes

| Mode | Shared storage | What streams | Guest downtime |
|------|----------------|--------------|----------------|
| **Cold** (default) | Not required | Guest RAM **and** block devices | Guest is paused for the transfer |
| **Live** | **Required** | Guest RAM only (disks are already reachable) | Guest keeps running during the transfer |

Cold migration copies the disks alongside RAM. Live migration streams only RAM,
so it needs the guest's disk on storage that both hosts reach, and a request
without it fails with a typed error instead of falling back to cold.

## Requirements

Both modes need:

- a running guest (`ErrInstanceNotRunning` otherwise);
- a guest without a TPM. A VM has one by default, so create a VM that is to
  migrate with `platformctl compute create --tpm=false`. A guest with a vTPM is
  refused with `ErrMigrationVTPMUnsupported`;
- the same guest architecture on both hosts;
- a certificate from the same platform CA on both daemons.

Live migration also needs:

- `compute.shared_storage.enabled: true` on the source and the destination;
- the guest's disk at `<work dir>/<instance id>/disk.qcow2` on the source
  (`ErrLiveMigrationDiskLayout` otherwise). The disk of a guest that arrived by
  cold migration is stored elsewhere, so that guest can migrate again only cold;
- on the destination, a compute work directory inside
  `compute.shared_storage.mount_path`, with the same layout as on the source.
  The receiver refuses an empty mount path, a disk outside the mount and a
  missing disk image.

```yaml
compute:
  provider: local-qemu
  shared_storage:
    enabled: true          # gates live migration
    backend: nfs           # informational
    mount_path: /vms       # the receiver opens the disk only below this path
```

With `shared_storage.enabled: false` (or omitted), a live request returns
`FAILED_PRECONDITION`.

## Transport security

Every migration stream is TLS-encrypted and mutually authenticated against the
**shared platform CA**; there is no plaintext path. Two trust legs are involved:

1. **Control plane (inter-daemon handshake)** — the source dials the
   destination daemon's gRPC endpoint using an mTLS client certificate issued
   on demand from the platform CA (`ClientAuth` EKU, one-day validity). The
   destination's server certificate is validated against the CA bundle. Both
   daemons already share the platform CA as their trust root.

2. **Data plane (QEMU migration stream)** — the guest bytes travel over QEMU's
   `tls-creds-x509` channel:
   - The **destination** issues a short-lived **server** certificate for its
     hostname (`ServerAuth` EKU) and launches the receiving QEMU with
     `-object tls-creds-x509,endpoint=server,verify-peer=on`.
   - The **source** issues a short-lived **client** certificate (`ClientAuth`
     EKU), installs it on the running guest's QMP monitor as
     `tls-creds-x509,endpoint=client,verify-peer=on`, and pins the
     destination hostname via `migrate-set-parameters tls-hostname`.

All migration certificates are ephemeral (one-day validity) and issued through
the QuicBaaS SDK CA surface — the same platform CA that issues the daemon's own
TLS identity and vTPM EK certificates.

## Inter-daemon handshake

The destination side of a migration is exposed as two RPCs on the
`ComputeService`, served on the same gRPC TCP and Unix-socket listeners as every
other compute method, and on REST, QUIC and MCP through the same service
([api.md §3](api.md#3-vm-disks-snapshots-and-migration)):

```protobuf
// Inter-daemon migration handshake (destination side)
rpc PrepareMigration(PrepareMigrationRequest) returns (PrepareMigrationResponse);
rpc FinalizeMigration(FinalizeMigrationRequest) returns (FinalizeMigrationResponse);
```

```protobuf
message VMMigrationSpec {
  int32  memory_mb    = 1;
  int32  cpus         = 2;
  string disk_size    = 3;
  string boot_mode    = 4;
  bool   secure_boot  = 5;
  bool   enable_kvm   = 6;
  bool   tpm_enabled  = 7;
  string network_mode = 8;
  string mac_address  = 9;
  string arch         = 10;  // source guest arch: "x86_64" | "aarch64"; empty = x86_64
}

message PrepareMigrationRequest {
  string vm_id   = 1;   // source instance id (informational)
  string vm_name = 2;   // guest name
  string mode    = 3;   // "cold" | "live"
  VMMigrationSpec spec = 4;
}

message PrepareMigrationResponse {
  Status status       = 1;
  string receiver_id  = 2;   // token returned to FinalizeMigration
  int32  port         = 3;   // TCP port the receiver listens on
  string tls_hostname = 4;   // hostname the source pins in migration tls-creds
}

message FinalizeMigrationRequest {
  string receiver_id = 1;
  bool   commit      = 2;    // true = register/resume received VM, false = abort
}

message FinalizeMigrationResponse {
  Status status = 1;
}
```

### Flow

```
Source platformd                         Destination platformd
----------------                         ---------------------
MigrateVM(vm, dest:port, {live?})
  │
  ├── PrepareMigration (mTLS gRPC) ─────▶ refuse spec.arch ≠ this host's guest arch
  │                                       materialize server tls-creds (CA)
  │                                       launch receiver QEMU:
  │                                         -incoming defer
  │                                         -object tls-creds-x509,endpoint=server
  │                                       QMP: migrate-set-parameters tls-creds
  │                                       QMP: migrate-incoming tcp:LISTEN:PORT
  │   ◀── {receiver_id, port, tls_hostname}
  │
  ├── install client tls-creds on source QMP monitor (CA-issued)
  ├── migrate-set-parameters {tls-creds, tls-hostname=dest}
  ├── (cold only) pause guest + enable "block" capability
  ├── migrate tcp:dest:PORT ─────────────▶ receiving QEMU accepts TLS stream
  ├── poll query-migrate until completed
  │
  ├── FinalizeMigration{commit=true} ───▶ QMP: cont (resume received guest)
  │   ◀── {success}
  │
  └── quit source QEMU, drop local bookkeeping
```

After a successful migration the VM belongs to the destination under a new
instance ID. The source removes the VM's work directory; after a live migration
it keeps the shared disk.

The source names its guest's architecture in `spec.arch` (`compute.arch`, the
guest every VM on that host runs). The destination builds its receiver from its
own `compute.arch`, and QEMU cannot load an x86_64 guest into an aarch64
machine or the reverse, so a destination of another architecture refuses the
spec before it issues credentials or starts a receiver. An empty `arch` is
`x86_64`, the guest a configuration without an arch builds.

If a step fails before the stream starts, the source calls
`FinalizeMigration{commit=false}`. If the stream fails, the source first rolls
back (cancels the migration and resumes a cold-paused guest) and then makes the
same call. The destination stops the receiver and removes its TLS material. If
the committing `FinalizeMigration` itself fails, the source returns
`ErrMigrationFailed` and does not roll back; check both hosts before you start
the guest again.

A destination also stops a receiver that has had no transfer in progress for 30
minutes (`receiverLifetime`). The source's migration coordinator keeps the
receiver token between the two calls.

## Triggering a migration

`MigrateVM` addresses the destination by the **host:port of its daemon gRPC
endpoint**:

```
rpc MigrateVM(MigrateVMRequest) returns (MigrateVMResponse);

message MigrateVMRequest {
  string vm_id                 = 1;
  string destination_host      = 2;  // dest daemon gRPC host:port
  bool   live_migration        = 3;  // requires shared storage
  uint64 bandwidth_limit_mbps  = 4;  // 0 = unlimited
}
```

The source combines `destination_host` with the receiver `port` returned by
`PrepareMigration` to form the QEMU migrate URI (`tcp:<host>:<port>`).

The destination's receiver binds `compute.migration_listen_address` (`LISTEN`
and `PORT` in the flow above). By default that is `0.0.0.0:0`: every address,
with an ephemeral port per receiver. Set it to the migration network's address
to keep the stream on that network, and give it a fixed port when a firewall
needs one ([Configuration](engineering.md#4-configuration)).

## Error semantics

`MigrateVM`, on the source:

| Condition | gRPC status |
|-----------|-------------|
| Empty destination or VM id | `INVALID_ARGUMENT` |
| Unknown VM | `NOT_FOUND` |
| VM not running | `FAILED_PRECONDITION` |
| Guest has a vTPM | `FAILED_PRECONDITION` |
| Live migration without shared storage, or with the disk outside its work directory | `FAILED_PRECONDITION` |
| Migration coordinator or TLS provider not configured (no CA) | `FAILED_PRECONDITION` |
| Orchestrator does not support VM migration | `FAILED_PRECONDITION` |
| The destination refused the guest, or the stream failed (`ErrMigrationFailed`) | `INTERNAL` |

`PrepareMigration` and `FinalizeMigration`, on the destination:

| Condition | gRPC status |
|-----------|-------------|
| Missing spec or receiver id | `INVALID_ARGUMENT` |
| Unknown receiver on finalize | `NOT_FOUND` |
| TLS provider not configured (no CA) | `FAILED_PRECONDITION` |
| Live migration without shared storage | `FAILED_PRECONDITION` |
| Guest has a vTPM | `FAILED_PRECONDITION` |
| Source guest arch differs from the destination's (`MigrationArchMismatchError`) | `FAILED_PRECONDITION` |
| `compute.migration_listen_address` unset or not an `IP:port` (`MigrationListenAddressError`) | `FAILED_PRECONDITION` |
| Receiver launch or stream failure | `INTERNAL` |

`platformd` wires the migration coordinator and TLS provider for the
`local-qemu` provider when it has the platform CA. The operator sets only the
optional `shared_storage` block and `migration_listen_address`.

## See Also

- [API](api.md) — full ComputeService surface
- [Engineering](engineering.md) — `compute.shared_storage` and the migration invariants
- [Architecture](architecture.md) — orchestrator internals
