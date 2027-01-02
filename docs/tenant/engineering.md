# Platform Tenancy — Engineering Contract

> **Status: NORMATIVE** · Scope: `pkg/tenant/` · Last verified: 2027-01-01
> Conflicts with this document are defects. Fix them here first.
> Design and boundaries: [architecture.md](architecture.md). Transport matrix:
> [api.md](api.md).

---

## 1. Package layout

| File / dir | Holds |
|---|---|
| `manager.go` | `Manager` — the service; `NewManager(cfg *ManagerConfig)` |
| `entity.go` | The tenant entity |
| `state.go` | The five-state lifecycle and its transition map |
| `isolation_class.go` | `IsolationClass` and `ParseIsolationClass`: how a tenant's records are kept apart, `shared-network` or `dedicated-cluster`. Empty means no class. The entity and the read APIs carry the field, but nothing sets it today: `CreateTenant` takes a class and refuses each one that is not in `ManagerConfig.IsolationClasses`, and `NewManager` refuses a list that is not empty |
| `access.go` | The access rules every transport shares: `AuthorizeTenantAccess`, `AuthorizeCrossTenant`, `AuthorizeNameLookup` |
| `quotas.go` | `ComputeQuota`, `NetworkQuota`, `StorageQuota`: limits and usage |
| `network.go` | `VRFInfo`, the name and L3VNI of a tenant's VRF, which `TenantEntity.VRF` holds (nil for a tenant that has none), and `NetworkIdentity`, the interface that assigns (`Attach`), releases (`Detach`) and reads (`Get`) it |
| `vrf_quota.go` | `VRFQuota`: limits on a tenant's VRFs, networks and services. Nothing uses the type: no `TenantEntity` field and no API carries such a limit. The VRF itself is in `TenantEntity.VRF`, which every API shows |
| `quota/` | `Enforcer` (checks and reservations), `Tracker` (usage) and `Record`, the stored quota record (§6). `quicbaas.QuotaStore` (`pkg/storage/quicbaas/quota_store.go`) stores it |
| `admission/` | Payment of a sign-up: `PaymentProvider`, the interface to a payment provider, and `Asker`, which asks it for the state of a payment. A provider error, a timeout or an unknown answer is an error, never a state. No part of platformd uses the package yet |
| `keyspace.go` | Key paths under `tenants/{tenant}/{kind}/{id}`; the kinds are `nodes`, `networks`, `clusters`, `ca` |
| `dek_client.go` | Per-tenant DEK operations; `NewTenantDEKClient(dek quicbaas.DEKClient) TenantDEKClient` |
| `config.go` | `Config` (§9) |
| `errors.go` | Typed errors |

A tenant is an IAM tenant record with quotas and, when the manager is configured
for them, a VRF, a DEK and a per-tenant barrier. The VRF is a name and a number
that SDN assigns; no bridge, overlay or gateway is configured from it yet
([architecture.md](architecture.md)). A tenant has no VLAN range and no bridge.
Under the
[reference network](../architecture/reference-network.md) switch VLANs are
underlay zones and tenants never create zones.

## 2. The lifecycle

`State` is a `string` type (`pkg/tenant/state.go`) with five values:

| Constant | Value |
|---|---|
| `StateCreated` | `created` |
| `StateActive` | `active` |
| `StateSuspended` | `suspended` |
| `StateDeleting` | `deleting` |
| `StateDeleted` | `deleted` |

`ValidTransitions` (`state.go`) is an explicit allowlist:

```
created   -> active | deleting
active    -> suspended | deleting
suspended -> active | deleting
deleting  -> deleted
deleted   -> (nothing)
```

Three properties that follow, and that callers depend on:

1. **`deleted` is terminal.** No transition leaves it. A deleted tenant is not
   revived; a new one is created.
2. **`deleting` only goes forward.** Deletion cannot be cancelled once entered.
3. **Same-state transitions are allowed for idempotency**
   (`State.CanTransitionTo`, `state.go`). Suspending a suspended tenant
   succeeds, and resuming an active tenant succeeds without a change
   (`Manager.ResumeTenant`) on every transport. This is deliberate — retried API
   calls must not fail — and it means
   `CanTransitionTo(s, s)` is always true, including for `deleted`.

An invalid transition is `ErrInvalidTransition`; a state value outside the five
is `ErrInvalidState`.

**A `created` tenant can be neither suspended nor resumed.** Both calls return
`ErrInvalidTransition`. `CreateTenant` leaves a new tenant `active`, but every
tenant reads as `created` after a restart (§6), and no manager call moves a
tenant from `created` to `active`. Such a tenant can still be deleted.

## 3. Quotas

`ComputeQuota` (`quotas.go`) carries **limits and usage in the same struct**:

| Limit | Usage counterpart |
|---|---|
| `MaxVMs` | `UsedVMs` |
| `MaxContainers` | `UsedContainers` |
| `MaxVCPUs` | `UsedVCPUs` |
| `MaxMemoryMB` | `UsedMemoryMB` |
| `MaxDiskGB` | `UsedDiskGB` |

`HasCapacity(vms, containers, vcpus, memoryMB, diskGB int64) bool` checks a
prospective allocation against all five.

`NetworkQuota` holds bridges, ports and bandwidth in Mbps, and `StorageQuota`
holds volume capacity in GB and snapshots, in the same way.

**A limit of `0` means no capacity.** The CLI tables of `tenant show`,
`tenant quotas get`, `tenant quotas set` and `tenant usage` print it as
`unlimited`, but the server admits nothing against it.

**A unit mismatch to watch.** The memory field is `MaxMemoryMB` — **megabytes** —
while the CLI flag is `--max-memory-gb`, which the CLI multiplies by 1024.

**Partial quota updates are explicit.** `quotas set` uses
`cmd.Flags().Changed("max-vms")` per flag, so an unset flag leaves the existing
limit alone rather than zeroing it.

**A create replaces whole sections.** `Manager.CreateTenant` takes a section
the request carries as it is, so a limit left out of that section is `0`. A
section left out gets the default (§9).

**An update never touches usage.** `Manager.UpdateQuotas` applies each section
through `SetLimits`, which copies the `Max*` fields and leaves the `Used*`
counters alone; usage moves only through `Reserve` and `Release`.
`TenantGRPCServer.UpdateQuotas` starts from `GetQuotas` and overwrites only the
limits the request carries, so an absent section keeps its limits and
`MaxDiskGB`, which the gRPC message cannot carry, keeps its value. A limit below
what the tenant has in use is accepted.

**Limits are stored.** With a quota store, `UpdateQuotas` writes the tenant's
record (§6) before it changes anything in memory, and `GetQuotas` reads the
limits from that record on every call. A tenant with no stored limits has the
defaults (§9). A store that cannot answer is `ErrStorageFailed`, never the
defaults.

Exceeding a quota is `ErrQuotaExceeded`.

## 4. Errors

Typed structs, plus two sentinels:

**Sentinels:** `ErrInvalidID` (`errors.New("tenant: invalid id segment")`),
`ErrNilBarrierStatus` (a value of `ErrNilBarrierStatusType`).

**Typed:** `ErrTenantExists`, `ErrTenantNotFound`, `ErrInvalidRequest`,
`ErrInvalidState`, `ErrInvalidIsolationClass`,
`ErrIsolationClassUnavailable`, `ErrInvalidTransition`,
`ErrStorageFailed`, `ErrQuotaExceeded`, `ErrResourceLimitReached`,
`ErrDEKOperationFailed`, `ErrDefaultRolesFailed`, `ErrConfigValidation`,
`ErrBarrierOperationFailed`, `ErrBarrierNotSupported`, `ErrVRFNotAttached`,
`ErrVRFOperationFailed`, `MessageError`, `WrappedError`.

`ErrVRFNotAttached` is the answer of a `NetworkIdentity` for a tenant that has no
VRF. The manager does not return it: such a tenant is read with a nil `VRF`.

**Access refusals** (`access.go`): `ErrTenantForbidden`, `ErrTenantSystemOnly`,
`ErrNameLookupDenied`. The `quota/` package has its own errors.

`ErrBarrierNotSupported` is the one to notice: **per-tenant barriers are not
available in every configuration.** Code must handle the capability being absent
rather than assuming a barrier exists.

`ErrNilBarrierStatus` being a *typed* sentinel rather than `errors.New` is
unusual; compare it with `errors.Is` like any other sentinel.

## 5. Invariants

1. **A tenant's IAM record, default roles, DEK and VRF are created together.**
   `CreateTenant` undoes the earlier steps when a later one fails, so a failure
   of the roles (`ErrDefaultRolesFailed`), the DEK (`ErrDEKOperationFailed`) or
   the VRF (`ErrVRFOperationFailed`) removes the IAM record rather than leaving a
   partially constructed tenant. The rollback runs
   even when the request was cancelled or timed out, for at most 30 seconds. A
   per-tenant barrier that fails to initialise is logged and can be initialised
   later.
2. **A tenant has at most one VRF, and it follows the tenant's life.**
   `CreateTenant` attaches it. `DeleteTenant` releases it before it destroys
   anything, and a failure there stops the delete, because the record of a
   deleted tenant would hold its number for good. When the IAM delete fails and
   the tenant still exists, the manager attaches a VRF again; its number can
   differ. No traffic uses the VRF yet, and suspension and resumption, which are
   state changes only, leave it as it is.
3. **Quota checks precede allocation.** `CheckQuota` exists as its own RPC so a
   caller can ask before acting. An exceeded quota is an answer
   (`available: false` with the reason); any other failure, such as an unknown
   tenant, is an error on every transport. Without a quota enforcer (the
   IAM-only manager platformd runs) the quotas in the manager's memory, set by
   `CreateTenant` and `UpdateQuotas`, are the limits. The check does not read
   the stored record: after a restart, until the next `UpdateQuotas`, it admits
   nothing, and it does not see limits another node set. `volumes` is refused
   there because the entity tracks volume capacity in GB, not a count.
   `GetUsage` likewise refuses an unknown tenant.
4. **DEK rotation makes a new key version.** `RotateTenantDEKWithOptions` returns
   the old and the new version in a `DEKRotationResult`. With `background` set it
   may start re-encryption of the data sealed under the old version. The DEK
   status then says only that re-encryption is in progress; it carries no
   counts.
5. **Suspension is reversible; deletion is not.** See §2.
6. **DEK bytes never pass through this package.** DEK operations go through
   `TenantDEKClient`, which names a DEK by its path and delegates to the stack's
   DEK client.

## 6. Persistence

Three parts of a tenant are stored: its IAM tenant record, its quota record when
quotas were set, and its VRF record when it has a VRF. `CreateTenant` writes the
IAM record through
`iam.TenantClient`, and `ErrStorageFailed` wraps a failure there. It holds the
ID, the name, the display name and the timestamps.

The **VRF record** belongs to SDN (`pkg/sdn/vrf`,
[SDN](../sdn/architecture.md#tenant-vrfs-pkgsdnvrf)). It holds the tenant ID, the
VRF's name, its number and its L3VNI, and it survives a restart. The manager
never caches it: `CreateTenant` returns what `Attach` answered, and `GetTenant`,
`GetTenantByName`, `ListTenants` and `UpdateTenant` read it each time. A tenant
with no record is returned with a nil `VRF` and logged once as a warning; any
other read failure is `ErrVRFOperationFailed`, and the read fails.

The **quota record** (`quota.Record`) holds the tenant's limits and its amounts
in use, one record per tenant ID. `UpdateQuotas`, and a `CreateTenant` that
carries quotas, write the limits; no part of platformd writes the amounts in use
yet. The record is in the system tenant's store, not in the tenant's own
keyspace, so a tenant's admin cannot raise the limits there. Every read is
linearizable, so every client of the store sees the same limits. An update reads
the record, changes it and writes it back only if the stored record is still the
one it read. After a lost attempt it waits a random time of at most 64 ms, which
the context can end, and after 32 lost attempts (`quota.UpdateAttempts`) it
returns `quota.ErrRecordConflict`. That
guard holds among the writers of one platformd process. QuicBaaS compares and
writes in two steps, so two nodes that update the same tenant at the same moment
can still both succeed, and the later write stands. The store needs the embedded
QuicBaaS service. Deleting a tenant leaves its quota record; tenant IDs are
never reused.

The record also holds the open **reservations**. platformd runs no enforcer yet;
an `Enforcer` on this store works as follows:

- `ReserveFor` checks the limit and adds the reservation in one update. A tenant
  without stored limits has those of `WithDefaultLimits`. A reservation carries
  its resource type and amount, the kind and ID of the resource it is for, and
  its times. `Reserve` is the same without a kind and ID.
- `Commit` turns the reserved amount into use, and `Release` drops it, each in
  one update. The reservation ID carries the tenant ID, so any enforcer on the
  store can end the reservation. Ending it a second time changes no amount and
  returns `ErrReservationNotFound`.
- `ReleaseUsage` lowers the amount in use in one update, never below zero.
- A reservation that nobody ended still counts after its expiry (5 minutes
  unless `WithReservationTTL` sets another time). `SettleExpired` asks the
  function given to `WithResourceExists` whether the resource exists. If not, or
  if the reservation names none, the amount is given back. If it exists, the
  amount becomes use, and for one more such time `Commit` and `Release` of that
  reservation return `ErrReservationAlreadyCommitted`; a create that then fails
  calls `ReleaseUsage`. If the function returns an error, or none was given, the
  reservation stays and is asked about again.
- `SettleExpired` runs when a reservation meets the limit, and in
  `CleanupExpiredReservations` for the tenants this enforcer reserved for.
- A limit below the present use stops nothing. A further reservation is
  `ErrQuotaExceeded` with `Available` 0.

Creates of one tenant write the same record, so they collide.
`TestReserve_AttemptsUnderContention` starts them at the same moment, on a store
in memory where one attempt takes 2 ms. Over five runs:

| Creates | Attempts per reservation, average | Most attempts of one | All done after |
|---|---|---|---|
| 2 | 1.5 | 2 | 4 to 5 ms |
| 8 | 3.2 to 3.5 | 5 to 6 | 23 to 36 ms |
| 32 | 5.4 to 5.8 | 8 to 10 | 117 to 171 ms |

An attempt is lost only to another write of the record, so 32 creates that write
once each cannot use up the 32 attempts.

A tenant's lifecycle state, labels and annotations live only in the `Manager`'s
in-memory cache. A tenant rebuilt from IAM, after a restart, starts as `created`
with no labels or annotations, and its entity carries no quotas (`FromIAM`,
`entity.go`); `GetQuotas` takes the limits from the quota record. The
SDK's tenant update rewrites the IAM name to the display name, so a by-name
lookup that falls back to IAM never replaces a cached record: a name the cached
record does not carry is `ErrTenantNotFound`.

`GetTenant` and `GetTenantByName` return `ErrTenantNotFound` when IAM has no such
record, `ErrStorageFailed` when IAM cannot answer, and `ErrVRFOperationFailed`
when the VRF record cannot be read.

A read from IAM fills the cache only where it holds no record for the tenant, so
it never overwrites the state or quotas of a cached one. A tenant whose create
is still running, or was rolled back, is not cached by a read.

`Sync` stores the tracked usage and removes expired quota reservations. It
returns `ErrStorageFailed` when the usage could not be stored; the expired
reservations are removed in that case too.

The `keyspace.go` helpers compose paths only. A caller stores the value under the
path in the parameter store (`params/`) or the secret store (`secrets/`); the
first-boot LUKS recovery escrow (`pkg/app/firstboot_handoff.go`) uses them.

## 7. Test strategy

| Layer | Location | Covers |
|---|---|---|
| Unit | `pkg/tenant/**/*_test.go` | State transitions, quota arithmetic, keyspace paths, the DEK adapter |
| Unit | `pkg/tenant/manager_vrf_test.go`, `pkg/sdn/vrf/*_test.go` | The VRF across create, read, a failed create and delete; the allocator and its stored records |
| Integration | `test/integration/tenant/vrf_test.go` | `platformctl` shows the VRF on create, two tenants have different numbers, and a delete releases the number |
| Unit | `pkg/api/daemon/tenant_*_test.go` | TenantService over gRPC (direct calls) and QUIC (a loopback server through the SDK), including status codes |
| Unit | `test/integration/tenant/cli_exec_test.go` | The CLI adapter's flag rendering and JSON parsing, untagged, in `make test` |
| Integration | `test/integration/tenant/` | Lifecycle, quotas, DEK and barrier operations against a running daemon, on all six transports |
| Integration | `test/integration/tenant/initial_admin_test.go`, `foreign_tenant_test.go` | The owner invitation's refusals: `platformctl tenant invite-owner` for an unknown tenant or with no `--email`, a request with no email on gRPC, REST, QUIC, MCP and Unix (`TestTenantInviteOwner_MissingEmail_MultiProtocol`), the Unix-socket operator told to sign in (`TestTenantInviteOwner_UnixCallerNotSignedIn`), and a caller of another tenant refused on gRPC, REST, MCP and QUIC (`TestForeignTenant_InviteOwnerRefused`) |
| Integration | `test/integration/tenant/isolation_test.go` | An update, a suspension or a quota change of one tenant leaves another as it was. One system caller makes every call, so it checks no access refusal; the invitation, user and authorization subtests assert none either |
| Integration | `test/integration/tenant/foreign_tenant_test.go` | A caller of another tenant refused tenant creation, the tenant list and another tenant's IAM users (`TestForeignTenant_IAM`) |

The transition table and `HasCapacity` are pure functions and are the cheapest
things in the feature to test exhaustively; do so before touching either.

The integration suite tests the one `platformd` the devcontainer runner starts,
through the endpoints it exports (`TENANT_*_ENDPOINT`, `TENANT_SOCKET_PATH`) and
the mTLS trio (`PLATFORM_CLIENT_CERT`, `PLATFORM_CLIENT_KEY`,
`PLATFORM_CA_CERT`). A test never starts a QuicBaaS node of its own: a second
node in the container binds the ports the daemon already holds and tests nothing
the daemon serves. `pkg/arch/integration_daemon_guard_test.go` fails
`make test` on any reference to the SDK's `NewServer` under `test/integration/`.
The TenantService protobuf contract and its status codes are checked in the
unit suite (`TestTenantGRPCServer_*`, `TestSDKQUIC_Tenant*` in
`pkg/api/daemon`); the integration suite checks the same operations end to end
through every transport in `TestTenantMultiProtocol`.

The integration suite tests only the refusals of the owner invitation; the
successful call is covered in `pkg/api/daemon/tenant_initial_admin_test.go`. The
server resolves a caller by user id or by verified email, and refuses a caller
with no IAM identity — the Unix-socket operator — with `ErrCallerNotSignedIn`
(`FailedPrecondition`).

## 8. Observability

`GetUsage` reports consumption, and `GetQuotas` the limits; `GetTenantDEKStatus`
reports key state; `GetTenantBarrierStatus` reports barrier state. All four are
read-only and safe to poll.

The CLI reads an unseal key from a file or from standard input (`--key-file`);
no flag takes the key itself. **Unseal keys must not be logged.** A key held as
hex or base64 becomes a key file with `xxd -r -p tenant-a.hex > tenant-a.key` or
`base64 -d tenant-a.b64 > tenant-a.key`, run under `umask 077`.

## 9. Configuration

The platform configuration file has no tenancy section. The tenant manager is
configured in code with `tenant.Config` (`pkg/tenant/config.go`), built from
`tenant.DefaultConfig()`.

| Field | Type | Default | Meaning |
|---|---|---|---|
| `DefaultComputeQuota` | `ComputeQuota` | 10 VMs, 50 containers, 32 vCPUs, 65536 MB memory, 1024 GB disk | Compute quota a new tenant gets unless the request carries one |
| `DefaultNetworkQuota` | `NetworkQuota` | 5 bridges, 100 ports, 10000 Mbps | Network quota a new tenant gets unless the request carries one |
| `DefaultStorageQuota` | `StorageQuota` | 2048 GB volumes, 100 snapshots | Storage quota a new tenant gets unless the request carries one |
| `EnableDEKIsolation` | `bool` | `true` | Create a per-tenant DEK at tenant creation; `NewManager` refuses to start without a DEK client when it is on |
| `DEKAlgorithm` | `string` | `aes-256-gcm` | Empty means the backend default; otherwise one of `aes-128-gcm`, `aes-192-gcm`, `aes-256-gcm`, `chacha20-poly1305`, `xchacha20-poly1305` |
| `DEKMaxOperations` | `uint64` | `0` | No effect: the manager does not pass it to the DEK |
| `DEKMaxBytes` | `uint64` | `0` | No effect: the manager does not pass it to the DEK |
| `DEKWarningPercent` | `int32` | `80` | No effect beyond the range check below: the DEK status reports no usage warning |

`Config.Validate` rejects negative quota limits with `ErrConfigValidation`. It
checks the DEK fields — an unsupported `DEKAlgorithm`, a `DEKWarningPercent`
outside 0-100 — only when `EnableDEKIsolation` is true.

### How platformd builds the manager

`platformd serve` builds the manager in `newIAMOnlyTenantManager`
(`pkg/daemon/commands/serve_tenant.go`), over the quicbaas IAM tenant client and
the quota store, from `tenant.DefaultConfig()` with `EnableDEKIsolation` turned
off. Without an embedded QuicBaaS service it logs a warning and keeps the limits
in memory. With SDN enabled and a network plan configured (`sdn.environment`) it
passes the VRF allocator of `pkg/sdn/vrf` as the network identity; an allocator
that cannot be built leaves the daemon with no tenant manager. It passes no DEK
client, no tenant barrier client, no quota enforcer and no usage tracker:

| Operation | Result on platformd |
|---|---|
| Create, read, update, delete | Work |
| VRF | Assigned at creation when SDN has a network plan; without one, tenants have none |
| Quotas | Work; the limits are stored and survive a restart |
| Suspend, resume | Work until a restart; after it the tenant is `created` and both are refused (§2) |
| Rotate DEK, DEK status | `ErrInvalidRequest` *"DEK isolation is not enabled"* |
| Barrier init, barrier unseal | `ErrInvalidRequest` *"tenant barrier client is not configured"* |
| Barrier seal, barrier status | `ErrBarrierNotSupported` |
| Usage | Zero for every resource |
| Quota check | Compares the amount with the limit in the manager's memory (§5); refuses `volumes` |
| Sync | Succeeds with nothing to do |

## 10. Related

- [architecture.md](architecture.md) · [api.md](api.md) · [cli.md](cli.md) · [user.md](user.md)
- [`docs/sdn/`](../sdn/) — overlays and routing domains
- [`docs/compute/`](../compute/) — what consumes a tenant's compute quota
- [`docs/iam/`](../iam/) — tenant-scoped users, groups, roles and policies
