# Tenant Architecture

> **Status: NORMATIVE** · Scope: `pkg/tenant/` · Last verified: 2027-01-01
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: architecture (this file) · [engineering.md](engineering.md) ·
> [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

## The problem

Multi-tenancy on an ordinary platform is a filter: rows carry a tenant column
and queries add a predicate. On a platform whose premise is hardware-rooted
isolation, a filter is the wrong mechanism — a bug in one query, or one code
path that forgets the predicate, and the isolation is gone with nothing to
detect it.

## The shape chosen

A tenant is an IAM tenant record with a lifecycle and quotas. A network identity
and two cryptographic mechanisms can be added to it, each behind its own client:

| Part | What it does |
|---|---|
| **IAM tenant record** | The identity boundary: users, groups, roles and policies belong to a tenant, and a caller acts only on its own tenant unless it belongs to the system tenant |
| **Quota** | Limits held per tenant; `CheckQuota` answers whether an amount fits before it is used |
| **VRF** (optional) | The name and number of the tenant's IP-VRF, assigned by SDN when the tenant is created |
| **DEK** (optional) | A data encryption key per tenant, created with the tenant and rotated on its own |
| **Barrier** (optional) | Seals the tenant's data until an unseal key is given |

platformd always has the first two, and the VRF when SDN has a network plan. It
runs the manager with DEK isolation off and with no barrier client, so the DEK
and barrier operations are refused
([engineering.md](engineering.md) §9).

`pkg/tenant/keyspace.go` names the key paths for tenant-owned values,
`tenants/{tenant}/{kind}/{id}`. It composes paths; it enforces nothing.

### Network identity: a VRF number

**A tenant's network identity is one IP-VRF: a name and a number.** The tenant
record (`TenantEntity.VRF`) holds the VRF's name, such as `vrf-t1`, and its
L3VNI, the number that names the VRF in the network plan. SDN assigns both
(`pkg/sdn/vrf`): it takes the lowest tenant VRF number that is free, from 1 to
99,999, and the plan computes the L3VNI from it
([SDN](../sdn/architecture.md#tenant-vrfs-pkgsdnvrf)). The caller cannot choose
either. The tenant manager reaches SDN through the `NetworkIdentity` interface
(`pkg/tenant/network.go`) and does not import it.

The VRF is assigned when the tenant is created and released when it is deleted.
Every reply that carries a tenant shows it, on every transport and in the CLI
([api.md](api.md) §2, [cli.md](cli.md) §2).

**A tenant can have no VRF.** platformd assigns VRFs only when SDN is enabled
with a network plan (`sdn.environment`). A tenant created without one has no VRF
and shows none, and a later start with a plan does not assign it one.

**The VRF is a record; no traffic uses it yet.** No bridge, overlay, gateway or
workload port is configured from it, so two tenants with two VRFs are not
separated on the network by them. Separating two tenants' traffic is not
something this feature provides.

**A tenant has no VLAN range and no per-tenant OVS bridge.** Switch VLANs are
underlay zones numbered per environment and tenants never create zones
([reference network](../architecture/reference-network.md)).

### Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **A tenant column and query filters** | One forgotten predicate is a total isolation failure with no signal. Isolation belongs in mechanisms that fail visibly. |
| **One shared DEK with per-tenant subkeys derived at read time** | A single compromise reaches every tenant, and rotation becomes all-or-nothing. Per-tenant DEKs make rotation a per-tenant operation. |
| **A VLAN range and an OVS bridge per tenant** | Per-tenant VLANs collide with the environment's underlay VLAN plan, and a bridge on one host does not separate traffic between hosts. |
| **Soft quotas measured after the fact** | Accounting after allocation means the limit is advisory. `CheckQuota` answers before. |
| **Reversible deletion (a "deleted" state you can leave)** | A tenant's IAM record and DEK are removed on deletion. A state you can return from would have to hold them indefinitely. |
| **Strict transitions with no same-state allowance** | Retried API calls and reconciliation loops would fail on the second attempt. `CanTransitionTo` permits same-state transitions for idempotency. |

## Component boundaries

| Piece | Package | Owner |
|---|---|---|
| Tenant manager, entity, lifecycle | `pkg/tenant/manager.go`, `entity.go`, `state.go` | this repo |
| Quotas and usage | `pkg/tenant/quotas.go`, `quota/` | this repo |
| Key paths | `pkg/tenant/keyspace.go` | this repo |
| DEK operations | `pkg/tenant/dek_client.go` — wraps `quicbaas.DEKClient` | **delegates to the stack** |
| **Key management** | consumed through the quicbaas SDK | **not this repo** |
| **Barrier** | consumed through the quicbaas SDK | **not this repo** |
| **Storage** | consumed through the quicbaas SDK | **not this repo** |
| **Tenant networks (overlays, routing domains)** | `pkg/sdn/` — [`docs/sdn/`](../sdn/) | this repo, separate feature |
| **Users, groups, roles** | IAM — [`docs/iam/`](../iam/) | **not this feature** |

**DEK bytes never reach this package.** `TenantDEKClient` delegates to the stack's
DEK client and names a DEK by its path.

## Trust boundaries

1. **Tenant → tenant.** The one this feature exists to establish. Every transport
   applies the same rules (`pkg/tenant/access.go`): a tenant-bound caller may name
   only its own tenant. Network separation is not provided here.
2. **Platform → tenant DEK.** The DEK is managed by the stack's key management,
   not held here. Rotation makes a new key version and can start re-encryption of
   the data sealed under the old one.
3. **Barrier.** When sealed, a tenant's data is inaccessible until an unseal key
   is supplied. The unseal key is the highest-value secret in the feature. The
   CLI reads it from a file or from standard input (`--key-file`), never from an
   argument; a key held as hex or base64 is decoded into a key file first — see
   [cli.md](cli.md) §5.
4. **Tenant administration.** Scoped on gRPC, QUIC, MCP and the daemon's REST
   server: reads need `tenant:read`; lifecycle, quota, DEK and barrier
   init/seal/unseal need `tenant:write`; delete needs `tenant:delete`. Behind the
   scope a tenant-bound caller acts only on its own tenant, and only the system
   tenant lists, creates or syncs tenants. A tenant may look up its own tenant by
   name; only the system tenant looks up any other. The console's REST server uses
   its own guard ([api.md](api.md) §7).

## What this feature deliberately does not do

- **It does not manage identities.** Users, groups, roles and policies are IAM's.
  IAM has its own tenant scoping, which is a different thing from a platform
  tenant — see [api.md](api.md) §6.
- **It does not manage keys.** DEKs and barriers come from the stack.
- **It does not program the datapath.** Overlays and routing domains belong to
  SDN, which also assigns the VRF number a tenant's record shows.
- **It does not meter workloads.** Creating a VM or a container does not consult
  the tenant quota, and platformd runs without a usage tracker.
- **It does not support undeleting a tenant.** See the rejected alternatives.

## Creating a tenant

`Manager.CreateTenant` runs these steps. The IAM record, the DEK and the VRF each
register a rollback, and a later failure undoes them in reverse order. The
rollback runs even when the request was cancelled or timed out, for at most 30
seconds.

1. Refuse an empty name, and a name that exists (`ErrTenantExists`).
2. Create the tenant in IAM under a new UUID.
3. Reconcile the default roles (`ErrDefaultRolesFailed` on failure).
4. Apply the quotas: a section the request carries, else the default.
5. With DEK isolation on, create the tenant's DEK (`ErrDEKOperationFailed` on
   failure).
6. With a network identity configured, attach the tenant's VRF
   (`ErrVRFOperationFailed` on failure).
7. Store the quota limits the request carries.
8. Move the tenant to `active` and cache it.

No barrier is started: only the operator holds the passphrase a tenant's barrier
starts with, and gives it to
`InitTenantBarrier` ([api.md](api.md) §5).

## Lifecycle

```
created   -> active | deleting
active    -> suspended | deleting
suspended -> active | deleting
deleting  -> deleted
```

`ValidTransitions` in `pkg/tenant/state.go` is the allowlist; the rules callers
depend on are in [engineering.md](engineering.md) §2. Suspension is a state of the
tenant record; it stops no workload and no traffic.

IAM stores the tenant's identity. The lifecycle state, quotas, labels and
annotations are held in the manager's memory ([engineering.md](engineering.md) §6).
After a restart every tenant is `created` again, and a `created` tenant can be
neither suspended nor resumed.

`Manager.DeleteTenant` moves the tenant to `deleting`, releases its VRF, removes
the DEK, seals the barrier and removes the IAM record. A VRF failure is returned
(`ErrVRFOperationFailed`) before anything is destroyed. A DEK or barrier failure
is only logged. An IAM failure is returned (`ErrStorageFailed`); if the tenant
still exists, the manager attaches a VRF to it again, and its number can differ
from the one it had. After a VRF or an IAM failure the tenant stays `deleting`,
so the delete can be repeated.

A released number is free: the next tenant created can get it.

## User-Tenant Relationship

Users are associated with tenants through the `TenantID` field on the User entity.

`entities.User` (`pkg/store/datastore/entities/user.go`) carries `TenantID`,
`IsTenantOwner`, the `InvitationID` that brought the user in, and `Roles`. An
`entities.Invitation` names the tenant, the invited email address, the role and
the expiry. One tenant has one owner and any number of members.

### Tenant Association Flow

```mermaid
flowchart TD
    A[User Registration] --> B{Has Invitation Token?}
    B -->|No| C[Create New Tenant]
    C --> D[Associate User with New Tenant]
    D --> E[Set IsTenantOwner = true]
    B -->|Yes| F[Validate Invitation]
    F --> G[Get TenantID from Invitation]
    G --> H[Associate User with Existing Tenant]
    H --> I[Set IsTenantOwner = invitation.InitialAdmin]
    I --> J[Assign Role from Invitation]
    J --> K[Save the user and mirror it into IAM]
    K --> L[Mark the invitation accepted]
```

### Invite-based tenant-owner enrollment

Redemption does not always produce a member. `entities.Invitation` carries an
`InitialAdmin` marker, and `RegisterInvitedUser` sets `user.IsTenantOwner` from
it. This is how the system admin enrolls a tenant's *first* administrator
without holding that tenant's credential: it mints a single-use invitation whose
redemption binds the redeemer's own passkey and marks them tenant owner.
Tenant ownership is a user flag and a token claim.

**Ownership is a property of the invitation, not of the redeemer.** The decision
is made once, by the issuer, at creation time:

| | who decides | how |
|---|---|---|
| `NewInvitation` | issuer | ordinary member invitation, `InitialAdmin` false |
| `NewInitialAdminInvitation` | issuer | owner invitation, `InitialAdmin` true |
| `*InvitationService.CreateInitialAdmin` | issuer | the only service path that persists the marker |

`CreateInitialAdminInvitation` on `TenantService` (system tenant only, on every
transport, QUIC under the tenant barrier category `0x9E` sub `0x05`, and from
the CLI as `platformctl tenant invite-owner`) is the call site that holds the
concrete `*InvitationService` and calls `CreateInitialAdmin`; see
[api.md §2](api.md#2-tenant-lifecycle). It records the caller's IAM user as
the inviter, so a caller with none — the Unix-socket operator — is refused
with `FailedPrecondition` after it passes the system-tenant rule.

A redeemer cannot ask for ownership, and an ordinary invitation cannot be
promoted to an owner invitation after the fact. `CreateInitialAdmin` is a
distinct service method rather than a field on `CreateInvitationRequest`
precisely because a request field would let any inviting tenant admin mint
themselves an owner. For the same reason the invitation handlers read their
tenant from the verified session and not from the request.

It is also **not** on the `InvitationServicer` interface. Every
holder of that interface serves tenant-scoped callers — the gRPC service in
`pkg/api/daemon`, which QUIC and MCP call too, the WebAuthn handler, `TenantUserService` —
so putting owner-minting there would hand the capability to all of them at once.
A request field and an interface method are the same widening in two shapes.
Ownership is conferred only by a call site holding the concrete
`*InvitationService`, and the call that exposes it is system-tenant-only,
because the method has no session and cannot check its caller.

**What this does and does not guarantee.** The platform issues the system admin no
credential in the tenant it provisions: ownership goes to whoever redeems the
invitation with their own authenticator. This is a statement about what the
platform issues, not about what a system-tenant principal can reach: the system
tenant may act on any tenant (`AuthorizeTenantAccess`).

### Time is a parameter

`entities.Invitation` never reads the clock. Every constructor and method
whose result depends on the time takes it as `now`:

| | uses `now` to |
|---|---|
| `NewInvitation`, `NewInitialAdminInvitation` | stamp `CreatedAt`/`UpdatedAt`; `ExpiresAt = now + duration` |
| `IsExpired(now)`, `CanAccept(now)` | decide expiry: expired only when `now` is strictly after `ExpiresAt` |
| `Accept(now)`, `Revoke(now)`, `Expire(now)`, `GenerateToken(now)` | stamp `UpdatedAt` (and `AcceptedAt`) |

Stored timestamps are normalized to UTC whatever zone `now` carries. A zero
`now` makes `IsExpired` report **expired**: it can only mean a caller that never
read the clock, and answering it literally would make every invitation
redeemable forever.

A clock fixed at construction cannot serve an entity: invitations loaded from
the datastore are reconstituted from a zero value and never run `NewInvitation`.
The clock therefore lives in the callers. `InvitationService` holds one,
fixed at construction, reads it **once per operation**, and passes that instant
to every entity method the operation calls — so `Accept` decides expiry and
stamps `AcceptedAt` at the same instant, a revoke or expiry stamps `UpdatedAt`,
and `CleanupExpired` judges every page against one cutoff. The HTTP handlers and
`TenantUserService.RegisterInvitedUser` read `time.Now()` at the request
boundary and pass it in the same way.

### JWT Token with Tenant Context

The token `pkg/webservice/v1/jwt` issues for a platform user carries the tenant:

```json
{
  "uid": "12345678901234567890",
  "user_id": "12345678901234567890",
  "tenant_id": "550e8400-e29b-41d4-a716-446655440000",
  "is_tenant_owner": true,
  "roles": ["owner"]
}
```

The tenant middleware reads `uid` as a decimal string
(`strconv.ParseUint`) and refuses a missing, zero or non-decimal value with
401; see [`docs/auth/api.md`](../auth/api.md#platform-session-token-claims).

### Which tenant a browser login lands in

A browser (WebAuthn) login lands in the **user's own workspace** — the tenant
in the user's `TenantID`, the one registration created or an invitation joined —
never in the operating or system tenant the ceremony runs in.
`TenantUserService.Workspace` resolves it by the backbone subject's email and
confirms the tenant still exists. A principal with no workspace is refused 403
rather than signed in to the operating tenant; see
[`docs/auth/architecture.md`](../auth/architecture.md#which-tenant-a-login-lands-in).

## Related Documentation

- [Engineering contract](engineering.md) — package layout, invariants, configuration
- [API reference](api.md) — every operation on every transport
- [IAM](../iam/architecture.md) — users, groups, roles and policies of a tenant
- [Authentication](../auth/api.md) — registration and sign-in
- [Barrier](../barrier/architecture.md#two-barriers) — the per-tenant barrier and the platform barrier
