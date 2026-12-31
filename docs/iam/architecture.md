# IAM Architecture

> **Status: NORMATIVE** · Scope: the platform's IAM surface · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: architecture (this file) · [engineering.md](engineering.md) ·
> [configuration.md](configuration.md) · [cli.md](cli.md) · [api.md](api.md) ·
> [user.md](user.md).

## The problem

The platform has to answer "who is this" for humans, service accounts, agents,
devices and workloads. It has to give the same answer everywhere: an
authorization model with two sources of truth has no source of truth.

## The shape chosen

**Re-export the stack's IAM; implement none of it.** go-qrdb owns the identity
model and the single RBAC decision point. go-quicbaas composes IAM and OIDC on
top. This repository exposes the result as the platform's IAM surface and
reaches it only through the go-quicbaas SDK's IAM client.

There is no `pkg/iam` package. `pkg/auth/` is **not** IAM: it is transport
authentication, by mTLS certificate and by platform token. The platform
validates broker tokens; it does not decide authorization.

### Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **A platform-local identity store beside the stack's** | Two identity stores give two answers to "who is this", and no way to tell which is right. The one place where two stores meet, WebAuthn registration, uses an explicit mirror. |
| **A second RBAC decision point in the platform** | It would drift from the one in go-qrdb, and nobody would see the drift until an authorization decision differed. |
| **A read operation for application secrets** | A secret that can be read again gets copied. A secret is returned once, when it is made. |
| **Merging roles on user update** | A merge leaves no way to remove a role with `update`. `update` with roles therefore replaces the set; `assign-role` and `revoke-role` make single changes. |

## Component boundaries

| Piece | Location | Owner |
|---|---|---|
| Identity model, RBAC decision point | go-qrdb, through go-quicbaas | not this repository |
| IAM and OIDC composition | go-quicbaas | not this repository |
| REST adapter and routes | `pkg/webservice/v1/rest/iam/` | this repository |
| WebAuthn user mirror | `pkg/webservice/v1/rest/iam/mirror.go` | this repository |
| Service, REST wiring, stub, health | `pkg/api/daemon/iam_*.go` | this repository |
| gRPC `PlatformIAMService` (41 RPCs) | `pkg/api/grpc/proto/iam.proto`, `pkg/api/daemon/iam_grpc_service.go` | this repository |
| QUIC handlers | `pkg/api/quic/iam_handlers.go`, `pkg/api/daemon/quic_iam.go` | this repository |
| MCP tools | `pkg/api/mcp/iam_tools.go` | this repository |
| CLI | `pkg/cli/commands/iam/` | this repository |
| Transport authentication | `pkg/auth/` ([`docs/auth/`](../auth/)) | this repository, a different feature |
| Login and refresh routes | `pkg/webservice/v1/router/authentication.go` | this repository |
| WebAuthn routes | `pkg/webservice/v1/router/webauthn.go` | this repository |
| Platform tenancy | `pkg/tenant/` ([`docs/tenant/`](../tenant/)) | this repository, a different feature |

## Data flow

```
CLI, SDK ── gRPC / Unix / QUIC / MCP ──> IAMGRPCService ──┐
                                                          ├──> go-quicbaas SDK IAM client ──> IAM backend
Console, SDK ── REST ──> IAMHandlers ──> QuicBaaSIAMAdapter ┘
```

The IAM backend is chosen by `quicbaas.transport`
([configuration.md](configuration.md)). The default, `embedded`, is an
in-process go-quicbaas server. The other values reach a remote go-quicbaas.

### What the embedded backend refuses

The embedded SDK transport registers fewer IAM operations than a remote
go-quicbaas. On the embedded backend these are refused on every transport, and
the platform does not emulate them
([SPEC](../SPEC.md#interfaces)):

- assigning a role to a user and revoking it, and so a user update that changes
  roles;
- adding, removing and listing group members;
- updating, validating and testing a policy;
- updating an application and rotating its secret;
- the permission check: it is refused, never answered with allow.

Registering an application there returns no client secret.

## Two things called "tenant"

- **`POST /api/v1/tenants`** creates a *platform* tenant: a VLAN, a bridge, a
  keyspace, a data encryption key and a quota ([`docs/tenant/`](../tenant/)).
- **`POST /api/v1/iam/tenants`** creates an *IAM scope* for users, groups,
  roles, policies and applications.

Creating a platform tenant also creates its IAM tenant
(`tenant.Manager.CreateTenant`). Creating an IAM tenant creates no platform
tenant.

## The mirror is the one place where two stores meet

`QuicBaaSUserMirror` copies a platform user into the stack's IAM tenant, so
that `/api/v1/iam/users` shows it. The mirror must get **the same `IAMClient`
as the REST IAM router**, so that both use one tenant store. With different
clients the stores diverge, and nothing detects it. When a user exists on one
surface and not on the other, look at the mirror first.

### What keeps the mirror working

The mirror names a role for every user it writes; the owner gets `admin`. The
IAM store refuses a user whose role does not exist.

- **Every IAM tenant created with a platform tenant has the built-in roles.**
  `tenant.Manager.CreateTenant` provisions them after it creates the IAM
  tenant, through the role reconciler (`EnsureDefaultRoles`,
  `pkg/tenant/manager.go`). It adds the built-in roles that are absent (`so`,
  `admin`, `operator`, `user`, `auditor`, `custodian`) and changes no custom
  role. A failure is `tenant.ErrDefaultRolesFailed` and rolls the IAM tenant
  back.
- **Role names are resolved to role IDs.** The SDK takes role IDs, and the ID
  of a built-in role is not its name. `restiam.ResolveRoleIDs`
  (`pkg/webservice/v1/rest/iam/role_ids.go`) lists the tenant's roles and maps
  each reference, first as an ID and then as a name. User creation, role
  assignment, role revocation and user update all resolve, in the REST adapter
  and in the gRPC service. An unknown reference is `restiam.ErrRoleNotFound`
  (gRPC `NotFound`, REST 404); a failed role read is
  `restiam.ErrRoleListFailed`. In both cases nothing is written.
- **A user update with roles replaces the roles.** `restiam.SetUserRoles`
  assigns each missing role, then revokes each extra one. A failure part-way
  (`restiam.ErrUserRolesSyncFailed`) therefore never leaves the user with fewer
  roles than before. This runs before the other fields are updated, so an
  unknown role refuses the whole update. An update that names no role leaves
  the roles alone.
- **The owner's mirror is part of registration.** When `RegisterNewUser` cannot
  mirror the new tenant owner, it deletes the platform user and the tenant and
  returns `service.ErrIAMMirrorFailed`. An invited registration does not mirror
  at registration time.
- **The daemon repairs missing users at startup.** When the WebAuthn surface
  wires the mirror, a background reconcile (`IAMUserReconciler`) reads every
  platform user and mirrors those that their IAM tenant lacks. It provisions
  the built-in roles first where they are absent, and leaves present users
  alone, so it is safe on every start. A failure is logged with the user ID and
  counted; it stops neither the other tenants nor the startup.

## Trust boundaries

1. **Caller to IAM.** Every gRPC method has a scope. A platform token is
   checked against its `scp` claim; a token without scope claims is checked by
   the IAM policy enforcement point
   ([`docs/daemon/api.md`](../daemon/api.md) §5). On MCP each `iam_*` tool needs
   the scope of its gRPC twin. `iam_authenticate` is open, as on QUIC; it,
   `iam_create_token` and `iam_revoke_token` refuse every caller
   ([api.md](api.md) §8). The web REST routes need the `admin` role
   ([auth architecture](../auth/architecture.md) §6c).
2. **Tenant to tenant.** A caller bound to a tenant is served only from that
   tenant. IAM tenant records belong to the system tenant.
3. **Platform to the stack's IAM.** The platform adapts and forwards. It does
   not decide.
4. **The mirror.** Two stores, one synchronisation point.
5. **Application secrets.** Returned once by the backend, at registration or
   rotation. No operation reads one.

## What this feature deliberately does not do

- It does not store identities or decide authorization.
- It does not run a second RBAC decision point.
- It does not let an application secret be read.
- It does not manage platform tenancy, although some routes have "tenant" in
  them.
- It does not issue or revoke tokens ([api.md](api.md) §6).

The CLI does not change group membership: its two verbs are stubs
([cli.md](cli.md) §3).

## P2P network IAM (planned)

P2P mode is planned ([letstrust.net `docs/modes.md`](../p2p/README.md)). IAM belongs to the lower
layers in every mode and is re-exported through the go-quicbaas SDK. P2P mode
differs in these points:

- **CA**: the go-xkms network CA, a threshold CA whose pools hold their keys in
  custody boundaries ([letstrust.net `docs/admission.md`](../p2p/README.md)).
- **Administrators**: hardware authenticators. Destructive commands carry
  administrator signatures that the device checks
  ([p2p/signed-objects.md](../p2p/signed-objects.md)).
- **Roles**: granted on attested capability and governed rules, never on a
  self-reported reputation
  ([p2p/roles-and-score.md](../p2p/roles-and-score.md)).
