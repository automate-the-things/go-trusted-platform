# IAM (re-export frontage) — Engineering Contract

> **Status: NORMATIVE** · Scope: `pkg/webservice/v1/rest/iam/`, `pkg/api/daemon/iam_*`, `pkg/api/grpc/proto/iam.proto`, `pkg/api/quic/iam_handlers.go`, `pkg/api/mcp/iam_tools.go`, `pkg/cli/commands/iam/` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> Design and boundaries: [architecture.md](architecture.md). Transport matrix:
> [api.md](api.md). Settings: [configuration.md](configuration.md).

---

## 1. There is no `pkg/iam` in this repository

go-qrdb owns the identity model and the single RBAC decision point; go-quicbaas
composes IAM and OIDC. This repository re-exports them as the platform's IAM
surface, through the go-quicbaas SDK's IAM client (`sdk/go/client/iam`).

What is local:

| Location | Role |
|---|---|
| `pkg/webservice/v1/rest/iam/` | REST: `router.go` (routes), `handlers.go`, `types.go`, `errors.go`; `adapter.go`, `adapter_helpers.go`, `adapter_support.go` and `adapter_unimplemented.go` (SDK adapter and the backend operations it reports as refused); `role_ids.go` (role references); `workspace_roles.go`; `proto.go`; `mirror.go` (user mirror) |
| `pkg/api/daemon/iam_service.go`, `iam_grpc_service.go`, `iam_token_service.go`, `iam_tenant_authz.go` | IAM service, `PlatformIAMService` implementation, token verification, tenant binding |
| `pkg/api/daemon/iam_rest.go`, `iam_rest_adapter.go` | Wiring of the REST routes in the daemon |
| `pkg/api/daemon/iam_service_stub.go` | Stands in for `iam_service.go` in a build without the `iam` tag |
| `pkg/api/daemon/iam_health_checker.go` | Health |
| `pkg/api/grpc/iam_service.go`, `iam_types.go`, `pkg/api/grpc/proto/iam.proto` | gRPC contract |
| `pkg/api/quic/iam_handlers.go`, `pkg/api/daemon/quic_iam.go`, `quic_iam_category.go`, `quic_iam_authorizer.go` | QUIC |
| `pkg/api/mcp/iam_tools.go` | MCP tools |
| `pkg/cli/commands/iam/` | CLI |
| `pkg/platform/service/tenant_user.go`, `iam_user_reconcile.go` | Registration mirror and startup repair |

`pkg/auth/` is transport authentication, not IAM. Do not extend it into an
authorization engine: the platform validates broker tokens and decides nothing
([auth engineering](../auth/engineering.md)).

## 2. The user mirror — where two identity stores meet

`QuicBaaSUserMirror` (`pkg/webservice/v1/rest/iam/mirror.go`) copies a platform
user into the stack's IAM tenant, so that `/api/v1/iam/users` shows it.

- `NewQuicBaaSUserMirror(client IAMClient)` must get the same `IAMClient` as the
  REST IAM router. With different clients the two surfaces diverge and nothing
  detects it.
- The `IAMUserMirror` interface lives in `pkg/platform/service` and its
  implementation in the REST package, so the service layer does not import the
  REST layer.

What keeps the two stores in step (the reasons are in
[architecture.md](architecture.md#what-keeps-the-mirror-working)):

| Guarantee | Where | Typed error |
|---|---|---|
| A new IAM tenant carries the built-in roles the mirror names | `tenant.Manager.CreateTenant` → `EnsureDefaultRoles` → SDK `iam.RoleClient.Reconcile` (`pkg/tenant/manager.go`) | `tenant.ErrDefaultRolesFailed`; the IAM tenant is rolled back |
| A role named on a user is sent to the SDK as that role's ID | `restiam.ResolveRoleIDs` / `ResolveRoleID` (`role_ids.go`), called by `CreateUser`, `AssignRole` and `RevokeRole` on `QuicBaaSIAMAdapter` and on `IAMGRPCService` | `restiam.ErrRoleNotFound` (gRPC `NotFound`, REST 404), `restiam.ErrRoleListFailed`, `restiam.ErrMissingRole`; nothing is written |
| A user update that names roles replaces the user's roles | `restiam.SetUserRoles`, called before the field update by `IAMHandlers.UpdateUser` (through `QuicBaaSIAMAdapter.SetUserRoles`) and `IAMGRPCService.UpdateUser` | resolution errors as above, nothing written; `restiam.ErrUserRolesSyncFailed` for a failed assign or revoke, roles assigned first |
| A registered tenant owner is in the IAM tenant | `TenantUserService.RegisterNewUser` mirrors the owner with `iamMirrorRoles` (`admin`) | `service.ErrIAMMirrorFailed`; the platform user and the tenant are deleted |
| A platform user missing from its IAM tenant is mirrored at startup | `service.IAMUserReconciler.Reconcile`, started in the background by `HandlerRegistry.startIAMUserReconcile` (`pkg/webservice/v1/registry.go`); membership is read through `QuicBaaSUserMirror.MirroredEmails` and compared by lower-cased email | `service.ErrIAMReconcileFailed` only when the platform user store cannot be read; per-user and per-tenant failures are logged with `user_id` and counted in `IAMUserReconcileReport.Failed` |

`tenant.NewManager` refuses a config without `IAMRoleClient`
(`ErrInvalidRequest`), so no wiring can create a tenant that cannot hold users.

## 3. Two tenant route trees

`pkg/webservice/v1/rest/iam/router.go` registers each tenant-bound capability
twice, and both forms call the same handler:

| Capability | Tenant from the session | Tenant in the path |
|---|---|---|
| Users | `/api/v1/iam/users` | `/api/v1/iam/tenants/{tenant}/users` |
| Groups | `/api/v1/iam/groups` | `/api/v1/iam/tenants/{tenant}/groups` |
| Roles | `/api/v1/iam/roles` | `/api/v1/iam/tenants/{tenant}/roles` |
| Policies | `/api/v1/iam/policies` | `/api/v1/iam/tenants/{tenant}/policies` |
| Applications | `/api/v1/iam/apps` | `/api/v1/iam/tenants/{tenant}/apps` |
| Permission check | `/api/v1/iam/permissions/check` | `/api/v1/iam/tenants/{tenant}/permissions/check` |

The routes with their methods are in [api.md](api.md) §2 to §6.

An unscoped route works on the tenant of the verified session. It may name that
tenant in the `tenant_id` query; `RequireOwnTenant` refuses any other tenant
with 403, in the query and in the path. Use the path form when the target
should be visible in the request.

`/api/v1/iam/tenants` and `/api/v1/iam/tenants/{tenant}` manage the IAM tenant
records and are open to the system tenant only. They are not
`POST /api/v1/tenants`, which creates a platform tenant with its VLAN, bridge,
keyspace and data encryption key ([`docs/tenant/`](../tenant/)).

## 4. Exported surface

| Surface | What it carries |
|---|---|
| gRPC | `PlatformIAMService`, 41 RPCs (`pkg/api/grpc/proto/iam.proto`) |
| REST | the two route trees of §3 and the tenant records |
| QUIC | users `0xA9`–`0xAD`, roles `0xB5`–`0xBA`, groups `0xBB`–`0xBF`, `0xF6`–`0xFB`, and the category `OpIAMCategory` `0x51` for tenant records, group update and role update ([api.md](api.md) §5a) |
| MCP | 28 `iam_*` tools; `iam_authenticate`, `iam_create_token` and `iam_revoke_token` refuse every caller |
| CLI | `platformctl iam` with `user`, `group`, `role`, `tenant`, `policy`, `app` |
| SDK | `sdk/go/services/iam` |

Policies and applications have no QUIC opcode and no MCP tool.

## 5. Operations that are accepted and refused

**Groups.** The go-quicbaas SDK has no groups, so the daemon refuses every group
operation with `ErrGroupsNotSupported`, on every backend: REST answers 501, gRPC
`Unimplemented`. `iam group add-member` and `iam group remove-member` send their
request like the other verbs and print that refusal.

**Policy creation and policy test over gRPC.** The SDK requires a policy's rules
as structured values and a policy test's policy name.
`IAMGRPCService.CreatePolicy` sends only the YAML document and
`IAMGRPCService.TestPolicy` sends no policy name, so the SDK refuses both as
invalid input. That covers gRPC, Unix and the CLI. The REST adapter sends both:
it parses the rules (`parsePolicyRulesFromYAML`) and takes `policy_name`.

**The embedded backend.** Its SDK transport registers no handler for these
operations, so they are refused on every transport. The web REST API answers
501. gRPC answers `Internal` with the backend's text
(`UNIMPLEMENTED: embedded: unknown method: ...`), because `wrapError` does not
classify `embedded.UnknownMethodError`.

| Object | Refused on the embedded backend |
|---|---|
| User | assign role, revoke role, an update that changes roles |
| Group | every operation, on a remote backend too |
| Policy | update, validate, test |
| Application | update, rotate secret |
| Permission | check: the embedded transport has no policy enforcement point. It refuses the call and never answers allow |

The REST routes report the support of the backend
(`IAMRouter.backendOp`, `adapter_support.go`).

**Fields without effect.**
`CreateTenant` and `UpdateTenant` do not forward `max_users`, and the embedded
backend stores no tenant settings, so `mfa_required` is lost there too. The
embedded backend also ignores `attributes` in a user update.
`RegisterApp` and `UpdateApp` do not forward `resource_prefix`.

## 6. Invariants

1. **The platform validates tokens; it does not decide authorization.** RBAC
   decisions belong to go-qrdb through the stack. `pkg/auth` validates; it does
   not adjudicate.
2. **Validation, test and creation of a policy are separate operations.**
   `ValidatePolicy` checks a document and stores nothing. `TestPolicy`
   evaluates one request against a stored policy, not against a draft.
3. **Application secrets are never read.** A backend returns a secret at
   registration or rotation; there is no "get secret".
4. **CLI verbs are tenant-explicit.** Every tenant-bound verb takes the tenant
   as a positional argument or as `--tenant`.
5. **No emulation.** An operation the backend refuses is refused to the caller.
6. **The daemon starts only on stored policies that it can evaluate.** The start
   reads every policy of every tenant
   (`pkg/api/daemon/iam_stored_group_policies.go`). A policy that names a group
   stops it with `ErrStoredPoliciesNameGroups`, and a tenant list, policy list
   or document that cannot be read stops it with `ErrStoredPoliciesUnreadable`.
7. **The policy subject of a caller has roles and no groups.** The web REST
   middleware, the listener authorizer and the MCP adapter send the same subject
   for the same identity, so one policy gives one answer on every transport.

## 7. Errors

| Error | Meaning |
|---|---|
| `ErrIAMServiceNotAvailable` | The daemon has no IAM client. gRPC and MCP answer `FailedPrecondition`, QUIC `StatusUnavailable` |
| `ErrIAMMissingParameter` | A required request field is empty (`InvalidArgument`) |
| `ErrIAMTenantForbidden` | The caller is bound to a different tenant |
| `restiam.ErrRoleNotFound`, `ErrRoleListFailed`, `ErrUserRolesSyncFailed` | Role references (§2) |
| `restiam.ErrInvalidPolicySpec` | The REST adapter cannot carry the policy document |
| `restiam.ErrPEPClientMissing` | REST permission check without a policy enforcement point (503) |

`IAMGRPCService.wrapError` maps the SDK's error codes to gRPC codes; an error
without a known code is `Internal`. The REST
status table is in [api.md](api.md) §9.

## 8. Test strategy

| Layer | Location | Covers |
|---|---|---|
| Unit | `pkg/webservice/v1/rest/iam/*_test.go`, `pkg/api/daemon/iam_*_test.go`, `pkg/cli/commands/iam/*_test.go` | Adapter translation, route registration, handler behaviour. `TestSDKQUIC_IAMGetUnknownUser` sends a GetUser through the SDK's QUIC transport to a loopback server and gets NotFound |
| Integration | `test/integration/iam/` | A running daemon with a real IAM backend |

## 9. Observability

`IAMServiceHealthChecker` registers in the daemon's health registry as `iam` and
reports unhealthy when the service is not running. Failed operations are logged
by `IAMGRPCService` with the tenant ID. Never log tokens, passwords or
application secrets; the output of `rotate-secret` is a credential.

## 10. Related

- [architecture.md](architecture.md) · [api.md](api.md) ·
  [configuration.md](configuration.md) · [cli.md](cli.md) · [user.md](user.md)
- [`docs/tenant/`](../tenant/) — platform tenancy
- [`docs/auth/`](../auth/) — transport authentication, login and sessions
- [`docs/ca/`](../ca/) · [`docs/kms/`](../kms/) — the other stack re-exports
