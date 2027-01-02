# Platform Tenancy — API

> **Status: NORMATIVE** · Scope: tenant routes on every transport · Last verified: 2027-01-01
> Conflicts with this document are defects. Fix them here first.
> One row per capability across all six transports. A transport that does not
> carry a capability is written `MISSING`, never omitted.

---

## 1. The six transports

`sdk/go/protocol.go` declares six: `ProtocolEmbedded`, `ProtocolUnix`,
`ProtocolGRPC`, `ProtocolREST`, `ProtocolQUIC`, `ProtocolMCP`. **Unix is gRPC
over a Unix domain socket**, so gRPC and Unix share a column.
`ServiceRegistry.Tenant` carries the service in-process.

gRPC: `TenantService`, 20 RPCs (`pkg/api/grpc/proto/tenant.proto`).
REST: base path `/api/v1/tenants` (`pkg/webservice/v1/rest/tenant/router.go`).
QUIC: 15 tenant opcodes in the `0xDB`–`0xEB` range
(`sdk/go/wire/quicwire/protocol.go`), and five sub-operations under the
**tenant barrier category opcode `0x9E`** (`OpTenantBarrierCategory`): the
per-tenant barrier and the owner invitation. `0xE7` and `0xE8` are
reserved: the QUIC guard refuses both with `StatusPermissionDenied`.
MCP: 20 tools in two naming families — see §5. Arguments and results are in §11.

The daemon has a second REST server with its own tenant routes; §7 lists them.

---

## 2. Tenant lifecycle

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| List tenants | `GET /api/v1/tenants` | `ListTenants` | `0xDB` | `tenant_list` | ✅ |
| Create tenant | `POST /api/v1/tenants` | `CreateTenant` | `0xDE` | `tenant_create` | ✅ |
| Get tenant | `GET /api/v1/tenants/{id}` | `GetTenant` | `0xDC` | `tenant_get` | ✅ |
| Get tenant by name | `GET /api/v1/tenants/by-name/{name}` | `GetTenantByName` | `0xDD` | `tenant_get_by_name` | ✅ |
| Update tenant | `PUT /api/v1/tenants/{id}` | `UpdateTenant` | `0xDF` | `tenant_update` | ✅ |
| Delete tenant | `DELETE /api/v1/tenants/{id}` | `DeleteTenant` | `0xE0` | `tenant_delete` | ✅ |
| Suspend tenant | `POST /api/v1/tenants/{id}/suspend` | `SuspendTenant` | `0xE1` | `tenant_suspend` | ✅ |
| Resume tenant | `POST /api/v1/tenants/{id}/resume` | `ResumeTenant` | `0xE2` | `tenant_resume` | ✅ |
| Sync tenants | `POST /api/v1/tenants/sync` | `Sync` | `0xE9` | `tenant_sync` | ✅ |
| Create initial admin invitation | `POST /api/v1/tenants/{id}/initial-admin-invitation` | `CreateInitialAdminInvitation` | `0x9E` sub `0x05` (tenant barrier category) | `tenant_create_initial_admin_invitation` | ✅ |

`CreateInitialAdminInvitation` is system-tenant only: an admin of any other
tenant, its own tenant included, gets 403. It is how a new tenant gets its
first owner: the system tenant mints the owner invitation for `{id}`, and the
invitee who redeems it becomes the tenant's initial admin. The CLI verb is
`platformctl tenant invite-owner <tenant-name> --email <address>`
([cli.md](cli.md) §2).

The server records the caller's IAM user as the inviter and asks the IAM
decision point whether that user holds `tenant:write`; without it the call is
`PermissionDenied`. A caller with no IAM user — the Unix-socket operator,
admitted with no identity — passes the system-tenant rule and is then refused
with `FailedPrecondition`, since there is no user to record. A tenant that has
an owner is `AlreadyExists`. Inviting again before the invitation is redeemed
replaces it.

`by-name` is a separate route because tenant IDs and tenant names are different
keys; `{id}` will not match a name.

**Isolation class.** Every reply that carries a tenant shows the tenant's
isolation class, `shared-network` or `dedicated-cluster`, when it has one:

| Transport | Field | Values | Tenant with no class |
|---|---|---|---|
| gRPC / Unix, QUIC | `Tenant.isolation_class` (field 17) | `TENANT_ISOLATION_CLASS_SHARED_NETWORK`, `TENANT_ISOLATION_CLASS_DEDICATED_CLUSTER` | `TENANT_ISOLATION_CLASS_UNSPECIFIED` |
| REST, daemon server (`pkg/api/rest/tenant_handlers.go`) | `isolation_class` | `shared-network`, `dedicated-cluster` | field left out |
| REST, web service (`pkg/webservice/v1/rest/tenant`) | `isolationClass` | the gRPC enum names | `TENANT_ISOLATION_CLASS_UNSPECIFIED` |
| MCP | `isolation_class` | `shared-network`, `dedicated-cluster` | field left out |

A stored word that is neither class is shown as no class.

**VRF.** Every reply that carries a tenant (create, list, get, `by-name`, update)
shows the tenant's VRF when it has one: the VRF's name, such as `vrf-t1`, and its
L3VNI, the number that names it in the network plan:

| Transport | Field | Value | Tenant with no VRF |
|---|---|---|---|
| gRPC / Unix, QUIC | `Tenant.vrf` (field 18) | `TenantVRF`: `name` (field 1), `l3vni` (field 2) | message not set |
| REST, daemon server and web service | `vrf` | `{name, l3vni}` | field left out |
| MCP | `vrf` | `{name, l3vni}` | field left out |

The platform assigns the VRF when it creates the tenant; no request takes one. A
delete releases it, and a later tenant can get the same name and number. A tenant
shows no VRF when it was created without a network plan or before the daemon gave
VRFs, and when the daemon has no network plan now
([engineering.md](engineering.md) §9). The VRF is a record: no bridge, overlay or
gateway is configured from it yet, so it does not separate the tenant's traffic.

**Asking for a class at creation.** A create request may name one class; one that
names none makes a tenant with no class. No update takes a class.

| Transport | Field | Values |
|---|---|---|
| gRPC / Unix, QUIC | `CreateTenantRequest.isolation_class` (field 10) | the enum values above |
| REST, daemon server | `isolation_class` or `isolationClass` | `shared-network`, `dedicated-cluster`, or the enum names |
| REST, web service | `isolation_class` or `isolationClass` | `shared-network`, `dedicated-cluster`, or the enum names and numbers |
| MCP | `isolation_class` of `tenant_create` | `shared-network`, `dedicated-cluster` |

A request that asks for a class is refused before anything is written, in one of
two ways (§8):

- **The value names no class.** The request is invalid.
- **The deployment does not give the class.** No deployment gives one yet, so
  both classes are refused this way today.

No server drops a value it does not know: it is refused, never read as no class.
A REST body that gives different values under the two spellings of the field is
invalid; the web service refuses every body that gives the field twice.

**The order of the refusals.** A value that names no class is refused first, then
a missing name, then a class the deployment does not give, then a name that is
taken. The first two tell a client whether the server reads the field at all: a
server that does not know the field ignores it, and would create the tenant with
no class. So the Go SDK, `platformctl`, the desktop app and the JavaScript SDK
first send a creation that has no name and a value that names no class. A server
that reads the field refuses the value; an older one refuses the missing name,
and the client then fails and sends no creation. Nothing is asked when the
request names no class. A client that calls an endpoint directly does the same
when it cannot be sure of the server's version.

---

## 3. Quotas and usage

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Get quotas | `GET /api/v1/tenants/{id}/quotas` | `GetQuotas` | `0xE3` | `tenant_get_quotas` | ✅ |
| Update quotas | `PUT /api/v1/tenants/{id}/quotas` | `UpdateQuotas` | `0xE4` | `tenant_update_quotas` | ✅ |
| Get usage | `GET /api/v1/tenants/{id}/usage` | `GetUsage` | `0xE5` | `tenant_get_usage` | ✅ |
| Check quota | `POST /api/v1/tenants/{id}/quota-check` | `CheckQuota` | `0xE6` | `tenant_check_quota` | ✅ |

`quota-check` is a `POST` because it carries a prospective allocation in the
body: it answers "would this fit", not "what is the current usage". That is
`usage`.

**An update changes limits, never usage.** `UpdateQuotas` starts from
the tenant's current quotas and overwrites only the sections the request
carries; a section left out keeps its limits. The manager takes only limits
from any request, so the usage counters survive every update. The gRPC
`ComputeQuota` message has no disk field: a gRPC, QUIC, MCP or Unix update keeps
the stored `MaxDiskGB`, and only the daemon REST server
(`pkg/api/rest/tenant_handlers.go`, `max_disk_gb`) sets it.

**A create replaces whole sections.** A quota section the `CreateTenant`
request carries replaces the whole default section, so a limit left out of it is
`0`, no capacity. A section left out gets the defaults
([engineering.md](engineering.md) §9).

**platformd tracks no usage.** It runs without a usage tracker and without a
quota enforcer ([engineering.md](engineering.md) §9): `GetUsage` reports zero
for every resource, `CheckQuota` compares the amount with the limit alone and
refuses `volumes` with `InvalidArgument`, and `Sync` has nothing to do.

---

## 4. Key material

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| Rotate tenant DEK | `POST /api/v1/tenants/{id}/dek/rotate` | `RotateTenantDEK` | `0xEA` | `tenant_rotate_dek` | ✅ |
| Tenant DEK status | `GET /api/v1/tenants/{id}/dek` | `GetTenantDEKStatus` | `0xEB` | `tenant_get_dek_status` | ✅ |

The rotate body is optional: `{"background": true}` asks for a background
rotation, the same `background` field the gRPC `RotateTenantDEKRequest`
carries, and an empty body rotates in the foreground. The tenant always comes
from the path.

**On platformd both calls fail.** The daemon builds the tenant manager with
`EnableDEKIsolation` off ([engineering.md](engineering.md) §9), and the manager
then refuses both with `ErrInvalidRequest` *"DEK isolation is not enabled"*,
which gRPC returns as `InvalidArgument` (`toGRPCError`,
`pkg/api/daemon/tenant_grpc_server.go`) and QUIC and MCP pass through. The ✅ marks
mean the route exists, not that it succeeds on platformd.
`GET /api/v1/capabilities` lists both routes as disabled there, with the reason
`not-configured: tenant-key`.

---

## 5. Per-tenant barrier

QUIC reaches these through the **tenant barrier category opcode `0x9E`**, which
multiplexes the per-tenant barrier sub-operations
(`handleTenantBarrierCategory`, `pkg/api/daemon/quic_tenant.go`). The barrier model — lifecycle, seal
strategies, and how a tenant barrier differs from the platform barrier — is in
[`docs/barrier/`](../barrier/architecture.md#two-barriers).

| Capability | REST | gRPC / Unix | QUIC (under `0x9E`) | MCP | Embedded |
|---|---|---|---|---|---|
| Init barrier | `POST /api/v1/tenants/{id}/barrier/init` | `InitTenantBarrier` | sub `0x01` | `platform_tenant_barrier_init` | ✅ |
| Unseal barrier | `POST /api/v1/tenants/{id}/barrier/unseal` | `UnsealTenantBarrier` | sub `0x02` | `platform_tenant_barrier_unseal` | ✅ |
| Seal barrier | `POST /api/v1/tenants/{id}/barrier/seal` | `SealTenantBarrier` | sub `0x03` | `platform_tenant_barrier_seal` | ✅ |
| Barrier status | `GET /api/v1/tenants/{id}/barrier` (daemon REST server: `.../barrier/status`) | `GetTenantBarrierStatus` | sub `0x04` | `platform_tenant_barrier_status` | ✅ |

**The MCP names have two prefixes.** Sixteen tools use `tenant_*`; the four
barrier tools use `platform_tenant_barrier_*`. A client that enumerates
`tenant_*` does not find the barrier tools.

**On platformd all four calls fail.** The daemon configures no tenant barrier
client, so init and unseal are refused with `InvalidArgument` (*"tenant barrier
client is not configured"*), and seal and status fail with
`ErrBarrierNotSupported` (§8). `GET /api/v1/capabilities` lists the four routes as
disabled there, with the reason `not-configured: tenant-barrier`. Handle the
capability being absent; do not assume a barrier.

**The operator supplies the passphrase.** `InitTenantBarrier` takes
`passphrase` (bytes; base64 in a REST body and in the MCP argument), and
`UnsealTenantBarrier` takes the same passphrase as `key`. The platform derives,
stores and logs none: whoever loses the passphrase cannot unseal the barrier.
Creating a tenant starts no barrier.

| Request | Refusal |
|---|---|
| init with an empty `passphrase` | `InvalidArgument`, `ErrBarrierPassphraseRequired`, before the barrier client is called |
| init with a non-zero `threshold` or `shares` | `InvalidArgument`, `ErrTenantBarrierShamirUnsupported`: the barrier starts with one passphrase and returns no shares. The daemon REST server ignores both fields |
| unseal with an empty `key` | `InvalidArgument` |
| a body, payload or argument that cannot be decoded | invalid request, with a fixed text that repeats nothing of the input |

The server wipes the request buffers it owns once the call returns.

---

## 6. Tenant-scoped IAM lives elsewhere

`pkg/webservice/v1/rest/iam/router.go` registers a **second, parallel tenant
route tree** under `/api/v1/iam`:

```
/api/v1/iam/tenants
/api/v1/iam/tenants/{tenant}
/api/v1/iam/tenants/{tenant}/users
/api/v1/iam/tenants/{tenant}/groups
/api/v1/iam/tenants/{tenant}/roles
/api/v1/iam/tenants/{tenant}/policies
/api/v1/iam/tenants/{tenant}/apps
```

Those are **IAM's tenant scoping**, not platform tenancy: they scope users,
groups, roles, policies and applications to a tenant. Creating a tenant at
`POST /api/v1/iam/tenants` is not the same operation as
`POST /api/v1/tenants`, which creates the platform tenant with its quotas and
DEK.

See [`docs/iam/`](../iam/).

---

## 7. Authorization

Platform tokens carry an `scp` claim as `"<resource>:<action>"`.

Both catalogs are **default-deny**
([`docs/auth/architecture.md`](../auth/architecture.md)).

**`TenantService` is fully scoped on gRPC** (`pkg/api/grpc/method_permissions.go`):

| Permission | RPCs |
|---|---|
| `tenant:read` | `GetTenant`, `GetTenantByName`, `ListTenants`, `GetQuotas`, `CheckQuota`, `GetUsage`, `GetTenantBarrierStatus`, `GetTenantDEKStatus` |
| `tenant:write` | `CreateTenant`, `UpdateTenant`, `UpdateQuotas`, `SuspendTenant`, `ResumeTenant`, `Sync`, `CreateInitialAdminInvitation`, `InitTenantBarrier`, `SealTenantBarrier`, `UnsealTenantBarrier`, `RotateTenantDEK` |
| `tenant:delete` | `DeleteTenant` |

The barrier and DEK calls are key-custody operations, so `tenant:write` is the
grant to guard.

**MCP carries the same scopes.** Each tenant tool requires the scope of its
`TenantService` method (`platformToolTable`, `pkg/api/mcp/tool_permissions.go`):

| Permission | Tools |
|---|---|
| `tenant:read` | `tenant_get`, `tenant_get_by_name`, `tenant_list`, `tenant_get_quotas`, `tenant_check_quota`, `tenant_get_usage`, `platform_tenant_barrier_status`, `tenant_get_dek_status` |
| `tenant:write` | `tenant_create`, `tenant_update`, `tenant_update_quotas`, `tenant_suspend`, `tenant_resume`, `tenant_sync`, `tenant_create_initial_admin_invitation`, `platform_tenant_barrier_init`, `platform_tenant_barrier_seal`, `platform_tenant_barrier_unseal`, `tenant_rotate_dek` |
| `tenant:delete` | `tenant_delete` |

Every tool calls the daemon's shared `TenantGRPCServer`, so an MCP call gets
the answer and the error code its gRPC method gives for the same input. A tool
refuses a caller whose token carried no tenant binding — the legacy
bool-validation auth path — with `PermissionDenied`
(`ErrTenantCallerUnbound`), before the server is reached.

### The tenant binding

The scope is necessary, not sufficient. `TenantService` keeps a tenant-bound
caller to its own tenant (`pkg/api/daemon/tenant_grpc_authz.go`), on gRPC, QUIC
and MCP alike — the rule the REST guards apply:

| Request | Admitted | Otherwise |
|---|---|---|
| names a tenant (get, update, delete, quotas, usage, suspend, resume, DEK, barrier) | the caller's own tenant, or the system tenant | `PermissionDenied`, `ErrTenantForbidden` |
| acts across tenants (`ListTenants`, `CreateTenant`, `Sync`), or mints a tenant's owner invitation (`CreateInitialAdminInvitation`) | the system tenant | `PermissionDenied`, `ErrTenantSystemOnly` |
| looks a tenant up by name (`GetTenantByName`) | the caller's own tenant, or the system tenant for any name | `PermissionDenied`, `tenant.ErrNameLookupDenied` |

**Lookup by name resolves first, then decides.** The CLI is
name-keyed, so every verb starts with `GetTenantByName`; a tenant acting on
itself must be able to resolve its own name. The server resolves the name, then
applies one rule, `tenant.AuthorizeNameLookup` (`pkg/tenant/access.go`), to the
caller's tenant from the token or certificate (on REST, the session's claim; see
below), never from a request field. Another tenant's name and a name that does not exist get the
same `tenant.ErrNameLookupDenied`, so a tenant learns nothing about which names
exist. Only the system tenant and an unbound caller see `NotFound` for a
missing name.

**REST applies the same rule in a per-route guard.** `GET
/api/v1/tenants/by-name/{name}` is guarded by
`SessionGuard.RequireOwnTenantNameOrSystem`
(`pkg/webservice/v1/middleware/iam/guard.go`), not by the system-only guard.
The guard reads the caller from the REST session's authenticated tenant claim,
resolves the name through `TenantGRPCServer.GetTenantByName`, and calls
`tenant.AuthorizeNameLookup`. A tenant resolves its own name; the system
tenant resolves any name without the extra lookup. Another tenant's name and an
unknown name both get `403` with the `tenant.ErrNameLookupDenied` message, so
the two answers are identical. Behind the guard, `TenantGRPCServer` reads the
caller's tenant from the REST token or session (`callerTenant`,
`pkg/api/daemon/iam_tenant_authz.go`) and applies its own check too. This guard and `tenant.AuthorizeNameLookup` are the
platform's own tenant-scope check; [SPEC.md §Interfaces](../SPEC.md#interfaces)
has the row on tenant scope.

The SDK REST transport (`sdk/go/transport/rest/adapter.go`) carries
`GetTenantByName`, `GetQuotas`, `UpdateQuotas` and `GetUsage` on the routes in
§2–3, so `platformctl tenant` runs over REST like every other transport. It
also carries `CheckQuota`, `Sync`, `RotateTenantDEK` and `GetTenantDEKStatus`
(§2–4): the quota check keeps `resource` and `amount` in the POST body, and the
DEK rotation keeps `background` there.

The SDK QUIC transport (`sdk/go/transport/quic/adapter.go`) carries every
§2–4 method, `CheckQuota` (`0xE6`), `Sync` (`0xE9`), `RotateTenantDEK`
(`0xEA`) and `GetTenantDEKStatus` (`0xEB`) included, and the §5 barrier methods
under `0x9E`. The SDK MCP transport (`sdk/go/transport/mcp/tenant.go`) carries
every §2–5 method on the MCP tools those sections name: quota limits travel as the
tools' flat `max_*` arguments, the quota check's `resource` as
`resource_type`, and the tools' state names and RFC 3339 times decode back onto
the gRPC replies. On `tenant_update_quotas` a zero limit keeps the tenant's
current limit, so MCP cannot lower a limit to 0.

The caller's tenant is the token's `tenant_id` claim, or the mTLS certificate.
The system tenant is the platform's operating tenant (`App.TenantID`); with none
set, no tenant-bound caller acts across tenants. A caller with no tenant-bound
identity is served only with Unix peer credentials of root or of the daemon's own
user (`admitUnboundCaller`): the Unix-socket operator and the embedded host. Any
other caller with none, on a daemon run with `SkipIAMValidation` included, is
`PermissionDenied`. The check runs after `tenant_id` is validated and before the manager
is called, so a refused request touches no DEK and no barrier.

### QUIC requires the tenant scopes

The QUIC guard authorizes every frame against
`pkg/api/quic/opcode_permissions.go` before dispatch
([`docs/daemon/api.md`](../daemon/api.md) §5). The tenancy opcodes carry the
`tenant` resource:

| Action | Opcodes |
|---|---|
| `tenant:read` | `OpTenantList`, `OpTenantGet`, `OpTenantGetByName`, `OpTenantGetQuotas`, `OpTenantGetUsage`, `OpTenantCheckQuota`, `OpTenantGetDEKStatus`; barrier category `0x9E` sub `TenantBarrierSubStatus` |
| `tenant:write` | `OpTenantCreate`, `OpTenantUpdate`, `OpTenantSuspend`, `OpTenantResume`, `OpTenantUpdateQuotas`, `OpTenantSync`, `OpTenantRotateDEK`; barrier subs `TenantBarrierSubInit`, `TenantBarrierSubUnseal`, `TenantBarrierSubSeal`, `TenantBarrierSubInitialAdminInvitation` |
| `tenant:delete` | `OpTenantDelete` |

The `iam` scopes do not open these opcodes. IAM tenant *records*
(`PlatformIAMService` tenant methods) have their own QUIC category,
`OpIAMCategory` (`0x51`), under the `iam` scopes —
[`docs/iam/api.md`](../iam/api.md) §8.

### REST is gated on the `admin` role

On the webservice, `/api/v1/tenants/**` requires an authenticated caller holding
`admin`, on every route of §2–5. Behind the gate a guard applies the tenant
binding: list, create, sync and the owner invitation are for the system tenant
only, the by-name route admits a tenant's own name, and a route with `{id}`
admits that tenant or the system tenant.

The REST gate is role-based; the gRPC, QUIC and MCP positions are the scope
catalogs above, with the tenant binding behind them.

`GET /api/v1/tenants` takes `limit` and `offset` as query parameters, both
non-negative; a page is 100 tenants when `limit` is absent or `0`. Create,
barrier init and the owner invitation answer `201`. The daemon REST server below
takes the same two parameters and refuses no value: a `limit` that is not above
`0` means 100, and a negative `offset` means `0`.

### The daemon REST server checks the scope and the binding

The daemon listener serves the tenant routes too (`pkg/api/rest/tenant_handlers.go`,
wired by `RESTServer.SetTenantHandlers`). Each route runs through
`restapi.ScopeGuard` (`pkg/api/rest/route_scope.go`), which authenticates the
caller with a `Bearer` platform token and its `DPoP` proof, or else with the
verified client certificate, admitted as an operator of the certificate's tenant
holding `*:*` ([`docs/daemon/api.md`](../daemon/api.md) §5). The route requires
its RPC's scope, then applies the `TenantService` rule to the authenticated
caller, never to a request field:

| Daemon REST route | Scope | Who may call |
|---|---|---|
| `GET /api/v1/tenants` | `tenant:read` | the system tenant |
| `POST /api/v1/tenants` | `tenant:write` | the system tenant |
| `POST /api/v1/tenants/sync` | `tenant:write` | the system tenant |
| `GET /api/v1/tenants/name/{name}`, `GET /api/v1/tenants/by-name/{name}` | `tenant:read` | the tenant of that name, or the system tenant for any name |
| `GET /api/v1/tenants/{id}`, `.../quotas`, `.../usage`, `.../dek`, `.../dek/status`, `.../barrier/status`; `POST .../check-quota` | `tenant:read` | tenant `{id}`, or the system tenant |
| `PUT /api/v1/tenants/{id}`, `PUT .../quotas`; `POST .../suspend`, `.../resume`, `.../dek/rotate`, `.../barrier/init`, `.../barrier/unseal`, `.../barrier/seal` | `tenant:write` | tenant `{id}`, or the system tenant |
| `POST /api/v1/tenants/{id}/initial-admin-invitation` | `tenant:write` | the system tenant |
| `DELETE /api/v1/tenants/{id}` | `tenant:delete` | tenant `{id}`, or the system tenant |

An invalid `Bearer` token is `401`; a connection with no client certificate is
refused at the TLS handshake, which requires one (`EnableREST` requires
`EnableMTLS`, unless the daemon runs with `SkipIAMValidation`), so it never
reaches a route. A missing scope is `403`. A refusal by
the binding is `403`, and its `error` text is the message gRPC returns with
`PermissionDenied`: `ErrTenantForbidden`, `ErrTenantSystemOnly` or
`tenant.ErrNameLookupDenied`. The by-name route resolves the name first, then
calls `tenant.AuthorizeNameLookup`. Another tenant's name and an unknown name
therefore get the same `403`, and only the system tenant sees `404`. The
certificate operator's `*:*` grant is the platform's own;
[SPEC.md §Interfaces](../SPEC.md#interfaces) has the row on transport checks.

The system tenant is `App.TenantID`, the same one the gRPC server uses. Every
caller on this listener is authenticated, so the unbound caller that gRPC
serves has no daemon REST counterpart. Both transports call the same exported
rules in `pkg/tenant/access.go`: `AuthorizeTenantAccess`, `AuthorizeCrossTenant`
and `AuthorizeNameLookup`. `pkg/api/daemon/rest_tenant_authz_test.go` runs the
system tenant, the caller's own tenant and another tenant through both
transports for every route.

Note the two tenant surfaces are different things. `/api/v1/tenants` is the
tenancy data plane gated here; `/api/v1/iam/tenants` is the tenant *record*
control plane, which only the system tenant can use. See
[`docs/auth/architecture.md`](../auth/architecture.md) §6c.

---

## 8. Status and error mapping

`toGRPCError` (`pkg/api/daemon/tenant_grpc_server.go`) turns a tenant error into
a gRPC code. QUIC (`grpcDelegateCodeToQUICStatus`) and the webservice
(`protorest.WriteError`) translate that code. The daemon REST server maps the
error itself (`writeTenantError`, `pkg/api/rest/tenant_handlers.go`), so its
status differs for four causes.

| Cause | gRPC, Unix, MCP | QUIC | Webservice REST | Daemon REST |
|---|---|---|---|---|
| `ErrTenantNotFound` | `NotFound` | `0x02` | 404 | 404 |
| `ErrTenantExists` | `AlreadyExists` | `0x06` | 409 | 409 |
| `ErrInvalidRequest`, `ErrBarrierPassphraseRequired` | `InvalidArgument` | `0x09` | 400 | 400 |
| `ErrInvalidIsolationClass` | `InvalidArgument` | `0x09` | 400 | 400 |
| `ErrIsolationClassUnavailable` | `FailedPrecondition` | `0x0C` | 409 | 409 |
| `ErrConfigValidation` | `InvalidArgument` | `0x09` | 400 | 500 |
| `ErrInvalidState` | `FailedPrecondition` | `0x0C` | 409 | 400 |
| `ErrInvalidTransition` | `FailedPrecondition` | `0x0C` | 409 | 409 |
| `ErrQuotaExceeded` | `ResourceExhausted` | `0x08` | 429 | 403 |
| `ErrStorageFailed`, `ErrDEKOperationFailed`, `ErrBarrierOperationFailed`, `ErrVRFOperationFailed` | `Internal` | `0x04` | 500 | 500 |
| `ErrBarrierNotSupported` | `Internal` | `0x04` | 500 | 501 |
| The scope or the tenant binding refuses | `PermissionDenied` | `0x07` | 403 | 403 |
| Credentials missing or invalid | `Unauthenticated` | `0x03` | 401 | 401 |

A QUIC payload that does not decode is `0x01` (`StatusInvalidRequest`), and a
QUIC call to a daemon with no tenant manager is `0x0A` (`StatusUnavailable`).

The daemon REST route for the owner invitation maps the gRPC code instead:
`FailedPrecondition` is `412`, and `503` means the route is not wired.

Same-state transitions succeed (idempotency), so "suspend an already-suspended
tenant" succeeds. A tenant in the state `created`, which every tenant is after a
daemon restart ([engineering.md](engineering.md) §6), can be neither suspended nor
resumed: both are `ErrInvalidTransition`.

---

## 9. Versioning

REST under `/api/v1`; gRPC package `platform.v1`. In the `Tenant` message
`dek_handle` is deprecated; `dek_path` carries the value.

---

## 10. Invitations

`InvitationService`, 7 RPCs (`pkg/api/grpc/proto/invitation.proto`). The
invitation model — redemption, initial-admin invitations, time — is in
[architecture.md](architecture.md). QUIC and MCP call the daemon's gRPC
servicer (`pkg/api/daemon/invitation_grpc_service.go`), so a call gets the
answer and the error code gRPC gives for the same input. REST is served
by `pkg/webservice/v1/rest/invitation`.

| Capability | REST | gRPC / Unix | QUIC (under `0x51`) | MCP | Scope |
|---|---|---|---|---|---|
| Create | `POST /api/v1/invitations` | `CreateInvitation` | sub `0x10` | `platform_invitation_create` | `invitation:write` |
| Get | `GET /api/v1/invitations/{id}` | `GetInvitation` | sub `0x11` | `platform_invitation_get` | `invitation:read` |
| Get by token | `GET /api/v1/invitations/token/{token}` | `GetInvitationByToken` | sub `0x12` | `platform_invitation_get_by_token` | pre-auth |
| List | `GET /api/v1/invitations` | `ListInvitations` | sub `0x13` | `platform_invitation_list` | `invitation:read` |
| Revoke | `POST /api/v1/invitations/{id}/revoke` | `RevokeInvitation` | sub `0x14` | `platform_invitation_revoke` | `invitation:write` |
| Accept | `POST /api/v1/invitations/accept` | `AcceptInvitation` | sub `0x15` | `platform_invitation_accept` | pre-auth |
| Delete | `DELETE /api/v1/invitations/{id}` | `DeleteInvitation` | sub `0x16` | `platform_invitation_delete` | `invitation:delete` |

**Get by token and Accept are pre-auth on every transport.** The invitation
token in the request is the credential; the invitee holds no platform session
yet. They are on the gRPC pre-auth list, QUIC's `preAuthSubOpcodes`
(`pkg/api/quic/opcode_permissions.go`) and the MCP open tools, and REST serves
them outside the `admin` gate ([`docs/auth/architecture.md`](../auth/architecture.md)).
REST gates the operator half on the `admin` role; gRPC, QUIC and MCP require
the scope in the table.

**QUIC shares `OpIAMCategory` (`0x51`) with the IAM tenant records** (`0x01`–
`0x05`, IAM group update `0x06` and IAM role update `0x07`,
[`docs/iam/api.md`](../iam/api.md) §5a). The invitation sub-opcodes start at `0x10` (`InvitationSub*`,
`sdk/go/wire/quicwire/invitation_opcodes.go`). The daemon dispatches them
through a map to the servicer (`pkg/api/daemon/quic_invitation.go`).

**MCP tools take the request and return the response as protojson** with proto
field names: IDs are decimal strings, enums travel by name
(`INVITATION_STATUS_PENDING`), times as RFC 3339. An argument the request does
not have is refused. `platform_invitation_list` takes `status_filter` and
`email_filter` as the gRPC request does.

**Error codes on gRPC, QUIC and MCP.** The servicer maps the service's typed errors:
`ErrInvitationNotFound` is `NotFound`, `ErrInvalidInvitation` is
`InvalidArgument` (a zero `user_id` on Accept among them),
`ErrEmailAlreadyRegistered` is `AlreadyExists`, and an expired, accepted or
revoked invitation, or a wrong status, is `FailedPrecondition`. Anything else is
`Internal` and logged. A daemon with no invitation service answers
`Unimplemented`. MCP answers `Unavailable` when its service provider serves no
invitation service (`ErrInvitationNotConfigured`).

**The Go SDK** reaches the service through `Invitation()` (and `EAB()` for
`EABService`). Its QUIC adapter maps every method in
`sdk/go/transport/quic/aab_invitation.go` and its MCP adapter in
`sdk/go/transport/mcp/invitation.go`.

---

## 11. MCP tool arguments and results

The tools are in `pkg/api/mcp/tenant_tools.go`. The result is one JSON object in
the `CallToolResult` text. A failure is a tool error (`isError: true`) whose text
is the error. The SDK MCP transport (`sdk/go/transport/mcp/tenant.go`) consumes
exactly these shapes. An integer argument may be a decimal string. The `limit`
and `offset` of `tenant_list`, the quota limits, `amount`, `threshold` and
`shares` are whole numbers from 0: a negative number, a fraction, text or a
number too large for the field is refused by an error that names the argument,
before the service is called.

Shared shapes:

- **tenant** — `{id, name, display_name, state, created_at, updated_at,
  compute_quota, network_quota, storage_quota}`, plus `dek_path`, `labels`,
  `annotations`, `isolation_class` and `vrf` when set. `state` is one of `created`,
  `active`, `suspended`, `deleting`, `deleted`. `isolation_class` is
  `shared-network` or `dedicated-cluster`, and is left out for a tenant that has
  no class. `vrf` is `{name, l3vni}`, and is left out for a tenant that has no VRF
  (§2). Times are RFC 3339.
- **compute** — `{max_vms, max_containers, max_vcpus, max_memory_mb}`.
- **network** — `{max_bridges, max_ports, max_bandwidth_mbps}`.
- **storage** — `{max_volumes_gb, max_snapshots}`.
- **status** — `{success, message}`, merged into the result of a mutating tool.

### Lifecycle tools

| Tool | Arguments | Result |
|---|---|---|
| `tenant_list` | `limit` (0 means 100), `offset` | `{tenants: [tenant], count, total}` — `count` is the page size, `total` all tenants |
| `tenant_get` | `tenant_id` | tenant |
| `tenant_get_by_name` | `name` | tenant |
| `tenant_create` | `name` (required), `display_name`, `isolation_class` (§2), `labels`, `annotations`, flat quota limits (below) | status + `{tenant}` |
| `tenant_update` | `tenant_id` (required), `display_name`, `labels`, `annotations` | status + `{tenant}` |
| `tenant_delete` | `tenant_id` | status + `{tenant_id}` |
| `tenant_suspend` | `tenant_id` | status + `{tenant_id}` |
| `tenant_resume` | `tenant_id` | status + `{tenant_id}` |
| `tenant_create_initial_admin_invitation` | `tenant_id`, `email` (both required), and `expires_in_seconds` (0 keeps the service default) | `{invitation}` as protojson |

`tenant_create` and `tenant_update` wrap the tenant in a `tenant` field; the
read tools return the tenant itself.

### Quota and usage tools

| Tool | Arguments | Result |
|---|---|---|
| `tenant_get_quotas` | `tenant_id` | `{tenant_id, compute, network, storage}` |
| `tenant_update_quotas` | `tenant_id` (required), `max_vms`, `max_containers`, `max_vcpus`, `max_memory_mb`, `max_bridges`, `max_ports`, `max_bandwidth_mbps`, `max_volumes_gb`, `max_snapshots` | status + `{tenant_id, compute, network, storage}` (the limits sent) |
| `tenant_get_usage` | `tenant_id` | `{tenant_id, usage: {vms, containers, vcpus, memory_mb, disk_gb, bridges, ports, bandwidth_mbps, volumes, snapshots}, timestamp}` |
| `tenant_check_quota` | `tenant_id`, `resource_type`, `amount` (positive) | `{tenant_id, resource_type, amount, available, message}` |
| `tenant_sync` | — | status |

Quota limits are **flat arguments**, not nested `compute` / `network` /
`storage` objects. On `tenant_create` any limit of a section replaces the whole
default section (§3). On `tenant_update_quotas` a limit left out, or sent as
`0`, keeps the current limit, so MCP cannot lower a limit to `0`.

`resource_type` is one of `vms`, `containers`, `vcpus`, `memory` (MB), `disk`
(GB), `bridges`, `ports`, `bandwidth` (Mbps), `volumes`, `snapshots`.
`tenant_check_quota` answers an exceeded quota with `available: false` and the
reason in `message`. Any other failure, an unknown tenant included, is a tool
error.

### DEK and barrier tools

| Tool | Arguments | Result |
|---|---|---|
| `tenant_rotate_dek` | `tenant_id`, `background` | `{success, tenant_id, old_version, new_version, timestamp, message}` |
| `tenant_get_dek_status` | `tenant_id` | `{tenant_id, path, version, algorithm, status, is_default, usage_count, bytes_used, max_usage_count, max_bytes_used, warning_percent, usage_percent, needs_rotation, created_at, rotated_at}`, plus `reencrypt_progress` while a re-encryption is reported |
| `platform_tenant_barrier_init` | `tenant_id`, `passphrase` (base64), `threshold`, `shares` (both `0`) | status + `{tenant_id}` |
| `platform_tenant_barrier_unseal` | `tenant_id`, `key` (base64) | status + `{tenant_id}` |
| `platform_tenant_barrier_seal` | `tenant_id` | status + `{tenant_id}` |
| `platform_tenant_barrier_status` | `tenant_id` | `{tenant_id, sealed, initialized, strategy, hardware_backed}` |

`reencrypt_progress` is `{in_progress, total_keys, processed_keys, failed_keys,
started_at, estimated_completion}`. On platformd the DEK and barrier tools return
tool errors (§4, §5).
