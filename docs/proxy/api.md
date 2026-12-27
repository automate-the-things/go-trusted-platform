# Trusted Reverse Proxy — API

> **Status: NORMATIVE** · Scope: proxy routes on every transport · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).
>
> One row per capability across all six transports. A transport that does not
> carry a capability is written `MISSING — docs/13 G<n>`, never omitted.

---

## 1. What this API is

**The proxy's configuration plane, served by `platformd`.** Fourteen
capabilities over routes, backend pools and the zone matrix. It is *not* the
data path — the request path lives in `gatewayd`, has no API of its own, and is
described in [architecture.md](architecture.md) §5.2.

Every transport delegates to **one** shared implementation,
`grpcapi.ProxyGRPCService` over `daemon.proxyStoreService` over
`daemon.ProxyStore` (`buildProxyStore`, `pkg/api/daemon/proxy_store_wiring.go`).
Semantics and validation are therefore the same on every transport.

**The store is persistent when the daemon has a quicbaas DAO factory with a
live client.** Every accepted mutation on any transport is then written to
quicbaas (`ProxyRoute` / `ProxyPool` entities,
`pkg/api/daemon/proxy_persistence_quicbaas.go`) before it takes effect, and a
restart reloads the set. Otherwise the daemon uses an in-memory store and logs
a warning that routes do not survive a restart. The control plane's `proxy:`
section is seeded at startup as the base layer; a record created through the
API wins over a seeded one with the same ID
([architecture.md](architecture.md) §5.1).

## 2. The six transports

`sdk/go/protocol.go` declares six: `ProtocolEmbedded`, `ProtocolUnix`,
`ProtocolGRPC`, `ProtocolREST`, `ProtocolQUIC`, `ProtocolMCP`. Full model:
[`docs/daemon/api.md`](../daemon/api.md) §1.

| Transport | How proxy is reached |
|---|---|
| Embedded | `ServiceRegistry.Proxy` (`platformv1.ProxyServiceServer`), dispatched by gRPC method string through the O(1) map in `sdk/go/transport/embedded/dispatch.go: registerProxyHandlers` — all 14 methods registered |
| Unix | **gRPC over the platformd Unix domain socket.** `RegisterProxyServiceServer` is called on both the TCP and the UDS gRPC server, so every RPC name below works unchanged |
| gRPC | `platform.v1.ProxyService`, 14 RPCs (`pkg/api/grpc/proto/proxy.proto`) |
| REST | base path `/api/v1/proxy` (`pkg/api/rest/proxy_handlers.go: RegisterRoutes`, wired by `RESTServer.SetProxyService`). The webservice serves the same 14 routes at the same paths — see below |
| QUIC | `OpProxyCategory` = **`0x2F`**, an alias of `OpGatewayCategory`; the sub-opcode is `payload[0]` and the MessagePack request is `payload[1:]`. Sub-range **`0x20`–`0x2D`** routes to the proxy handler (`pkg/api/quic/proxy_handlers.go: IsProxySubOpcode`, a lookup in the `proxyQUICDispatch` map) |
| MCP | 14 tools, `proxy_*` (`pkg/api/mcp/proxy_tools.go`) |

Because gRPC and Unix are the same service surface, they share a column below.

**REST bodies** are the protobuf messages as JSON. A create or update sends
`{"route": {...}}` or `{"pool": {...}}`. Input accepts snake_case and camelCase
names and ignores unknown fields. Responses use camelCase names, include unset
fields, and write 64-bit integers (`version`, `updatedAt`, the `*Nanos` fields)
as strings. A create answers 201; every other success answers 200.

**The webservice** serves the 14 routes too
(`pkg/webservice/v1/rest/proxy/router.go`, mounted by `proxyRoutes` in
`pkg/webservice/v1/router.go`) with the same paths, bodies and status codes. It
differs in two ways: the answer is wrapped in the webservice envelope
(`success`, `code`, `payload` or `error`), and authorization is stricter (§7).
An `{id}` that contains a slash is sent percent-encoded (`a%2Fb`).

**QUIC wire format**: requests and responses are the `platform.v1` protobuf
messages encoded directly, **keyed on exact Go field names** (the same
convention as the EAB and config-delivery category handlers) — not the
snake_case proto names.

## 3. Capability matrix — routes

| Capability | Embedded | Unix / gRPC | REST | QUIC (under `0x2F`) | MCP | `scp` |
|---|---|---|---|---|---|---|
| Create route | `ProxyService/CreateRoute` | `CreateRoute` | `POST /api/v1/proxy/routes` | `ProxySubRouteCreate` (`0x20`) | `proxy_route_create` | `proxy:write` |
| Get route | `ProxyService/GetRoute` | `GetRoute` | `GET /api/v1/proxy/routes/{id}` | `ProxySubRouteGet` (`0x21`) | `proxy_route_get` | `proxy:read` |
| Update route | `ProxyService/UpdateRoute` | `UpdateRoute` | `PUT /api/v1/proxy/routes/{id}` | `ProxySubRouteUpdate` (`0x22`) | `proxy_route_update` | `proxy:write` |
| Delete route | `ProxyService/DeleteRoute` | `DeleteRoute` | `DELETE /api/v1/proxy/routes/{id}` | `ProxySubRouteDelete` (`0x23`) | `proxy_route_delete` | `proxy:delete` |
| List routes | `ProxyService/ListRoutes` | `ListRoutes` | `GET /api/v1/proxy/routes` | `ProxySubRouteList` (`0x24`) | `proxy_route_list` | `proxy:read` |

Schemas: `CreateProxyRouteRequest{route}` → `CreateProxyRouteResponse{route, version}`;
`GetProxyRouteRequest{id}` → `GetProxyRouteResponse{route}`;
`UpdateProxyRouteRequest{id, route}` → `UpdateProxyRouteResponse{route, version}`;
`DeleteProxyRouteRequest{id}` → `DeleteProxyRouteResponse{version}`;
`ListProxyRoutesRequest{}` → `ListProxyRoutesResponse{routes, version}`.

`ProxyRoute` = `{id, hosts[], path_prefix, pool_id, auth, strip_prefix,
preserve_host, passthrough_tcp}`.
`ProxyAuthRequirements` = `{mode, require_idevid, allowed_zones[],
backend_zone, require_attestation, attestation_max_age_nanos,
required_scopes[], opa_policy, token_zone}`. A route's permission is its
`required_scopes`. Field 7 is reserved.

**`attestation_max_age_nanos` is nanoseconds**, not seconds and not a duration
string. Likewise `idle_conn_timeout_nanos` on a pool.

**`passthrough_tcp` must be false.** The field exists so the wire can carry a
`true` and have the server reject it (`ErrTCPPassthroughUnsupported` →
`InvalidArgument` / 400) rather than silently dropping it.

**On `UpdateRoute`, `request.id` and `route.id` must match when both are set**
(`ErrRouteIDMismatch`); when `route.id` is empty, `request.id` identifies the
route. Same rule for pools (`ErrPoolIDMismatch`).

## 4. Capability matrix — backend pools

| Capability | Embedded | Unix / gRPC | REST | QUIC (under `0x2F`) | MCP | `scp` |
|---|---|---|---|---|---|---|
| Create pool | `ProxyService/CreatePool` | `CreatePool` | `POST /api/v1/proxy/pools` | `ProxySubPoolCreate` (`0x25`) | `proxy_pool_create` | `proxy:write` |
| Get pool | `ProxyService/GetPool` | `GetPool` | `GET /api/v1/proxy/pools/{id}` | `ProxySubPoolGet` (`0x26`) | `proxy_pool_get` | `proxy:read` |
| Update pool | `ProxyService/UpdatePool` | `UpdatePool` | `PUT /api/v1/proxy/pools/{id}` | `ProxySubPoolUpdate` (`0x27`) | `proxy_pool_update` | `proxy:write` |
| Delete pool | `ProxyService/DeletePool` | `DeletePool` | `DELETE /api/v1/proxy/pools/{id}` | `ProxySubPoolDelete` (`0x28`) | `proxy_pool_delete` | `proxy:delete` |
| List pools | `ProxyService/ListPools` | `ListPools` | `GET /api/v1/proxy/pools` | `ProxySubPoolList` (`0x29`) | `proxy_pool_list` | `proxy:read` |

`ProxyPool` = `{id, backends[], balancer, tls, max_idle_conns_per_host,
idle_conn_timeout_nanos}`; `ProxyBackend` = `{url, weight}`;
`ProxyBackendTLS` = `{trust_class, mtls_client_cert}`.

**`DeletePool` fails while any route references the pool** —
`ErrProxyPoolInUse{ID, Routes}` → `FailedPrecondition` / **409**, and the
referencing route IDs are in the message.

**`mtls_client_cert` is stored and returned, and has no effect on the
connection**: the proxy presents no client certificate to a backend.

**`weight` is accepted, stored and never used** by the round-robin balancer
([architecture.md](architecture.md) §3).

## 5. Capability matrix — configuration lifecycle

| Capability | Embedded | Unix / gRPC | REST | QUIC (under `0x2F`) | MCP | `scp` |
|---|---|---|---|---|---|---|
| Get merged config | `ProxyService/GetProxyConfig` | `GetProxyConfig` | `GET /api/v1/proxy/config` | `ProxySubConfigGet` (`0x2A`) | `proxy_config` | `proxy:read` |
| Get store status | `ProxyService/GetProxyStatus` | `GetProxyStatus` | `GET /api/v1/proxy/status` | `ProxySubStatusGet` (`0x2B`) | `proxy_status` | `proxy:read` |
| Reload (bump version) | `ProxyService/ReloadProxyConfig` | `ReloadProxyConfig` | `POST /api/v1/proxy/reload` | `ProxySubReload` (`0x2C`) | `proxy_config_reload` | `proxy:write` |
| Get zone matrix | `ProxyService/GetZoneMatrix` | `GetZoneMatrix` | `GET /api/v1/proxy/zone-matrix` | `ProxySubZoneMatrix` (`0x2D`) | `proxy_zone_matrix` | `proxy:read` |

`GetProxyConfigResponse{routes[], pools[], version}` — this is what
`proxysvc.ConfigSyncer` fetches.
`GetProxyStatusResponse{version, route_count, pool_count, updated_at}` where
`updated_at` is **Unix seconds**, `0` when the store was never changed.
`ReloadProxyConfigResponse{version}`.
`GetProxyZoneMatrixResponse{zones[], pairs[]}` where `ProxyZonePair` is
`{from, to, services[]}` and an empty `services` list means all services.

`GetZoneMatrix` returns `Unavailable` / **503**
(`ErrProxyZoneMatrixUnavailable`) when platformd has no zone service wired —
not an empty matrix. An empty matrix and an absent zone service mean different
things, and a syncing gatewayd must not mistake the second for the first.

## 6. Gaps

**All fourteen capabilities exist on all six transports.** These have no API on
any transport:

| Capability | State |
|---|---|
| Read a running gatewayd engine's status (listeners, bound addresses, reload count) | `MISSING — docs/13 G7` — `proxy.Engine.Status()` is in-process only |
| Read a running gatewayd engine's counters (requests, denied, errors, bytes) | `MISSING — docs/13 G7` — `proxy.Engine.Metrics()` is in-process only |
| Read a gatewayd's proxy sync state | `MISSING — docs/13 G7` — `proxysvc.Handler.HealthSnapshot()` and `ConfigSyncer.Status()` are in-process only |
| Push a configuration to a gatewayd | Not a gap: platformd publishes, gatewayd polls ([architecture.md](architecture.md) §5.1) |

An operator can therefore read the configuration the gateways should run, and
not what a given gateway is running. The gateway
control-plane liaison routes (`/api/v1/gateway/state`,
`/api/v1/gateway/telemetry`) carry gateway state but no proxy engine state
([`docs/gateway/api.md`](../gateway/api.md) §8).

## 7. Authorization

Platform tokens carry an `scp` claim in the qrdb-canonical
`"<resource>:<action>"` form, minted by the broker from the subject's resolved
permissions. Enforcement is per operation: gRPC `RequireScope`, daemon REST
`ScopeGuard`, QUIC `AuthorizeRequest`, MCP `AuthorizeTool`. Platform-wide picture:
[`docs/daemon/api.md`](../daemon/api.md) §5.

- gRPC (`pkg/api/grpc/method_permissions.go`): **all 14 RPCs mapped**, resource
  `proxy`, actions `read` / `write` / `delete`.
- MCP (`pkg/api/mcp/tool_permissions.go`): **all 14 tool names mapped**, same
  resource and actions.
- Daemon REST (`catalogRouteRPCs` in `pkg/api/daemon/rest_scope.go`): each route
  is mapped to its RPC and needs that RPC's scope.
- Webservice: the caller needs the admin role, must act in the operating
  tenant, and needs the same `proxy:*` scope. When the platform-token
  middleware is not configured, every proxy route answers 403.

The gRPC, MCP and QUIC catalogs deny an operation that is not listed. Every
proxy operation is listed.

The `scp` column in §3–5 is the required scope per capability.

## 8. Status and error mapping

The gRPC codes are assigned once, in `ProxyGRPCService.mapError`, and each
transport projects them:

| Cause | gRPC code | REST | QUIC status byte |
|---|---|---|---|
| `ErrProxyRouteNotFound`, `ErrProxyPoolNotFound` | `NotFound` | 404 | `StatusNotFound` (`0x02`) |
| `ErrProxyRouteExists`, `ErrProxyPoolExists` | `AlreadyExists` | 409 | `StatusAlreadyExists` (`0x06`) |
| `ErrProxyPoolInUse` | `FailedPrecondition` | 409 | `StatusInvalidRequest` (`0x01`) |
| `ErrProxyZoneMatrixUnavailable` | `Unavailable` | 503 | `StatusUnavailable` (`0x0A`) |
| `*proxy.ConfigError` (any validation sentinel), `proxy.ErrNoListeners` | `InvalidArgument` | 400 | `StatusInvalidArgument` (`0x09`) |
| `ErrMissingRouteID`, `ErrMissingPoolID`, `ErrMissingRoute`, `ErrMissingPool`, `ErrRouteIDMismatch`, `ErrPoolIDMismatch` | `InvalidArgument` | 400 | `StatusInvalidArgument` (`0x09`) |
| `ErrNilProxyService` (backend not wired) | `FailedPrecondition` | 409 | `StatusInvalidRequest` (`0x01`) |
| anything else | `Internal` (wrapped in `ErrProxyOperationFailed{Operation, Cause}`) | 500 | `StatusInternalError` (`0x04`) |
| token invalid | `Unauthenticated` | 401 | `StatusUnauthorized` (`0x03`) |
| missing `proxy:*` scope | `PermissionDenied` | 403 | `StatusPermissionDenied` (`0x07`) |

REST maps via the `grpcCodeToHTTPStatus` table in
`pkg/api/rest/proxy_handlers.go` and defaults to 500 for an unmapped code; the
body is `{"error": "<message>"}`. A REST server with no proxy service wired
answers 503 (`ErrProxyServiceNotAvailable`) before the shared service is
reached. The webservice does not mount the routes when it has no proxy service,
and uses the same status codes in its own envelope.

QUIC projects `FailedPrecondition` onto `StatusInvalidRequest` (`0x01`), not
`StatusFailedPrecondition` (`0x0C`) — the `grpcCodeToQUICStatus` table in
`pkg/api/quic/proxy_handlers.go`.

QUIC-only errors, before the request reaches the shared service:
`ErrProxyServiceNotConfigured` (`StatusUnavailable`),
`ErrProxyMissingSubOpcode` (`StatusInvalidRequest`, a proxy-category frame with
an empty payload), `ErrProxyUnknownSubOpcode` (`StatusNotImplemented`, a
sub-opcode outside `0x20`–`0x2D`), `ErrProxyDecodingFailed`
(`StatusInvalidRequest`), `ErrProxyEncodingFailed` (`StatusInternalError`).

**`FailedPrecondition` becomes 409 on REST, not 412.** A pool still in use and
a duplicate ID are the same HTTP status from the client's point of view; read
the message body to tell them apart.

QUIC payloads are capped at `MaxPayloadSize` (16 MiB); a very large
`GetProxyConfig` response on a fleet with thousands of routes would hit it
before any other limit.

## 9. Pagination

**There is none, on any transport.** `ListProxyRoutesRequest` and
`ListProxyPoolsRequest` are empty messages; `GetProxyConfigRequest` likewise.
Every list returns the full set with the current version.

## 10. Versioning and deprecation

REST under `/api/v1`; gRPC package `platform.v1`; QUIC `ProtocolVersion`
`0x01`. **Nothing in this surface is deprecated.**

For a QUIC client:

- **`OpProxyCategory` is an alias, not a distinct opcode.** It equals
  `OpGatewayCategory` (`0x2F`). A QUIC client dispatching on top-level opcodes
  sees gateway and proxy as one category and must read `payload[0]`.
- **Sub-opcode values collide with top-level opcodes by design.** `0x20` under
  `0x2F` is `ProxySubRouteCreate`; `0x20` at top level is something else
  entirely. The rule and the full category table are in
  [`docs/daemon/api.md`](../daemon/api.md) §4.

## 11. Related

- [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [user.md](user.md)
- [`docs/daemon/api.md`](../daemon/api.md) — transports, QUIC frames, status bytes, the authorization picture
- [`docs/gateway/api.md`](../gateway/api.md) — the rest of the gateway surface
- [`docs/sdn/api.md`](../sdn/api.md) — zone CRUD, which this surface only reads
