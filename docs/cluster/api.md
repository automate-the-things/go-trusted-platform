# Cluster — API

> **Status: NORMATIVE** · Scope: cluster capabilities on every transport · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).
>
> One row per capability across all six transports. A transport that does not
> carry a capability is written `MISSING — docs/13 G7`, never omitted.

---

## 1. Read this before the tables

The five operations run on every transport. The gRPC service the daemon
registers is `pkg/api/grpc.ClusterGRPCService`, backed by the adapter
`clusterGRPCBackend` (`pkg/api/daemon/cluster_grpc_backend.go`) over the
daemon's `ClusterServicer`. REST, the QUIC category opcode, the MCP tools and
`registry.Cluster` all call that registered service, so every transport runs
the same code.

`Daemon.SetClusterService` sets the servicer. `platformd serve` and every
embedded host set it through `appbackends.WireSDKBackends`
(`pkg/app/backends/cluster.go`), over the embedded go-quicbaas service:

- `GetStatus` and `ListNodes` answer from Raft membership.
- `Bootstrap` answers already initialized or not initialized.
- `Join` and `Leave` are not available: both answer `Unavailable` (REST 503),
  because the pinned go-quicbaas has no call to join a cluster and no removal
  that is routed to the leader.

A daemon without an embedded QuicBaaS service sets no servicer and answers
`Unavailable` (REST 503) on every call.

The tables below document **two different things**:

- **the route** — whether a path, RPC name or tool name exists and is
  registered, and
- **the behaviour** — what a caller actually gets today.

A row that shows a route is not a claim that the capability works.
[architecture.md](architecture.md) §3 describes the wiring.

**Ownership.** Consensus, peer discovery and cluster formation are go-qrdb's
(over go-quicraft), reached through `go-quicbaas/sdk/go`. This API is the
platform's control-plane projection over them, not an interface to them.

## 2. The six transports

The transport model, QUIC frame format, canonical status bytes and the
platform-wide authorization picture live in
[`docs/daemon/api.md`](../daemon/api.md). In short: `sdk/go/protocol.go` declares
`ProtocolEmbedded`, `ProtocolUnix`, `ProtocolGRPC`, `ProtocolREST`,
`ProtocolQUIC`, `ProtocolMCP`, and **Unix is gRPC over a Unix domain socket**,
so gRPC and Unix share a column.

For cluster:

- **gRPC**: `platform.v1.ClusterService`, **5 RPCs** — `Bootstrap`, `Join`,
  `Leave`, `GetStatus`, `ListNodes` (`pkg/api/grpc/proto/cluster.proto`).
  `registerClusterGRPCService` registers it on the TCP server and the
  Unix-socket server (`pkg/api/daemon/cluster_grpc_backend.go`).
- **REST**: `/api/v1/cluster/*`, registered by
  `RESTServer.SetClusterService` → `clusterRESTHandlers.registerClusterRoutes`
  under `restBasePath` = `/api/v1`. The daemon passes it the registered gRPC
  service and the REST scope guard.
- **QUIC**: category opcode `OpClusterCategory` (`0x90`), one sub-opcode per
  RPC (`sdk/go/wire/quicwire/cluster_opcodes.go`). `handleClusterCategory`
  (`pkg/api/daemon/quic_cluster.go`) looks the sub-opcode up in
  `clusterQUICHandlers` and calls the registered gRPC service.
- **MCP**: five `platform_cluster_*` tools (`pkg/api/mcp/cluster_tools.go`),
  each calling the registered gRPC service.
- **Embedded**: `ServiceRegistry.Cluster`
  (`sdk/go/transport/embedded/adapter.go`). `Daemon.embeddedServices`
  (`pkg/api/daemon/embedded_host.go`) sets `registry.Cluster` to the daemon's
  cluster gRPC service.

## 3. Capabilities

### Lifecycle and status — the five RPCs

| Capability | Embedded (Go) | Unix | REST | gRPC | QUIC | MCP |
|---|---|---|---|---|---|---|
| **Bootstrap a cluster** | `ClusterService/Bootstrap` through `ServiceRegistry.Cluster` | `platform.v1.ClusterService/Bootstrap` | `POST /api/v1/cluster/bootstrap` | `platform.v1.ClusterService/Bootstrap` | `0x90` / `ClusterSubBootstrap` `0x01` | `platform_cluster_bootstrap` |
| **Join a cluster** | `ClusterService/Join` through `ServiceRegistry.Cluster` | `ClusterService/Join` | `POST /api/v1/cluster/join` | `ClusterService/Join` | `0x90` / `ClusterSubJoin` `0x02` | `platform_cluster_join` |
| **Leave a cluster** | `ClusterService/Leave` through `ServiceRegistry.Cluster` | `ClusterService/Leave` | `POST /api/v1/cluster/leave` | `ClusterService/Leave` | `0x90` / `ClusterSubLeave` `0x03` | `platform_cluster_leave` |
| **Cluster status** | `ClusterService/GetStatus` through `ServiceRegistry.Cluster` | `ClusterService/GetStatus` | `GET /api/v1/cluster/status` | `ClusterService/GetStatus` | `0x90` / `ClusterSubGetStatus` `0x04` | `platform_cluster_status` |
| **List nodes** | `ClusterService/ListNodes` through `ServiceRegistry.Cluster` | `ClusterService/ListNodes` | `GET /api/v1/cluster/nodes` | `ClusterService/ListNodes` | `0x90` / `ClusterSubListNodes` `0x05` | `platform_cluster_list_nodes` |

**Behaviour, for every row above:**

- **No servicer set (a daemon built without an embedded QuicBaaS service):**
  gRPC, Unix, Embedded and MCP return `codes.Unavailable` with
  `"cluster service not configured"` (`ErrClusterServiceUnavailable`); QUIC
  returns `StatusUnavailable`; REST maps it to **503** (`clusterErrorToHTTP`).
- **Servicer set:** every transport returns the gRPC response, projected as in
  §5, or the gRPC refusal in its own status form (§6).
- **`platformd serve` and embedded hosts:** the servicer is the one
  `appbackends.WireSDKBackends` sets.
  - `GetStatus` and `ListNodes` return Raft membership and the leader. Node
    health is not known, so every node state is unknown and the healthy count
    is 0. The cluster state is unknown with a leader, degraded without one and
    uninitialized with no members. §5 gives the wire values.
  - `Bootstrap` answers `AlreadyExists` (REST 409) when a leader is known and
    `FailedPrecondition` (REST 409) otherwise.
  - Leave answers `Unavailable` (REST 503).
  - Join answers `Unavailable` (REST 503).

What each RPC does with the servicer:

| RPC | Servicer calls | Notes |
|---|---|---|
| `Bootstrap` | `Bootstrap`, then `Status` | `cluster.name` echoes `cluster_name`; `node` is the serving node. Bind/advertise addresses, labels and metadata are not applied — the node's own configuration decides them |
| `Join` | `Join(seed_addresses)`, then `Status` | `node` is the serving node; the same request fields are not applied |
| `Leave` | `Leave` | Removes the **serving** node. A non-empty `node_id` naming another node is refused (`ErrLeaveNodeNotLocal`, `InvalidArgument`). `timeout_seconds > 0` bounds the call; running out is `ErrLeaveTimeout`. `force` is not applied |
| `GetStatus` | `Status` and `Nodes`, for both request forms | `local_node` is the serving node's member record from `Nodes` in both forms, its state as membership reports it; an unknown state, or a node absent from membership, reads unspecified (never a fixed ACTIVE). `nodes` and `leader_address` are filled only when `include_nodes` |
| `ListNodes` | `Nodes` | Filters by `roles`, `states` and `selector.match_labels` (matched against node metadata), sorts by `id` or `address`, then pages (§5) |

### Everything else is a Go call with no wire form

| Capability | Embedded (Go) | Unix | REST | gRPC | QUIC | MCP |
|---|---|---|---|---|---|---|
| **Add a node** (leader only) | `MembershipManager.AddNode(ctx, nodeID, address)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| **Remove a node** (leader only) | `MembershipManager.RemoveNode(ctx, nodeID)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| **Start / stop the coordinator** | `Coordinator.Start`, `Stop`, `IsRunning` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| **Is this node the leader?** | `Coordinator.IsLeader()` | compare `leader_id` with `local_node.id` in `GetStatus` | the same | the same | the same | the same |
| **Get the leader** | `Coordinator.GetLeader(ctx)` | `leader_id` in `GetStatus` | the same | the same | the same | the same |
| **Wait for a leader** | `Coordinator.WaitForLeader(ctx)` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| **Explicit health check / quorum verdict** | `Coordinator.HealthCheck(ctx)`, `IsHealthy()` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |
| **Local node info / Raft term** | `MembershipManager.LocalNode()`, `GetTerm()` | `local_node` and `cluster.term` in `GetStatus` | the same | the same | the same | the same |
| **Invalidate the node cache** | `MembershipManager.InvalidateCache()` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` | `MISSING — docs/13 G7` |

`GetStatus` carries the healthy count as `cluster.healthy_nodes`. It does not
carry `HasQuorum`, and no operation returns the quorum verdict
(`ErrQuorumLost{Required, Available}`).

The servicer `platformd serve` and embedded hosts use does not supply the
term, so `cluster.term` is 0 there.

## 4. The REST routes, and what is not served

The REST surface is exactly five routes:

```
POST /api/v1/cluster/bootstrap
POST /api/v1/cluster/join
POST /api/v1/cluster/leave
GET  /api/v1/cluster/status
GET  /api/v1/cluster/nodes
```

- The two `GET` routes read no query parameters. They pass an empty request, so
  status returns no `nodes` and no `leader_address`, and nodes returns every
  node.
- A `POST` body is JSON with the proto field names. An empty body is accepted
  and unknown fields are ignored.
- A reply is plain JSON of the gRPC message: enums are numbers and a timestamp
  is an object with `seconds` and `nanos`.
- The routes have no rate limit.

`ClusterService` has five RPCs. It has no RPC to read one node, to remove
another node or to transfer leadership, and there is no
`/api/v1/cluster/nodes/{id}` route. This repository has no leadership transfer.

## 5. Request and response schemas

From `pkg/api/grpc/proto/cluster.proto` and the projections in
`pkg/api/grpc/cluster_service.go`.

### `BootstrapClusterRequest`

| Field | Type | Validated |
|---|---|---|
| `cluster_name` | string | **required** — `ErrMissingClusterName` / `InvalidArgument` |
| `node_name` | string | **required** — `ErrMissingNodeName` / `InvalidArgument` |
| `bind_address` | string | |
| `bind_port` | uint32 | |
| `advertise_address` | string | |
| `advertise_port` | uint32 | |
| `labels` | map<string,string> | |
| `metadata` | map<string,string> | |

Response: `{status, cluster: ClusterInfo, node: ClusterNode}`.

### `JoinClusterRequest`

Same fields minus `cluster_name`, plus `seed_addresses` (repeated string,
**required and non-empty** — `ErrMissingSeedAddresses` / `InvalidArgument`).
Response: `{status, cluster, node}`.

### `LeaveClusterRequest`

| Field | Type | Notes |
|---|---|---|
| `node_id` | **string** | May be empty, meaning the local node |
| `force` | bool | |
| `timeout_seconds` | uint32 | |

Response: `{status: {success, message}}`.

### `GetClusterStatusRequest`

`{include_nodes: bool}`. Response:
`{cluster: ClusterInfo, local_node: ClusterNode, nodes: []ClusterNode, timestamp}`.

### `ListClusterNodesRequest`

`{roles: []NodeRole, states: []NodeState, selector: {match_labels}, pagination: {page, page_size, sort_by, ascending}}`.
Response: `{nodes: []ClusterNode, total, pagination: {page, page_size, total_pages, total_items}}`.

**This is the only paginated cluster operation.** Over gRPC and Unix every
field is applied:

- `roles`, `states` and `selector.match_labels` must all match; an empty list
  or map matches every node.
- `sort_by` is `id` or `address`; empty keeps the servicer's order. Anything
  else is `ErrUnsupportedNodeSortField` (`InvalidArgument`). `ascending`
  false sorts descending.
- `page` is 1-based (0 means 1). `page_size` 0 returns every node on one page.
  A page past the end is empty, not an error.
- `total` and `total_items` count the nodes after filtering.

The REST handler passes an empty `ListClusterNodesRequest`, so over REST no
filter, sort or page selector applies.

### `ClusterInfo`

`id` (string), `name`, `state` (`ClusterState` enum), `leader_id` (**string**),
`leader_address`, `total_nodes` (uint32), `healthy_nodes` (uint32), `term`
(uint64), `created_at`, `last_election`, `metadata`.

### `ClusterNode`

`id` (**string**), `name`, `address`, `port` (uint32), `role` (`NodeRole`),
`state` (`NodeState`), `health` (`HealthStatus`), `version`, `joined_at`,
`last_heartbeat`, `labels`, `metadata`.

**Projection from the servicer.** Node IDs are `uint64` in the domain and
`ClusterServicer`; the adapter writes them as decimal strings (`7` → `"7"`).
A node's `address` is the host and `port` the port of its `host:port` address
(an address that does not split is kept whole, with port 0). `role` is
`LEADER` or `FOLLOWER`. `ClusterInfo.leader_address` is the leader's full
`host:port`. `created_at` is the servicer's start time, or the Unix epoch when
it gives none. `last_election` is always the Unix epoch, and `id` is empty. A status error message is carried as
`metadata["error_message"]`.

| Coordinator state | `ClusterState` |
|---|---|
| `bootstrapping`, `joining` | `INITIALIZING` |
| `running` | `HEALTHY` |
| `degraded` | `DEGRADED` |
| `uninitialized`, `leaving`, `stopped` | `UNAVAILABLE` |
| anything else | `UNSPECIFIED` |

| Node state | `NodeState` | `HealthStatus` |
|---|---|---|
| `healthy` | `ACTIVE` | `HEALTHY` |
| `suspect` | `UNREACHABLE` | `DEGRADED` |
| `unhealthy` | `FAILED` | `UNHEALTHY` |
| `leaving` | `LEAVING` | `UNSPECIFIED` |
| anything else | `UNSPECIFIED` | `UNSPECIFIED` |

### QUIC payloads

A request under `OpClusterCategory` is the sub-opcode byte followed by the
RPC's request message, MessagePack-encoded; the response payload is the RPC's
response message, encoded the same way.

### MCP tools

An MCP tool's arguments are the RPC's request message and its result is the
RPC's response message, both in protobuf JSON under the proto field names:
enums by name (`NODE_ROLE_LEADER`), 64-bit integers as strings. An argument the
request message does not declare is refused as `InvalidArgument` before the
servicer runs. The tool's input schema lists every request field and marks
`cluster_name` and `node_name` required on `platform_cluster_bootstrap`, and
`node_name` and `seed_addresses` on `platform_cluster_join` — the fields gRPC
validates (§6).

## 6. Status and error mapping

### REST — `clusterErrorToHTTP` (`pkg/api/daemon/cluster_rest.go`)

| Condition | HTTP |
|---|---|
| `ErrClusterNotConfigured` (nil service) | **503** |
| gRPC `Unimplemented`, `Unavailable` | **503** |
| `InvalidArgument` | 400 |
| `Unauthenticated` | 401 |
| `PermissionDenied` | 403 |
| `NotFound` | 404 |
| `AlreadyExists` | 409 |
| `FailedPrecondition` (`ErrClusterNotInitialized`, `ErrCannotLeaveAsLeader`) | 409 |
| anything else, `DeadlineExceeded` included | 500 |

A successful call returns 200. A request body that does not decode returns
**400**. On `platformd serve` and embedded hosts, status and nodes return 200,
`Bootstrap` returns 409, and `Leave` returns 503 as `Join` does (§3).

A nil service short-circuits before the call with
`{"error": "cluster service not configured"}` and 503.

### gRPC and Unix

Request validation in `pkg/api/grpc/cluster_service.go` returns
`InvalidArgument` for `ErrMissingClusterName`, `ErrMissingNodeName` and
`ErrMissingSeedAddresses` before the servicer is reached. Every other error
goes through `mapError`:

| Error | Code |
|---|---|
| `ErrClusterServiceUnavailable` (no servicer set) | `Unavailable` |
| `ErrLeaveNodeNotLocal`, `ErrUnsupportedNodeSortField` | `InvalidArgument` |
| `ErrNilClusterService` | `FailedPrecondition` |
| `ErrClusterNotInitialized`, `ErrCannotLeaveAsLeader` | `FailedPrecondition` |
| `ErrClusterAlreadyInitialized`, `ErrNodeAlreadyInCluster` | `AlreadyExists` |
| `ErrNodeNotInCluster` | `NotFound` |
| `ErrNoSeedReachable` | `Unavailable` |
| `ErrJoinTimeout`, `ErrLeaveTimeout` | `DeadlineExceeded` |
| `ErrClusterOperationFailed` | `Internal` |
| anything else | `Internal` |

**The domain error set in `pkg/cluster/errors.go` is not mapped by anything.**
`ErrQuorumLost`, `ErrNodeNotLeader`, `ErrNoLeader`, `ErrAlreadyJoined`,
`ErrNotJoined`, `ErrBootstrapFailed`, `ErrJoinFailed`, `ErrLeaveFailed` and the
rest have no transport projection of their own: such an error reaches gRPC as
`Internal` and REST as 500.

### MCP

A tool returns the gRPC status its RPC gives, from the table above. The
one MCP-only refusal is `Unavailable` (`ErrClusterNotConfigured`,
`pkg/api/mcp/cluster_tools.go`) from a tool registry whose provider serves no
ClusterService; the daemon always hands it the registered service.

### QUIC

A refusal comes back as the QUIC status its gRPC code maps to
(`grpcDelegateCodeToQUICStatus`, `pkg/api/daemon/quic_grpc_delegates.go`):
`InvalidArgument` → `StatusInvalidArgument`, `NotFound` → `StatusNotFound`,
`AlreadyExists` → `StatusAlreadyExists`, `PermissionDenied` →
`StatusPermissionDenied`, `Unavailable` → `StatusUnavailable`,
`DeadlineExceeded` → `StatusTimeout`, `Internal` → `StatusInternalError`.

**`FailedPrecondition` has no QUIC byte of its own:** it is sent as
`StatusInvalidRequest`, which the SDK reads back as `InvalidArgument`. So
`ErrClusterNotInitialized` and `ErrCannotLeaveAsLeader` reach a QUIC client as
`InvalidArgument`, not `FailedPrecondition`.

Three more refusals come from the QUIC layer:

| Condition | Status |
|---|---|
| Empty payload (no sub-opcode) | `StatusInvalidRequest` |
| Unknown sub-opcode | `StatusPermissionDenied`: the authorization guard has no scope for it |
| No cluster service on the handler | `StatusUnavailable` (`ErrQUICServiceUnavailable{Service: "cluster"}`) |

## 7. Authorization

| Transport | Requirement |
|---|---|
| gRPC / Unix | `GetStatus`, `ListNodes`: `cluster:read`. `Bootstrap`, `Join`, `Leave`: `cluster:write` (`pkg/api/grpc/method_permissions.go`). A caller without the scope gets `PermissionDenied` |
| MCP | The gRPC twin's scope: `platform_cluster_status`, `platform_cluster_list_nodes`: `cluster:read`. `platform_cluster_bootstrap`, `platform_cluster_join`, `platform_cluster_leave`: `cluster:write` (`pkg/api/mcp/tool_permissions.go`). A caller without the scope gets `PermissionDenied` (`-32003`) and the tool never runs |
| QUIC | Each `0x90` sub-opcode requires its RPC's scope: `ClusterSubGetStatus`, `ClusterSubListNodes`: `cluster:read`; `ClusterSubBootstrap`, `ClusterSubJoin`, `ClusterSubLeave`: `cluster:write` (`pkg/api/quic/opcode_permissions.go`). A caller without the scope gets `StatusPermissionDenied` and the servicer is never called |
| REST | Each route requires its RPC's scope: `GET` status and nodes: `cluster:read`; `POST` bootstrap, join and leave: `cluster:write`. The scope comes from the gRPC catalog (`catalogRouteScope`, `pkg/api/daemon/rest_scope.go`). A caller without the scope gets 403 |
| Embedded | In-process; no token |

The catalogs are **default-deny**
([`docs/auth/architecture.md`](../auth/architecture.md)). On gRPC, membership
changes (`Bootstrap`, `Join`, `Leave`) need `cluster:write`, separate from the
read-only status calls; REST, QUIC and MCP require the same pairs. Cluster nodes are
platform-level: no transport scopes them to a tenant. The platform-wide catalog totals
are in [`docs/daemon/api.md`](../daemon/api.md) §5.

## 8. SDK mapping

The `sdk/go` cluster client (`Cluster()`) issues gRPC method strings; each
transport adapter maps all five onto its own wire:

| Transport | SDK mapping |
|---|---|
| gRPC, Unix | the generated `ClusterServiceClient` |
| REST | `sdk/go/transport/rest/adapter.go`: method → `/api/v1/cluster/*` route |
| QUIC | `sdk/go/transport/quic/aab_cluster.go` (`clusterSubOpcodes`): method → `0x90` sub-opcode |
| MCP | `sdk/go/transport/mcp/cluster.go` (`clusterToolMap`): method → `platform_cluster_*` tool |
| Embedded | `sdk/go/transport/embedded/dispatch.go`: method → `ServiceRegistry.Cluster` (§2) |

A client on QUIC or MCP gets the reply its gRPC call gives, and the refusal
code — except `FailedPrecondition` on QUIC (§6).
`pkg/api/daemon/cluster_quic_sdk_test.go` and `cluster_mcp_sdk_test.go` drive
every method through the SDK adapter against the daemon handler and compare
it with a direct gRPC call.

## 9. Versioning and deprecation

REST under `/api/v1`; gRPC package `platform.v1`. Nothing here is marked
deprecated. `platform.v1.ClusterService` has one implementation,
`pkg/api/grpc/cluster_service.go`.

## 10. Related

- [architecture.md](architecture.md) — ownership, the `RaftOperator` seam, wiring state
- [engineering.md](engineering.md) — the two service types, error semantics, limitations
- [cli.md](cli.md) — the unregistered command tree
- [`docs/daemon/api.md`](../daemon/api.md) — transports, QUIC opcodes, the
  platform-wide authorization picture
- **go-qrdb** and **go-quicbaas** document the other half of this feature —
  cluster formation, peer discovery and the SDK edge. This repository does not
  document their APIs.
