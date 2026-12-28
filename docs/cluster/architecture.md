# Cluster — Architecture

> **Status: NORMATIVE** · Scope: `pkg/app/backends/cluster.go`, `pkg/api/daemon/cluster_grpc_backend.go`, `pkg/api/grpc/cluster_service.go` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. Ownership: read this before anything else

**This repository does not implement consensus, peer discovery, membership, or
cluster formation.** It does not run Raft. It does not elect leaders. It does
not replicate a log, take snapshots, or manage a membership protocol.

| Concern | Owner | Reached through |
|---|---|---|
| Raft primitives — log replication, elections, snapshots, transport | **go-quicraft** | not directly; via go-qrdb |
| **Peer discovery, cluster formation, membership** | **go-qrdb** | `go-quicbaas/sdk/go` |
| Database operations, consistency levels, state replication | **go-qrdb** | `go-quicbaas/sdk/go` |
| Composition and the single SDK edge this repo consumes | **go-quicbaas** | `go-quicbaas/sdk/go` |
| **Reading the cluster's status and node list from the embedded service, and serving `platform.v1.ClusterService` on every transport** | **this repo** (`pkg/app/backends/cluster.go`, `pkg/api/`) | — |

go-trusted-platform imports `go-quicbaas/sdk/go` and nothing below it. That is a
law of the stack, not a preference, and it is machine-enforced by
`pkg/arch/layerguard_test.go`. `TestNoClusterMembershipInThePlatform`
(`pkg/arch/cluster_membership_test.go`) refuses a type or function outside
`pkg/app/backends` and `pkg/api` that changes Raft membership.

The half of this feature that forms a cluster is documented by go-qrdb and
go-quicbaas. This document covers only this repo's half and links to theirs
rather than restating it.

## 2. The problem

An operator running a platform control plane needs to ask: *does this cluster
have a leader, which node is it, and which nodes are members?*

The embedded go-quicbaas service has those answers. They have to reach the
operator over the transports, scopes and message types the rest of the platform
uses.

## 3. The shape chosen

One gRPC service serves every transport, over one adapter to the embedded
go-quicbaas service:

```
       ┌────────────────────────────────────────────────────────────┐
       │  transports: Embedded · Unix · gRPC · REST · QUIC · MCP    │
       └───────────────────────────┬────────────────────────────────┘
                                   │
       ┌───────────────────────────▼────────────────────────────────┐
       │  grpc.ClusterGRPCService   pkg/api/grpc/cluster_service.go │
       │  request validation · error codes · wire messages          │
       └───────────────────────────┬────────────────────────────────┘
                                   │
       ┌───────────────────────────▼────────────────────────────────┐
       │  clusterGRPCBackend pkg/api/daemon/cluster_grpc_backend.go │
       │  filters, sorts and pages the node list                    │
       └───────────────────────────┬────────────────────────────────┘
                                   │ daemon.ClusterServicer
       ┌───────────────────────────▼────────────────────────────────┐
       │  clusterBackend             pkg/app/backends/cluster.go    │
       │  reads members and shard leader; keeps no state            │
       └───────────────────────────┬────────────────────────────────┘
                                   │ ClusterStatus
                    the embedded go-quicbaas service
                    (go-quicbaas/sdk/go → go-qrdb → go-quicraft)
```

### Wiring

| Symbol | Callers outside tests |
|---|---|
| `backends.PlatformClusterBackend` | `platformd serve` and embedded hosts, for the servicer over the embedded go-quicbaas service |
| `daemon.Daemon.SetClusterService` | `appbackends.WireSDKBackends`, with that servicer |

The gRPC service the daemon registers, on the TCP listener and the Unix
socket, is the full `ClusterGRPCService` in `pkg/api/grpc/cluster_service.go`.
Its `grpc.ClusterService` dependency is the daemon adapter
`clusterGRPCBackend` (`pkg/api/daemon/cluster_grpc_backend.go`), which
answers from the daemon's `ClusterServicer`. The REST handlers, the QUIC `0x90`
sub-opcodes, the MCP `platform_cluster_*` tools and the embedded
`registry.Cluster` all call that registered service.

`platformd serve` and every embedded host set the servicer through
`appbackends.WireSDKBackends`, over the Raft cluster the embedded go-quicbaas
service runs:

- Status, nodes and leader answer on every transport.
- Bootstrap answers already initialized when a leader is known and not
  initialized otherwise.
- Join and Leave are not available. The pinned go-quicbaas has no call to join
  a cluster and no removal that is routed to the leader.
- Node health is not known, because the pinned go-quicbaas does not report
  liveness. Every node state is "unknown" and the healthy count is 0. The
  cluster state is "unknown" with a leader, "degraded" without one and
  "uninitialized" with no members.

A platform without an embedded go-quicbaas service sets no servicer, and every
call answers `Unavailable`. [api.md](api.md) shows the state per capability.

### Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **Implement Raft in this repository** | Consensus is go-quicraft's, and cluster formation and peer discovery are go-qrdb's. A second implementation at Layer 5 would be a boundary violation, and a consensus engine is the last thing to have two of. |
| **Keep a membership manager in this repository over an interface to the engine** | It would be a second model of membership next to go-qrdb's, with its own node cache, state machine and join logic that can disagree with the cluster that runs. |
| **Import go-qrdb or go-quicraft directly for their cluster types** | This repo imports `go-quicbaas/sdk/go` **only**, enforced by `pkg/arch/layerguard_test.go`. |
| **Report every listed member as healthy** | The embedded service marks every configured member healthy, a stopped follower included. Publishing that as health would be a false answer, so node state is "unknown". |
| **A handler per transport over the servicer** | Validation, projection and error codes would be written once per transport and drift. Every transport calls the one registered gRPC service. |

## 4. Component boundaries

| Piece | Package | Owner |
|---|---|---|
| Servicer over the embedded service: `ClusterSurface`, `NewClusterBackend`, `PlatformClusterBackend` | `pkg/app/backends/cluster.go` | this repo |
| `ClusterServicer`, `ClusterStatusInfo`, `ClusterNodeInfo`, `ClusterNodesInfo`, and the MCP bridge | `pkg/api/daemon/mcp_cluster.go` | this repo |
| Registration and the adapter over `ClusterServicer` | `pkg/api/daemon/cluster_grpc_backend.go` | this repo |
| REST adapter over the registered service | `pkg/api/daemon/cluster_rest.go` | this repo |
| QUIC category handler over the registered service | `pkg/api/daemon/quic_cluster.go`, `sdk/go/wire/quicwire/cluster_opcodes.go` | this repo |
| MCP tools over the registered service | `pkg/api/mcp/cluster_tools.go` | this repo |
| Registered gRPC service | `pkg/api/grpc/cluster_service.go`, `cluster_types.go` | this repo |
| CLI package (**not registered on any root command**) | `pkg/cli/commands/cluster/` | this repo |
| SDK client | `sdk/go/services/cluster/` | this repo |
| **Raft consensus, elections, log replication, snapshots** | **go-quicraft** | **not this repo** |
| **Peer discovery, cluster formation, membership protocol, state replication, consistency levels** | **go-qrdb** | **not this repo** |
| **The composed SDK this repo consumes** | **go-quicbaas** (`sdk/go`) | **not this repo** |

## 5. Data flow

### Formation — not an API call

A cluster forms when the embedded go-quicbaas server starts in cluster mode,
from the `quicbaas:` configuration of each member
([engineering.md](engineering.md) §3). The platform passes that configuration
through; go-qrdb forms the cluster.

### Bootstrap

```
transport ──▶ ClusterGRPCService.Bootstrap
                  │  no cluster_name or node_name ⇒ InvalidArgument
                  ▼
              clusterBackend.Bootstrap
                  ├─ ClusterStatus fails ⇒ ErrClusterOperationFailed
                  ├─ a leader is known   ⇒ ErrClusterAlreadyInitialized
                  └─ no leader           ⇒ ErrClusterNotInitialized
```

It reads the status and changes nothing.

### Join and Leave

A valid request reaches the servicer, which returns
`ErrClusterServiceUnavailable`. No address is dialled and no member is changed.

### Status and nodes — the read path

```
clusterBackend.Status / Nodes
    ├─ ClusterStatus(IncludeDetails)   ── one in-process call per read
    ├─ leader := leader of shard 1, or of the first shard without a shard 1
    ├─ Status: member count, leader ID, HasQuorum := a leader is known
    └─ Nodes:  members sorted by ID, the leader marked
```

There is no cache and no background loop, so an answer is as current as the
embedded service's own view.

### What is persisted

**Nothing, by this feature.** The servicer holds the service handle, the node ID
and the Raft address. Raft persistence belongs to the layer below.

### What crosses a boundary

- **Process/host boundary**: none in the servicer. The embedded service runs in
  the same process.
- **Cluster communication** is established by the layer below.

## 6. Trust boundaries

Cluster membership is a trust decision — a node admitted to the cluster
participates in replicated state — but **this repository does not make it**. The
controls that matter live in go-qrdb and go-quicraft: transport authentication,
the barrier and sealing strategy, and identity of the joining node. Do not
document them here; see those repos.

Within this repo's half:

1. **No call changes membership.** Bootstrap only reads, and Join and Leave are
   refused (§5).
2. **`Join` addresses are operator input.** The CLI validates the `host:port`
   shape (`validateAddress` via `net.SplitHostPort`); the gRPC service refuses
   an empty list. The platform does not dial the address.
3. **Cluster lifecycle is scoped on gRPC, Unix, REST, QUIC and MCP.** The
   catalogs are default-deny. The gRPC scope catalog
   (`pkg/api/grpc/method_permissions.go`) gives `GetStatus` and `ListNodes`
   `cluster:read`, and `Bootstrap`, `Join` and `Leave` `cluster:write`, so a
   read-only token cannot call a lifecycle operation. The REST routes take their
   scope from that catalog (`pkg/api/daemon/rest_scope.go`). The QUIC `0x90`
   sub-opcodes (`pkg/api/quic/opcode_permissions.go`) and the
   `platform_cluster_*` MCP tools (`pkg/api/mcp/tool_permissions.go`) carry the
   same pairs. [api.md](api.md) §7 has the table.
4. **The status and the node list are operational disclosure**: node ids,
   addresses and leader identity. Reading them needs `cluster:read`.

## 7. What this feature deliberately does not do

- **It does not implement Raft.** No elections, no log replication, no
  snapshots, no `AppendEntries`, no ReadIndex. go-quicraft does, under go-qrdb.
- **It does not discover peers, form clusters or change membership.** go-qrdb
  does, reached through `go-quicbaas/sdk/go`.
- **It does not replicate application state.** Which platform data is replicated
  and under what consistency level is a go-qrdb question.
- **It does not persist anything** (§5).
- **It does not define consistency levels.** `linearizable` / `strong` /
  `eventual` are `quicbaas.ConsistencyLevel` values, configured under the
  `quicbaas:` section.
- **It does not report node health.** Every node state is "unknown" (§3).
- **It does not add or remove another node.** The proto declares five RPCs, and
  that is the whole service ([api.md](api.md) §3).
- **It does not transfer leadership.** `ClusterService` has no RPC for it.
- **It does not ship a CLI.** `pkg/cli/commands/cluster` is complete and
  registered on no root command ([cli.md](cli.md)).
- **It does not enforce a node's right to join.** See §6.

## 8. Related

- [engineering.md](engineering.md) · [api.md](api.md) · [cli.md](cli.md) · [user.md](user.md)
- [`docs/daemon/api.md`](../daemon/api.md) — transports, opcodes, authorization
- [`docs/health/`](../health/) — the platform health registry. **There is no
  `cluster` health component**
- The other half of this feature is documented by **go-qrdb** (cluster
  formation, peer discovery, replication) and **go-quicbaas** (the SDK edge this
  repo consumes). This repository does not document their code.
