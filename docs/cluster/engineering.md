# Cluster — Engineering Contract

> **Status: NORMATIVE** · Scope: `pkg/app/backends/cluster.go`, `pkg/api/daemon/cluster_grpc_backend.go`, `pkg/api/grpc/cluster_service.go` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

**Ownership first:** consensus, peer discovery, membership and cluster formation
are **go-qrdb's** (over **go-quicraft**), consumed through `go-quicbaas/sdk/go`.
This repository reads the status and the node list from the embedded go-quicbaas
service and serves them. See [architecture.md](architecture.md) §1.

---

## 1. Package layout

| File | Holds |
|---|---|
| `pkg/app/backends/cluster.go` | `ClusterSurface`, `NewClusterBackend`, `PlatformClusterBackend`, unexported `clusterBackend` |
| `pkg/app/backends/sdk_wiring.go` | `WireSDKBackends`, which hands the servicer to the daemon |
| `pkg/api/daemon/mcp_cluster.go` | `ClusterServicer`, `ClusterStatusInfo`, `ClusterNodeInfo`, `ClusterNodesInfo`, `ErrClusterNotConfigured` |
| `pkg/api/daemon/cluster_grpc_backend.go` | `clusterGRPCBackend`, `registerClusterGRPCService` |
| `pkg/api/daemon/cluster_rest.go`, `quic_cluster.go` | The REST and QUIC handlers over the registered service |
| `pkg/api/grpc/cluster_service.go`, `cluster_types.go` | `ClusterGRPCService`, its request model and its typed errors |

None of these files has a build tag for the cluster feature.

## 2. The interfaces

### `ClusterSurface` — what is read from go-quicbaas

```go
type ClusterSurface interface {
	ClusterStatus(ctx context.Context, req *quicbaasservice.ClusterStatusRequest) (*quicbaasservice.ClusterStatusResponse, error)
	GetLeader(ctx context.Context, req *quicbaasservice.GetLeaderRequest) (*quicbaasservice.GetLeaderResponse, error)
}
```

The embedded service facade satisfies it. **`GetLeader` is declared and not
called**: the leader comes from the shard list of `ClusterStatus`, because a
standalone service's `GetLeader` answers a synthetic leader 1.

### `ClusterServicer` — what the daemon asks for

`Bootstrap`, `Join(addresses)`, `Leave`, `Status` → `(*ClusterStatusInfo, error)`,
`Nodes` → `(*ClusterNodesInfo, error)`, `IsLeader`, `NodeID`.

`clusterBackend` is the only implementation outside tests.
`NewClusterBackend(svc, nodeID, raftAddress)` returns nil for a nil `svc`.
`PlatformClusterBackend(*app.App)` returns nil when the platform runs no
embedded go-quicbaas service, and takes the node ID and Raft address from the
`quicbaas:` configuration.

## 3. Configuration

There is **no `cluster:` section in the platform configuration file.**

### Where the operator-facing configuration actually lives

Cluster deployment is configured under **`quicbaas:`**
(`pkg/storage/quicbaas/config.go`):

| Key | Type | Notes |
|---|---|---|
| `quicbaas.storage-backend` | string | `memory` \| `file` \| `pebble`. **`raft` is NOT a valid value** |
| `quicbaas.data-dir` | string | required for `file`/`pebble` |
| `quicbaas.wal-dir` | string | required for `pebble`; defaults to `<data-dir>/wal` |
| `quicbaas.spiffe-trust-domain` | string | required with `transport: embedded`, clustered or not; no default |
| `quicbaas.node-id` | uint64 | unique per node |
| `quicbaas.raft-address` | string | `host:port` advertised to peers; env `PLATFORMD_QUICBAAS_RAFT_ADDRESS`, flag `--raft-address` |
| `quicbaas.raft-listen-address` | string | `host:port` the Raft transport binds; empty binds `raft-address`; env `PLATFORMD_QUICBAAS_RAFT_LISTEN_ADDRESS`, flag `--raft-listen-address` |
| `quicbaas.join-addresses` | []string | every member as `id=host:port`, this node included; non-empty makes the node clustered |
| `quicbaas.deployment-id` | uint64 | required when clustered; the same on every member |
| `quicbaas.raft-tls-cert-file`, `raft-tls-key-file`, `raft-tls-ca-file` | string | required when clustered; Raft peer mTLS |
| `quicbaas.consistency-level` | `linearizable` \| `strong` \| `eventual` | default `linearizable` |
| `quicbaas.cache-size`, `compression`, `sync-writes`, `log-level`, `request-timeout` | | |
| `quicbaas.startup-timeout` | duration | default `2m`; liveness backstop for embedded-server startup |

**Raft addresses are configuration, never probed.** `pkg/config/raft.go`
binds both keys to the file, the environment and `platformd serve` flags. A node
with `join-addresses` must advertise a routable `raft-address`. If it is
loopback, unspecified or empty, `Config.Validate` returns
`ErrRaftAdvertiseAddress`, which names the three ways to set it. A single node
may leave the address loopback. Free-port probing exists only in the test
constructors (`pkg/storage/quicbaas/testconfig.go`).

**A clustered config is mapped onto go-quicbaas cluster mode, and checked
first.** Formation is go-qrdb's, reached through the go-quicbaas module
(`github.com/jeremyhahn/go-quicbaas`); the platform only passes config through.
`Config.IsClustered` is `len(join-addresses) > 0`. For a clustered node,
`ToQuicBaaSConfig` sets `Server.Mode` to `ServerModeCluster` and copies
`join-addresses`, `deployment-id` and the three Raft TLS paths into `Raft`. For
a standalone node those fields stay empty even when set. `validateCluster`
refuses a clustered config with a typed error:

| Condition | Error |
|---|---|
| `raft-address` is empty, loopback or unspecified | `ErrRaftAdvertiseAddress` |
| `node-id` or `deployment-id` is zero | `ErrRaftClusterField` |
| An entry is not `id=host:port` | `ErrRaftPeerAddress` |
| Two entries have the same ID | `ErrRaftDuplicatePeer` |
| The list does not hold `node-id=raft-address` | `ErrRaftSelfPeer` |
| A `raft-tls-*-file` key is empty | `ErrRaftTLSRequired`, naming each missing key |

The TLS check is presence only; go-quicbaas reads the files at start. The Raft
key is a file: there is no key for a TPM-held one.

`TestShippedExamples_LoadOnTheCurrentSchema`
(`pkg/app/example_configs_test.go`) loads every `configs/platform/cluster` and
`configs/platform/standalone` example through platformd's strict key check and
full decode, `Validate`, and the host-network and web-service checks, and
refuses a literal secret in any of them. `TestShippedClusterExamples_*`
(`pkg/app/templates_network_test.go`) prove the three servers form one cluster.

**`startup-timeout` is separate from `request-timeout`.** `request-timeout`
bounds one DAO operation. `startup-timeout` bounds the start of the embedded
server.

The caller's context also bounds startup. The two are reported as different
errors: `ErrStartupCanceled` names the caller's context and how long startup had
been running; `ErrStartupTimeout` names the budget.

**The package's DAO tests share one embedded server.** `newSharedTestClient`
(`shared_server_test.go`) boots the server on first use and `TestMain` stops it.
Before each test it deletes every entity of the types the DAO tests write, which
leaves the store in the state a fresh server has.
`TestSharedServer_FreshServerHoldsNoTestEntities` pins that equivalence. Tests
whose subject is the server or client lifecycle boot their own server. Tests on
the shared server must not call `t.Parallel`.

**`storage-backend` accepts only `memory`, `file` and `pebble`.**
`validateEmbeddedConfig` refuses anything else with *"invalid storage backend:
must be 'memory', 'file', or 'pebble'"*. Raft is enabled by `join-addresses`,
not by the storage backend; a clustered node uses `pebble` for storage.

## 4. Cluster state

The servicer derives the state on each read. There is no state machine and no
stored state.

| State | When |
|---|---|
| `uninitialized` | The embedded service lists no members. A standalone node reads this |
| `degraded` | Members are listed and no leader is known |
| `unknown` | Members are listed and a leader is known. Health is not known, so the state is not reported as running |

The leader is the leader of shard 1, or of the first shard when there is no
shard 1. `HasQuorum` is true when a leader is known; no transport carries it.

The gRPC adapter also maps the states `bootstrapping`, `joining`, `running`,
`leaving` and `stopped` ([api.md](api.md) §5). `clusterBackend` never returns
them.

## 5. Node fields

`ClusterNodeInfo`, as `clusterBackend.Nodes` fills it:

| Field | Value |
|---|---|
| `ID` | The member's Raft node ID |
| `Address`, `RaftAddress` | The member's Raft address, the same value in both |
| `IsLeader` | True for the member that leads (§4) |
| `State` | Always `unknown` |
| `LastSeen`, `JoinTime`, `Metadata` | Not supplied |

Nodes are sorted by ID. `ClusterNodesInfo.Leader` is a copy of the leader's
entry, or nil when the leader is not a listed member. `Term` is not supplied.

## 6. Error semantics

Errors are typed structs in `pkg/api/grpc/cluster_types.go`. Match with
`errors.As`.

| Operation | Errors from `clusterBackend` |
|---|---|
| `Status`, `Nodes` | `ErrClusterOperationFailed{Operation, Reason}` when the embedded service returns an error |
| `Bootstrap` | the same, then `ErrClusterAlreadyInitialized` with a leader or `ErrClusterNotInitialized` without one |
| `Join`, `Leave` | `ErrClusterServiceUnavailable`, always |
| `IsLeader` | none: a failed read answers `false` |

§8 gives the gRPC code of each.

## 7. Invariants and known limitations

### Invariants

1. **The servicer keeps no cluster state.** Every read is one `ClusterStatus`
   call, so two reads cannot disagree because of a cache here.
2. **Topology is not health.** The embedded service marks every configured
   member healthy, a stopped follower included. The servicer drops that value:
   the healthy count is 0 and every node state is `unknown`.
3. **A standalone node is never leader.** `IsLeader` needs this node to be a
   listed member and the shard leader.
4. **No call changes membership.** `Bootstrap` only reads; `Join` and `Leave`
   make no call to the embedded service.
5. **The platform holds no membership code of its own.**
   `TestNoClusterMembershipInThePlatform`
   (`pkg/arch/cluster_membership_test.go`) fails on a declaration outside
   `pkg/app/backends` and `pkg/api` that adds, removes or promotes a Raft
   member.

### Known limitations

1. **Join is refused.** The pinned go-quicbaas has no call to join a running
   node to a cluster.
2. **Leave is refused.** The pinned go-quicbaas sends a removal through the
   local replica, which rejects it unless it leads.
3. **Bootstrap cannot form a cluster at runtime.** A cluster forms at start from
   the `quicbaas:` configuration (§3).
4. **Node health and the Raft term are not reported.**

## 8. The daemon and API layers

### The registered `ClusterGRPCService`

The daemon registers `pkg/api/grpc`'s `ClusterGRPCService` on the TCP server
and the Unix-socket server through `registerClusterGRPCService`
(`pkg/api/daemon/cluster_grpc_backend.go`), and passes the same service to the
QUIC category handler, the REST routes, the MCP provider and the embedded
`registry.Cluster`.

Its `grpc.ClusterService` is `clusterGRPCBackend`, the daemon adapter over
`ClusterServicer`:

- The servicer is late-bound: `Daemon.SetClusterService` stores it in an
  `atomic.Pointer`. Unset, every method returns
  `ErrClusterServiceUnavailable` (`Unavailable`) on every transport.
- `ClusterServicer` acts on the serving node only, so `Leave` with another
  node's ID is `ErrLeaveNodeNotLocal`, and the bind/advertise fields of
  `Bootstrap` and `Join` and `Leave`'s `force` are not applied.
- `ListNodes` filters, sorts (`id`, `address`; anything else is
  `ErrUnsupportedNodeSortField`) and pages in the adapter, because the
  servicer returns the whole membership.
- [api.md](api.md) §3 and §5 give the per-RPC behaviour and the state
  projections.

The service has its own request model —
`ClusterBootstrapRequest{ClusterName, NodeName, BindAddress, BindPort, AdvertiseAddress, AdvertisePort, Labels, Metadata}`,
`ClusterListNodesRequest{Roles, States, MatchLabels, Page, PageSize, SortBy,
Ascending}` — plus its own vocabularies (`ClusterStateType`, `NodeRoleType`,
`NodeStateType`, `HealthStatusType`) and its own error set
(`ErrNilClusterService`, `ErrMissingClusterName`, `ErrMissingNodeName`,
`ErrMissingSeedAddresses`, `ErrNodeAlreadyInCluster`, `ErrNodeNotInCluster`,
`ErrCannotLeaveAsLeader`, `ErrNoSeedReachable`, `ErrJoinTimeout`,
`ErrLeaveTimeout`, `ErrClusterOperationFailed`).

Its `mapError`:

| Error | Code |
|---|---|
| `ErrClusterServiceUnavailable` | `Unavailable` |
| `ErrLeaveNodeNotLocal`, `ErrUnsupportedNodeSortField` | `InvalidArgument` |
| `ErrClusterNotInitialized`, `ErrCannotLeaveAsLeader` | `FailedPrecondition` |
| `ErrClusterAlreadyInitialized`, `ErrNodeAlreadyInCluster` | `AlreadyExists` |
| `ErrNodeNotInCluster` | `NotFound` |
| `ErrNoSeedReachable` | `Unavailable` |
| `ErrJoinTimeout`, `ErrLeaveTimeout` | `DeadlineExceeded` |
| `ErrClusterOperationFailed` | `Internal` |
| anything else | `Internal` |

### The servicer types

`pkg/api/daemon/mcp_cluster.go` defines `ClusterServicer` plus
`ClusterStatusInfo`, `ClusterNodeInfo` and `ClusterNodesInfo` — plain structs, so
the API layer does not import the go-quicbaas types the servicer reads.

`Daemon.SetClusterService(svc ClusterServicer)` stores it in the gRPC
backend. `platformd serve` and every embedded host call it through
`appbackends.WireSDKBackends` (`pkg/app/backends/cluster.go`) with a servicer
over the embedded go-quicbaas service. [api.md](api.md) §3 gives the answers.
A daemon without an embedded QuicBaaS service sets no servicer, and every call
returns `Unavailable`.

## 9. Persistence

**None in this feature.** Raft log, snapshots and state-machine storage belong
to the layer below; their schema, compatibility and migration rules are
go-qrdb's.

## 10. Test strategy

| Layer | Location | Covers |
|---|---|---|
| Unit | `pkg/app/backends/cluster_test.go` | Status, nodes, leader, the refusals and SDK errors over a fake `ClusterSurface` |
| Unit | `pkg/app/backends/sdk_wiring_test.go` | `WireSDKBackends` sets the servicer, and sets none without one |
| Unit | `pkg/api/daemon/cluster_grpc_backend_test.go` | The adapter: projections, filters, paging, errors, the unset servicer |
| Unit | `pkg/api/daemon/cluster_rest_test.go`, `cluster_quic_sdk_test.go`, `cluster_mcp_sdk_test.go`, `mcp_cluster_test.go` | The REST, QUIC and MCP forms of the registered service |
| Unit | `pkg/api/grpc/cluster_service_test.go` | Request validation and `mapError` |
| Unit | `pkg/arch/cluster_membership_test.go` | No Raft membership code in the platform |
| Unit | `pkg/sdn/cluster/multinode_test.go` | Per-node state managers over one store: concurrent reads agree, state outlives the writing node |
| Unit | `pkg/cli/commands/cluster/*_test.go` | Command wiring, flag validation, formatting helpers |

Make targets:

```sh
make test-pkg PKG=./pkg/app/backends/
make test-pkg PKG=./pkg/api/daemon/
make test-pkg PKG=./pkg/sdn/cluster/
make stress-sdn-cluster                  # -run TestCluster ./stress/...
```

Formation, failover and membership change are tested by go-qrdb.

**Fault-injection seams.** `ClusterSurface` is the seam below: a fake that
returns an error, no members or no leader exercises every branch of the
servicer. `ClusterServicer` is the seam above, for the daemon's transports.

## 11. Observability

### Log events

| Level | Event | Fields | Written by |
|---|---|---|---|
| error | `cluster operation failed` | `operation` | `mapError`, `pkg/api/grpc/cluster_service.go` |

The servicer and the daemon adapter write no log lines of their own.

### Metrics

None emitted. The node count and the leader are read by polling `GetStatus`.

### Audit

No audit record type for cluster operations.

### Health

**There is no `cluster` component in the platform health registry.** Nothing
registers a `health.HealthChecker` for the cluster, so
`platformctl health --detailed` will never show a cluster row. See [`docs/health/`](../health/).

## 12. Related

- [architecture.md](architecture.md) · [api.md](api.md) · [cli.md](cli.md) · [user.md](user.md)
- [`docs/daemon/api.md`](../daemon/api.md) — transports, opcodes, authorization
- [`docs/health/`](../health/) — the registry the cluster does **not** report into
- **go-qrdb** — cluster formation, peer discovery, replication, consistency
  levels. **go-quicraft** — the Raft primitives. **go-quicbaas** — the SDK edge
  this repo consumes. Their halves of this feature are documented in their own
  repositories.
