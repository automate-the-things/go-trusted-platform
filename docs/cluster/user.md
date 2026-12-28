# Cluster — Using It

> **Status: NORMATIVE** · Scope: `pkg/app/backends/cluster.go`, `pkg/api/` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## Start here: what you can and cannot do

**You form the cluster in the configuration file. The platform's cluster API
reads the cluster; it does not change it.**

- Every member lists all members under `quicbaas:` and they form the cluster
  together at start. See [Configuring a cluster](#configuring-a-cluster).
- `platformctl cluster …` **is not a command.** Read the cluster through the
  API. See [Watching the cluster](#watching-the-cluster).
- Cluster status and the node list answer on every transport (REST, gRPC,
  Unix, QUIC, MCP, embedded). `platformd serve` and every embedded host connect
  them to the embedded go-quicbaas service through
  `appbackends.WireSDKBackends`.
- Node health is not reported: every node state is "unknown" and the healthy
  count is 0. The cluster state is "unknown" with a leader, "degraded" without
  one and "uninitialized" with no members.
- Bootstrap answers "already initialized" (REST **409**) when a leader is
  known and "not initialized" (REST **409**) otherwise.
- Leave answers `Unavailable` (REST **503**): a follower cannot remove itself
  through its own replica.
- Join answers `Unavailable` (REST **503**): the pinned go-quicbaas has no call
  that adds a node.
- A daemon without an embedded QuicBaaS service answers every cluster call with
  `Unavailable` and "cluster service not configured" (REST **503**).

---

## Who does what

| Layer | Does |
|---|---|
| **go-quicraft** | Raft: elections, log replication, snapshots |
| **go-qrdb** | Cluster formation, membership, replicated state |
| **go-quicbaas** | Composes them and exposes the SDK the platform consumes |
| **go-trusted-platform** (here) | Checks the configuration, passes it down, and reports membership and the leader |

---

## Prerequisites for a clustered deployment

1. **A build with the `raft` tag.** The default build has it. Run
   `make -s print-build-tags` to print the tags of your build.
2. **A `quicbaas:` section configured for a multi-node deployment** — see below.
3. **An odd number of nodes.** Three or five. Quorum is
   `(total / 2) + 1`, so three nodes tolerate one failure and five tolerate two.
   An even count buys nothing.
4. **Network reachability between nodes** on each member's `raft-address`.
5. **A Raft certificate, key and CA file for every member.** See
   [Raft TLS](#raft-tls-between-peers-is-required).

---

## Configuring a cluster

Cluster deployment is configured under **`quicbaas:`**, not under a `cluster:`
section. There is no `cluster:` section in the platform configuration file —
nothing in the platform parses one.

```yaml
quicbaas:
  transport: embedded
  storage-backend: pebble
  spiffe-trust-domain: example.internal   # required with transport embedded
  data-dir: /var/lib/trusted-platform/quicbaas
  wal-dir: /var/lib/trusted-platform/quicbaas/wal
  node-id: 1                              # unique per node, never reused
  deployment-id: 100                      # the same on every member
  raft-address: node-a.example.com:7000   # this node's Raft address
  join-addresses:                         # every member, this node included
    - "1=node-a.example.com:7000"
    - "2=node-b.example.com:7000"
    - "3=node-c.example.com:7000"
  raft-tls-cert-file: /etc/trusted-platform/raft/tls.crt
  raft-tls-key-file: /etc/trusted-platform/raft/tls.key
  raft-tls-ca-file: /etc/trusted-platform/raft/ca.crt
  consistency-level: linearizable
```

On the second and third nodes, change `node-id`, `raft-address` and the TLS
certificate and key. Keep `deployment-id`, `join-addresses` and the CA file
identical on every member: the members bootstrap the cluster together from that
one list.

A non-empty `join-addresses` is what makes a node clustered. Startup refuses a
clustered config when:

- `raft-address` is empty, loopback (`localhost`, `127.0.0.1`) or unspecified
  (`0.0.0.0`): the other members must be able to reach it;
- an entry is not `id=host:port` (a bare `host:port` seed is refused);
- two entries carry the same node ID;
- the list does not name this node as `node-id=raft-address`;
- `node-id` or `deployment-id` is zero;
- any of the three `raft-tls-*-file` keys is empty.

### Raft TLS between peers is required

Raft traffic between members is always mutual TLS. A clustered config without
all three files is refused with *"Raft TLS between peers is required with
join-addresses"*; there is no plaintext mode. The files are read when the store
starts, so a path that does not exist fails startup there.

Every member's certificate must chain to `raft-tls-ca-file`. You issue these
certificates and place the files on each member. The Raft key is a file; it
cannot be held in the TPM.

### Settings people get wrong

**`storage-backend: raft` is not valid.** The accepted values are `memory`,
`file` and `pebble`, and anything else is rejected at startup with
*"invalid storage backend: must be 'memory', 'file', or 'pebble'"*. Raft is
enabled by a non-empty `join-addresses`, **not** by the storage backend.
Clustered nodes use `pebble` for storage.

**`node-id` must be unique and must never be reused.** If you replace a node,
give the replacement a new id.

**`spiffe-trust-domain` is required with `transport: embedded`.** Give every
member the same value. Startup fails without it.

**`raft-address` is what the other members dial.** The node binds the same
address. When the two differ (NAT, a container port mapping), set the local bind
address in `raft-listen-address`.

**`data-dir` is required for the `file` and `pebble` backends**, and startup
fails without it. `wal-dir` defaults to `<data-dir>/wal`.

---

## Watching the cluster

Ask the daemon's API. Both calls need the `cluster:read` scope. REST listens on
`127.0.0.1:8443` by default. To call it from another host, set
`daemon.rest.bind-host`.

```bash
curl --cacert ca.crt -H "Authorization: Bearer $TOKEN" \
    https://node-a.example.com:8443/api/v1/cluster/status

curl --cacert ca.crt -H "Authorization: Bearer $TOKEN" \
    https://node-a.example.com:8443/api/v1/cluster/nodes
```

When `webservice.jwt.platform-token.enabled` is `true`, a token must carry a
DPoP proof unless `webservice.jwt.platform-token.allow-bearer` is `true`. A client certificate the daemon trusts also
works: replace the header with `--cert` and `--key`.

A request without a valid credential gets **401**. A credential without the
scope gets **403**. [api.md](api.md) lists the same calls on the other
transports.

The answer shows the members and the leader. It does not show whether a member
is alive.

`platformctl health --detailed` shows the platform's components. It has no
`cluster` component, so a cluster problem does not appear there by name.

### Quorum

Quorum is a majority, `(total / 2) + 1`:

| Nodes | Quorum | Failures tolerated |
|---|---|---|
| 1 | 1 | 0 |
| 3 | 2 | 1 |
| 5 | 3 | 2 |
| 7 | 4 | 3 |

### Permissions

Status and the node list need `cluster:read`. Bootstrap, join and leave need
`cluster:write`. The scopes are the same on REST, gRPC, QUIC and MCP
([api.md](api.md) §7).

---

## Troubleshooting

**`platformctl cluster` says unknown command.**
Expected. The binary has no such command. Use the API: see
[Watching the cluster](#watching-the-cluster).

**Cluster REST calls return 503 with "cluster service not configured", or
gRPC, QUIC or MCP calls return `Unavailable` with the same message.**
The daemon has no cluster servicer: it was built or started without an
embedded QuicBaaS service, so `appbackends.WireSDKBackends` set none. Serve and
embedded hosts with the embedded service answer status and nodes.

**Join or leave returns 503 / `Unavailable`.**
Expected. The platform cannot add or remove a member. Membership is the
`join-addresses` list in the configuration.

**Bootstrap returns 409.**
Expected: "already initialized" when the cluster has a leader, "not
initialized" otherwise. Form the cluster in the `quicbaas:` configuration.

**Every node reads State "unknown" and the healthy count is 0.**
Expected. The API reports membership, not liveness.

**Startup fails with "invalid storage backend".**
You set `storage-backend: raft`. Use `pebble` — see the configuration section.

**Startup fails with "Raft TLS between peers is required with join-addresses".**
Set all three `raft-tls-*-file` keys.

**A node runs as a one-node cluster.**
Its `join-addresses` is empty, so it started standalone. Give every member the
same full list.

---

## Where to go next

- [api.md](api.md) — every operation on every transport
- [cli.md](cli.md) — the `cluster` command tree in the source
- [architecture.md](architecture.md) — who owns what
- [engineering.md](engineering.md) — the contract an implementer works from
- **go-qrdb** / **go-quicbaas** — cluster formation and replication
