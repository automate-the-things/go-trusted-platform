# Cluster — CLI

> **Status: NORMATIVE** · Scope: `pkg/cli/commands/cluster/` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. There is no `platformctl cluster` command

**`pkg/cli/commands/cluster` is a cobra command tree that is registered on no
root command.** No binary has it: `platformctl cluster status` ends in an
unknown-command error. To read the cluster, use the API
([user.md](user.md#watching-the-cluster)).

The rest of this file documents the command tree as written in the code.

## 2. The command tree as written

```
cluster              Cluster management operations
  bootstrap          Bootstrap a new cluster
  join               Join an existing cluster
  leave              Leave the cluster
  status             Show cluster status
  nodes              List cluster nodes
```

`cluster.NewCommand(getFlags)` builds the group and adds all five verbs. No verb
takes a positional argument.

Every verb goes through `cli.NewBaseCommand(flags)` and then
`base.Client().Cluster()`, returning `ErrClusterClientNotInitialized` when that
client is nil. Each then wraps the gRPC client in
`clustersvc.NewClientFromGRPC` (`sdk/go/services/cluster`).

**All five are client verbs**: they call the daemon's cluster service over the
selected transport. The answers are in [api.md](api.md) §3.

### Global flags

`platformctl` persistent flags, precedence **flag > environment > config file >
built-in default**:

| Flag | Short | Default | Environment | Meaning |
|---|---|---|---|---|
| `--config` | `-c` | platform default config path | `PLATFORMCTL_CONFIG` | Config file |
| `--context` | | current-context | `PLATFORMCTL_CONTEXT` | Named context to use |
| `--transport` | | from context | `PLATFORMCTL_TRANSPORT` | `unix`, `grpc`, `rest`, `quic`, `mcp`, `embedded` |
| `--server` | | from context | `PLATFORMCTL_SERVER` | Server address; implies a remote context |
| `--server-name` | | | `PLATFORMCTL_SERVER_NAME` | TLS SNI / certificate verification hostname |
| `--output` | `-o` | `table` | `PLATFORMCTL_OUTPUT` | `table`, `json`, `yaml` |
| `--verbose` | `-v` | `false` | | Verbose output |
| `--no-color` | | `false` | `NO_COLOR` | Disable coloured output |

An unrecognised `--output` yields `cli.ErrInvalidOutputFormat`.

## 3. Verbs and flags

### `cluster bootstrap`

Bootstrap a new cluster with this node as the initial leader.

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--node-id` | **string** | `""` | **yes** (`MarkFlagRequired`) | Unique identifier for this node |
| `--listen-addr` | string | `""` | **yes** (`MarkFlagRequired`) | Address to listen on, `host:port` |
| `--advertise-addr` | string | `""` | no | Address to advertise; defaults to `--listen-addr` |
| `--data-dir` | string | `""` | no | Directory for Raft data |

Client-side validation before any RPC: `--node-id` non-empty
(`ErrMissingNodeID`), `--listen-addr` non-empty (`ErrMissingListenAddr`) and
parseable as `host:port` with both parts non-empty (`ErrInvalidListenAddr`);
`--advertise-addr` validated the same way when supplied.

Both addresses are split into host and port and passed as separate fields.
`BootstrapDomain(ctx, clusterName, nodeName, bindHost, bindPort, advHost, advPort)`
receives **`--node-id` for both `clusterName` and `nodeName`** — there is no way
to name the cluster separately from this verb.

**`--data-dir` is never sent.** It is echoed back in the printed
`BootstrapResult` and nothing else; the RPC has no field for it.

```bash
platformctl cluster bootstrap \
    --node-id node-a \
    --listen-addr node-a.example.com:7000

# Behind NAT or in a container
platformctl cluster bootstrap \
    --node-id node-a \
    --listen-addr 0.0.0.0:7000 \
    --advertise-addr node-a.example.com:7000
```

### `cluster join`

Join this node to an existing cluster as a follower.

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--node-id` | **string** | `""` | **yes** | Unique identifier for this node |
| `--listen-addr` | string | `""` | **yes** | Address to listen on, `host:port` |
| `--advertise-addr` | string | `""` | no | Defaults to `--listen-addr` |
| `--join` | **string** | `""` | **yes** | **Comma-separated** list of existing member addresses |

`--join` is a single string split on commas by `parseAddressList`, which trims
whitespace and drops empty entries. Every resulting address must be `host:port`
(`ErrInvalidJoinAddr`), and an empty result is `ErrMissingJoinAddrs`.

**`--join` is not repeatable.** Passing it twice sets the value twice; only the
last wins. Use one flag with commas.

```bash
platformctl cluster join \
    --node-id node-b \
    --listen-addr node-b.example.com:7000 \
    --join node-a.example.com:7000

# Multiple seeds, one flag
platformctl cluster join \
    --node-id node-c \
    --listen-addr node-c.example.com:7000 \
    --join node-a.example.com:7000,node-b.example.com:7000
```

### `cluster leave`

Remove the node that answers from the cluster.

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--force` | bool | `false` | no | Force leave without graceful shutdown |
| `--node-id` | string | `""` | no | ID of the node that answers, a decimal number; empty means the same node. The daemon refuses the ID of any other node |
| `--timeout` | uint32 | **`30`** | no | Seconds to allow for a graceful leave |

`--timeout` is a plain integer of **seconds**, not a duration string. `--timeout
30s` is a parse error.

```bash
platformctl cluster leave
platformctl cluster leave --force
platformctl cluster leave --node-id 2 --timeout 60
```

### `cluster status`

Show cluster status.

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--include-nodes` | bool | `false` | no | Include the node list in the response |

```bash
platformctl cluster status
platformctl cluster status --include-nodes
platformctl cluster status -o json
```

Table output of `cluster status --include-nodes` against `platformd`, which
sends no cluster ID, term, node health or heartbeat time:

```
Cluster health degraded

Cluster Information:
  Cluster ID
  Node ID        1
  Node Count     3
  Voter Count    0

Raft State:
  State          LEADER
  Term           0
  Commit Index   0
  Applied Index  0

Leader Information:
  Leader ID      1
  Leader Address 192.0.2.11:7000
  Last Contact   1970-01-01T00:00:00Z

Timestamp        2026-01-01T09:14:23Z
```

Without `--include-nodes` the leader address is empty.

**`Commit Index` and `Applied Index` are always `0`.** `runStatus` hard-codes
both to zero; the `GetClusterStatusResponse` message carries neither. They are
placeholders.

**`Voter Count` is `HealthyNodes`, not a voter count.** `runStatus` assigns
`VoterCount: int(resp.HealthyNodes)`.

`--include-nodes` is passed to the RPC, but no output format prints the node
list: the printed `ClusterStatusSummary` has no nodes field. Use `cluster nodes`
to see nodes.

The first line is `Cluster is healthy` only when the cluster state is healthy;
otherwise it is `Cluster health degraded`. The daemon does not know node health
and never reports a healthy state ([user.md](user.md)), so against today's daemon
the first line is `Cluster health degraded` and `Voter Count` is `0`, also for a
cluster that works.

### `cluster nodes`

List all cluster nodes. **No flags.**

```bash
platformctl cluster nodes
platformctl cluster nodes -o json
```

The table has the columns `NODE_ID`, `ADDRESS`, `STATE`, `RAFT_STATE` and
`UPTIME`, marks the leader with `*`, and ends with the total nodes, voter count
and leader. `json` and `yaml` also carry `is_voter`, `is_leader` and `last_seen`
for each node. A node is counted as a voter when its role is **not**
`NodeRoleObserver`. `last_seen` and `uptime` are `N/A` when the response omits
the timestamps. `platformd` always sends them, but as the zero time: see
[Machine-readable output](#machine-readable-output).

## Machine-readable output

`--output json` prints JSON and `--output yaml` prints YAML, with the same field
names. No field is ever left out: a value the daemon does not send is printed as
an empty string, `0` or `false`.

The daemon sends no cluster ID, so `cluster_id` is always `""` in the documents
that have it. Node IDs are decimal numbers written as strings.

`bootstrap`, `join` and `leave` print their document only when the call
succeeds. The `platformd` of today refuses all three ([api.md](api.md) §3), so
against it they end in an error.

### `cluster status`

| Field | Type | Meaning | Left out |
|---|---|---|---|
| `node_id` | string | ID of the node that answers | never |
| `raft_state` | string | Role of that node: `leader`, `follower`, `candidate` or `unknown` | never |
| `leader_id` | string | ID of the leader; `""` when there is none | never |
| `leader_addr` | string | Address of the leader, `host:port`; `""` without `--include-nodes` | never |
| `term` | integer | Raft term; `platformd` does not supply it and sends `0` | never |
| `last_contact` | string | Last heartbeat of the node that answers, RFC 3339 in UTC, or `N/A`; `platformd` does not measure it and the value is `1970-01-01T00:00:00Z` | never |
| `node_count` | integer | Number of cluster members | never |
| `voter_count` | integer | Number of healthy nodes, not of voters; `platformd` does not measure health and sends `0` | never |
| `healthy` | boolean | `true` when the cluster state is healthy; `platformd` does not measure health, so it is `false` | never |
| `timestamp` | string | Time of the answer, RFC 3339 in UTC | never |

`commit_index` and `applied_index` are printed too and are always `0`.

```json
{
  "cluster_id": "",
  "node_id": "1",
  "raft_state": "leader",
  "leader_id": "1",
  "leader_addr": "192.0.2.11:7000",
  "term": 0,
  "commit_index": 0,
  "applied_index": 0,
  "last_contact": "1970-01-01T00:00:00Z",
  "node_count": 3,
  "voter_count": 0,
  "healthy": false,
  "timestamp": "2026-01-01T09:14:23Z"
}
```

### `cluster nodes`

| Field | Type | Meaning | Left out |
|---|---|---|---|
| `nodes[].node_id` | string | ID of the node | never |
| `nodes[].address` | string | Address of the node, `host:port` | never |
| `nodes[].state` | string | `alive`, `suspect`, `dead`, `left` or `unknown`; `platformd` does not measure it, so it is `unknown` | never |
| `nodes[].raft_state` | string | `leader`, `follower`, `candidate` or `unknown` | never |
| `nodes[].is_voter` | boolean | `true` unless the node is an observer | never |
| `nodes[].is_leader` | boolean | `true` for the leader | never |
| `nodes[].last_seen` | string | Last heartbeat, RFC 3339 in UTC, or `N/A`; `platformd` does not measure it and the value is `1970-01-01T00:00:00Z` | never |
| `nodes[].uptime` | string | Time since the node joined, such as `3d4h10m5s`, or `N/A`; `platformd` does not know the join time, so the value counts from 1970 and means nothing | never |
| `total_count` | integer | Number of nodes | never |
| `voter_count` | integer | Number of nodes with `is_voter` `true` | never |
| `leader_id` | string | ID of the leader; `""` when there is none | never |

```json
{
  "nodes": [
    {
      "node_id": "1",
      "address": "192.0.2.11:7000",
      "state": "unknown",
      "raft_state": "leader",
      "is_voter": true,
      "is_leader": true,
      "last_seen": "1970-01-01T00:00:00Z",
      "uptime": "20454d9h14m23s"
    }
  ],
  "total_count": 1,
  "voter_count": 1,
  "leader_id": "1"
}
```

### `cluster bootstrap`

| Field | Type | Meaning | Left out |
|---|---|---|---|
| `node_id` | string | ID of the node that answers, from its own configuration; the value of `--node-id` when the daemon sends none | never |
| `listen_addr` | string | The value of `--advertise-addr`, or of `--listen-addr` when that flag is not set | never |
| `data_dir` | string | The value of `--data-dir`; `""` when it is not set | never |
| `success` | boolean | Always `true`: a failure prints an error instead | never |
| `message` | string | Message for the operator | never |

```json
{
  "cluster_id": "",
  "node_id": "1",
  "listen_addr": "192.0.2.11:7000",
  "data_dir": "",
  "success": true,
  "message": "cluster bootstrapped successfully"
}
```

### `cluster join`

| Field | Type | Meaning | Left out |
|---|---|---|---|
| `node_id` | string | ID of the node that answers, from its own configuration; the value of `--node-id` when the daemon sends none | never |
| `leader_id` | string | ID of the leader; `""` when there is none | never |
| `joined_from` | array of strings | The addresses given with `--join` | never |
| `success` | boolean | Always `true`: a failure prints an error instead | never |
| `message` | string | Message for the operator | never |

`leader_addr` is printed too and is always `""`: the answer to a join carries no
leader address.

```json
{
  "node_id": "2",
  "cluster_id": "",
  "leader_id": "1",
  "leader_addr": "",
  "joined_from": ["192.0.2.11:7000"],
  "success": true,
  "message": "node joined cluster successfully"
}
```

### `cluster leave`

| Field | Type | Meaning | Left out |
|---|---|---|---|
| `node_id` | string | The value of `--node-id`; `""` when it is not set | never |
| `force` | boolean | The value of `--force` | never |
| `success` | boolean | Always `true`: a failure prints an error instead | never |
| `message` | string | Message for the operator | never |

```json
{
  "node_id": "",
  "force": false,
  "success": true,
  "message": "node 2 left the cluster"
}
```

## 4. Exit codes and output

`0` on success, `1` on failure. Errors are wrapped per verb:
`ErrClusterBootstrapFailed`, `ErrClusterJoinFailed`, `ErrClusterLeaveFailed`,
`ErrClusterStatusFailed`, `ErrClusterNodesFailed`, each carrying the underlying
error.

`--output json` is the form to parse; the `table` renderer is for humans and its
columns are not a stable interface.
