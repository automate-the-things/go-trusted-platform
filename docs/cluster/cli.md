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
cluster              Show the cluster's status and nodes
  status             Show cluster status
  nodes              List cluster nodes
```

Both commands only read. A node founds or joins a cluster by its configuration
at start ([user.md](user.md#configuring-a-cluster)).

`cluster.NewCommand(getFlags)` builds the group and adds both verbs. Neither verb
takes a positional argument.

Every verb goes through `cli.NewBaseCommand(flags)` and then
`base.Client().Cluster()`, returning `ErrClusterClientNotInitialized` when that
client is nil. Each then wraps the gRPC client in
`clustersvc.NewClientFromGRPC` (`sdk/go/services/cluster`).

**Both are client verbs**: they call the daemon's cluster service over the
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

The daemon sends no cluster ID, so `cluster_id` is always `""`. Node IDs are
decimal numbers written as strings.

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

## 4. Exit codes and output

`0` on success, `1` on failure. Errors are wrapped per verb:
`ErrClusterStatusFailed` and `ErrClusterNodesFailed`, each carrying the
underlying error.

`--output json` is the form to parse; the `table` renderer is for humans and its
columns are not a stable interface.
