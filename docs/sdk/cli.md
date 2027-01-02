# Go SDK — CLI

> **Status: NORMATIVE** · Scope: the `platformctl` groups for the application services · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

The SDK itself has no CLI surface; platformctl consumes it. The four
application services platformd serves through the composed go-quicbaas SDK
([api.md §3.5](api.md#35-application-services-on-platformd)) each
get a platformctl group, one subcommand per RPC. The groups call the
`Client` accessors `Cache()`, `Scheduler()`, `Messaging()` and
`ObjectStorage()`, so they run on the context's transport.

## Common behaviour

| Global flag | Default | Values |
|---|---|---|
| `--transport` | the context's transport; `PLATFORMCTL_TRANSPORT` | `unix`, `grpc`, `rest`, `quic`, `mcp`, `embedded` |
| `--output`, `-o` | `table`; `PLATFORMCTL_OUTPUT` | `table`, `json`, `yaml` |

`-o table` prints a FIELD / VALUE table, or one row per item for a list.
Enums print without their prefix in kebab case (`one-shot`), `_unix_ms`
fields as RFC 3339 UTC times (`never` when unset), `_ms` fields as
durations, bytes as base64. `-o json` and `-o yaml` print the reply in the
proto3 JSON mapping with proto field names and every field present.

A service the node does not serve fails with `UNAVAILABLE` /
`SERVICE_NOT_CONFIGURED` ([api.md §3.5](api.md#35-application-services-on-platformd)).
What a node serves depends on its `quicbaas.transport`:

| `quicbaas.transport` | Groups that work |
|---|---|
| `embedded` (default) | `objectstorage` |
| `unix`, `grpc` | none |
| `rest`, `quic` | `messaging`, except its deduplication statistics, which always answer `INVALID_ARGUMENT` |

`cache` and `scheduler` work with no setting today. The guides are
[../cache/user.md](../cache/user.md), [../messaging/user.md](../messaging/user.md),
[../objectstorage/user.md](../objectstorage/user.md) and
[../scheduler/user.md](../scheduler/user.md).

A malformed number, duration, time or enum value fails before any call is made;
the service checks `--codec` and `--replication-mode`. A call has 30 seconds
to finish.

In the tables below a default of "none" means the flag is unset: the request
carries the empty value and the service decides. Durations are Go durations
(`90s`, `5m`, `24h`), times are RFC 3339, and a `key=value` flag may be repeated.

## `platformctl cache`

| Command | RPC |
|---|---|
| `cache stats` | `GetStats` |
| `cache config get` | `GetConfig` |
| `cache config set` | `UpdateConfig`; at least one flag, and only the flags given are sent |
| `cache clear` | `Clear`; exactly one of its two flags |

| Command | Flag | Type | Default | Meaning |
|---|---|---|---|---|
| `cache stats` | `--entity-type` | string | none | report only this entity type |
| `cache config set` | `--l1-size` | integer | unchanged | maximum number of L1 entries |
| | `--l1-ttl` | duration | unchanged | how long an L1 entry lives |
| | `--cleanup-interval` | duration | unchanged | how often expired entries are removed |
| `cache clear` | `--entity-type` | string | none | drop only the entries of this entity type |
| | `--all` | boolean | `false` | drop every entry |

```bash
platformctl cache stats --entity-type users
platformctl cache config get
platformctl cache config set --l1-ttl 5m
platformctl cache clear --all
```

## `platformctl scheduler`

| Command | RPC |
|---|---|
| `scheduler create NAME` | `CreateJob` |
| `scheduler list` | `ListJobs` |
| `scheduler get JOB_ID` | `GetJob` |
| `scheduler update JOB_ID` | `UpdateJob` |
| `scheduler delete JOB_ID` | `DeleteJob` |
| `scheduler trigger JOB_ID` | `TriggerJob` |
| `scheduler pause JOB_ID` | `PauseJob` |
| `scheduler resume JOB_ID` | `ResumeJob` |
| `scheduler cancel JOB_ID` | `CancelJob` |
| `scheduler history JOB_ID` | `GetJobHistory` |
| `scheduler status` | `GetStatus` |

`get`, `delete`, `trigger`, `pause`, `resume` and `status` take no flags.

| Command | Flag | Type | Default | Meaning |
|---|---|---|---|---|
| `scheduler create` | `--type` | enum | required | `one-shot`, `recurring` or `delayed` |
| | `--handler` | string | none | the handler that runs the job |
| | `--description` | string | none | description |
| | `--schedule` | string | none | cron expression; required for `recurring` |
| | `--execute-at` | time | now | when a `one-shot` job runs |
| | `--delay` | duration | `0` | wait before a `delayed` job runs; must be positive for one |
| | `--payload` | string | none | data passed to the handler |
| | `--owner-type` | enum | `system` | `system`, `tenant` or `delegated` |
| | `--owner-id` | string | none | the owner's ID |
| | `--max-retries` | integer | `0` | retries after a failure |
| | `--timeout` | duration | `0` | limit on one run |
| | `--tag` | `key=value` | none | tag |
| | `--node-affinity` | string | the Raft leader | node that runs the job |
| `scheduler list` | `--status` | enum | none | `pending`, `running`, `completed`, `failed`, `paused` or `canceled` |
| | `--type`, `--owner-type`, `--owner-id`, `--tag` | as for `create` | none | list only the jobs that match |
| | `--limit`, `--offset` | integer | `0` | page size and jobs to skip |
| `scheduler update` | `--name` | string | unchanged | new name |
| | `--description`, `--schedule`, `--delay`, `--payload`, `--max-retries`, `--timeout`, `--tag` | as for `create` | unchanged | new value |
| `scheduler cancel` | `--reason` | string | none | why the job is canceled |
| `scheduler history` | `--since`, `--until` | time | none | bounds on the runs listed |
| | `--status` | enum | none | as for `list` |
| | `--limit`, `--offset` | integer | `0` | page size and runs to skip |

`scheduler update` changes only the fields given a non-zero value, so it cannot
set one back to zero or empty.

```bash
platformctl scheduler create nightly-backup --type recurring --handler backup --schedule "0 2 * * *" --tag team=storage
platformctl scheduler list --status pending
platformctl scheduler get 42
platformctl scheduler update 42 --schedule "0 3 * * *"
platformctl scheduler pause 42
platformctl scheduler history 42 --since 2026-10-01T00:00:00Z
platformctl scheduler cancel 42 --reason "replaced by job 43"
```

## `platformctl messaging`

| Command | RPC |
|---|---|
| `messaging channel create NAME` | `CreateChannel` |
| `messaging channel list` | `ListChannels` |
| `messaging channel get NAME` | `GetChannel` |
| `messaging channel delete NAME` | `DeleteChannel` |
| `messaging channel stats NAME` | `GetChannelStats` |
| `messaging publish CHANNEL PAYLOAD` | `Publish` |
| `messaging stats` | `GetStats` |
| `messaging dedup-stats` | `GetDedupStats` |

Only `channel create` and `publish` take flags.

| Command | Flag | Type | Default | Meaning |
|---|---|---|---|---|
| `messaging channel create` | `--codec` | string | none | `json`, `msgpack` or `protobuf` |
| | `--persistent` | boolean | `false` | keep the channel across restarts |
| | `--max-history` | integer | `0` | messages kept for replay |
| | `--buffer-size` | integer | `0` | buffer per subscriber |
| | `--max-subscribers` | integer | `0` | subscriber limit |
| | `--ttl` | duration | `0` | how long a message lives |
| `messaging publish` | `--message-id` | string | assigned by the service | message ID |
| | `--dedup-key` | string | none | key that collapses repeats within the dedup window |
| | `--codec` | string | the channel's | codec of the payload |
| | `--metadata` | `key=value` | none | metadata |

```bash
platformctl messaging channel create events --persistent --max-history 100
platformctl messaging publish events '{"kind":"rotated"}' --dedup-key rot-7
platformctl messaging channel stats events
```

Subscribing is not offered: the streaming RPCs are not served
([api.md §3.5](api.md#35-application-services-on-platformd)).

## `platformctl objectstorage`

| Command | RPC |
|---|---|
| `objectstorage put KEY [DATA]` | `PutObject`; exactly one of `DATA` and `--file` |
| `objectstorage get KEY` | `GetObject` |
| `objectstorage delete KEY` | `DeleteObject` |
| `objectstorage head KEY` | `HeadObject` |
| `objectstorage list` | `ListObjects` |
| `objectstorage copy SOURCE DESTINATION` | `CopyObject` |
| `objectstorage list-by-tag TAG VALUE` | `ListObjectsByTag` |
| `objectstorage list-tenant TENANT` | `ListTenantObjects` |

| Command | Flag | Type | Default | Meaning |
|---|---|---|---|---|
| all but `list-tenant` | `--tenant` | string | none | the tenant the object belongs to |
| `put`, `copy` | `--backend` | string | none; required by the service | the store that holds the object |
| `put` | `--file` | path | none | read the data from this file |
| | `--content-type` | string | none | MIME type |
| | `--shard` | integer | `0` | shard that stores the object; `0` lets the service choose |
| | `--tag` | `key=value` | none | tag |
| | `--min-replicas` | integer | `0` | replicas to keep |
| | `--replication-mode` | string | none | `sync`, `async` or `quorum` |
| | `--replica-store` | string, repeatable | none | store that holds a replica |
| | `--archive-after-days` | integer | `0` | days until the object is archived |
| | `--archive-store` | string | none | store that receives the archive |
| | `--retention-days` | integer | `0` | days the object is retained |
| | `--max-versions` | integer | `0` | versions kept |
| `get` | `--metadata` | boolean | `false` | include the tags and timestamps |
| `copy` | `--overwrite` | boolean | `false` | replace an existing destination |
| `list` | `--prefix` | string | none | list only the keys with this prefix |
| `list`, `list-tenant` | `--tags` | boolean | `false` | include each object's tags |
| `list`, `list-by-tag`, `list-tenant` | `--limit` | integer | `0` | page size |
| | `--cursor` | string | none | start of the page: the previous reply's `next_cursor` |

```bash
platformctl objectstorage put docs:report.pdf --file report.pdf --backend default --content-type application/pdf --tag env=prod
platformctl objectstorage get docs:report.pdf --metadata
platformctl objectstorage list --prefix docs: --limit 20 -o json
platformctl objectstorage list-by-tag env prod
platformctl objectstorage list-tenant acme
platformctl objectstorage copy docs:report.pdf archive:report.pdf --backend default
```

Keys take the form `namespace:path`. A list prints one row per object (`KEY`,
`SIZE`, `CONTENT TYPE`, `VERSION`, `STATUS`, `MODIFIED AT`). When more
objects follow, a line on standard error gives the `--cursor` of the next page;
`-o json` and `-o yaml` carry `has_more` and `next_cursor` instead. On the
embedded data plane `list` returns no cursor, so only `list-by-tag` and
`list-tenant` can be paged and the line for `list` says to raise `--limit`; the
replication, archive and retention flags are stored but have no
effect. A put or copy without `--backend` fails `INVALID_ARGUMENT`: the pinned
go-quicbaas object store has no primary backend to choose
([../objectstorage/api.md §10](../objectstorage/api.md#10-limits-of-the-pinned-sdk)).
The user guide is [../objectstorage/user.md](../objectstorage/user.md).
