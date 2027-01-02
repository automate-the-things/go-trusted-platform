# Object storage — CLI

> **Status: NORMATIVE** · Scope: `platformctl objectstorage` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. The command

`platformctl objectstorage` has eight verbs, one per operation in
[api.md §2](api.md#2-operations). The code is
`pkg/cli/commands/appsvc/objectstorage.go` (`NewObjectStorageCommand`).

| Verb | Operation | Scope |
|---|---|---|
| `put KEY [DATA]` | `PutObject` | `objectstorage:write` |
| `get KEY` | `GetObject` | `objectstorage:read` |
| `delete KEY` | `DeleteObject` | `objectstorage:delete` |
| `head KEY` | `HeadObject` | `objectstorage:read` |
| `list` | `ListObjects` | `objectstorage:read` |
| `copy SOURCE DESTINATION` | `CopyObject` | `objectstorage:write` |
| `list-by-tag TAG VALUE` | `ListObjectsByTag` | `objectstorage:read` |
| `list-tenant TENANT` | `ListTenantObjects` | `objectstorage:read` |

A key has the form `namespace:path`. Each call has a 30-second timeout.

## 2. `put`

Give the content as the `DATA` argument or with `--file`, not both. Giving
neither is also an error.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--file` | string | none | File to read the content from |
| `--content-type` | string | none | Content type of the object |
| `--tenant` | string | none | Tenant that owns the object |
| `--shard` | uint64 | `0` (the service chooses) | Shard that stores the object |
| `--tag` | `key=value`, repeatable | none | Tag on the object |
| `--backend` | string | none; the service requires it | Backend to store the object on |
| `--min-replicas` | int32 | `0` | Smallest number of replicas |
| `--replication-mode` | string | none | `sync`, `async` or `quorum` |
| `--replica-store` | string, repeatable | none | Store to replicate to |
| `--archive-after-days` | int32 | `0` | Days before the object is archived |
| `--archive-store` | string | none | Store to archive to |
| `--retention-days` | int32 | `0` | Days to keep the object |
| `--max-versions` | int32 | `0` | Number of versions to keep |

The command sends a replication, archive or retention policy only when you set
one of that policy's flags.

The service stores the replication, archive and retention settings, but on the
embedded data plane none of these flags has an effect
([user.md](user.md#settings-that-are-stored-but-do-nothing)).

```bash
platformctl objectstorage put docs:notes/a.txt "hello" --backend default
platformctl objectstorage put docs:reports/a.pdf --file ./a.pdf \
  --content-type application/pdf --tag team=ops --backend default
```

`default` is the backend the embedded data plane configures
([api.md §10](api.md#10-limits-of-the-pinned-sdk)).

## 3. `get`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--tenant` | string | none | Tenant that owns the object |
| `--metadata` | bool | `false` | Include the tags and timestamps |

`value` is printed in base64. To write the content to a file:

```bash
platformctl objectstorage get docs:notes/a.txt -o json | jq -r .value | base64 -d > a.txt
```

## 4. `delete` and `head`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--tenant` | string | none | Tenant that owns the object |

```bash
platformctl objectstorage head docs:notes/a.txt
platformctl objectstorage delete docs:notes/a.txt
```

## 5. `list`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--prefix` | string | none | List only keys with this prefix |
| `--tenant` | string | none | Tenant that owns the objects |
| `--tags` | bool | `false` | Include tags |
| `--limit` | int32 | `0` (100 on the embedded data plane) | Largest number of objects, at most 1000 |
| `--cursor` | string | none | Continue from this cursor; ignored on the embedded data plane |

```bash
platformctl objectstorage list --prefix docs:notes/ --limit 50
```

On the embedded data plane the reply sets `has_more` when there are more
objects, but `next_cursor` stays empty. Raise `--limit`, or use a narrower
`--prefix`, to see the rest.

## 6. `copy`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--tenant` | string | none | Tenant that owns the objects |
| `--backend` | string | none; the service requires it | Backend to store the copy on |
| `--overwrite` | bool | `false` | Replace an existing destination |

```bash
platformctl objectstorage copy docs:notes/a.txt docs:archive/a.txt --backend default
```

## 7. `list-by-tag`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--tenant` | string | none | Tenant that owns the objects |
| `--limit` | int32 | `0` (100 on the embedded data plane) | Largest number of objects, at most 1000 |
| `--cursor` | string | none | Continue from this cursor |

```bash
platformctl objectstorage list-by-tag team ops --limit 50
```

The reply does not carry the tags of the objects. Use `head` to read them.

## 8. `list-tenant`

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--tags` | bool | `false` | Include tags |
| `--limit` | int32 | `0` (100 on the embedded data plane) | Largest number of objects, at most 1000 |
| `--cursor` | string | none | Continue from this cursor |

```bash
platformctl objectstorage list-tenant acme --tags
```

## 9. Global flags

These work on every verb. A flag wins over its environment variable, which wins
over the config file.

| Flag | Type | Default | Environment | Meaning |
|---|---|---|---|---|
| `-c`, `--config` | string | the CLI's default config path | `PLATFORMCTL_CONFIG` | CLI config file |
| `--context` | string | none | `PLATFORMCTL_CONTEXT` | Context in the config file |
| `--transport` | string | none | `PLATFORMCTL_TRANSPORT` | `unix`, `grpc`, `rest`, `quic`, `mcp` or `embedded` |
| `--server` | string | none | `PLATFORMCTL_SERVER` | Address of a remote server |
| `--server-name` | string | none | `PLATFORMCTL_SERVER_NAME` | TLS server name |
| `-o`, `--output` | string | `table` | `PLATFORMCTL_OUTPUT` | `table`, `json` or `yaml` |
| `-v`, `--verbose` | bool | `false` | none | Verbose output |
| `--no-color` | bool | `false` | `NO_COLOR` | No colour in the output |

```bash
platformctl objectstorage list --transport grpc --server platform.example.com:10443
```

## 10. Output and exit codes

- **`table`**: a single reply is printed as `FIELD` and `VALUE`. A list has the
  columns `KEY`, `SIZE`, `CONTENT TYPE`, `VERSION`, `STATUS` and `MODIFIED AT`.
  Times are RFC 3339 in UTC; a time that is not set prints `never`.
- **`json`, `yaml`**: the reply message with its proto field names, unset fields
  included. 64-bit integers are strings.

When more objects follow, the table is followed by a line on standard error that
gives the `--cursor` of the next page. When the reply has no cursor, as for
`list` on the embedded data plane, the line says to raise `--limit`. JSON and
YAML output carries `has_more` and `next_cursor` instead.

The command exits with 0 on success and 1 on an error. The errors are in
[api.md §4](api.md#4-errors).
