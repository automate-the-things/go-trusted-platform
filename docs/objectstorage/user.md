# Object storage — Using It

> **Status: NORMATIVE** · Scope: `platformctl objectstorage` and the object storage API on a running node · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## What this is

Object storage keeps whole files under a key. You can tag an object, list
objects by key prefix, tag or tenant, and copy an object to another key.

It is meant for files of a few megabytes. An object is sent and read in one
piece: there is no upload in parts and no read of a byte range.

---

## Prerequisites

- A running `platformd`, with its barrier unsealed if it has one.
- A `platformctl` context that points at it
  ([../daemon/user.md](../daemon/user.md#first-contact)).
- A user with the scopes you need: `objectstorage:read`, `objectstorage:write`
  or `objectstorage:delete`.

There is nothing to enable. A node with the default embedded data plane has one
backend, named `default`.

---

## The first run

Store a text, read it back and remove it:

```bash
platformctl objectstorage put docs:notes/a.txt "hello" --backend default
platformctl objectstorage get docs:notes/a.txt -o json | jq -r .value | base64 -d
platformctl objectstorage delete docs:notes/a.txt
```

**`--backend` is required** on `put` and `copy`. Without it the call fails with
`INVALID_ARGUMENT`.

**`get` prints the content in base64.** Decode it as shown above.

---

## Choosing a key

A key is `namespace:path`, for example `docs:reports/2030/a.pdf`.

| Part | Allowed | Longest |
|---|---|---|
| Namespace | Letters, digits, `-` and `_`; the first character is a letter or a digit | 128 bytes |
| Path | Letters, digits, `-`, `_`, `.` and `/`; no `/` at the start or the end, and no `//` | 895 bytes |

A space or any other character is refused.

---

## Common tasks

### Store a file

```bash
platformctl objectstorage put docs:reports/a.pdf --file ./a.pdf \
  --content-type application/pdf --tag team=ops --backend default
```

The reply shows the size and the SHA-256 checksum. An empty file is refused.

**`put` replaces an existing object without asking.** The old content, tags and
content type are gone; no earlier version is kept. To be sure a key is free,
look first:

```bash
platformctl objectstorage head docs:reports/a.pdf
```

`head` succeeds for a key that does not exist and shows `exists` as `false`.

### Save an object to a file

```bash
platformctl objectstorage get docs:reports/a.pdf -o json \
  | jq -r .value | base64 -d > a.pdf
```

Add `--metadata` to see the tags and the times.

### Find objects

```bash
platformctl objectstorage list --prefix docs:reports/ --tags
platformctl objectstorage list-by-tag team ops
platformctl objectstorage list-tenant acme
```

`list-by-tag` does not show the tags of the objects it finds. Use `head` on a
key to see them.

### Read a long list

A list returns 100 objects unless you set `--limit`, and never more than 1000.

`list-by-tag` and `list-tenant` continue with a cursor:

```bash
platformctl objectstorage list-tenant acme --limit 500 -o json > page1.json
platformctl objectstorage list-tenant acme --limit 500 -o json \
  --cursor "$(jq -r .next_cursor page1.json)"
```

Repeat while `has_more` is `true`.

**`list` cannot continue.** It reports `has_more`, but it returns no cursor and
ignores `--cursor`. For more than 1000 objects, list narrower prefixes, or give
the objects a tag and use `list-by-tag`.

### Copy an object

```bash
platformctl objectstorage copy docs:reports/a.pdf docs:archive/a.pdf --backend default
```

The copy keeps the content type and the tags. If the destination exists, the
command fails; add `--overwrite` to replace it.

### Delete an object

```bash
platformctl objectstorage delete docs:reports/a.pdf
```

This cannot be undone. Deleting a key that does not exist is an error.

### Delete an object at a set time

The API can set a time after which an object is removed. The CLI has no flag
for it. Send `retention_policy.delete_after`, in Unix seconds, when you store
the object:

```bash
curl -s -X POST https://platform.example.com:8443/api/v1/object-storage/objects \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"key\": \"docs:tmp/a.txt\", \"value\": \"$(printf hello | base64)\",
       \"target_backend\": \"default\",
       \"retention_policy\": {\"enabled\": true,
                              \"delete_after\": \"$(date -d '+7 days' +%s)\"}}"
```

The node checks once at start and then every hour, so an object can stay up to
an hour longer. On a listener that requires client certificates, add `--cert`
and `--key`.

---

## Settings that are stored but do nothing

`put` accepts these flags and the node stores them. On the embedded data plane
nothing acts on them:

| Flags | What does not happen |
|---|---|
| `--retention-days` | The object is not removed after that many days |
| `--max-versions` | No earlier version is kept |
| `--archive-after-days`, `--archive-store` | The object is not archived |
| `--min-replicas`, `--replication-mode`, `--replica-store` | There is one backend, so there is no second copy |

**Do not rely on them to keep or to remove data.** To protect objects against
the loss of the disk, back up the node
([../operations/backup-restore.md](../operations/backup-restore.md)).

---

## Size limits

| Transport | Largest message |
|---|---|
| gRPC and the Unix socket | 4 MB |
| QUIC | 16 MiB |

A message holds the content and a little more, so the largest object is slightly
smaller. The node holds the whole object in memory while it stores or reads it.

Content of a replaced object stays on the disk under the data directory. If you
overwrite large objects often, watch the free space, or delete the object before
you store the new one.

---

## Troubleshooting

| What you see | Why | What to do |
|---|---|---|
| `invalid target_backend: required` | `put` or `copy` without `--backend` | Add `--backend default` |
| `give the object data either as the DATA argument or with --file, not both` | Both were given, or neither | Give exactly one |
| `INTERNAL` on `get` or `delete` | The object does not exist. The embedded data plane reports it this way | Check the key with `head` |
| `INTERNAL` on `put` | The key breaks the rules above, the content is empty, or the tenant is over its quota. The message says which | Correct the key or the content, or delete objects of the tenant |
| `RESOURCE_EXHAUSTED` | The object is larger than the transport allows | Use a smaller object, or QUIC up to 16 MiB |
| `UNAVAILABLE` with `SERVICE_NOT_CONFIGURED` | The node's data plane has not started or does not serve object storage | Wait for the start to finish, then see `platformctl health --detailed` |
| `PERMISSION_DENIED` | Your user lacks the scope | Ask an administrator for the scope in [api.md §3](api.md#3-permissions-and-required-fields) |

---

## Where to go next

- [cli.md](cli.md): every flag
- [api.md](api.md): every operation on every transport, the errors and the limits
- [engineering.md](engineering.md): how the service is built and tested
