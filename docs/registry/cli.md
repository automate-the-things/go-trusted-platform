# Trusted Registry — CLI

> **Status: NORMATIVE** · Scope: `platformctl registry` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The verbs are in `pkg/cli/commands/registry/`.

---

## 1. Command group

```
platformctl registry    Trusted Registry operations
```

Six verbs: `list`, `push`, `pull`, `inspect`, `delete` and `status`.

### Global flags

These are `platformctl` persistent flags (`init` in
`pkg/cli/commands/root.go`) and apply to every verb below. Precedence is **flag > environment > config file >
built-in default**.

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

**`-v` is always `--verbose`.** `registry pull --verify` has no short form.
Prefer the long forms in scripts.

**Which verbs work without a server.** All six are client verbs: they need a
reachable `platformd` on the selected transport. `--transport embedded` runs the
services in-process. QUIC carries no registry operation, and REST and MCP carry
no `push` and no `pull` ([api.md](api.md) §2).

---

## 2. `platformctl registry list`

List images in the registry.

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--repository` | `-r` | string | `""` | Filter by repository name |
| `--limit` | `-l` | int | `50` | Maximum number of images to return |
| `--prefix` | `-p` | string | `""` | Accepted; has no effect |
| `--show-encrypted` | | bool | `true` | Accepted; has no effect |
| `--cursor` | | string | `""` | Sent; the registry does not apply it |
| `--sort-by` | | string | `name` | Sent; the registry does not apply it |
| `--sort-desc` | | bool | `false` | Sent; the registry does not apply it |

```bash
platformctl registry list --repository library/alpine --limit 20
```

Over REST the SDK refuses a request that carries a sort order, and the defaults
carry one. Clear both there:

```bash
platformctl --transport rest registry list --sort-by "" --sort-desc
```

The table has the columns `REFERENCE`, `DIGEST`, `SIZE`, `ENCRYPTED`, `SIGNED`
and `PUSHED AT`. With `--output json` or `yaml` the document has `images`,
`total_count`, `has_more` and `next_cursor`. The `signed` field of an image is
not filled in: `registry inspect` shows a signature in the annotations.

---

## 3. `platformctl registry push <image-reference>`

Push an image to the registry. Reads the image document from `--input` or stdin:
a JSON object with `manifest`, `config` and `layers`, the document
`registry pull` writes. A tar archive is refused.

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--encrypt` | `-e` | bool | `false` | Ask the registry to encrypt image layers; the daemon holds no layer key and refuses it, storing nothing. Push images already encrypted in the ocicrypt encrypted-layer format |
| `--key-id` | `-k` | string | `""` | Encryption key ID, **required with `--encrypt`** |
| `--sign` | `-s` | bool | `false` | Sign the image manifest |
| `--signing-key-id` | | string | `""` | KMS key used for manifest signing; the registry uses `registry-default` when empty. The key must already exist (ECDSA P-256 or P-384); the registry never creates it |
| `--overwrite` | | bool | `false` | Replace an existing tag with the same name |
| `--input` | `-i` | string | `""` | Input file path; reads stdin when unset |

```bash
platformctl registry push registry.example.com/apps/api:1.4.2 \
    --input ./api-1.4.2.json --sign
```

Without `--overwrite`, pushing over an existing tag fails and stores nothing.
The result has `reference`, `digest`, `size`, `encrypted`, `key_id`, `signed` and
`timestamp`.

---

## 4. `platformctl registry pull <image-reference>`

Pull an image. Writes to `--output-file` or stdout.

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--output-file` | | string | `""` | Output file path; writes stdout when unset |
| `--decrypt` | `-d` | bool | `false` | Copied to `decrypted` in the summary; not sent to the registry |
| `--verify` | | bool | `false` | Copied to `verified` in the summary; not sent to the registry |
| `--platform` | `-p` | string | `""` | Copied to `platform` in the summary when the image names no platform; not sent to the registry |

```bash
platformctl registry pull registry.example.com/apps/api:1.4.2 \
    --output-file ./api-1.4.2.json
```

The file flag is not `--output`: that is the global format flag, and pull
honours it. Without `--output-file`, stdout carries the image document the
registry streams (a JSON object with `manifest`, `config` and `layers`) and
nothing else, in every format. With `--output-file`, the image goes to the file
and stdout carries the pull summary: `reference`, `digest`, `size`, `decrypted`,
`verified`, `platform` and `timestamp` with `--output json` or `yaml`, the table
otherwise. `timestamp` is `0`.

An image that was pushed encrypted comes back encrypted: its recipient holds the
layer keys.

---

## 5. `platformctl registry inspect <image-reference>`

Inspect an image manifest. Aliases: `describe`, `show`.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--layers` | bool | `false` | Add the layer table to the table output |
| `--signature` | bool | `false` | Add the signature section to the table output |
| `--encryption` | bool | `false` | Add the encryption section to the table output |
| `--raw` | bool | `false` | Accepted; has no effect |

```bash
platformctl registry inspect registry.example.com/apps/api:1.4.2 --layers
```

With `--output json` the document is `{"manifest": {...}}`, snake_case
throughout: `reference`, `digest`, `media_type`, `schema_version`, `os`,
`architecture`, `config`, `layers`, `annotations`, `signature`, `encryption`,
`created_at` and `pushed_at` (RFC 3339). `os` and `architecture` are the
image's platform and are omitted when the registry has none recorded.

The daemon fills in no `signature` and no `encryption` object, so those two
sections do not appear. A manifest the registry signed carries the annotations
`org.letstrust.registry.signed`, `org.letstrust.registry.signing-key-id`,
`org.letstrust.registry.signature-algorithm` and
`org.letstrust.registry.signature`.

---

## 6. `platformctl registry delete <image-reference>`

Delete an image from the registry, together with every layer no other image
uses. Aliases: `rm`, `remove`.

| Flag | Short | Type | Default | Meaning |
|---|---|---|---|---|
| `--force` | `-f` | bool | `false` | Skip the confirmation prompt |
| `--dry-run` | | bool | `false` | Print the result document without calling the registry |
| `--keep-untagged` | | bool | `false` | Accepted; has no effect. The manifest is deleted with the tag |

```bash
platformctl registry delete registry.example.com/apps/api:1.4.1 --dry-run
platformctl registry delete registry.example.com/apps/api:1.4.1 --force
```

With `--output json` or `yaml` the document is `reference`, `digest`,
`deleted`, `message` and `bytes_freed` (when set), and `timestamp`: the
deletion time in Unix seconds, the same field the other transports return.
A dry run reports `deleted: false` and `timestamp: 0`. It does not check that the
image exists.

An image published over `/v2` is stored under its tag and under its digest.
Deleting the tag leaves the digest copy, and that copy keeps the layers.

---

## 7. `platformctl registry status`

Show registry status. Aliases: `health`, `info`.

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--metrics` | bool | `false` | Add performance metrics to the table |
| `--storage` | bool | `false` | Add storage information to the table |
| `--attestation` | bool | `false` | Add attestation information to the table |
| `--encryption` | bool | `false` | Add encryption information to the table |

```bash
platformctl registry status --storage
```

The flags choose the sections of the table output. With none of them, every
section except metrics is on. A section the registry reports nothing for is left
out, and the daemon reports storage only.

With `--output json` or `yaml` the document is flat, snake_case: `healthy`,
`status` (`running` when healthy, else `degraded`), `version`, `endpoint`,
`uptime_seconds`, `image_count`, `total_size`, `storage_backend` (the backend
the registry's storage component reports), and, when present, the `storage`,
`attestation`, `encryption` and `metrics` objects. The daemon counts images only:
`total_size` and the byte, layer and blob counts are `0`, and `endpoint` is left
out.

The storage backend is printed twice, as `storage_backend` and inside `storage`:

```json
{"healthy": true, "status": "running", "version": "1.2.3", "uptime_seconds": 60,
  "image_count": 3, "total_size": 0, "storage_backend": "quicbaas",
  "storage": {"backend": "quicbaas", "healthy": true, "used_bytes": 0,
    "image_count": 3, "layer_count": 0, "blob_count": 0}}
```

---

## Machine-readable output

`--output json` prints JSON and `--output yaml` prints YAML, with the same field
names. The tables below cover `inspect` and `status`; the sections above name
the fields of `list`, `push`, `pull` and `delete`.

### `registry inspect`

The document has one field, `manifest`, which holds these:

| Field | Type | Meaning | Left out |
|---|---|---|---|
| `reference` | string | The image reference as you typed it | never |
| `digest` | string | SHA-256 digest of the manifest, `sha256:` and 64 hex digits | never |
| `media_type` | string | Media type of the manifest | never |
| `os` | string | Operating system from the image config | when the image config names none |
| `architecture` | string | CPU architecture from the image config | when the image config names none |
| `config.digest` | string | Digest of the image config | never |
| `config.media_type` | string | The media type of the manifest again, not that of the config | never |
| `layers[].digest` | string | Digest of the layer | never |
| `layers[].size` | integer | Size of the layer in bytes | never |
| `layers[].media_type` | string | Media type of the layer | never |
| `annotations` | map of string to string | Annotations of the manifest, the signature annotations of §5 included | when the manifest has none |
| `created_at` | string | Creation time in the pushed manifest, or the time of the push when the manifest gives none; RFC 3339 in UTC | never |
| `pushed_at` | string | The same time as `created_at` | never |

`schema_version` and `config.size` are printed too, but nothing sets them: both
are always `0`. The flags `--layers`, `--signature` and `--encryption` do not
change this document.

```json
{
  "manifest": {
    "reference": "registry.example.com/apps/api:1.4.2",
    "digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
    "media_type": "application/vnd.oci.image.manifest.v1+json",
    "schema_version": 0,
    "os": "linux",
    "architecture": "amd64",
    "config": {
      "digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
      "size": 0,
      "media_type": "application/vnd.oci.image.manifest.v1+json"
    },
    "layers": [
      {
        "digest": "sha256:3333333333333333333333333333333333333333333333333333333333333333",
        "size": 3145728,
        "media_type": "application/vnd.oci.image.layer.v1.tar+gzip"
      }
    ],
    "created_at": "2026-01-01T09:14:22Z",
    "pushed_at": "2026-01-01T09:14:22Z"
  }
}
```

### `registry status`

| Field | Type | Meaning | Left out |
|---|---|---|---|
| `healthy` | boolean | `true` when the registry can list its images | never |
| `status` | string | `running` when `healthy` is `true`, else `degraded` | never |
| `version` | string | Version of the daemon | never |
| `uptime_seconds` | integer | Seconds since the registry started | never |
| `image_count` | integer | Number of stored image references, one per tag; `0` when the registry cannot list them | never |
| `storage_backend` | string | Name of the storage backend, `quicbaas` | when the registry reports no backend |
| `storage.backend` | string | The same name as `storage_backend` | never |
| `storage.healthy` | boolean | Health of the storage component | never |
| `storage.image_count` | integer | The same number as `image_count` | never |

`total_size`, `storage.used_bytes`, `storage.layer_count` and
`storage.blob_count` are printed too, but the daemon does not measure them: all
four are always `0`. The flags of `registry status` do not change this document.
§7 has an example.

---

## 8. Exit codes and output

Verbs follow the `platformctl` conventions: `0` on success, non-zero on
failure, with the structured error rendered in the selected `--output` format.
`--output json` is the form to parse; the `table` renderer is for humans and its
columns are not a stable interface.
