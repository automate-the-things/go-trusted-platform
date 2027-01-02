# Configuration Secret Resolution — CLI

> **Status: NORMATIVE** · Scope: `pkg/cli/commands/bootstrap/secrets*.go` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: [architecture.md](architecture.md) · [engineering.md](engineering.md) · [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

---

## 1. Command group

```
platformctl bootstrap secrets    Manage bootstrap secrets
```

Four verbs: `migrate`, `status`, `verify`, `resolve`.

**Runtime resolution has no CLI.** The bootstrap walk happens inside `platformd`
when `secrets.enabled` is true. These four verbs are operator tooling *around*
that walk: they inspect a config file, rewrite `env://` and `file://` references
to `kms://` ones, and let you test a single URI.

### Global flags

The `platformctl` persistent flags (`pkg/cli/commands/root.go`) apply.
Precedence is **flag > environment > config file > built-in default**.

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

**`--config` and the verbs' own `--config` are different flags.** `migrate`,
`status` and `verify` each declare a local `--config` marking the *file to
operate on*, and each marks it required. Cobra resolves the local flag first.

**Every verb needs a client context.** Each one checks its argument, then builds
the `platformctl` client and fails if that fails. Only `migrate` then calls the daemon, for the KMS
encryption; `status` scans the file as text, and `verify` and `resolve` read
`env://` values locally (§6).

---

## 2. `platformctl bootstrap secrets status`

Show what secret URIs a configuration file contains, and whether a resolver is
expected to be available for each.

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--config` | string | `""` | **yes** | Path to the configuration file |
| `--show-uris` | bool | `false` | no | Show masked secret URIs |

```bash
platformctl bootstrap secrets status --config /etc/trusted-platform/config.yaml
platformctl bootstrap secrets status --config /etc/trusted-platform/config.yaml --show-uris
```

`--show-uris` prints **masked** URIs: the scheme plus the first two path
segments, then `/***` (e.g. `kms://tenants/acme/***`). A URI with one path
segment becomes the scheme and `***`. Nothing prints a resolved value.

**The scan sees four schemes**: `kms://`, `remote-kms://`, `env://` and
`idevid://`. `status` and `verify` do not report any other reference, such as
`file://` or `dynamic://`. A reference under a nested key is counted twice: once
under its full path and once under its last key alone.

With `--output json` or `yaml`, `--show-uris` adds the config paths per scheme
instead of the URIs.

**Availability is asserted, not measured.** `isResolverAvailable` hard-codes
`true` for `kms`, `env`, `autogen`, `remote-kms` and `encrypted`, `false`
otherwise. Read the column as "this scheme is known", not "this node can resolve
it". `idevid://` references are reported as unavailable on every node, because
the scan names their scheme `idevid`, which is not in that list.

---

## 3. `platformctl bootstrap secrets verify`

Check that the secrets in a configuration file can be resolved.

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--config` | string | `""` | **yes** | Path to the configuration file |
| `--dry-run` | bool | `false` | no | Check resolver availability without resolving |
| `--fail-fast` | bool | `false` | no | Stop verification on the first failure |
| `--show-secrets` | bool | `false` | no | Show resolved secret values |

```bash
platformctl bootstrap secrets verify --config /etc/trusted-platform/config.yaml
platformctl bootstrap secrets verify --config /etc/trusted-platform/config.yaml --dry-run
platformctl bootstrap secrets verify --config /etc/trusted-platform/config.yaml --fail-fast
```

**`--show-secrets` prints plaintext to your terminal** with `--output json` or
`yaml`. The table output shows only `OK` or `FAILED` for each path, with or
without the flag. It exists for debugging. Do not use it on a shared or recorded session.

**A clean `verify` does not mean the node will boot.** This verb resolves
`env://` only (§6), and `--dry-run` checks the fixed list described in §2, so it
always fails on a file with `idevid://` references.

---

## 4. `platformctl bootstrap secrets resolve <uri>`

Resolve one secret URI and print the result. Exactly one positional argument
(`cobra.ExactArgs(1)`).

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--masked` | bool | `true` | no | Mask the resolved value |
| `--raw` | bool | `false` | no | Show the full resolved value |

`--raw` wins: the value is masked only when `masked && !raw`.

```bash
platformctl bootstrap secrets resolve "env://DATABASE_PASSWORD"
platformctl bootstrap secrets resolve "env://DATABASE_PASSWORD" --raw
```

Text output prints `URI` (masked), `Scheme`, `Length` in bytes, and `Value`,
plus a hint to use `--raw`. `--output json` / `--output yaml` emit
`{uri, scheme, resolved, value, length, masked}`.

**Masking keeps the first two and last two characters** for values longer than
four (`ab****yz`); four or fewer become `****`; empty becomes `(empty)`. That
leaks a little — enough to spot a transcription error, and more than nothing.

Failure modes:

| Situation | Error |
|---|---|
| Empty URI | `ErrSecretURIRequired` |
| Scheme not one of `kms://`, `remote-kms://`, `env://`, `idevid://` | `ErrInvalidSecretURI` — *"unknown or missing scheme (expected kms://, env://, remote-kms://, or idevid://)"* |
| Scheme known but not in the availability list | `ErrResolverNotAvailable{Scheme}` |
| Resolution failed | `ErrSecretResolutionFailed{URI (masked), Err}` |

---

## 5. `platformctl bootstrap secrets migrate`

Rewrite the `env://` and `file://` references of a configuration file to
`kms://` references.

**This verb does not store the secrets.** It encrypts each value with a KMS key,
drops the result, and writes `kms://config/...` references that name nothing in
the secret store. A `platformd` started with the rewritten file stops at secret
resolution with "secret not found". Store each value first, under the path that
`--dry-run --output json` gives in `new_uri` (the table masks it), and keep the environment variable or file until `platformd` has
started with the new file.

**Store the value as raw bytes.** A `kms://` reference returns the stored bytes
unchanged. The MCP tool `secret_store` (`secret_id`, `data` in base64) stores the
bytes as given. `platformctl kms secrets store`, REST, gRPC and QUIC store a JSON
document that holds the value, so a `kms://` reference to such a secret puts that
document in the field. For a value nobody needs to choose, use
`?ensure=true` instead and let the store generate it.

| Flag | Type | Default | Required | Meaning |
|---|---|---|---|---|
| `--config` | string | `""` | **yes** | Path to the configuration file |
| `--dry-run` | bool | `false` | no | Preview changes without modifying files |
| `--no-backup` | bool | `false` | no | Skip creating a backup of the original configuration |
| `--force` | bool | `false` | no | Continue even if some secrets fail to resolve or store |
| `--key-id` | string | `config-secrets` | no | KMS key ID used for the encryption |

```bash
# Always do this first. It reads the secrets but changes nothing.
platformctl bootstrap secrets migrate --config /etc/trusted-platform/config.yaml --dry-run

# Then the real thing, with a backup.
platformctl bootstrap secrets migrate --config /etc/trusted-platform/config.yaml

# Under a specific KMS key.
platformctl bootstrap secrets migrate --config /etc/trusted-platform/config.yaml --key-id platform-config
```

### What it does, in order

1. **Scan** the YAML text for `kms://`, `remote-kms://`, `env://`, `idevid://`
   (regex plus an indentation-aware nested scan), then separately for `file://`.
2. **Resolve** each — `env://` and `file://` only; see §6.
3. **Encrypt** each resolved value with `kmsClient.EncryptDomain(ctx, keyID,
   value, []byte(kmsPath), nil)`. The ciphertext is discarded, and the output
   warns that the values are not stored, also with `--dry-run`.
4. **Back up** the config file unless `--no-backup`. The copy lies beside it as
   `<name>.<YYYYMMDD-HHMMSS>.backup<ext>` (UTC), with mode `0600`.
5. **Rewrite** the YAML nodes to `kms://config/<dotted.path.with.slashes>`,
   atomically. **If the rewrite fails and a backup exists, it is restored.**
6. **Verify** by encrypting a probe value for each new path.
7. **Summarise**: total, resolved, encrypted, verified, skipped-already-KMS,
   failed, plus the backup path.

`bmc.password` becomes `kms://config/bmc/password`.

**A reference inside a YAML list is not rewritten.** The scan does not record
list indexes, so the rewrite does not find the field. It skips that entry without
a message, and the output still counts it. Change those references by hand.

Already-`kms://` entries are skipped and reported as `SKIP (already
KMS-managed)`.

Without `--force`, the first resolution failure aborts before anything is
written, and an encryption failure aborts before the config is rewritten. **`--force` continues past
both.** Verification failures always surface as `ErrSecretVerificationFailed`
at the end, `--force` or not.

**Step 6 does not prove your secret can be read back.** It encrypts the literal
string `verification-test` for each new path to confirm the key is usable.

---

## 6. What these verbs can actually resolve

This is the thing to know before trusting a green `verify`.

| Scheme | `resolve` | `verify` | `migrate` |
|---|---|---|---|
| `env://` | **resolves** | **resolves** | **resolves** |
| `file://` | `unknown or missing scheme` | not seen | **resolves** |
| `kms://` | `ErrSecretsNotImplemented` | `ErrSecretsNotImplemented` | skipped — already KMS-managed |
| `remote-kms://` | `ErrResolverNotAvailable` | `ErrResolverNotAvailable` | `ErrResolverNotAvailable` |
| `idevid://` | `ErrResolverNotAvailable` | `ErrResolverNotAvailable` | `ErrResolverNotAvailable` |
| `dynamic://` | `unknown or missing scheme` | not seen | not seen |
| `xkms://` | `unknown or missing scheme` | not seen | not seen |

"Not seen" means that the verb skips the reference without a message. A file
that holds only such references gives `No secret URIs found in configuration` and
exit code `0`.

The `kms://` message is explicit about the intent:

```
secrets service is not yet implemented in the platform KMS; use env:// for
environment variables or kms://...?ensure=true for persistent auto-generation
```

`remote-kms://` and `idevid://` cannot work from the CLI: one needs a remote
client, the other needs the node's TPM.

`platformd` uses a different resolver set ([engineering.md](engineering.md)
§4–5): it resolves `kms://`, and `file://` or `dynamic://` when enabled, but
**not `env://`**. A reference that `verify` resolves here is not one the daemon
can resolve.

---

## 7. Exit codes and output

`0` on success, non-zero on failure, with the typed error rendered.
`--output json` / `--output yaml` are honoured by `status`, `verify`, `resolve`,
`migrate --dry-run` and the migrate summary; `table` is the default and its columns
are not a stable interface. Parse JSON. `verify` and `migrate` also write
progress lines to standard output before the JSON or YAML document, so skip to the
start of the document first. The fields are under
[Machine-readable output](#machine-readable-output).

---

## Machine-readable output

The global flag `--output` (`-o`) selects the format: `table` (the default),
`json` or `yaml`. JSON and YAML carry the same field names. The document goes to
stdout; an error goes to stderr as one `Error:` line.

`verify` and `migrate` also write progress lines to stdout **before** the
document, in every format. A parser must skip them: the JSON document starts at
the first line that is only `{`.

### `bootstrap secrets status`

| Field | Type | Meaning | Left out when |
|---|---|---|---|
| `config_path` | string | the file that was read | never |
| `summary` | object | the number of secrets, in total and by scheme | never |
| `summary.total_secrets` | number | all secret URIs found | never |
| `summary.kms_managed` | number | `kms://` URIs | never |
| `summary.environment` | number | `env://` URIs | never |
| `summary.remote_kms` | number | `remote-kms://` URIs | never |
| `summary.unknown` | number | URIs of any other scheme found, which is `idevid://` | never |
| `schemes` | array | one entry for each scheme found, in no fixed order | never; `null` in JSON and `[]` in YAML when the file holds no secret |
| `schemes[].name` | string | the scheme: `kms`, `remote-kms`, `env` or `idevid` | never |
| `schemes[].count` | number | the URIs of this scheme | never |
| `schemes[].available` | boolean | `true` when the CLI knows a resolver for the scheme; `false` for `idevid` | never |
| `schemes[].paths` | array of strings | the configuration keys that hold the URIs | `--show-uris` is not set |

```json
{
  "config_path": "bootstrap.yaml",
  "summary": {
    "total_secrets": 1,
    "kms_managed": 0,
    "environment": 1,
    "remote_kms": 0,
    "unknown": 0
  },
  "schemes": [
    {
      "name": "env",
      "count": 1,
      "available": true,
      "paths": [
        "db_password"
      ]
    }
  ]
}
```

### `bootstrap secrets verify`

No document is printed when the file holds no secret, or when `--fail-fast`
stops the run. When a secret fails, the document is printed and the command
then exits non-zero.

| Field | Type | Meaning | Left out when |
|---|---|---|---|
| `config_path` | string | the file that was read | never |
| `dry_run` | boolean | `true` with `--dry-run`: only the resolver was checked, no value was read | never |
| `total_secrets` | number | all secret URIs found | never |
| `verified` | number | the secrets that passed | never |
| `failed` | number | the secrets that failed | never |
| `results` | array | one entry for each secret | never |
| `results[].path` | string | the configuration key | never |
| `results[].scheme` | string | the scheme of the URI | never |
| `results[].success` | boolean | `true` when the secret passed | never |
| `results[].value` | string | the secret in clear text | `--show-secrets` is not set, the run is a dry run, the secret failed, or the value is empty |
| `results[].error` | string | why the secret failed | the secret passed |

```json
{
  "config_path": "bootstrap.yaml",
  "dry_run": false,
  "total_secrets": 1,
  "verified": 1,
  "failed": 0,
  "results": [
    {
      "path": "db_password",
      "scheme": "env",
      "success": true
    }
  ]
}
```

### `bootstrap secrets resolve`

No document is printed when the URI does not resolve.

| Field | Type | Meaning | Left out when |
|---|---|---|---|
| `uri` | string | the URI, masked | never |
| `scheme` | string | the scheme of the URI | never |
| `resolved` | boolean | always `true` | never |
| `value` | string | the secret: masked, or in clear text with `--raw` or `--masked=false` | never |
| `length` | number | the length of the unmasked secret in bytes | never |
| `masked` | boolean | `true` when `value` is masked | never |

```json
{
  "uri": "env://***",
  "scheme": "env",
  "resolved": true,
  "value": "ex****le",
  "length": 14,
  "masked": true
}
```

### `bootstrap secrets migrate --dry-run`

Without `--force`, a secret that does not resolve ends the command with an error
and no document. No document is printed either when there is nothing to migrate.

| Field | Type | Meaning | Left out when |
|---|---|---|---|
| `dry_run` | boolean | always `true` | never |
| `config_path` | string | the file that was read | never |
| `changes` | array | one entry for each secret found | never |
| `changes[].path` | string | the configuration key | never |
| `changes[].scheme` | string | the scheme of the URI, including `file` | never |
| `changes[].original_uri` | string | the URI in the file, masked; `***` for a `file://` URI | never |
| `changes[].new_uri` | string | the `kms://` URI that would replace it | never; empty when the secret is skipped or did not resolve |
| `changes[].resolved` | boolean | `true` when the value was read; `false` for a skipped secret | never |
| `changes[].skipped` | boolean | `true` when the URI is already `kms://` | never |
| `changes[].error` | string | why the secret did not resolve | it resolved or was skipped |

```json
{
  "dry_run": true,
  "config_path": "bootstrap.yaml",
  "changes": [
    {
      "path": "db_password",
      "scheme": "env",
      "original_uri": "env://***",
      "new_uri": "kms://config/db_password",
      "resolved": true,
      "skipped": false
    }
  ]
}
```

### `bootstrap secrets migrate`

The summary is printed after the configuration file is rewritten. No document is
printed when there is nothing to migrate, when no value could be encrypted, or
when the command stops on an earlier error. When only the last check fails, the
summary is printed and the command then exits non-zero.

| Field | Type | Meaning | Left out when |
|---|---|---|---|
| `config_path` | string | the file that was rewritten | never |
| `backup_path` | string | the copy of the file made before the change | `--no-backup` is set |
| `total_secrets` | number | all secret URIs found, including `file://` | never |
| `resolved` | number | the secrets whose value was read | never |
| `stored_in_kms` | number | the values the KMS key encrypted; the KMS does not keep them | never |
| `verified` | number | the entries for which the KMS key then encrypted a test value | never |
| `failed` | number | the failures in all steps together | never |
| `skipped_already_kms` | number | the URIs that were already `kms://` | never |
| `success` | boolean | `true` when `failed` is 0 | never |

```json
{
  "config_path": "bootstrap.yaml",
  "backup_path": "bootstrap.20260115-093000.backup.yaml",
  "total_secrets": 3,
  "resolved": 2,
  "stored_in_kms": 2,
  "verified": 2,
  "failed": 0,
  "skipped_already_kms": 1,
  "success": true
}
```

---

## 8. Related

- [architecture.md](architecture.md) · [engineering.md](engineering.md) · [api.md](api.md) · [user.md](user.md)
- [`docs/daemon/cli.md`](../daemon/cli.md) §2 — the persistent flag set
- [`docs/kms/cli.md`](../kms/cli.md) — the KMS verbs
