# Virtual TPM — CLI

> **Status: NORMATIVE** · Scope: `platformctl vtpm` · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.
> The commands are in `pkg/cli/commands/vtpm/`.

---

## 1. Command group

```
platformctl vtpm             vTPM bundle management operations
platformctl vtpm template    Manage vTPM templates
platformctl vtpm pcr         PCR (Platform Configuration Register) operations
```

**The runtime verbs take `--bundle-id`, not a positional argument** —
`start`, `stop`, `is-running`, `quote`, `seal`, `unseal`, `pcr extend` and
`pcr read`. `info`, `delete` and `export` take a positional `[bundle-id]`, and
`import` a positional `[archive-path]`. Mixing the two up is the most common
mistake here. `create` and `clone` take no id at all: the daemon assigns
`<hostname>-<unix-nanoseconds>` (`pkg/vtpm/service.go` `generateBundleID`) and
the command prints it.

### Global flags

`platformctl` persistent flags (`pkg/cli/commands/root.go`), precedence
**flag > environment > config file > default**:

| Flag | Short | Default | Environment |
|---|---|---|---|
| `--config` | `-c` | platform default | `PLATFORMCTL_CONFIG` |
| `--context` | | current-context | `PLATFORMCTL_CONTEXT` |
| `--transport` | | from context | `PLATFORMCTL_TRANSPORT` |
| `--server` | | from context | `PLATFORMCTL_SERVER` |
| `--server-name` | | | `PLATFORMCTL_SERVER_NAME` |
| `--output` | `-o` | `table` | `PLATFORMCTL_OUTPUT` |
| `--verbose` | `-v` | `false` | |
| `--no-color` | | `false` | `NO_COLOR` |

**`vtpm export` rebinds `-o` to `--output` as a *file path*** while the root
binds `-o` to `--output` as a *format*. Cobra resolves the local flag first, so
inside `vtpm export`, `-o` means the archive path. Use long forms.

**A verb that cannot reach `platformd` fails with `ErrDaemonConnectionRequired`,
which names the setup failure** — a missing context, an unreadable mTLS file, a
refused dial — after the fixed text, and unwraps to it (`errors.Is` / `As`).

---

## 2. Bundles

| Verb | Argument | Purpose |
|---|---|---|
| `create` | — | Create a **pre-assigned** vTPM bundle |
| `clone` | — | Clone a bundle from a template |
| `list` | — | List bundles |
| `info` | `[bundle-id]` | Bundle information |
| `delete` | `[bundle-id]` | Delete a bundle |
| `export` | `[bundle-id]` | Export to an archive |
| `import` | `[archive-path]` | Import from an archive |
| `start` / `stop` / `is-running` | `--bundle-id` | swtpm daemon lifecycle |

**`create`**

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--hostname` | string | | Hostname for the VM (**required**) |
| `--secure-boot` | bool | **`true`** | Generate and enroll Secure Boot keys |
| `--ek-algorithm` | string | `RSA` | `RSA` or `ECC`, any case; anything else is rejected |
| `--template-id` | string | | Accepted; the bundle is not based on the template. Use `clone` |
| `--label` | string array | | `key=value`, repeatable |

**`--secure-boot` defaults to `true`** here — unlike `compute create`, where
`--secure-boot` defaults to false. Secure Boot key enrollment happens at bundle
generation and is part of the vTPM's initial state; it is not applied later.

**`--hostname` is required** because a bundle is bound to a host — that is what
"pre-assigned" means.

**`clone`**

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--template` | string | | Template to clone (**required**) |
| `--hostname` | string | | Hostname for the VM (**required**) |
| `--label` | string array | | `key=value`, repeatable |

**`list`**

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--mode` | string | | `template` or `pre-assigned` |
| `--limit` | int32 | `0` | Maximum number of bundles; `0` is no limit |
| `--offset` | int32 | `0` | Number of bundles to skip |

**`info`** and **`import`** have no flags of their own.

**`delete`**

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--force`, `-f` | bool | `false` | Skip the confirmation prompt |

A running bundle is stopped before it is deleted.

**`export`**

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--output`, `-o` | string | `bundle-{id}.vtpm.tar.gz` | Archive to write |
| `--overwrite` | bool | `false` | Replace an existing file |

A new archive has mode 0600. Without `--overwrite` an existing file is refused,
also one that appears while the export runs. With it, the archive keeps the
owner, group and mode of the file it replaces. The archive reaches the output
path only when it is complete, so an export that the daemon refuses leaves an
existing file as it was. A symbolic link at the output path is followed. A device
or a pipe is written to directly, and needs `--overwrite` because it exists.

A running bundle can be exported, but the archive can hold an older TPM state
than the one in use. Stop it first.

**`start`**, **`stop`**, **`is-running`**

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--bundle-id` | string | | Bundle to act on (**required**) |

```bash
platformctl vtpm create --hostname web-01 --ek-algorithm ECC   # prints the id; below it is web-01-tpm
platformctl vtpm clone --template uefi-sb-ecc --hostname web-02 --label env=prod
platformctl vtpm list --mode pre-assigned
platformctl vtpm info web-01-tpm
platformctl vtpm start --bundle-id web-01-tpm
platformctl vtpm is-running --bundle-id web-01-tpm
platformctl vtpm stop --bundle-id web-01-tpm
platformctl vtpm export web-01-tpm --output ./web-01-tpm.tar.gz
platformctl vtpm delete web-01-tpm --force
platformctl vtpm import ./web-01-tpm.tar.gz
```

---

## 3. `platformctl vtpm template`

| Verb | Argument | Purpose |
|---|---|---|
| `create` | — | Create a template |
| `list` | — | List templates |
| `delete` | `[template-id]` | Delete a template |

**`template create`**

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--id` | string | | Template id, a single path element (**required**) |
| `--description` | string | | Free text |
| `--secure-boot` | bool | **`true`** | Generate and enroll Secure Boot keys |
| `--ek-algorithm` | string | `RSA` | `RSA` or `ECC`, any case |

**`template delete`**: `--force` / `-f` (bool, default `false`) skips the
confirmation prompt. `template list` has no flags of its own.

A template is a specification; a bundle is an instance. `vtpm clone --template`
turns one into the other.

```bash
platformctl vtpm template create --id uefi-sb-ecc \
    --description "UEFI Secure Boot, ECC EK" --ek-algorithm ECC
platformctl vtpm template list
platformctl vtpm template delete uefi-sb-ecc --force
```

---

## 4. Runtime operations

| Verb | Flag | Type | Required | Meaning |
|---|---|---|---|---|
| all | `--bundle-id` | string | yes | Bundle to act on; it must be started |
| `quote` | `--nonce` | string | yes | Hex, 1 to 64 bytes |
| `quote` | `--pcrs` | string | yes | Comma-separated, 0-23 |
| `seal` | `--data` | string | yes | Base64 |
| `seal` | `--pcrs` | string | no | Bind the blob to these PCRs |
| `seal` | `--auth-value` | string | no | Password for the blob |
| `unseal` | `--sealed-data` | string | yes | Base64, as `seal` printed it |
| `unseal` | `--auth-value` | string | no | The password given to `seal` |
| `pcr extend` | `--pcr-index` | int32 | yes | 0-23 |
| `pcr extend` | `--data` | string | yes | Hex |
| `pcr read` | `--pcr-index` | int32 | yes | 0-23 |

A quote, a PCR read, a PCR extend and a seal to PCRs all use the SHA-256 bank.

**`quote --nonce` is required and not generated.** Unlike
`platformctl container attest`, which generates one, `vtpm quote` makes you
supply it. A quote without a fresh nonce proves nothing about *when*, so supply
one you generated or one a verifier gave you — never a constant.

**Encoding differs between verbs.** `seal --data` is base64, `pcr extend --data`
is hex, `quote --nonce` is hex, `unseal --sealed-data` is base64. Read the flag
before encoding.

**`--pcrs` on `seal` binds the sealed blob to those PCRs.** Data sealed to PCRs
unseals only while those PCR values still match — that is the point, and it is
also why an unseal that worked yesterday can fail after a firmware update.

**`--auth-value` must match between seal and unseal.** It is a secret; the
warning about shell history applies.

```bash
platformctl vtpm quote --bundle-id web-01-tpm \
    --nonce 9f86d081884c7d659a2feaa0c55ad015 --pcrs 0,1,7
platformctl vtpm seal --bundle-id web-01-tpm --data "$(base64 -w0 secret.bin)" --pcrs 0,7
platformctl vtpm unseal --bundle-id web-01-tpm --sealed-data "$SEALED"
platformctl vtpm pcr extend --bundle-id web-01-tpm --pcr-index 16 --data deadbeef
platformctl vtpm pcr read --bundle-id web-01-tpm --pcr-index 7
```

---

## 5. What the CLI does not cover

| Capability | Reach it with |
|---|---|
| Validate a bundle | REST, gRPC, QUIC, MCP |
| Bundle path / TPM socket path / NVRAM path | REST, gRPC, QUIC, MCP |
| Get vTPM state | QUIC |
| Get a template by id | REST, gRPC, QUIC, MCP |
