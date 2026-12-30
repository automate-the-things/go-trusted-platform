# LUKS Key-Slot Management — CLI

> **Status: NORMATIVE** · Scope: `platformctl luks` · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

---

## 1. Read this before anything else

Each verb runs its local checks (root, flags, device detection) and then
calls the daemon through `platform.Client.LUKS()` on the selected transport.
platformd answers from the go-luks2 backend its startup wires
([engineering.md](engineering.md) §6); when platformd itself does not run as
root, a verb that changes a keyslot is refused with *root required*.

---

## 2. Command group

```
platformctl luks
    status             Show LUKS volume status
    list-slots         List active keyslots with backend type
    info               Full LUKS2 header: JSON metadata, keyslots, segments
    enroll-passphrase  Add a passphrase keyslot
    enroll-fido2       Add a FIDO2 keyslot (hmac-secret extension)
    enroll-tpm         Add a TPM2-sealed keyslot
    enroll-recovery    Generate and enroll a recovery key
    remove-key         Remove a keyslot (destructive)
    test-unlock        Check a keyslot
    change-passphrase  Replace the passphrase on a slot
```

The CLI enrolls four kinds of keyslot: passphrase, FIDO2, TPM and recovery key.

### Global flags

The `platformctl` persistent flags apply: `--config`/`-c`, `--context`,
`--transport`, `--server`, `--server-name`, `--output`/`-o`, `--verbose`/`-v`,
`--no-color`. See [`docs/kms/cli.md`](../kms/cli.md) §2 for their defaults
and environment variables.

**`enroll-recovery` writes the recovery key to `--key-file`**; the global
`--output`/`-o` selects its output format like every other verb.

### Local versus remote

LUKS operations act on a block device on the daemon's host. The CLI, however,
runs two checks **on the CLI's own host**, before any transport is used:

- **root:** every verb exits with `luks: this command must be run as root`
  unless the CLI's effective UID is 0;
- **device auto-detection:** when `--device` is omitted the CLI probes its own
  host's disks (§3).

Against a remote `--server`, pass `--device` explicitly.

---

## 3. Device auto-detection

Every verb takes `--device`. When it is empty, the CLI probes, in order:

```
/dev/vda3  /dev/vda2  /dev/sda3  /dev/sda2  /dev/nvme0n1p3  /dev/nvme0n1p2
```

The first path that exists and carries a LUKS header wins. If none does, the
verb exits with
`luks: could not auto-detect LUKS device; please specify with --device`.

---

## 4. Verbs

All flags are optional to cobra; the run function enforces the required values.
Every verb checks root first, then its flags, then resolves the device (§3).

### `luks status`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--device` | string | auto-detect | no |

Output: `device`, `is_luks`, `version`, `uuid`, `label`, `cipher`,
`active_slots`.

```
platformctl luks status --device /dev/<device>
```

### `luks list-slots`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--device` | string | auto-detect | no |

Output: `device`, `slots[]` of `slot`, `type` (`passphrase`, `fido2`, `tpm`,
`recovery`), `key_size` (bytes), `priority`.

A slot added by `enroll-recovery` is listed as `passphrase`: the enrollment
writes no token that marks it as a recovery slot. Note the slot number that
`enroll-recovery` prints.

```
platformctl luks list-slots --device /dev/<device>
```

### `luks info`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--device` | string | auto-detect | no |

Output: `device`, `uuid`, `label`, `version`, `cipher`, `key_size` (the
volume key, in bits), `sector_size`, `slots[]`, `metadata_json` (the parsed
LUKS2 header metadata, as JSON).

```
platformctl luks info --device /dev/<device> -o json
```

### `luks enroll-passphrase`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--device` | string | auto-detect | no |
| `--existing-passphrase` | string | | yes |
| `--new-passphrase` | string | | yes |

Output: `slot`, the new keyslot.

```
platformctl luks enroll-passphrase --device /dev/<device> \
    --existing-passphrase '<existing>' --new-passphrase '<new>'
```

### `luks enroll-fido2`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--device` | string | auto-detect | no |
| `--existing-passphrase` | string | | yes |
| `--credential-id` | string | | yes |
| `--require-pin` | bool | `false` | no |
| `--require-uv` | bool | `false` | no |

Output: `slot`, `token_id`.

`--require-pin` is refused by the daemon (`ErrLUKSFIDO2PINUnsupported`, an
invalid-request error) and nothing is written: the SDK's FIDO2 handler has no
PIN support. Use `--require-uv`. `--credential-id` accepts hex, base64
(padded or not) or unpadded base64url.

```
platformctl luks enroll-fido2 --device /dev/<device> \
    --existing-passphrase '<existing>' --credential-id '<base64url-id>' --require-uv
```

### `luks enroll-tpm`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--device` | string | auto-detect | no |
| `--existing-passphrase` | string | | yes |
| `--pcrs` | int32 list, comma-separated | none | no |
| `--handle` | string, hex persistent handle | empty: the daemon uses `0x81000001` | no |

`--handle` names the existing TPM key the new secret is sealed under (the
sealing parent), not a place to store it. `--pcrs` binds the slot to the values
these PCRs of the SHA-256 bank have at enrollment; without it the slot is not
bound to any PCR, and the TPM opens it whatever was booted. Each index is 0 to
23 and is given once; the CLI refuses any other list with `ErrInvalidPCR` and
sends no request, and the daemon refuses it with `ErrLUKSPCRInvalid`.

Output: `slot`, `token_id`.

```
platformctl luks enroll-tpm --device /dev/<device> \
    --existing-passphrase '<existing>' --pcrs 7,9 --handle 0x81000001
```

### `luks enroll-recovery`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--device` | string | auto-detect | no |
| `--existing-passphrase` | string | | yes |
| `--key-file` | string, file path | | yes |

When the response carries a key, the CLI writes it to `--key-file` and then
prints the response — **including `recovery_key`** — to standard output. A file
the CLI creates has mode `0600`; an existing file is overwritten and keeps its
own mode, so name a file that does not exist.

The keyslot is already enrolled when the file is written. If the write fails,
the command ends with `ErrRecoveryKeyWrite` and does not print the key: remove
that keyslot and enroll again.

Output: `slot`, `recovery_key`.

```
platformctl luks enroll-recovery --device /dev/<device> \
    --existing-passphrase '<existing>' --key-file ./recovery.key
```

### `luks remove-key`

Destructive: the keyslot is wiped. Without `--confirm` the CLI refuses with
`ErrConfirmRequired` and sends no request. The last usable keyslot of a volume
cannot be removed.

| Flag | Type | Default | Required |
|---|---|---|---|
| `--device` | string | auto-detect | no |
| `--slot` | int32, `0`–`31` | `-1` (unset) | yes |
| `--confirm` | bool | `false` | yes |

Output: `removed`.

```
platformctl luks remove-key --device /dev/<device> --slot 3 --confirm
```

### `luks test-unlock`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--device` | string | auto-detect | no |
| `--slot` | int32, `0`–`31` | `-1` (unset) | yes |

Output: `unlocked`. The request carries no credential; the backend reports
`true` when the slot exists ([engineering.md](engineering.md) §3).

```
platformctl luks test-unlock --device /dev/<device> --slot 3
```

### `luks change-passphrase`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--device` | string | auto-detect | no |
| `--slot` | int32, `0`–`31` | `-1` (unset) | yes |
| `--old-passphrase` | string | | yes |
| `--new-passphrase` | string | | yes |

Output: `changed`. The slot keeps its number and its KDF type. On a host in
FIPS mode the change is refused when that KDF is not approved
([engineering.md](engineering.md) §2.4).

```
platformctl luks change-passphrase --device /dev/<device> --slot 0 \
    --old-passphrase '<old>' --new-passphrase '<new>'
```

### Validation errors (`pkg/cli/commands/luks/errors.go`)

| Error | Message |
|---|---|
| `ErrRootRequired` | `luks: this command must be run as root` |
| `ErrDeviceAutoDetectFailed` | `luks: could not auto-detect LUKS device; please specify with --device` |
| `ErrExistingPassphraseRequired` | `luks: --existing-passphrase is required` |
| `ErrNewPassphraseRequired` | `luks: --new-passphrase is required` |
| `ErrOldPassphraseRequired` | `luks: --old-passphrase is required` |
| `ErrCredentialIDRequired` | `luks: --credential-id is required` |
| `ErrOutputPathRequired` | `luks: --key-file is required for enroll-recovery` |
| `ErrSlotRequired` | `luks: --slot is required` (missing or negative) |
| `ErrInvalidSlot` | `luks: invalid --slot <n> (must be 0-31)` |
| `ErrInvalidPCR` | `luks: invalid --pcrs: <n> (must be 0-23)` or `luks: invalid --pcrs: <n> is given twice` |
| `ErrConfirmRequired` | `luks: remove-key is destructive; pass --confirm to proceed` |
| `ErrRecoveryKeyWrite` | `luks: failed to write recovery key to <path>: <cause>` |

---

## 5. Exit codes

`0` on success. `1` on any error, with `Error: <message>` on standard error
(`cmd/platformctl/main.go`). There are no verb-specific exit codes.

---

## 6. Security notes

Passphrases are command-line flags, so they are visible in the CLI host's
process table and shell history. Clear shell history after use, and run these
verbs only on a host you control.
