# Command Line — names shared with the clients below

> **Status: NORMATIVE** · Scope: the command names `platformctl` shares with `quicbaas`, `xkmsctl` and `qrdb` · Last verified: 2026-12-31
> Conflicts with this document are defects. Fix them here first.
> Global flags, the command tree and each group's own page: [daemon/cli.md](../daemon/cli.md).

---

The platform is built on go-quicbaas, go-xkms and go-qrdb, and each has a
command-line client of its own: `quicbaas`, `xkmsctl` and `qrdb`. Some of their
command names are also names in `platformctl`.

`platformctl` runs its own command for every one of these names. It holds no
command of a lower client, so what you know of `quicbaas kms key generate` does
not carry over to `platformctl kms key generate` without a look at its `--help`.

## 1. The same name, another meaning

| Name | In `platformctl` | In the lower client | Name planned here |
|---|---|---|---|
| `registry` | The image registry: push, pull, list, inspect, delete, status | `quicbaas`: the service registry | `image` |
| `acme renew` | Renews a certificate as a client of an ACME server | `quicbaas`: the server's side | `acme client renew` |
| `tpm policy` | The platform's register policy | `xkmsctl`: named policies | `tpm platform-policy` |
| `piv import` | Puts a private key into a slot | `xkmsctl`: puts a certificate into a slot | `piv import-key` |

The planned names do not exist yet. Use the names in the first column.

## 2. The same thing, another name

| In `platformctl` | In the lower client |
|---|---|
| `kms secrets` | `quicbaas secrets` |
| `kms crypto` | `quicbaas crypto` |
| `kms dek` | `qrdb dek` |
| `objectstorage` | `quicbaas object` |
| `messaging` | `quicbaas msg` |
| `scheduler <verb>`, except `status` | `quicbaas scheduler job <verb>` |
| `health` | `qrdb admin health` |

## 3. The same name and meaning

`admin`, `attestation`, `auth`, `barrier`, `bootstrap`, `ca`, `cache`,
`ceremony`, `credential`, `fido2`, `iam`, `init`, `kms`, `piv`, `status`,
`tenant` and `version` serve the same purpose on both sides. Each side has verbs
and flags the other has not; of `admin` and `attestation` only the group name is
shared, no verb.

## 4. What `platformctl` has and the lower command has not

The full list, command by command, is
[report.golden](../../pkg/cli/commands/testdata/lower/report.golden). In short:

| Commands | Missing below |
|---|---|
| `auth factor relabel` and `remove`, `cache config`, `ceremony claim-cert` and `claim-share`, `credential list`, `kms crypto datakey`, `scheduler delete` | Nothing |
| `bootstrap auto`, `dane`, `noise`, `spki` | Nothing in `quicbaas` and `qrdb`; in `xkmsctl` the last three are groups |
| `bootstrap direct` | The flags that save the bundle or install it as trusted |
| `auth login` | Most sign-in flags in `xkmsctl` and `qrdb`; `--reader` and `--rp-id` in `quicbaas` |
| `barrier` | The PINs as flags, and JSON output of `init`, `seal` and `unseal` |
| `ca` | Names, usages and validity of the certificate as flags, the filters of `list`, and most output fields |
| `iam` | Pages in lists, most fields as flags of `create` and `update`; the tenant is an argument here and a flag below |
| `kms key`, `kms crypto` | Input from a file, the key's name as a flag, and other defaults |
| `kms secrets` | The secret's `name` in the output, `get --version` |
| `objectstorage` | Placement and retention flags of `put`, `list --tags`; the bucket is part of the argument below |
| `messaging` | The payload as an argument, `--dedup-key`, `--message-id`, `--metadata`, `--codec` |
| `scheduler` | Limits and owners as flags, times and counts in the output |
| `tenant` | Quota flags of `create`, `--force` of `delete`, quotas in the output |
| `fido2`, `piv` | The PIN and slot as flags, and most output fields |

Three things differ in kind:

- `platformctl ca bundle --output` and `ca export-bundle --output` name a file.
  Below, `--output` is the output format.
- `platformctl init` and `tpm policy` are commands. `quicbaas init` and
  `xkmsctl tpm policy` are groups.
- `auth login` and the `iam` and `objectstorage` commands with a `--tenant` flag
  have no default tenant here. In `quicbaas` it is `system`.

The comparison covers arguments, flags, defaults, JSON and YAML output fields
and exit codes. It does not cover tables, other text or the text of errors.
Where an output could not be read from the source, the report says
`not compared`.

## 5. The releases compared

| Client | Release |
|---|---|
| `quicbaas` | go-quicbaas v0.16.182-alpha |
| `xkmsctl` | go-xkms v0.70.194-alpha |
| `qrdb` | go-qrdb v0.59.164-alpha |

These are the releases whose command trees are recorded in
`pkg/cli/commands/testdata/lower/`, not the versions `go.mod` names. Its
`dump.go.txt` tells how to record a newer one.
