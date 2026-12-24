# TPM CLI Usage

> **Status: REFERENCE** · Last verified: 2026-12-23
> The `platformctl tpm` commands, by example. The command tree is
> [cli.md](cli.md).

This document gives worked examples of TPM operations with `platformctl`. The
commands live in `pkg/cli/commands/tpm/` and call the daemon's `TPMService`.

## Command Overview

```
platformctl tpm <command> [options]

Commands:
  info        Get TPM device information
  status      Show TPM provisioning status (keys, certificates, hierarchies)
  provision   Provision the TPM with required keys
  clear       Clear the TPM
  ek          Endorsement Key operations (create, info, certificate, delete)
  srk         Storage Root Key operations (create, info, delete)
  iak         IAK operations
  idevid      IDevID operations
  seal        Seal data to the TPM
  unseal      Unseal data from the TPM
  eventlog    Get the TPM event log
  nvram       NVRAM operations (define, write, read, delete)
  certify     Certify a persistent key with the attestation key
  device      Device attributes (attributes)
  flush       Flush transient contexts from the TPM
```

`install`, `destroy`, `policy`, `extend`, `enroll` and `xkms` are also
registered (`pkg/cli/commands/tpm/tpm.go`) but always return an error; see
[cli.md](cli.md).

## TPM Information

```bash
# TPM information as reported by the daemon
platformctl tpm info

# JSON output: {"info": "...", "version": "2.0", "pcr_banks": ["sha1", "sha256"],
#   "manufacturer": {"name": "IFX", "id": 1229346816, "model": "SLB9670", "firmware_version": "7.85"},
#   "fips_mode": true, "max_nvram_size": 2048, "is_simulator": false}
# "manufacturer" is omitted when the TPM's fixed properties cannot be read.
platformctl tpm info -o json

# Keys, certificates and hierarchies
platformctl tpm status
```

## TPM Provisioning

```bash
# Create the EK, SRK and AK
platformctl tpm provision

# With the owner hierarchy password
platformctl tpm provision --owner-password "$OWNER_PW"
```

| Option                   | Description                    | Default |
|--------------------------|--------------------------------|---------|
| `--create-ek`            | Create the EK                  | true    |
| `--create-srk`           | Create the SRK                 | true    |
| `--create-ak`            | Create the AK                  | true    |
| `--owner-password`       | Owner hierarchy password       | (empty) |
| `--endorsement-password` | Endorsement hierarchy password | (empty) |

The daemon acts on `--owner-password` only: it always creates all three keys.

## Endorsement Key Operations

```bash
# EK information (default handle 0x81010001)
platformctl tpm ek info

# EK certificate
platformctl tpm ek certificate
platformctl tpm ek certificate -o json

# Create the EK
platformctl tpm ek create
```

The daemon builds the EK the `tpm.ek` section configures; `--algorithm` and
`--persistent` do not change it.

## Storage Root Key Operations

```bash
# SRK information (default handle 0x81000001)
platformctl tpm srk info
platformctl tpm srk info -o json

# Create the SSRK
platformctl tpm srk create
```

The daemon builds the SSRK the `tpm.ssrk` section configures, a primary key of
the owner hierarchy; the `srk create` flags do not change it.

## Seal and Unseal

`seal` takes the secret in `--data`; it reads no positional arguments and no
stdin. Objects are named by `--cn`.

```bash
# Seal with a password
platformctl tpm seal --cn my-secret --data "sensitive-data" --password "$PW"

# Seal to PCRs 7 and 9 (sha256 bank)
platformctl tpm seal --cn my-secret --data "sensitive-data" --pcrs 7,9

# Seal a file's contents
platformctl tpm seal --cn tls-private-key --data "$(cat server.key)"

# Unseal: table output prints the data as is
platformctl tpm unseal --cn my-secret > secret.txt
platformctl tpm unseal --cn my-secret --password "$PW"
```

The options are in [Sealing](sealing.md#seal-options). The daemon always seals
under the SSRK and does not act on `--parent`, `--parent-password` or
`--overwrite`; `unseal` also ignores `--pcrs` and `--pcr-bank` and uses the PCRs
recorded when the object was sealed. There is no `seal list` command.

## Event Log

```bash
# Text (default)
platformctl tpm eventlog

# JSON
platformctl tpm eventlog --format json

# The raw log: the command prints it as hex
platformctl tpm eventlog --format binary -o json | jq -r .event_log | xxd -r -p > binary_bios_measurements
```

## Clear TPM

```bash
# Clear the TPM (--owner-password takes the lockout authorization;
# --confirm is required)
platformctl tpm clear --owner-password "$LOCKOUT_PW" --confirm

# Clear through UEFI PPI (bypasses DA lockout, reboots)
platformctl tpm clear --force --confirm
```

**Warning:** Clearing the TPM removes all keys and sealed data permanently.

## Global Options

The `platformctl` root flags (`pkg/cli/commands/root.go`) apply to every TPM
command:

| Option          | Short | Description                          | Env |
|-----------------|-------|--------------------------------------|-----|
| `--config`      | `-c`  | Config file path                     | `PLATFORMCTL_CONFIG` |
| `--context`     |       | Named context                        | `PLATFORMCTL_CONTEXT` |
| `--transport`   |       | Transport override                   | `PLATFORMCTL_TRANSPORT` |
| `--server`      |       | Server address override              | `PLATFORMCTL_SERVER` |
| `--server-name` |       | TLS server name override             | `PLATFORMCTL_SERVER_NAME` |
| `--output`      | `-o`  | Output format (default `table`)      | `PLATFORMCTL_OUTPUT` |
| `--verbose`     | `-v`  | Verbose output                       | |
| `--no-color`    |       | Disable colored output               | `NO_COLOR` |

There are no TPM-wide PIN or password flags; each command takes its own.

## Examples

### Provision and Seal Database Credentials

```bash
# 1. Provision TPM
platformctl tpm provision

# 2. Verify provisioning
platformctl tpm status
platformctl tpm ek info
platformctl tpm srk info

# 3. Seal database credentials
platformctl tpm seal --cn db-credentials --data "postgres://user:pass@localhost/db"

# 4. Unseal for use
DB_URL=$(platformctl tpm unseal --cn db-credentials)
```

### Seal a TLS Private Key

```bash
openssl ecparam -genkey -name prime256v1 -noout -out server.key
platformctl tpm seal --cn tls-private-key --data "$(cat server.key)"

# Later, unseal for use
platformctl tpm unseal --cn tls-private-key > /run/secrets/server.key
chmod 600 /run/secrets/server.key
```

### PCR Values

`platformctl tpm` has no PCR read or quote command. Read PCRs with the
`TPMService.GetPCRs` RPC and quote with `TPMService.Quote`
([Attestation](attestation.md)); `platformctl tpm eventlog` shows the
measurements behind them.

## Error Messages

| Error                  | Cause                    | Solution                     |
|------------------------|--------------------------|------------------------------|
| "TPM service not available" | Daemon has no TPM   | Check `tpm.device` and the device node |
| Authorization failure  | Wrong password           | Correct credentials          |
| Policy failure         | PCR state changed        | Re-seal after update         |
| Lockout                | Too many auth failures   | Wait, or clear the TPM (erases all keys) |

## Related Documentation

- [README](README.md) - TPM module overview
- [Architecture](architecture.md) - TPM integration architecture
- [Sealing](sealing.md) - Detailed sealing documentation
- [Attestation](attestation.md) - Quote operations
- [API Reference](api-reference.md) - index of transports and RPCs

## See Also

- `platformctl --help` - General CLI help
- `platformctl tpm --help` - TPM command help
- `platformctl tpm seal --help` - Seal command help
