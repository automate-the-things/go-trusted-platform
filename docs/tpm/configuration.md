# TPM Configuration

> **Status: REFERENCE** · Last verified: 2026-12-23
> The `tpm:` configuration section and its flags.

This document describes the configuration options for the TPM 2.0 integration in go-trusted-platform.

## Configuration Overview

TPM configuration is specified in the platform configuration file (YAML format). The shipped block is
`configs/platform/templates/single-node/default.yaml` (`tpm:`). There are no global TPM flags or
environment variables; the `platformctl tpm` commands take the per-command flags listed below.

## Configuration File

### Basic TPM Configuration

The `device` and `simulator` keys express the TPM target explicitly and are
resolved by a single platform-wide resolver (`vtpm.ResolveTPMTarget`):

| Configuration | Target | Failure mode |
|---------------|--------|--------------|
| `device: /dev/tpmrm0` (or `/dev/tpm0`) | Real hardware TPM character device | `ErrHardwareTPMUnavailable` if the device is absent — never silently downgrades to a software TPM |
| `device: /path/to/swtpm.sock` (any path ending in `.sock`) | swtpm software TPM over a Unix socket; any other path is treated as a hardware device | `ErrSwtpmSocketUnavailable` if the socket is absent — never silently opens a hardware device |
| `device: auto` (or empty) | Runtime detection: swtpm socket, then `/dev/tpmrm0`, then `/dev/tpm0` | `ErrNoTPMDetected` when nothing is found |
| `simulator: true` | In-process TPM simulator (development only) | Takes precedence over `device` |

```yaml
tpm:
  # TPM target: /dev/tpmrm0 (hardware), /path/to/swtpm.sock (swtpm), or auto (detect)
  device: /dev/tpmrm0

  # Use the in-process TPM simulator (development only; takes precedence over device)
  simulator: false

  # Encrypt TPM command sessions
  encrypt-sessions: false

  # Default hash algorithm
  hash: SHA-256
```

### Key Handle Configuration

Each key type is configured in its own nested section:

```yaml
tpm:
  # Endorsement Key (EK) - manufacturer-certified identity key
  ek:
    handle: 0x81010001
    rsa:
      keysize: 2048

  # Shared Storage Root Key (SSRK) - protects storage hierarchy
  ssrk:
    handle: 0x81000001
    rsa:
      keysize: 2048

  # Initial Attestation Key (IAK) - for remote attestation
  iak:
    handle: 0x81010002
    hash: SHA-256
    signature-algorithm: SHA256-RSA
    rsa:
      keysize: 2048

  # Initial Device ID (IDevID) - device identity certificate
  idevid:
    handle: 0x81020000
    cert-handle: 0x01C90000   # ignored - see "Certificate handles"
    model: control-plane
    serial: tp-cp-01
    hash: SHA-256
    signature-algorithm: SHA256-RSA
    rsa:
      keysize: 2048
```

#### Certificate handles

**`ek.cert-handle`** is the NV index the EK certificate is read from. Set it to
the index the TPM manufacturer wrote the certificate to: `0x01C00002` for an
RSA 2048 EK, `0x01C0000A` for an ECC P256 EK (the Low Range of the TCG EK
Credential Profile v2.1 §2.2.1.4). go-xkms reads the configured index first,
then those two, then the platform certificate store; for an RSA EK it then tries
to download the certificate from the manufacturer's service. Left unset (`0`), the EK certificate is looked up only in the
platform certificate store and NV is never read, so a manufacturer certificate
in NV is not found.

When platformd imports an EK certificate with `ek.cert-handle` set, it reads
`TPM_PT_NV_INDEX_MAX` and `TPM_PT_NV_BUFFER_MAX` from the TPM (TPM 2.0 Part 2
§6.13). A certificate no larger than both goes to NV at `0x01C00002`; a larger
one goes to the platform certificate store, which the read falls back to. The
write limit counts because go-xkms writes the certificate in one
`TPM2_NV_Write` (1024 bytes on the reference simulator). A failed NV write is a startup error
(`EKCertNVWriteError`); it is never moved to the store. With `ek.cert-handle`
unset, the certificate goes to the store.

**`iak.cert-handle` and `idevid.cert-handle` are ignored.** Both are
cleared at startup (`applyCertHandleNVInterim`, `pkg/app/tpm_cert_nv.go`), and the IAK and IDevID certificates are kept in the platform
certificate store instead of TPM NVRAM. A warning naming the ignored handle is
logged at boot.

go-xkms authorizes the identity NV write on the owner hierarchy with an empty
password. A TPM whose owner authorization platformd has set refuses that write
with `TPM_RC_BAD_AUTH`, so the handles are cleared before the certificate is
stored (item 9 of [engineering.md](engineering.md) section 4). Setting either
field has no effect:

- A verifier must **not** assume an identity certificate is in NVRAM because a
  handle is configured.
- The certificate store has no `TPM_PT_NV_INDEX_MAX` limit, so a certificate
  too large for an NV index can be stored.

### PCR Configuration

```yaml
tpm:
  # Platform PCR for measurements
  platform-pcr: 23

  # PCR bank to use
  platform-pcr-bank: sha256

  # PCRs combined into the golden measurement extended into platform-pcr
  golden-pcrs: [7, 9]
```

### Platform SRK Configuration

```yaml
tpm:
  # Platform storage root key for application keys
  platform-srk:
    srk-handle: 0x81000002
    # SRK authorization, generated and kept in the platform KMS
    srk-auth: "kms://tpm/platform-srk/srk-auth?ensure=true&len=32&enc=raw"
    platform-policy: true       # Bind to platform PCR state
```

## Full Configuration Example

```yaml
# Platform TPM configuration
tpm:
  # Device configuration
  device: /dev/tpmrm0
  simulator: false
  encrypt-sessions: false
  hash: SHA-256

  # Endorsement Key (EK) - manufacturer-certified identity key
  ek:
    handle: 0x81010001
    rsa:
      keysize: 2048

  # Shared Storage Root Key (SSRK) - protects storage hierarchy
  ssrk:
    handle: 0x81000001
    rsa:
      keysize: 2048

  # Initial Attestation Key (IAK) - for remote attestation
  iak:
    handle: 0x81010002
    hash: SHA-256
    signature-algorithm: SHA256-RSA
    rsa:
      keysize: 2048

  # Initial Device ID (IDevID) - device identity certificate
  idevid:
    handle: 0x81020000
    cert-handle: 0x01C90000   # ignored - see "Certificate handles"
    model: control-plane
    serial: tp-cp-01
    hash: SHA-256
    signature-algorithm: SHA256-RSA
    rsa:
      keysize: 2048

  # PCR configuration
  platform-pcr: 23
  platform-pcr-bank: sha256
  golden-pcrs: [7, 9]

  # Platform storage root key for application keys
  platform-srk:
    srk-handle: 0x81000002
    srk-auth: "kms://tpm/platform-srk/srk-auth?ensure=true&len=32&enc=raw"
    platform-policy: true
```

## Key Reference

Every key the `tpm:` section reads (`xkmssdk.TPMConfig`, re-exported from
go-xkms `pkg/tpm2`). A key not in this list is ignored without a warning.

| Key | Type | Notes |
|-----|------|-------|
| `device` | string | See "Basic TPM Configuration" |
| `simulator` | bool | In-process simulator; wins over `device` |
| `encrypt-sessions` | bool | Encrypt TPM command sessions |
| `hash` | string | Default hash algorithm, e.g. `SHA-256` |
| `lockout-auth` | string | Lockout hierarchy authorization |
| `identity-provisioning` | string | go-xkms setting; no shipped template sets it |
| `file-integrity` | list of strings | go-xkms setting; the first-boot, boot-command and VPN-agent TPM openers clear it |
| `golden-pcrs` | list of ints | PCRs combined into the golden measurement that is extended into `platform-pcr` |
| `platform-pcr` | int | PCR extended with platform measurements |
| `platform-pcr-bank` | string | PCR bank of `platform-pcr`, e.g. `sha256` |
| `command-address`, `platform-address`, `device-string` | string | go-xkms transport settings; no shipped template sets them |
| `ek.*`, `ssrk.*`, `iak.*`, `idevid.*` | object | Common keys: `handle`, `cn`, `debug`, `password`, `algorithm`, `rsa.keysize`, `ecc.curve` |
| `ek.cert-handle`, `ek.hierarchy-auth`, `ek.platform-policy` | uint32 / string / bool | EK only |
| `ssrk.hierarchy-auth` | string | Owner hierarchy authorization (SSRK only) |
| `iak.cert-handle`, `iak.hash`, `iak.signature-algorithm`, `iak.platform-policy` | | IAK only; `cert-handle` is ignored (below) |
| `idevid.cert-handle`, `idevid.hash`, `idevid.signature-algorithm`, `idevid.platform-policy`, `idevid.manufacturer`, `idevid.model`, `idevid.serial`, `idevid.version`, `idevid.pad` | | IDevID only; `cert-handle` is ignored (below) |
| `platform-srk.srk-handle`, `platform-srk.srk-auth`, `platform-srk.platform-policy`, `platform-srk.cn` | | Platform SRK |

The RSA key size key is `rsa.keysize`, not `rsa.size`, and `ek` and `ssrk` have
no `hash` or (for `ssrk`) `platform-policy` key. `entropy` is not read either:
setting it does not make the TPM the entropy source.

## Command-Line Flags

From `pkg/cli/commands/tpm/`.

### `tpm provision`

| Flag | Description | Default |
|------|-------------|---------|
| `--create-ek` | Create the EK | `true` |
| `--create-srk` | Create the SRK | `true` |
| `--create-ak` | Create the AK | `true` |
| `--owner-password` | Owner hierarchy password | - |
| `--endorsement-password` | Endorsement hierarchy password | - |

The daemon acts on `--owner-password` only. It always creates the EK, the SRK
and the attestation key; the other flags are accepted and ignored.

### `tpm ek create` / `tpm srk create`

| Flag | Description | Default |
|------|-------------|---------|
| `--algorithm` | `RSA-2048`, `RSA-3072`, `ECDSA-P256` or `ECDSA-P384` | `RSA-2048` |
| `--persistent` | Make the key persistent at the configured `tpm.ek.handle` / `tpm.ssrk.handle` | `true` |
| `--parent` | (`srk create` only) parent handle | `0x81010001` |
| `--parent-password` | (`srk create` only) parent password | - |

The daemon ignores these flags. It builds the key the `tpm.ek` or `tpm.ssrk`
section configures and makes it persistent at that section's `handle`.

### `tpm seal` / `tpm unseal`

| Flag | Description | Default |
|------|-------------|---------|
| `--cn` | Common name of the sealed object (required) | - |
| `--data` | (`seal` only) data to seal | - |
| `--password` | Sealed object password | - |
| `--parent` | Parent key handle | `0x81000001` |
| `--parent-password` | Parent key password | - |
| `--pcrs` | PCR indices to bind to (comma-separated) | - |
| `--pcr-bank` | `sha1`, `sha256`, `sha384` or `sha512` | `sha256` |
| `--overwrite` | (`seal` only) overwrite existing sealed data | `false` |

The daemon ignores `--parent`, `--parent-password` and `--overwrite`, and
`unseal` also ignores `--pcrs` and `--pcr-bank`: the policy stored with the
sealed object decides which PCRs must match.

### `tpm clear`

| Flag | Description | Default |
|------|-------------|---------|
| `--owner-password` | Lockout hierarchy authorization | - |
| `--confirm` | Required; without it the command only warns | `false` |
| `--force` | Clear through UEFI PPI (bypasses DA lockout, reboots) | `false` |
| `--device` | TPM device path | `/dev/tpm0` |

## PCR Reference

### PCR Index Assignments

| PCR | Measured By | Contents |
|-----|-------------|----------|
| 0 | Firmware | Core UEFI code |
| 1 | Firmware | UEFI configuration |
| 2 | Firmware | Option ROM code |
| 3 | Firmware | Option ROM configuration |
| 4 | Firmware | MBR/Boot loader |
| 5 | Firmware | GPT/Partition table |
| 6 | Firmware | Resume from S4/S5 |
| 7 | Firmware | Secure Boot state |
| 8 | GRUB | Kernel command line |
| 9 | GRUB/Kernel | Kernel and initrd |
| 10 | IMA | Runtime file measurements |
| 11 | systemd-stub | UKI components |
| 12 | systemd-stub | Kernel parameters |
| 13 | systemd-stub | System extensions |
| 14 | shim | MOK certificates |
| 15 | systemd | Root FS encryption key |

### Recommended PCR Policies

| Use Case | PCRs | Description |
|----------|------|-------------|
| Boot Integrity | 0, 1, 2, 3, 7 | Firmware and Secure Boot |
| Kernel Integrity | 7, 8, 9 | Secure Boot + Kernel |
| UKI Integrity | 7, 11 | Unified Kernel Image |
| Full Integrity | 0-3, 7-9, 11 | Complete boot chain |

## Handle Allocation

### Default Handles

| Handle | Key Type | Description |
|--------|----------|-------------|
| 0x81010001 | EK | Endorsement Key (RSA) |
| 0x81010002 | AK/IAK | Attestation Key |
| 0x81000001 | SSRK | Shared Storage Root Key (`tpm.ssrk.handle`) |
| 0x81000002 | Platform SRK | Application key parent (`tpm.platform-srk.srk-handle`) |
| 0x81020000 | IDevID | Device Identity Key |
| 0x81010102 | LDevID | Default handle of a Local Device ID, a child of the Platform SRK |

## Software TPM Configuration

### swtpm for Development

```yaml
tpm:
  # A socket path selects swtpm; simulator: true would take precedence
  simulator: false
  device: /tmp/swtpm/swtpm.sock   # must end in .sock to select swtpm
```

swtpm itself is started outside the platform; there is no `tpm.swtpm` key.
The platform connects to the swtpm **server** (command) socket.

### Starting swtpm

```bash
# Create state directory
mkdir -p /tmp/swtpm

# Start swtpm
swtpm socket --tpm2 \
  --tpmstate dir=/tmp/swtpm \
  --server type=unixio,path=/tmp/swtpm/swtpm.sock \
  --ctrl type=unixio,path=/tmp/swtpm/swtpm.sock.ctrl \
  --flags startup-clear,not-need-init
```

### QEMU Integration

A guest's vTPM uses its own swtpm instance, started with `--ctrl` only:

```bash
# swtpm for the guest (control channel only; QEMU passes the data channel)
swtpm socket --tpmstate dir=/tmp/vm-tpm --ctrl type=unixio,path=/tmp/vm-tpm/swtpm-sock --tpm2

# Start QEMU with vTPM
qemu-system-x86_64 \
  -chardev socket,id=chrtpm,path=/tmp/vm-tpm/swtpm-sock \
  -tpmdev emulator,id=tpm0,chardev=chrtpm \
  -device tpm-tis,tpmdev=tpm0 \
  ...
```

## Troubleshooting

### Common Issues

| Issue | Cause | Solution |
|-------|-------|----------|
| The TPM is not found | No TPM device | Check /dev/tpmrm0 exists |
| Permission denied on the device | Insufficient permissions | Add user to tss group |
| The TPM is in lockout | Too many authorization failures | Wait for the lockout to end, or clear the TPM (erases all keys) |
| `IAK already exists` | The daemon creates an IAK at start-up | Read it with `platformctl tpm iak info` |

### Verify TPM Access

```bash
# Check TPM device
ls -la /dev/tpmrm0

# Check TPM group membership
groups $(whoami)

# Add user to tss group
sudo usermod -aG tss $(whoami)
```

### Clear the TPM

Clearing erases every key and sealed object in the TPM.

```bash
# Clear the TPM (requires the lockout authorization)
platformctl tpm clear --owner-password <lockout-password> --confirm

# Clear through the UEFI Physical Presence Interface (reboots)
platformctl tpm clear --force --confirm
```

## Security Recommendations

### Production Configuration

```yaml
tpm:
  # Use hardware TPM
  device: /dev/tpmrm0
  simulator: false

  # Encrypt TPM command sessions
  encrypt-sessions: true

  # PCR configuration
  platform-pcr: 23
  platform-pcr-bank: sha256
  golden-pcrs: [7, 9]

  # Platform SRK with platform policy
  platform-srk:
    srk-handle: 0x81000002
    srk-auth: "kms://tpm/platform-srk/srk-auth?ensure=true&len=32&enc=raw"
    platform-policy: true
```

### Key Storage

- Store EK and SRK as persistent keys
- Use PCR policies for sealed objects

### Access Control

- Restrict /dev/tpmrm0 access via udev rules
- Use hierarchy passwords

## Provisioning

### Provisioning Steps

1. **Check TPM Availability**
   ```bash
   platformctl tpm info
   ```

2. **Provision TPM with Platform Keys**
   ```bash
   platformctl tpm provision
   ```

3. **Verify Key Hierarchy**
   ```bash
   platformctl tpm ek info
   platformctl tpm srk info
   ```

## Related Documentation

- [README](README.md) - TPM module overview
- [Architecture](architecture.md) - TPM integration architecture
- [CLI Usage](cli-usage.md) - Command-line reference
- [Sealing](sealing.md) - PCR-based data protection
- [Attestation](attestation.md) - Quote operations
- [PCRs](pcrs.md) - Platform Configuration Register reference
- [Security](security.md) - Security considerations and CVEs

## References

### TCG Specifications

- [TCG TPM 2.0 Provisioning Guidance](https://trustedcomputinggroup.org/wp-content/uploads/TCG-TPM-v2.0-Provisioning-Guidance-Published-v1r1.pdf)
- [TPM 2.0 Keys for Device Identity and Attestation](https://trustedcomputinggroup.org/wp-content/uploads/TPM-2p0-Keys-for-Device-Identity-and-Attestation_v1_r12_pub10082021.pdf)
- [TCG OID Registry](https://trustedcomputinggroup.org/wp-content/uploads/TCG-OID-Registry-Version-1.00-Revision-0.74_10July24.pdf)

### Standards

- [OPC UA Device Onboarding](https://reference.opcfoundation.org/Onboarding/v105/docs/5.1)
- [ACME Device Attestation Draft](https://datatracker.ietf.org/doc/html/draft-acme-device-attest-03)
