# Secure Boot Configuration and Management

> **Status: REFERENCE** · Last verified: 2026-12-27
> Secure Boot key management, module signing and install-time enforcement as built.

## Overview

The Trusted Platform provides **URI-driven Secure Boot key management** from pure Go. Keys are referenced by URI (`kms://` or `file://`), so the same configuration block covers a DB key held in the control plane's KMS, a key pair staged on install media and a key file on the node.

The implementation includes:

- **URI-driven key references** - `kms://` (remote KMS) or `file://` (airgap/dev)
- **Hybrid default placement** - the example configuration places PK/KEK on `store: tpm2` and DB in CP-KMS; the installer itself uses only the PK/KEK certificates
- **Remote signing** - with `resign-mode: remote` and a reachable signer the DB key stays server-side; only digests are sent for signing
- **Kernel module signing** - Compile-time `CONFIG_MODULE_SIG_FORCE` enforcement (separate from UKI signing)
- **Install-time enforcement** - Verify-before-enforce model with Setup Mode verification
- **Native implementation** - Pure Go Authenticode signing, no external tools required

## Configuration Model

### Key Structure

Each Secure Boot key (PK, KEK, DB) is a reference with the following structure:

```yaml
pk:  { cn: "Trusted Platform Secure Boot PK",  store: tpm2,     key-uri: kms://platform/secureboot/pk,  cert-uri: kms://platform/secureboot/pk-cert }
kek: { cn: "Trusted Platform Secure Boot KEK", store: tpm2,     key-uri: kms://platform/secureboot/kek, cert-uri: kms://platform/secureboot/kek-cert }
db:  { cn: "Trusted Platform Secure Boot DB",  store: software, key-uri: kms://platform/secureboot/db,  cert-uri: kms://platform/secureboot/db-cert }
install-db: { cn: "Trusted Platform Secure Boot Installer DB", store: software, key-uri: kms://platform/secureboot/install-db, cert-uri: kms://platform/secureboot/install-db-cert }
```

Two keys sign images, and what is signed picks the key:

| Key | Signs | Enrolled on |
|-----|-------|-------------|
| `db` | Images that run: a node's own image, the image a diskless node is served, iPXE | Every machine |
| `install-db` | The installer: the boot image and boot loader of its medium, and the kernel a machine with a disk installs from over the network | A machine with a disk |

A diskless node never boots an installer, so it does not trust one. The two
keys must differ. A netboot media set that can serve a diskless node holds the
kernel twice, one signed with each key, and the boot server picks the file by
the node's boot model. A build that needs the installer's key and has none stops.
An `install-db` key in a KMS needs its `cert-uri`.

Each key reference contains:

| Field | Description |
|-------|-------------|
| `key-uri` | URI of the private key: `kms://<ref>` (remote KMS) or `file://<path>` (key file) |
| `cert-uri` | URI of the companion certificate, in the same two schemes. A `kms://` reference can pin the certificate: `kms://<ref>#sha256=<fingerprint>` refuses any other certificate. If it is empty for the DB key, a `file://` key uses `DB.crt` beside the key file, and a `kms://` key is looked up by its key ID. |
| `store` | Backend that holds the key material (`tpm2`, `software`, etc.). See [Backend Selection](#backend-selection). |
| `cn` | Common Name of the key. It names the key only: the DB certificate the installer generates has the fixed name `Trusted Platform Secure Boot DB - <hostname>`. |

The block also inlines the platform's common key settings (`KeyConfig`,
`pkg/common/keyconfig.go`): `algorithm`, `signature-algorithm`, `hash`,
`rsa.keysize`, `ecc.curve`, `aes.keysize`, `aes.nonce-size`, `password`,
`password-cache.enabled`, `password-cache.ttl` (seconds), `platform-policy`,
`exportable` and `debug`. A DB key generated on the node does not use them: it
is always RSA 2048 with a certificate valid for 10 years. They are still
parsed, so leave them out unless a value is needed: on the DB key, a value
that cannot be parsed stops remote signing.

### URI Scheme Reference

| Scheme | Example | Purpose | Key Residency |
|--------|---------|---------|----------------|
| `kms://` | `kms://platform/secureboot/db` | Remote KMS backend (canonical for production). The `store` field picks the backend. | Server-side (never leaves KMS during signing) |
| `file://` | `file:///etc/secureboot/db.key` | Airgap/dev mode: key material on disk. Use only in isolated environments. | On-disk (dev/recovery only) |

`key-uri` and `cert-uri` accept only `kms://` and `file://`; any other scheme
fails validation (`validSecureBootURI`, `pkg/installer/types.go`). `idevid://`
is a config-secret scheme (`pkg/config/secrets`), not a key reference.

### Backend Selection

Backend selection is **not** controlled by the URI scheme. Instead, the inlined `store` field determines how the KMS backend routes key operations:

- `store: tpm2` → TPM 2.0 backend
- `store: software` → Software backend
- `store: pkcs11` → PKCS#11 HSM
- `store: awskms`, `azurekv`, `gcpkms`, `vault` → cloud KMS / Vault
- `store: file` → on-disk key

These are the `pkg/secureboot` backend types. At install time `store` is read
only for the DB key, to pick the backend when the DB key is generated on the
node (default `software`, `pkg/installer/installer.go`). Generation on the node
works only with `software` and `file`. With any other backend it fails, and the
installer logs a warning and leaves the UKI unsigned.

The URI scheme (`kms://` vs `file://`) only distinguishes **remote KMS resolution** from **on-disk key material**.

### Resign Mode

The `resign-mode` field controls how database key signing is performed:

| Mode | Behavior | When to use |
|------|----------|-------------|
| `remote` (default) | DB key stays server-side. Only the Authenticode digest of the UKI is sent to the KMS for signing. | Production: with a remote signer configured and reachable at install, the DB key stays in the KMS (`resolveSecureBootSigner`). |
| `local` | The DB key is read from a `file://` `key-uri` on the node, or generated on the node. | Development, airgap nodes, or when KMS is not accessible. |

At install the signer is resolved in this order (`resolveSecureBootSigner`,
`pkg/installer/installer.go`). A step that fails logs a warning and the next
one is tried:

1. A `file://` DB key, whatever the mode. With no DB `key-uri`, the installer
   looks for `secure-boot-keys/DB.key` and `DB.crt` on the install media.
2. In `remote` mode, the control plane, when `platformctl install system` was
   given a server URL (`--provision-server-url`), EAB credentials (`--eab-kid`,
   `--eab-hmac`) and a device identifier (`--ek-serial` or `--mac`).
   `--ek-cert` and `--ca-bundle` are optional.
3. A PK, KEK and DB key set generated on the node. The files go to
   `/etc/trusted-platform/secure-boot` on the installed system, or to the
   directory a `file://` DB key names.

So `remote` does not by itself keep the DB key off the node: without a
reachable control plane the installer generates one there. Check the install
log for the signer that was used.

In step 2 the node sends only the digest to the control plane's
`POST /api/v1/provisioning/sign` endpoint, which signs it with the CP-KMS DB key
and returns the signature plus the DB certificate. That request is authenticated
with EAB credentials, a single-use nonce and, for a profile bound to an EK, the
device's EK certificate. This is the same pre-enrollment authentication as config
delivery, so it works before the node has an IDevID. See
[Config Delivery](../provisioning/config-delivery.md#sign-digest-remote-secure-boot-resign).

After a kernel update, `platformctl install uki-rebuild` signs the new UKI. It
uses the node's IDevID and the platform KMS instead of the provisioning
endpoint, or a `file://` DB key, and never generates a key. See the
[CLI page](cli.md).

## Complete Example Configuration

```yaml
secure-boot:
  enabled: true
  enforce: false
  resign-mode: remote
  pk:  { cn: "Trusted Platform Secure Boot PK",  store: tpm2,     key-uri: kms://platform/secureboot/pk,  cert-uri: kms://platform/secureboot/pk-cert }
  kek: { cn: "Trusted Platform Secure Boot KEK", store: tpm2,     key-uri: kms://platform/secureboot/kek, cert-uri: kms://platform/secureboot/kek-cert }
  db:  { cn: "Trusted Platform Secure Boot DB",  store: software, key-uri: kms://platform/secureboot/db,  cert-uri: kms://platform/secureboot/db-cert }
```

### Field Descriptions

- **`enabled`** (bool, optional) - Enables Secure Boot support. If false, UKI signing and enforcement are skipped. Default: false.
- **`enforce`** (bool, optional) - Attempt to transition firmware into enforced Secure Boot mode. Default: false. SAFETY: enforcement only proceeds if the signed UKI verifies against the db certificate AND the firmware is in Setup Mode. Failures of the enforcement step are logged and never abort the install. An unusable `install-db` certificate stops the install before it starts (see [Overview](#overview)).
- **`resign-mode`** (string, optional) - `remote` (default) or `local`. Controls whether DB signing uses remote KMS (digest only) or local key material.
- **`pk`, `kek`, `db`** - Key reference blocks. When `enabled`, `db.key-uri` is required; when `enforce` is set, `pk.key-uri` and `kek.key-uri` are required as well. Every URI must be `kms://` or `file://` (`SecureBootConfig.Validate`, `pkg/installer/types.go`). An unknown `resign-mode` is an error.
- **`install-db`** - Key reference block of the installer's key, in the same form as `db`. It must not name the same key or certificate as `db`. A node uses only its certificate: a `file://` `cert-uri`, otherwise `INSTALL-DB.crt` in the Secure Boot keys directory.
- The installer uses only the PK and KEK **certificates**: a `file://` `cert-uri`, otherwise `PK.crt` / `KEK.crt` in the Secure Boot keys directory. A `kms://` `cert-uri` for PK or KEK is not resolved there, so without those files enforcement is skipped. The PK/KEK `key-uri` is validated but not read. An ISO build does resolve `kms://` certificates and stages them on the media (see [Install-Media Key Staging](#install-media-key-staging-iso-builds)).

## Kernel Module Signing

### Overview

Kernel module signing enforces a **separate trust root** from UEFI Secure Boot. The kernel maintains its own keyring (`.builtin_trusted_keys` / `.secondary_trusted_keys` / `.machine`); a module must be signed by a key present in that keyring to load.

### Compile-Time Enforcement

The production FIPS kernel applies compile-time configuration to enforce module signatures:

| Config Option | Purpose |
|---------------|---------|
| `CONFIG_MODULE_SIG` | Enable kernel module signature support |
| `CONFIG_MODULE_SIG_ALL` | Auto-sign all in-tree modules at build time |
| `CONFIG_MODULE_SIG_SHA256` | Use SHA-256 for module digests |
| `CONFIG_MODULE_SIG_FORCE` | **ENFORCE**: reject any unsigned or untrusted-signed modules at load time |
| `CONFIG_MODULE_SIG_KEY` | Path to the stable module-signing key+cert (production builds only) |

When `CONFIG_MODULE_SIG_FORCE=y`, the kernel **rejects** (`ENOKEY` for an unsigned module) any module that is:

1. Unsigned (no appended signature)
2. Signed with a key not in the kernel's trusted keyring

This enforcement happens **at load time**, before the module code executes. Combined with `CONFIG_MODULE_SIG_ALL`, every in-tree module in the production kernel is signed at build time with a stable platform key, making the module set fully enforced.

### Production vs. Development Builds

**Production builds** (e.g., CI/CD):
- Set `MODULE_SIGNING_KEY=/path/to/stable-key+cert.pem`
- The kernel embeds the public key in `.builtin_trusted_keys`
- Modules signed with this key pass the signature check on every kernel built with it
- Out-of-tree modules can be signed with the same key via `pkg/modulesign`

**Development builds** (e.g., `make -C build/docker/fips-kernel-builder build` without `MODULE_SIGNING_KEY`):
- `MODULE_SIGNING_KEY` unset
- Kernel auto-generates an ephemeral per-build key
- All in-tree modules signed with the ephemeral key
- Development modules load because they're signed with the build's own key
- NOT suitable for multi-build deployments (modules from different builds won't cross-load)

### Stable Module-Signing Key Provisioning

The stable platform module-signing key is generated ONCE per platform by the
operator, stored **outside the repository**, and consumed by the FIPS kernel
build via `CONFIG_MODULE_SIG_KEY`:

```bash
# One-time: generate the key (default: ~/.trusted-platform/secure-boot/module-signing-key.pem)
platformctl iso module-signing-key
# or, from the kernel builder directory:
make -C build/docker/fips-kernel-builder module-key

# Every production kernel build: hand the key to the builder
make -C build/docker/fips-kernel-builder build \
  MODULE_SIGNING_KEY=$HOME/.trusted-platform/secure-boot/module-signing-key.pem
```

The generator (`pkg/secureboot.GenerateModuleSigningKey`) writes a single PEM
bundle — PKCS#8 private key followed by a self-signed certificate carrying the
kernel-required extensions (`CA:FALSE`, `keyUsage=digitalSignature`, SKID/AKID)
— exactly the layout of the kernel's autogenerated `certs/signing_key.pem`.
The build script copies the key into the build container, which is removed after
the build; the key never enters the build context or an image layer.

Rules:

- **Back the key up.** Regenerating it orphans every module signed with the
  old key on already-built kernels; `platformctl iso module-signing-key`
  refuses to overwrite an existing key without `--force`.
- **Never commit the key** or copy it into a Docker build context.
- The same key is the signer for out-of-tree modules via `pkg/modulesign`
  (`pkg/secureboot.LoadModuleSigningKey` loads it back as a `crypto.Signer`).

KMS-residency note: the kernel build itself signs thousands of in-tree
modules (`CONFIG_MODULE_SIG_ALL`) inside a standalone Docker container that
runs before/independently of any platform deployment, so build-time
remote-KMS hash-signing is not applicable here. The production pattern
is this operator-provisioned key file with restricted permissions (0600);
KMS-backed signing remains the model for the UKI DB key (resign-mode
`remote`), which is a per-node, install/update-time operation.

### Out-of-Tree Module Signing

The `pkg/modulesign` package signs out-of-tree kernel modules (`.ko` files) with a detached CMS (PKCS#7) signature in the exact format the kernel's module verifier accepts. The signed module layout is:

```
original_module_bytes || cms_der || module_signature(12B) || magic(28B)
```

Where:
- `cms_der` - Detached CMS SignedData envelope (no embedded certificates)
- `module_signature` - 12-byte `struct module_signature` trailer
- `magic` - 28-byte marker: `"~Module signature appended~\n"`

The kernel's module verifier:
1. Extracts the CMS signature from the file tail
2. Verifies the signature against the module bytes using CMS digest verification
3. Matches the signer (issuer + serial) against the kernel's trusted keyring
4. Rejects the module if the signer is not in the keyring

No per-node re-signing is required for in-tree modules; only out-of-tree `.ko` files need signing via `pkg/modulesign`.

### Kernel Command-Line Note

The kernel does NOT provide a command-line parameter to override `CONFIG_MODULE_SIG_FORCE` at boot. Module signature enforcement is a compile-time decision only. All production boots enforce module signatures; there is no runtime opt-out.

## UEFI Secure Boot

### Signature Chain

```
Firmware (OVMF/UEFI) with Secure Boot enabled
    ↓ verifies UKI signature against enrolled DB certificate
UKI (Unified Kernel Image, signed with DB key)
    ↓ is a single PE/COFF executable containing:
        - Linux kernel
        - Initramfs
        - Kernel command line (embedded, cannot be modified at boot)
        - Other boot components (optional)
```

When Secure Boot is enabled in firmware:

1. Firmware loads the UKI from disk
2. Firmware verifies the Authenticode signature against the enrolled DB certificate
3. Firmware executes the UKI if the signature verifies
4. Firmware refuses to load the UKI if the signature is invalid or missing

The kernel and initramfs cannot be modified at boot because they are embedded in the UKI; the command line is also embedded.

### Signing Implementation

The platform uses native Go Authenticode signing via `pkg/authenticode`. The UKI is signed with the DB key during installation:

```go
import "github.com/jeremyhahn/go-trusted-platform/pkg/authenticode"

// dbSigner is a crypto.Signer: a key file, a generated key or the remote KMS.
// dbCert is the DB certificate, embedded in the UKI signature.
signer, err := authenticode.NewCryptoSigner(ctx, dbSigner, dbCert, logger)

// Sign the UKI into a new file
err = signer.SignFile(ukiPath, signedUKIPath)
```

`SignFile` writes a temporary file and renames it over the output, so the output
path may equal the input path. `authenticode.NewSigner` builds the same signer from
an SDK key provider. See [engineering.md](engineering.md).

With `boot.firmware: uboot` the installer also signs the kernel inside the UKI,
because U-Boot checks that image too.

### Install-Media Key Staging (ISO builds)

ISO builds stage the Secure Boot material in ONE canonical location:
`<iso-root>/secure-boot-keys/`. What goes there depends on the DB `key-uri`:

- **`kms://`** - only public files (the certificates). A private key is never
  staged.
- **`file://`**, or no DB `key-uri` with `--secure-boot` - the files of the keys
  directory, including the DB key pair. Anyone who holds the media holds that
  key. The build removes its own private copies after the ISO is packed.

The certificate of the installer's key is staged as `INSTALL-DB.crt` when the
build has it, also when `install-db` names a pair outside the keys directory.
Its private key stays on the build host and is never staged. `iso create` makes the pair with the other
keys when none is configured and none is there.

The build stops if the DB pair is missing or unusable, if a `file://` URI points
outside `/media/cdrom/secure-boot-keys`, or if `enforce` is set and the PK or KEK
material is missing. Media served over the network cannot use a staged DB key; it
needs `kms://`.

During installation the Alpine live environment mounts the install media at
`/media/cdrom`. For a staged DB key pair the generated installer config is:

```yaml
secure-boot:
  enabled: true
  resign-mode: local
  db:
    key-uri: file:///media/cdrom/secure-boot-keys/DB.key
    cert-uri: file:///media/cdrom/secure-boot-keys/DB.crt
```

`pkg/iso` exposes this contract as `SecureBootKeysISODirName` /
`SecureBootKeysMediaDir`; the staging path and the generated URIs are pinned
together by unit tests. If the media is mounted elsewhere (USB installs), the
installer does not find the key file, logs a warning and generates a DB key on
the node (see [Resign Mode](#resign-mode)).

## Install-Time Secure Boot Enforcement

### Overview

When `secure-boot.enforce: true`, the installer attempts to enroll the Secure Boot keys into the firmware and activate Secure Boot enforcement. This is a **safety-gated operation** with multiple guards:

1. **Verify-before-enforce** - The signed UKI must verify against the DB certificate being enrolled
2. **Setup Mode verification** - The firmware must be in Setup Mode (unauthenticated key enrollment allowed)
3. **Ordered enrollment** - Keys are enrolled as `db` → `KEK` → `PK` (PK enrollment activates enforcement)
4. **Foreseeable failures are non-fatal** - Any expected failure (missing key material, firmware not Setup Mode, signature verification failure) logs a warning and skips enforcement; the system still boots, with Secure Boot not enforced

This applies to UEFI firmware (`boot.firmware: uefi`, the default). With
`boot.firmware: uboot` the keys are built into the U-Boot binary, so the
installer enrolls nothing. That binary holds both certificates when the keys
directory has both; a build for a diskless board (`UBOOT_DISKLESS=1`) leaves
the installer's certificate out.

`db` takes the certificate of the installer beside the DB certificate. A
diskless install leaves it out. If a machine with a disk has none, the
installer logs a warning and enrolls the DB certificate alone; that machine
then refuses the signed installer medium. If `install-db.cert-uri` is set and
its certificate is missing or unreadable, or `INSTALL-DB.crt` is there and is not
a certificate, the installer stops before it clears the TPM or writes to the
disk or the firmware.

### Safe-by-Default Behavior

The enforcement gate is specifically ordered to guarantee a failed enrollment **cannot strand the node**:

1. **DB enrollment** - If db enrollment fails, KEK and PK are never written; firmware remains in Setup Mode
2. **KEK enrollment** - If KEK enrollment fails, PK is never written; firmware remains in Setup Mode
3. **PK enrollment** (activates enforcement) - Only written if db + KEK succeeded and the signed UKI verified

If **any step before PK fails**, the firmware is left in Setup Mode and the node still boots, with Secure Boot not enforced. An operator can delete the keys already written in the firmware setup menu.

### Recovery and Rollback

- **Rollback to unsigned** - Delete PK in the firmware setup menu (requires physical or BMC access)
- **Re-provision node** - Reboot from install media, leave `enforce: false` in config

### When to Enable Enforcement

`enforce: true` should only be enabled after:

1. Validating Secure Boot enrollment works on **OVMF/QEMU** (test environment)
2. Validating Secure Boot enrollment works on **production firmware** (e.g., Supermicro X10, Dell R640)
3. Verifying the operating procedure for key recovery (deleting PK, re-running installer)

Hardware validation is critical: different firmware vendors have different Setup Mode implementations. The `pkg/uefi/efivars_enroll.go` package implements the standard UEFI approach, but firmware quirks may require adjustments.

## Dual-Target Model: Virtual and Real Hardware

Secure Boot enrollment and TPM attestation are first-class on BOTH targets:

| Concern | Virtual (OVMF / swtpm) | Real hardware (e.g. Supermicro X10) |
|---------|------------------------|--------------------------------------|
| Key enrollment | OVMF NVRAM-file enroller (`pkg/uefi/enrollment.go`), exercised by the OVMF integration suite | efivarfs authenticated writes (`pkg/uefi/efivars_enroll.go`) via `platformctl secure-boot enroll/enforce` and the installer gate |
| Firmware state | OVMF `EnrollmentStatus` | `uefi.ReadSecureBootStatus()` — efivarfs read side (`SetupMode`, `SecureBoot`, `UserMode`, PK/KEK/db/dbx summaries) |
| TPM | swtpm Unix socket or in-process simulator | `/dev/tpmrm0` (or `/dev/tpm0`) character device |
| TPM selection | `tpm.device: /path/to/swtpm.sock` or `tpm.simulator: true` | `tpm.device: /dev/tpmrm0` |

### TPM Target Selection (single resolver)

The hardware-vs-swtpm-vs-simulator decision is made in exactly one place —
`vtpm.ResolveTPMTarget` — consumed by `pkg/app` `OpenTPM()` (the platform TPM),
`vtpm.TPMProvider.GetTPMForTarget` (attestation providers), and the hardware
integration tier. The `tpm:` config section expresses the target explicitly:

```yaml
tpm:
  device: /dev/tpmrm0     # REAL HARDWARE (fails closed if the device is absent)
  # device: /var/lib/swtpm/swtpm.sock   # swtpm socket (virtual hosts)
  # device: auto          # runtime detection: swtpm socket, then /dev/tpmrm0, then /dev/tpm0
  simulator: false        # true = in-process simulator (dev only; takes precedence over device)
```

Explicit configuration always wins and never silently degrades:

- A hardware device path that does not exist fails with `ErrHardwareTPMUnavailable`.
- A swtpm `.sock` path that does not exist fails with `ErrSwtpmSocketUnavailable`.
- `auto` that detects nothing fails with `ErrNoTPMDetected`.

### Bare-Metal CLI Verbs

`platformctl secure-boot` operates on the running firmware via efivarfs:

```bash
# Read-only firmware state: SetupMode / SecureBoot / UserMode + PK/KEK/db/dbx contents
platformctl secure-boot status

# Dry-run (default): runs EVERY guard — efivarfs present, Setup Mode, certificates
# load, signed UKI Authenticode-verifies against the DB cert — and writes NOTHING
platformctl secure-boot enroll

# Commit: write db -> KEK -> PK (PK LAST; enrollment requires Setup Mode)
platformctl secure-boot enroll --commit

# A diskless machine: the installer's certificate is left out
platformctl secure-boot enroll --boot-model diskless --commit

# Enforcement gate: no-op if already enforced, otherwise enroll + confirm PK present
platformctl secure-boot enforce --commit
```

Key material defaults to `/etc/trusted-platform/secure-boot/{PK,KEK,DB}.crt`
(`--keys-dir`, or per-role `--pk-cert/--kek-cert/--db-cert`), plus
`INSTALL-DB.crt` from `--keys-dir` for a machine with a disk; the signed UKI
defaults to `/boot/efi/EFI/BOOT/BOOTX64.EFI` on every architecture (`--uki`). All safety gates from
the installer apply identically: Setup Mode required, verify-before-enforce,
PK written last, typed errors on every failure.

### Operator Workflow on Real Hardware (X10)

1. Boot the node in UEFI mode and clear the Secure Boot keys in firmware setup
   (this puts the firmware in Setup Mode).
2. `platformctl secure-boot status` — confirm `SetupMode: enabled`.
3. `platformctl secure-boot enroll` — dry-run; every guard must pass.
4. `platformctl secure-boot enroll --commit` — writes db → KEK → PK.
5. `platformctl secure-boot status` — confirm PK/KEK/db present and Setup Mode left.
6. Reboot; Secure Boot is enforced. Recovery: delete PK in firmware setup.

### Hardware Integration Tier

`test/integration/secureboot/hardware/` is the opt-in REAL-HARDWARE tier of the
Secure Boot suite. Run it **on the target node**, never in the devcontainer:

```bash
make integration-test-secureboot-hw          # sets TP_HW_TPM=1 TP_HW_EFIVARS=1
```

| Env var | Effect |
|---------|--------|
| `TP_HW_TPM=1` | Full attestation cycle against the hardware TPM: resolver → provider dispatch → PCR 0/7 read → IAK quote with fresh nonce → TPMS_ATTEST magic/nonce check → signature verification against the IAK public key. Requires a **provisioned** platform TPM (IAK); an unprovisioned TPM fails with a typed error. |
| `TP_HW_TPM_DEVICE` | Override the TPM device (default `/dev/tpmrm0`). |
| `TP_HW_EFIVARS=1` | **Read-only** efivarfs checks: SetupMode/SecureBoot parse plus state invariants (enforced ⇒ PK+db present, not Setup Mode). |

The tier never skips: with a tier variable set but the hardware
precondition missing, the test FAILS with a typed error (`ErrHardwareTPMUnavailable`,
`ErrHardwareTPMNotProvisioned`, `ErrEfivarsRequired`) — it never `t.Skip()`s and
never fakes success. With the variables unset (the CI default) the tier is
disabled and the virtual OVMF tier remains authoritative.

The tier NEVER writes an EFI variable: committing PK from CI would take the
node out of Setup Mode and can strand its boot chain. The efivars WRITE path is
validated by the operator through the CLI dry-run/commit workflow above.

## Key Components

### Native UEFI NVRAM Manipulation

**Package**: `pkg/uefi`

Provides pure Go implementation of UEFI variable operations.

**Variable-store format contract**: the variable-header layout is a property
of the STORE, not of an individual variable's attributes. OVMF's
`OVMF_VARS*.fd` uses the AUTHENTICATED variable store
(`gEfiAuthenticatedVariableGuid`), in which **every** variable carries the
60-byte `AUTHENTICATED_VARIABLE_HEADER` — including variables that have no
`TIME_BASED_AUTHENTICATED_WRITE_ACCESS` attribute. Emitting a 32-byte header
for such a variable produces a store the firmware cannot walk; EDK2's variable
driver faults with `#UD - Invalid Opcode` on the next boot.

**Firmware-derived variables**: `SetupMode` and `SecureBoot` are *not*
persisted by enrollment. EDK2's `AuthVariableLib` recomputes them from PK
presence at every boot (PK present ⇒ User Mode ⇒ Secure Boot active) and
publishes them as volatile variables, then creates the non-volatile
`SecureBootEnable` knob itself. `EnrollKeys` therefore writes only `PK`, `KEK`
and `db`, and saves the file once; an enrolled PK activates Secure Boot.
`GetEnrollmentStatus()` mirrors the firmware rule, deriving mode from PK
presence when the volatile variables are absent from an offline store.

Both behaviors are tested end to end by `TestOVMFSecureBootEnforcement` and
pinned by unit regression tests in `pkg/uefi`.

```go
import "github.com/jeremyhahn/go-trusted-platform/pkg/uefi"

// Live firmware (efivarfs)
isSetup, err := uefi.IsSetupMode()
status, err := uefi.ReadSecureBootStatus()

// Offline OVMF variable store
nvram, err := uefi.OpenNVRAM("OVMF_VARS.fd")
v, err := nvram.GetVariable("db", uefi.EFIImageSecurityDatabase)
```

See [engineering.md](engineering.md) for the exported surface.

### Authenticode Signing

**Package**: `pkg/authenticode`

Signs and verifies PE/COFF files (bootloaders, UKIs) without external tools.

### Module Signing

**Package**: `pkg/modulesign`

Signs out-of-tree kernel modules with detached CMS signatures in kernel-verifier format.

## Troubleshooting

### "Secure Boot enforcement failed" warning

This is expected if:
- Firmware is not in Setup Mode (requires manual key deletion in firmware setup)
- PK or KEK certificates are missing (the installer does not fetch them from the KMS)
- No DB signer could be resolved, so the UKI is unsigned (check KMS connectivity during install)
- The signed UKI failed to verify against the db certificate (check key-uri / cert-uri)

The system still boots. Check the full installation log to determine which condition triggered the warning.

### "signed uki verification failed"

The Authenticode signature on the UKI does not match the DB certificate being enrolled. Check:

1. DB key-uri and cert-uri are correctly configured
2. The signing key and certificate are properly resolved from the KMS
3. The UKI was successfully signed (check install logs)

### Bare-metal firmware doesn't support efivarfs

Some firmware images do not expose the `efivarfs` pseudo-filesystem. Enforcement will be skipped with a warning; the system still boots. Enroll keys manually in the firmware setup menu if Secure Boot is required.

## Security Considerations

### Key Storage

**CRITICAL**: Secure Boot keys are the root of trust for firmware signature verification.

- **PK/KEK** - Configure them with `store: tpm2` so the private keys stay in the TPM; the installer needs only their certificates
- **DB (KMS-backed)** - A DB key in the CP-KMS never leaves the server. If the KMS cannot be used at install, the installer generates a separate DB key on the node (see [Resign Mode](#resign-mode))
- **File-backed keys** (dev only) - Keep encrypted; never commit to version control

### Recovery After Key Loss

If the DB key is lost but PK/KEK are still enrolled:

1. The system cannot re-sign new UKIs
2. Boot is still possible with the current signed UKI
3. To recover:
   - Delete PK from firmware setup (physical or BMC access)
   - Regenerate the key material in the KMS
   - Re-provision the node with a newly signed UKI

### Hardware Validation

Secure Boot enrollment is firmware-specific. Before deploying `enforce: true` to production:

1. Validate on OVMF/QEMU (development environment)
2. Validate on each production hardware model (e.g., Supermicro X10, Dell R640)
3. Document the recovery procedure for your site
4. Test rollback (delete PK, re-run installer with `enforce: false`)

## Integration Testing

`test/integration/secureboot/` proves the chain against real external
verifiers, real firmware and a real kernel. Run with:

```bash
make integration-test-secureboot
```

| Test | Proves |
|------|--------|
| `TestModuleSignOpenSSLInterop` | `pkg/modulesign` output is a valid detached CMS over the exact module bytes (verified by OpenSSL, an independent implementation) and follows the kernel appended-signature contract (trailer + magic). |
| `TestOVMFSecureBootEnforcement` | Full enforce cycle on real OVMF firmware: platform-generated PK/KEK/DB enrolled into the variable store via `pkg/uefi`, a DB-signed EFI payload (platform Authenticode signer, cross-checked with `sbverify`) **boots**, while unsigned and wrongly-signed payloads are **rejected** by the firmware with `Access Denied`. |
| `TestFIPSKernelModuleSignatureEnforcement` | The real FIPS kernel rejects an unsigned module at insmod with `ENOKEY` ("Required key not available"), loads the build-signed module, and loads the same module re-signed by `pkg/modulesign` with the stable platform key. |

`pkg/modulesign`'s unit suite also checks the module signature in memory,
against the package's own parsing: `TestModuleSignatureTrailer` (the kernel's
appended-signature trailer and magic), `TestSignModuleInPlace` (the module
bytes are kept and the signature appended) and
`TestBuildModuleSignatureVerifiesAgainstSignerCertificate` (the detached CMS
verifies given only the signer certificate, matched by issuer and serial as the
kernel does, and a tampered module or corrupted signature fails at the check
that names it).

The FIPS-kernel test consumes **prebuilt artifacts** (the kernel takes 15 to 30
minutes to build) via environment variables and FAILS with a typed setup error
when they are absent. The `secureboot` target is therefore excluded from the
`all` integration sweep.

`make integration-test-secureboot` does not pass these variables into its
container, so the FIPS-kernel test fails there. Run that test directly, on a
Linux machine that has the tools listed below. Use absolute paths:

```bash
# Build once (out of band):
make -C build/docker/fips-kernel-builder module-key
make -C build/docker/fips-kernel-builder build \
  MODULE_SIGNING_KEY=$HOME/.trusted-platform/secure-boot/module-signing-key.pem

# Then run the FIPS-kernel test:
export FIPS_KERNEL_IMAGE=$PWD/build/docker/fips-kernel-builder/output/vmlinuz-fips
export FIPS_MODULES_TAR=$PWD/build/docker/fips-kernel-builder/output/modules-fips-<kver>.tar.gz
export FIPS_MODULE_SIGNING_KEY=$HOME/.trusted-platform/secure-boot/module-signing-key.pem
go test -tags integration -run TestFIPSKernelModuleSignatureEnforcement \
  ./test/integration/secureboot/
```

The devcontainer provides `qemu-system-x86`, `ovmf` (the
`OVMF_CODE_4M.secboot.fd` Secure Boot build) and `busybox-static` (for the test
initramfs). It does not install `sbsigntool`; the `SbverifyCrossCheck` subtest
needs its `sbverify` on the `PATH`.

## References

- [UEFI Secure Boot Specification](https://uefi.org/specs/UEFI/2.10/32_Secure_Boot_and_Driver_Signing.html)
- [Microsoft Authenticode Specification](https://docs.microsoft.com/en-us/windows-hardware/drivers/install/authenticode)
- [Linux Kernel Module Signing](https://www.kernel.org/doc/html/latest/admin-guide/module-signing.html)
