# vTPM Architecture

> **Status: NORMATIVE** · Scope: `pkg/vtpm/`, `pkg/swtpm/` · Last verified: 2027-01-01
> Conflicts with this document are defects. Fix them here first.
> The feature folder is: architecture (this file) · [engineering.md](engineering.md) ·
> [cli.md](cli.md) · [api.md](api.md) · [user.md](user.md).

## The problem

A VM that attests using the host's TPM is not attesting itself — every guest on
the machine produces the same evidence, and any one of them can exercise the
host's root of trust. Per-workload attestation needs per-workload hardware, and
there is no per-workload hardware.

## The shape chosen

**One swtpm instance per attestable VM**, packaged as a *bundle*: its own state
directory, NVRAM store and socket, with an EK certificate when the daemon has a
CA, and optionally enrolled UEFI Secure Boot keys.

Two nouns, kept apart throughout the API:

- **Template** — the specification (Secure Boot on/off, EK algorithm).
- **Bundle** — the instance, bound to a hostname.

`CloneTemplate` is the transition. Errors are per noun so a caller learns
immediately which one it named wrong.

### Alternatives rejected

| Alternative | Why it was rejected |
|---|---|
| **Share the host TPM with guests** | Every guest would produce identical evidence, per-VM attestation would be meaningless, and one compromised guest could use the host's root of trust. |
| **Generate the vTPM identity at first boot inside the guest** | The guest would author its own identity, which is exactly what attestation is supposed to make impossible. With a CA, the platform creates the EK and its certificate at bundle generation, before the guest exists. |
| **Bundle without an EK certificate** | An EK alone is a key nobody vouched for. Certificate injection is a distinct, separately-named step (`ErrEKCertInjectionFailed`) precisely because a bundle can otherwise have keys and still fail attestation for an unrelated-looking reason. |
| **Apply Secure Boot enrollment to a running vTPM** | Enrolled keys are part of the bundle's initial NVRAM. Changing them later would mean a vTPM whose measured history does not match its configuration. `--secure-boot` acts at generation and defaults to **true**. |
| **A single "TPM" abstraction with the hardware/software distinction hidden** | The failure modes are completely different — a missing character device, a stopped swtpm daemon, a path that is the wrong kind of file. `target.go` resolves explicitly and names each failure. |
| **Unary bundle export/import** | A bundle carries NVRAM and full TPM state; it does not fit a message. Export and import stream. |

## Component boundaries

| Piece | Package | Owner |
|---|---|---|
| Bundle and template service | `pkg/vtpm/service.go` | this repo |
| Bundle generation (EK, SRK, Secure Boot) | `pkg/vtpm/generator.go` | this repo |
| Export / import archives | `pkg/vtpm/archive.go` | this repo |
| NVRAM | `pkg/vtpm/nvram.go` | this repo |
| **TPM target resolution** | `pkg/vtpm/target.go`, `tpm_provider.go` | this repo |
| VM attestor device | `pkg/vtpm/vm_attestor_device.go` | this repo |
| swtpm process wrapper | `pkg/swtpm/` | this repo |
| **EK certificate issuance** | the CA, reached through the stack — [`docs/ca/`](../ca/) | **not this repo** |
| **Attestation verification** | `pkg/attestation/` — [`docs/attestation/`](../attestation/) | this repo, separate feature |
| **The VM a bundle belongs to** | `pkg/compute/` — [`docs/compute/`](../compute/) | this repo, separate feature |
| **Device profiles a VM is created from** | `pkg/device/` — [`docs/device/`](../device/) | this repo, separate feature |

## Data flow — a VM getting its own root of trust

1. A **template** fixes the specification: EK algorithm, Secure Boot on or off.
2. `CloneTemplate` (or `CreateBundle`) generates a **bundle** for a named
   hostname: NVRAM with the Secure Boot keys enrolled, fresh TPM state and, with
   a CA configured, the EK, the SRK, the IAK and the EK certificate.
3. `compute create` runs swtpm on the state directory of the bundle generated
   for the VM's device profile and attaches it to the VM. `StartVTPM` is the
   other way to run a bundle: it starts swtpm for direct TPM commands from the
   platform, not for a VM.
4. The guest boots and measures into **its own** PCRs.
5. A quote over those PCRs is evidence that
   [`docs/attestation/`](../attestation/) verifies against policy.

Steps 1–2 happen before the guest exists. That ordering is the security
property: the guest never takes part in creating its own identity.

## Trust boundaries

1. **Guest → vTPM.** The guest can extend PCRs and ask for quotes. It cannot
   forge the EK or its certificate, because it did not create them.
2. **Platform → CA.** EK certificates are issued by the CA. A failed injection
   fails the create or the clone. A bundle made with no CA configured has no
   certificate, so nobody vouches for its EK.
3. **Bundle archive.** `ExportBundle` produces a file containing the VM's root
   of trust. Anyone holding it holds that identity — treat archives as key
   material.
4. **Bundle directory.** The TPM state is not encrypted by the platform. The
   service creates its directories with mode 0700; whoever can read the TPM
   state file can run a copy of the vTPM.
5. **Hardware versus software TPM.** A software TPM satisfies the same
   interfaces and **is not equivalent as a trust root**. A deployment whose
   "TPM" resolves to swtpm on the host has software-rooted, not
   hardware-rooted, attestation.
6. **Tenant → tenant.** Every template and bundle records the tenant that made
   it, and the service holds every verb to the tenant of the call. What belongs
   to another tenant is answered as absent. The transport takes the tenant from
   the caller's verified identity; no request names one. A call with no tenant
   is refused. See [api.md](api.md) §6.
7. **Sealed data.** `SealVTPM` with PCRs binds a secret to the current values of
   the SHA-256 bank. The binding is the control; the auth value is a second one.

## Guests of a confidential class

**Not available today.** The platform cannot create a guest of a confidential
class: a VM request has no field that asks for one. The rows `sev-snp`,
`in-guest-vtpm` and `confidential-node` of [docs/SPEC.md](../SPEC.md) are planned.
This section is their design, not a description of what runs.

What runs today is the ordinary VM of this page. Its vTPM is a swtpm process on
the host, so the host and its hypervisor are in the guest's trusted base. Such a
guest is in the `measured-boot` tier of the
[threat model](../confidential-node/threat-model.md#1-tiers), and its quote is no
evidence that the guest is protected from the host.

A guest of a confidential class, such as AMD SEV-SNP, keeps the host outside its
trusted base. A TPM that the host runs is then on the wrong side of the boundary:
the host could read its state and extend its PCRs. The design is therefore:

- **The host swtpm is refused for the class.** Such a guest is to get no bundle of
  this feature and no EK certificate that the host asked for. A digest of the
  swtpm's key in the SNP report does not change that. A cloud provider's vTPM
  beside the guest is treated the same way.
- **The guest owns its measurement register.** For SEV-SNP the register is one of
  two classes:

| Register | What it is | When |
|---|---|---|
| `report-bound` | Not a TPM. The node agent keeps the register inside the guest, and every SNP report binds its head in the report data. A compromised host cannot forge entries; a compromised guest kernel can forge later ones, and the appraisal result is to say so. | Planned first: for a host with a released upstream kernel and for a cloud instance |
| `svsm-vtpm` | A vTPM inside the guest, run by an SVSM at the most privileged guest level. Its quote counts only when an SNP report from that level binds its key. Its state is ephemeral: it gets a new EK at every boot, and nothing durable is sealed to it. | Planned later, by the row `in-guest-vtpm`: when a released upstream kernel can host such a guest. No patched host kernel is carried |

So the first confidential guests are to have no vTPM at all. The design of the
class is in the [SEV-SNP architecture](../sev-snp/architecture.md#6-vtpm).

## What this feature deliberately does not do

- **It does not issue certificates.** The CA does; this feature injects.
- **It does not verify quotes against policy.** It produces them; attestation
  verifies them.
- **It does not create VMs.** Compute does, and runs swtpm on the bundle's state.
- **It does not serve every reserved operation.** Get state is served on QUIC
  only. Verify quote, get EK, get AK, create AK and get random have QUIC opcodes
  and no handler on any transport; [api.md](api.md) §4 records the gap. Start,
  stop, quote, seal, unseal and PCR access are on every transport.

## Overview

The vTPM service provides virtual TPM bundle management for VM provisioning. It creates the swtpm state, the EK certificate when a CA is configured, and optional UEFI Secure Boot keys.

## Design Goals

1. **Pre-provisioned Identity** - With a CA, bundles carry an EK certificate before VM deployment
2. **Template Cloning** - Rapid provisioning from base images
3. **Secure Boot Integration** - UEFI key generation and enrollment
4. **Portability** - Export/import bundles between systems
5. **Integrity** - Checksums over the TPM state, the NVRAM and the Secure Boot keys of a created bundle

## Unified Model: Bundle IS Instance

There is exactly one vTPM concern, expressed at two layers of the same
package:

| Layer | Type | Responsibility |
|-------|------|----------------|
| Primitive | `vtpm.VTPMService` (`pkg/vtpm/service.go`) | Canonical per-guest-VM swtpm storage and lifecycle: TPM state, OVMF NVRAM, Secure Boot keys, EK-cert injection, and the runtime TPM ops (start/stop/quote/seal/unseal/extend/read). A **Bundle** is the unit. |
| Facade | `vtpm.Generator` (`pkg/vtpm/generator.go`) | A profile-aware view over the same bundles: generate-for-profile, look up by device profile, export the EK certificate, and keep each tenant's profile → bundle index in memory. |

A **bundle** and an **instance** are the same object, and `VTPMService` is the
only service for it. gRPC, Unix, REST, QUIC and MCP expose the same bundle
create, list and get and the same runtime operations, and all of them call the
same `vtpm.VTPMService`.

`CreateBundleOptions` and `ListBundleOptions` both have a `device_profile_id`.
The profile of a bundle is known only to the generator's in-memory index: the
manifest does not record it, so a list filtered on a profile finds no bundle.

## Bundle Structure

```
/var/lib/trusted-platform/vtpm/
├── bundles/
│   └── {bundle-id}/
│       ├── manifest.json      # Bundle metadata, with the tenant that owns it
│       ├── tpm/
│       │   ├── tpm2-00.permall   # Persistent TPM state (not encrypted)
│       │   ├── sealed/           # Blobs of the objects SealVTPM created
│       │   └── swtpm.sock        # Runtime socket (when running; see below)
│       ├── ovmf/
│       │   └── OVMF_VARS.fd      # UEFI NVRAM
│       └── secure-boot-keys/     # Empty when Secure Boot is off
│           ├── PK.key            # Platform Key
│           ├── PK.crt
│           ├── KEK.key           # Key Exchange Key
│           ├── KEK.crt
│           ├── DB.key            # Signature Database
│           └── DB.crt
└── templates/
    └── {tenant-id}/
        └── {template-id}/
            ├── manifest.json
            ├── tpm/
            │   └── tpm2-00.permall
            ├── ovmf/
            │   └── OVMF_VARS.fd
            └── secure-boot-keys/
                └── ...
```

The service chooses a bundle ID, and the creator chooses a template ID. So each
tenant has a template directory of its own, and two tenants can use the same
template ID.

## Bundle Modes

### Pre-Assigned Mode

Complete bundles with identity issued at creation time.

```
Create Bundle
     │
     ├─▶ Initialize swtpm
     │        │
     │        └─▶ With a CA: create EK, SRK and IAK,
     │            store the EK certificate in NV RAM
     │
     ├─▶ Copy OVMF NVRAM
     │
     ├─▶ Generate Secure Boot keys (if enabled)
     │        │
     │        ├─▶ Create PK, KEK, DB keys
     │        │
     │        └─▶ Enroll in OVMF NVRAM
     │
     └─▶ Create manifest with checksums
```

**Use Case:** Direct VM deployment where each VM needs immediate TPM identity.

### Template Mode

Base images without identity; EK certificate issued at clone time.

```
Create Template                Clone Template
     │                               │
     ├─▶ Initialize swtpm            ├─▶ Copy OVMF NVRAM
     │   (no EK cert)                │
     │                               ├─▶ Copy Secure Boot keys
     ├─▶ Generate Secure Boot        │
     │   keys (shared)               ├─▶ Initialize a new TPM
     │                               │
     └─▶ Create base state           ├─▶ With a CA: create EK, SRK, IAK
                                     │   and the EK certificate
                                     │
                                     └─▶ Create manifest
```

A clone never carries the template's TPM state: `CloneTemplate` manufactures a
new TPM, so two clones share no EK.

**Use Case:** Fleet provisioning where VMs share common configuration but need unique identities.

## EK Certificate Provisioning

The platform CA issues the EK certificates. With no CA configured, bundles are
created without one.

### Certificate Flow

```
┌──────────────┐    ┌──────────────┐    ┌──────────────┐
│   vTPM       │    │  Certificate │    │   swtpm      │
│   Service    │    │   Authority  │    │   State      │
└──────┬───────┘    └──────┬───────┘    └──────┬───────┘
       │                   │                   │
       │  Initialize       │                   │
       ├───────────────────────────────────────▶
       │                   │                   │
       │  Create EK Key    │                   │
       │◀──────────────────────────────────────┤
       │                   │                   │
       │  Request Cert     │                   │
       ├──────────────────▶│                   │
       │                   │                   │
       │  Issue EK Cert    │                   │
       │◀──────────────────┤                   │
       │                   │                   │
       │  Store in NV RAM  │                   │
       ├───────────────────────────────────────▶
       │                   │                   │
```

"Create EK Key" is the go-xkms TPM provisioning flow on the bundle's fresh
swtpm: it creates and persists the EK, the shared SRK (`0x81000001`) and an
IAK (`0x81020001`). The IAK's common name is the bundle hostname; go-xkms
refuses to create an IAK without one. The EK public key sent to the CA is
read back from the persistent EK handle.

## Runtime: Start, Seal and Restart

- **Lifetime.** `Start` launches swtpm and returns; the daemon runs until
  `Stop`, not until the request that started it ends. When the bundle
  path would exceed the Unix socket path limit, swtpm runs on a copy of the
  state in a short private directory next to the bundles, and `Stop` copies the
  state back. `GetTPMSocketPath` reports the socket of the running instance.
- **First Start provisions.** A bundle created without EK-certificate
  injection (template mode, or no CA) has no persistent EK. Its first `Start`
  runs the same go-xkms provisioning flow as above (EK, SRK, IAK), because
  quote, seal and PCR extend need those keys. A later `Start` finds the
  persistent EK and does not provision again, so the keys survive a restart.
- **Start loads the IAK.** A `Start` that finds the vTPM provisioned (a bundle
  created with EK-certificate injection, or a restart) loads the IAK from
  `0x81020001`, which quote signs with. A provisioned vTPM with no IAK there
  is refused with `ErrVTPMAttestationKeyMissing` and does not start.
- **Sealed data.** go-xkms keeps the private and public blobs of a sealed
  object in `tpm/sealed/` of the bundle, through the SDK file key backend.
  `UnsealVTPM` after a restart reads them from there, and an exported bundle
  carries them.

### NV Index Locations

| Algorithm | NV Index | TCG Specification |
|-----------|----------|-------------------|
| RSA 2048 | 0x01C00002 | PC Client Platform TPM Profile |
| ECC P-256 | 0x01C0000A | PC Client Platform TPM Profile |

## Secure Boot Key Hierarchy

| Key | Role |
|---|---|
| Platform Key (PK) | Authorizes changes to the KEK list |
| Key Exchange Key (KEK) | Authorizes changes to the signature database |
| Signature Database (DB) | Verifies bootloaders and kernels |

Each bundle and each template gets its own three RSA keys. Each certificate is
**self-signed**: the PK does not sign the KEK certificate, nor the KEK the DB
certificate. The hierarchy is the enrolment in the NVRAM, not a certificate
chain. A clone reuses the keys of its template.

### Key Generation

```go
// Default configuration
SecureBootKeySize:      2048     // RSA key size
SecureBootValidYears:   10       // Certificate validity
SecureBootCommonName:   "Trusted Platform"
SecureBootOrganization: "Trusted Platform"
```

## Device-Profile Binding: Bundle → Generator → QEMU

The QEMU orchestrator (`pkg/compute/qemu.go`) provisions a VM from a
`*entities.DeviceProfile`. It reaches the vTPM subsystem **only** through the
`vtpm.Generator` facade, so that a VM boots against the bundle of its profile
and not an anonymous swtpm.

```
QEMUOrchestrator.Create(ctx, profile)
     │
     ├─▶ Generator.GetByProfile(ctx, profile.ID)
     │        │
     │        ├─ found ──▶ boot the VM against that bundle
     │        │            (SocketPath / NVRAMPath / bundle TPM state dir)
     │        │
     │        └─ ErrProfileNotAssociated
     │                 │
     │                 └─▶ Generator.GenerateForProfile(ctx, profile, opts)
     │                          ├─▶ CreateBundle(Mode=PreAssigned,
     │                          │        DeviceProfileID=profile.ID)
     │                          ├─▶ (CA configured) issue + inject EK cert
     │                          ├─▶ (Secure Boot) enroll PK/KEK/DB in NVRAM
     │                          └─▶ (assigner configured) assign the EK identity
     │                                   to the profile; on failure remove the bundle
     │
     └─▶ swtpm runs on the bundle's tpm/ state dir;
         QEMU attaches the socket + the bundle's OVMF_VARS.fd
```

`GetByProfile` finds the bundles that the generator of the running daemon made
for the caller's tenant. The bundle of a VM has the tenant of the caller that
creates the VM, and the same profile has a separate bundle in each tenant.
A bundle made with `platformctl vtpm create` belongs to no profile and is not
found this way.

A create that names no device profile (profile ID 0) looks nothing up: each such
machine gets a new bundle of its own, which no profile names. The machine keeps
the bundle recorded at its create. When such a create fails, its bundle is
removed. Deleting the machine leaves the bundle in the store.

### No-CA / attestation-disabled behavior

The generator is injected into the orchestrator via the compute `Deps`
(`pkg/compute/provider.go`) and the local-QEMU factory. Behavior when TPM is
enabled for the instance:

- **Generator present** — always route through it (`GetByProfile` →
  `GenerateForProfile`). This yields a bundle in every case, bound to the
  profile when the create names one, and a CA-issued EK certificate whenever the vTPM service was constructed with a
  CA.
- **Generator absent** — the orchestrator fails closed with the typed
  `compute.ErrVTPMIdentityRequired`, whatever the profile carries, and starts no
  process. There is no identity-less swtpm to fall back to: a VM without a vTPM
  must ask for that, with `VMSpec.DisableTPM`.

## Export Archive Format

Bundles are exported as gzip-compressed tar archives:

```
bundle-{id}.vtpm.tar.gz
└── vtpm-bundle-{id}/
    ├── manifest.json
    ├── tpm/
    │   ├── tpm2-00.permall
    │   └── sealed/           # If the bundle has sealed objects
    ├── ovmf/
    │   └── OVMF_VARS.fd
    └── secure-boot-keys/     # Empty when Secure Boot is off
        ├── PK.key
        ├── PK.crt
        ├── KEK.key
        ├── KEK.crt
        ├── DB.key
        └── DB.crt
```

The archive carries the whole bundle directory except the socket of a running
vTPM. A running vTPM can be exported, but the files can then hold an older TPM
state than the one in use. The import extracts it to a
private staging directory, checks the manifest and the checksums there, and
renames it into place, so a refused archive leaves no bundle. It refuses:

- an archive over 256 MiB compressed or 256 MiB expanded, or with more than
  4096 entries;
- a file that appears twice;
- a missing manifest, or one of a format version this build does not read;
- a manifest that does not name the caller's tenant;
- a file that does not match its checksum;
- a bundle id that is not a single path component, or starts with `.import-`;
- a bundle id that already exists. An import keeps the id of the archive.

An entry that is not a regular file or a directory, or that lies outside
`vtpm-bundle-{id}/`, is skipped and not extracted.

### Manifest Schema

```json
{
  "version": "1.0",
  "id": "vm001.example.com-1736937000000000000",
  "tenant_id": "acme",
  "mode": "pre-assigned",
  "hostname": "vm001.example.com",
  "created_at": "2025-01-15T10:30:00Z",
  "ek_certificate": {
    "subject": "CN=vm001.example.com",
    "issuer": "CN=Trusted Platform CA",
    "serial_number": "1234567890",
    "not_before": "2025-01-15T10:30:00Z",
    "not_after": "2026-01-15T10:30:00Z",
    "fingerprint": "sha256:abcdef..."
  },
  "ek_algorithm": "RSA",
  "ek_handle": 29360130,
  "secure_boot_enabled": true,
  "secure_boot_keys": {
    "pk_fingerprint": "sha256:...",
    "kek_fingerprint": "sha256:...",
    "db_fingerprint": "sha256:..."
  },
  "checksums": {
    "tpm/tpm2-00.permall": "sha256:e3b0c44298fc1c149afbf4c8996fb924...",
    "ovmf/OVMF_VARS.fd": "sha256:b94d27b9934d3e08a52e52d7da7dabfa..."
  },
  "labels": {
    "environment": "production"
  }
}
```

`checksums` covers the TPM state, the NVRAM and the Secure Boot files, as they
were at creation. A cloned bundle has `cloned_from` and neither `checksums` nor
`secure_boot_keys`.

## VM Integration

### QEMU/KVM Attachment

```bash
# Run swtpm on the bundle's state, with the control socket QEMU expects
swtpm socket \
  --tpmstate dir=/var/lib/trusted-platform/vtpm/bundles/{id}/tpm \
  --ctrl type=unixio,path=/var/lib/trusted-platform/vtpm/bundles/{id}/tpm/swtpm.sock \
  --tpm2 --flags not-need-init

# Start VM with vTPM
qemu-system-x86_64 \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
  -drive if=pflash,format=raw,file=/var/lib/trusted-platform/vtpm/bundles/{id}/ovmf/OVMF_VARS.fd \
  -chardev socket,id=chrtpm,path=/var/lib/trusted-platform/vtpm/bundles/{id}/tpm/swtpm.sock \
  -tpmdev emulator,id=tpm0,chardev=chrtpm \
  -device tpm-tis,tpmdev=tpm0 \
  ...
```

The compute service does this for a VM it creates. On aarch64 the device is
`tpm-tis-device`.

## Dependencies

| Component | Purpose |
|-----------|---------|
| `swtpm` | Software TPM implementation |
| `swtpm_setup` | TPM initialization tool |
| `OVMF` | UEFI firmware for VMs |

## Security Considerations

### Key Protection

- The TPM state and the Secure Boot private keys are stored unencrypted on disk
- The service creates its directories with mode 0700
- An exported archive holds both, also unencrypted

### EK Certificate Trust

- EK certificates are signed by the platform CA
- Verifiers must trust the CA chain

### Bundle Integrity

- The manifest of a created bundle has the checksums of its TPM state, NVRAM and
  Secure Boot files. A clone has none, so there is nothing to compare for it
- The checksums date from creation. `ValidateBundle` reports a bundle as changed
  once a VM or a runtime operation has written its TPM state or NVRAM
- Export computes the checksums again for the archive, and import compares them
  before the bundle appears
- The checksums detect damage, not tampering: whoever can change a file can
  change the manifest

### Template Security

- Clones of one template share its Secure Boot private keys
- Each clone gets its own TPM, and its own EK certificate when a CA is configured
