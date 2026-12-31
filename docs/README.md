# go-trusted-platform Documentation

> **Status: NORMATIVE** · Scope: go-trusted-platform `docs/` index · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

> Complete documentation for the Zero-Trust Trusted Computing Platform

The platform embeds go-quicbaas as a library. go-quicbaas embeds go-xkms (keys, CA, attestation) and go-qrdb (the datastore), or reaches each as a dedicated cluster over a remote transport through the same client, so key storage and the datastore can scale apart from the platform. The layers and the workload model are drawn in [kubernetes/architecture.md](kubernetes/architecture.md#3-layers).

## Feature folders — start here

Documentation uses a five-file feature-folder layout. Each feature has:

```
docs/<feature>/
    architecture.md   design, boundaries, rejected alternatives, trust boundaries
    engineering.md    the implementation contract an agent works from
    cli.md            every verb and flag
    api.md            every capability on all six transports, gaps included
    user.md           task-oriented usage
```

A gap row in an `api.md` is written `MISSING — docs/13 G<n>`. `G7` means a
go-quicbaas service that `sdk/go` does not re-export yet.

**The folder is the requirements contract**, not commentary. Read it before the
code, and change it in the same PR as the behavior.

### Features

| Feature | What it covers |
|---|---|
| [attestation/](attestation/) | TPM attestation of hosts, VMs and containers |
| [auth/](auth/) | Platform authentication — mTLS identity extraction and the per-transport auth seams |
| [barrier/](barrier/) | The platform barrier — init, Shamir, unseal, seal, rekey, recovery — and the `platformd` start-up gate |
| [bgp/](bgp/) | The BGP speaker — gatewayd's transit sessions and the overlay's EVPN control plane |
| [bmc/](bmc/) | Baseboard management — IPMI, Redfish, vendor quirks |
| [bootstrap/](bootstrap/) | Trust bootstrap, day-zero orchestration, first boot |
| [ca/](ca/) | Certificate authority and ACME (re-export frontage) |
| [cluster/](cluster/) | This repo's half of clustering (consensus itself is owned below) |
| [compute/](compute/) | VM and container orchestration |
| [daemon/](daemon/) | The seven binaries, the multi-protocol API server — **and the canonical QUIC opcode and authorization reference** |
| [device/](device/) | Device profiles, identity and inventory |
| [p2p/](p2p/) | Pointer to the letstrust.net repository, where the P2P network's design lives; the device claim, signed configuration and signed command pages (**FUTURE**); its files do not follow the five-file layout |
| [dns/](dns/) | Authoritative DNS and DNSSEC |
| [eab/](eab/) | ACME External Account Binding |
| [factory-image/](factory-image/) | Factory disk images — Raspberry Pi, QEMU virt, U-Boot (`platformctl diskimage`) |
| [firmware/](firmware/) | UEFI, Secure Boot, UKI, Authenticode, module signing |
| [fips/](fips/) | FIPS 140-3 mode — the `fips` build tag, `fips140=only`, the kernel indicator, and what a FIPS build refuses |
| [gateway/](gateway/) | `gatewayd` edge services and the trusted reverse proxy |
| [health/](health/) | Liveness, readiness and component health |
| [iam/](iam/) | Identity and access management (re-export frontage) |
| [ima/](ima/) | Linux IMA measurement and appraisal |
| [installer/](installer/) | Installer, initrd, ISO building, boot-time unlock |
| [ipxe/](ipxe/) | The PXE/iPXE boot server |
| [kms/](kms/) | Key management (re-export frontage) |
| [luks/](luks/) | Runtime LUKS2 key-slot management (`platformctl luks`) |
| [ntp/](ntp/) | Time synchronisation |
| [provisioning/](provisioning/) | Zero-touch provisioning, PXE, installer |
| [proxy/](proxy/) | The trusted reverse proxy engine and proxy authorization |
| [registry/](registry/) | Attestation-gated OCI registry |
| [sdk/](sdk/) | The Go SDK (`sdk/go`) — the client `platformctl` uses to reach `platformd` |
| [sdn/](sdn/) | Bridges, ports, flows, port authentication, overlay |
| [secrets/](secrets/) | Secret-reference resolution |
| [security/](security/) | Rate limiting, input validation, embedded OPA policy |
| [switch/](switch/) | Managed switch provisioning and vendor drivers |
| [tenant/](tenant/) | Platform tenancy |
| [tpm/](tpm/) | This repo's use of TPM 2.0 (the hardware crypto itself is owned below) |
| [trust/](trust/) | Platform trust anchor (the platform CA) and the `trust.bootstrap` / `trust.bmc` resolver |
| [volume/](volume/) | **PARTLY BUILT** — storage classes and the provider seam (`pkg/storage/volume`), used by the diskless-NBD bootstrap; no block store provider, no platformd section |
| [vpn/](vpn/) | **IN PROGRESS** — attested remote-access VPN (identity, attestation, posture, MFA gate; WireGuard / MASQUE); a machine cannot connect yet |
| [vtpm/](vtpm/) | Virtual TPM bundles and templates |
| [web/](web/) | The web server and embedded assets; the control panel's sources live in trusted-platform-console |

**[daemon/api.md](daemon/api.md) is the cross-cutting reference**: the six
transports, the QUIC category-opcode table, and the platform-wide authorization
picture. Other feature folders link to it rather than repeating it.

### The remaining directories are not features

`api/`, `architecture/`, `assets/`, `configuration/`, `operations/`, `plans/`,
`public-surface/`, `reference/` and `test/` are cross-cutting
sections and collections, not capabilities, so the five-file layout does not
apply to them. Do not add a feature page in their shape.

[kubernetes/](kubernetes/architecture.md) holds the workload model. Other
folders with a single `README.md`, such as `kubernetes-api/` and
`service-vip/`, describe one feature each; [SPEC.md](SPEC.md) gives its status.

`objectstorage/` holds [api.md](objectstorage/api.md), [cli.md](objectstorage/cli.md) and API reference pages.

Extra files inside a feature folder are kept and linked where they carry
content of their own. Where one contradicts the five files, the five files win.

## Quick Links

- [Roadmap](../ROADMAP.md) - What is complete and what remains to the release candidate
- [Specification](SPEC.md) - Every feature with its status
- [System architecture](architecture/architecture.md) - The parts of the platform and how they fit
- [Threat model](security/threat-model.md) - What the platform protects, and against whom
- [Build guide](configuration/build.md) - Building from source
- [Reference index](reference/README.md) - The standards the platform implements

---

## Getting Started

### Platform Initialization

Run `make build` first, then initialize the platform on its first start. The
[Quick Start](../README.md#quick-start) shows how to make `config.yaml` from a
deployment profile:

```bash
# Initialize and provision the platform, then keep running
sudo ./bin/platformd --config config.yaml --init serve --enable-mtls
```

Configuration options (persistent flags of `platformd`, `pkg/daemon/commands/root.go`):

| Flag | Default | Description |
|------|---------|-------------|
| `--init` | `false` | Initialize and provision the platform |
| `--platform-dir` | `<working dir>/trusted-data` | Platform data directory |
| `--config-dir` | `/etc/trusted-platform` | Configuration file directory |
| `--config`, `-c` | — | Path to a specific config file (overrides `--config-dir`) |
| `--env`, `-e` | `dev` | Runtime environment (dev, staging, prod) |
| `--debug`, `-d` | `false` | Enable debug mode |

### Starting Services

```bash
# Start an initialized platform. --enable-mtls requires client certificates;
# gRPC over TCP does not start without it
sudo ./bin/platformd --config config.yaml serve --enable-mtls

# Check the daemon from the CLI, in a second terminal
sudo ./bin/platformctl status
```

### Quick Example: VM with a vTPM

```bash
# Create a VM with a virtual TPM and 4096 MB of memory, and start it
sudo ./bin/platformctl compute create --name test-vm --cpus 2 --memory 4096 --tpm --start

# Show it by the VM ID that create printed
sudo ./bin/platformctl compute get <vm-id>
```

---

## Table of Contents

### Core Platform

| Component | Description |
|-----------|-------------|
| [Architecture](architecture/) | System design, binary separation, security model |
| [Certificate Authority](ca/) | X.509 PKI, ACME server/client, certificate lifecycle |
| [Key Management](kms/) | Multi-backend KMS with TPM, HSM, and cloud support |
| [TPM 2.0](tpm/) | Hardware security with multi-protocol API (REST, gRPC, QUIC, MCP, Unix) |
| [IMA](ima/) | Linux Integrity Measurement Architecture, PCR 10 |
| [IAM](iam/) | Identity, authentication, authorization, WebAuthn |

### Networking & SDN

| Component | Description |
|-----------|-------------|
| [SDN Controller](sdn/) | OVS, OpenFlow, 802.1X port authentication |
| [DNS Server](dns/) | Authoritative DNS with DNSSEC and DANE |
| [Security](security/) | Protected memory (`MemoryEnclave`), rate limiting, input validation, embedded OPA policy |

### Compute & Orchestration

| Component | Description |
|-----------|-------------|
| [Compute](compute/) | VM orchestration with QEMU/KVM and vTPM |
| [Attestation](attestation/) | Workload attestation from bare metal to containers |
| [Firmware](firmware/) | UEFI Secure Boot, UKI, Authenticode, module signing, AVR attestation |
| [Virtual TPM](vtpm/) | A virtual TPM for each attestable VM |

### Infrastructure

| Component | Description |
|-----------|-------------|
| [Cluster](cluster/) | High availability with Raft consensus |
| [Tenant](tenant/) | Multi-tenancy: quotas, keyspace and DEK isolation |
| [Health](health/) | Health checks and Prometheus metrics |
| [Provisioning](provisioning/) | Device enrollment and configuration |
| [Device](device/) | Device profiles and network phases |
| [Barrier](barrier/) | The platform barrier lifecycle, the start-up gate and `platformctl barrier` |
| [Secrets Management](secrets/) | Credential and key lifecycle management |
| [Registry](registry/) | Container and artifact registry with attestation |

### Distributed Systems

| Component | Description |
|-----------|-------------|
| [P2P network](p2p/) | *Future* - The control plane on attested nodes of many operators; its design lives in the letstrust.net repository |

### Developer Resources

| Component | Description |
|-----------|-------------|
| [JavaScript SDK](api/sdk-javascript.md) | TypeScript SDK for web applications |
| [API Reference](api/) | Multi-protocol API docs: REST, gRPC, QUIC, MCP, Unix Socket |
| [CLI Reference](daemon/cli.md) | `platformctl` global flags and command tree; the seven binaries; each command group's `cli.md` |
| [Operations](operations/) | Monitoring, troubleshooting, and maintenance |
| [Web UI](web/) | The web server that serves the dashboard; its sources live in trusted-platform-console |

### Deployment

| Component | Description |
|-----------|-------------|
| [Installer](installer/) | ISO installer and deployment options |
| [iPXE](ipxe/) | Network boot configuration |

---

## Key Documents

- [802.1X Authentication](sdn/engineering.md#8021x-port-authentication-in-the-policy-engine) - Certificate-based network access
- [Reference Architecture](architecture/reference.md) - IoT hybrid cloud reference architecture

---

## Documentation Structure

Each feature has its own directory under `docs/` with the five files shown in
[Feature folders](#feature-folders--start-here):

```
docs/
├── README.md              # This file - main documentation index
│
├── {feature}/             # Feature documentation
│   ├── architecture.md    # Design, boundaries, rejected alternatives
│   ├── engineering.md     # The implementation contract
│   ├── cli.md             # Every verb and flag
│   ├── api.md             # Every capability on all six transports
│   └── user.md            # Task-oriented usage
```

### Documentation Conventions

All documentation follows these conventions:

| Convention | Description |
|------------|-------------|
| **Tables** | Used for feature lists, configuration options, and API references |
| **Code blocks** | YAML for config, bash for CLI, Go for API examples |
| **Status banners** | Every document opens with a `NORMATIVE`, `REFERENCE` or `ARCHIVE` banner and a `Last verified:` stamp |
| **Cross-references** | Relative links between related documentation |

---

## Development Status

[SPEC.md](SPEC.md) lists every feature with its status: `shipped`, `in progress`, `planned` or `future`. [ROADMAP.md](../ROADMAP.md) orders the work that remains to the release candidate.

---

## Contributing

We welcome contributions to go-trusted-platform! Here's how you can help:

### Contributing to Documentation

1. **Find an issue** - The issue tracker is the backlog; [ROADMAP.md](../ROADMAP.md) orders it
2. **Pick a task** - Choose an open, unblocked issue
3. **Submit a PR** - Reference the issue and update the feature folder under `docs/`

### Contributing to Code

1. **Review the roadmap** - See [ROADMAP.md](../ROADMAP.md) for planned work
2. **Update documentation** - Include doc updates with code changes

### PR Checklist

When submitting a PR, ensure you:

- [ ] Add/update documentation for new features
- [ ] Follow the documentation conventions above
- [ ] Include tests
- [ ] Reference the issue in your PR description

Priorities are in [ROADMAP.md](../ROADMAP.md).

---

## Standards Compliance

This project follows best practices and guidance issued by the TCG and NIST. What FIPS mode does today is in [fips/](fips/).

### TCG (Trusted Computing Group)

1. [Trusted Platform Module Library - Part 1: Architecture](https://trustedcomputinggroup.org/wp-content/uploads/TPM-Rev-2.0-Part-1-Architecture-01.07-2014-03-13.pdf)
2. [Trusted Platform Module Library - Part 2: Structures](https://trustedcomputinggroup.org/wp-content/uploads/TPM-Rev-2.0-Part-2-Structures-00.99.pdf)
3. [Trusted Platform Module Library - Part 3: Commands](https://trustedcomputinggroup.org/wp-content/uploads/TPM-Rev-2.0-Part-3-Commands-01.38.pdf)
4. [TPM 2.0 Keys for Device Identity and Attestation](https://trustedcomputinggroup.org/wp-content/uploads/TPM-2p0-Keys-for-Device-Identity-and-Attestation_v1_r12_pub10082021.pdf)
5. [Registry of Reserved TPM 2.0 Handles and Localities](https://trustedcomputinggroup.org/wp-content/uploads/RegistryOfReservedTPM2HandlesAndLocalities_v1p1_pub.pdf)
6. [TCG TPM v2.0 Provisioning Guidance](https://trustedcomputinggroup.org/wp-content/uploads/TCG-TPM-v2.0-Provisioning-Guidance-Published-v1r1.pdf)
7. [TCG Guidance for Securing Network Equipment Using TCG Technology](https://trustedcomputinggroup.org/wp-content/uploads/TCG_Guidance_for_Securing_NetEq_1_0r29.pdf)
8. [TCG Guidance for Secure Update of Software and Firmware on Embedded Systems](https://trustedcomputinggroup.org/wp-content/uploads/TCG-Secure-Update-of-SW-and-FW-on-Devices-v1r72_pub.pdf)

### NIST (National Institute of Standards and Technology)

1. [SP 800-147: BIOS Protection Guidelines](https://nvlpubs.nist.gov/nistpubs/legacy/sp/nistspecialpublication800-147.pdf)
2. [SP 800-147B: BIOS Protection Guidelines for Servers](https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-147b.pdf)
3. [SP 800-57: Recommendation for Key Management](https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-57pt1r5.pdf)
4. [SP 800-88 Rev. 2: Guidelines for Media Sanitization](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-88r2.pdf)

### FIPS (Federal Information Processing Standards)

1. [FIPS 140-3: Security Requirements for Cryptographic Modules](https://csrc.nist.gov/pubs/fips/140-3/final)
2. [FIPS 180-4: Secure Hash Standard (SHS)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf)
3. [FIPS 186-5: Digital Signature Standard (DSS)](https://csrc.nist.gov/pubs/fips/186-5/final)
4. [FIPS 197: Advanced Encryption Standard (AES)](https://csrc.nist.gov/pubs/fips/197/final)
5. [FIPS 198-1: The Keyed-Hash Message Authentication Code (HMAC)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.198-1.pdf)
6. [FIPS 199: Standards for Security Categorization](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.199.pdf)
7. [FIPS 200: Minimum Security Requirements](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.200.pdf)
8. [FIPS 201-3: Personal Identity Verification (PIV)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.201-3.pdf)
9. [FIPS 202: SHA-3 Standard](https://csrc.nist.gov/pubs/fips/202/final)
