# go-trusted-platform Documentation

> **Status: NORMATIVE** · Scope: go-trusted-platform `docs/` index · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

The platform embeds go-quicbaas as a library. go-quicbaas embeds go-xkms (keys, CA, attestation) and go-qrdb (the datastore). A deployment grows by adding nodes to its one cluster; go-qrdb places a tenant's data on the nodes its policy names, and a dedicated key machine is a key store that go-xkms reaches by KMIP. The layers and the workload model are drawn in [kubernetes/architecture.md](kubernetes/architecture.md#3-layers).

## Feature folders — start here

The folder of a built feature has up to five files:

```
docs/<feature>/
    architecture.md   design, boundaries, rejected alternatives, trust boundaries
    engineering.md    the implementation contract: exported surface, invariants, errors, tests
    cli.md            every verb and flag
    api.md            every capability on all six transports, gaps included
    user.md           task-oriented usage
```

The folder of a planned feature often holds a single `architecture.md` that describes
the design; see [Single-page features](#single-page-features).

A gap row in an `api.md` is written `MISSING — docs/13 G<n>`: the capability is
not served there, and `G<n>` is the reason. `G1` means a go-qrdb service that
go-quicbaas does not route. `G7` means a go-quicbaas service that `sdk/go` does
not re-export yet.

**The folder is the requirements contract**, not commentary. Read it before the
code, and change it in the same PR as the behavior.

### Features

| Feature | What it covers |
|---|---|
| [attestation/](attestation/) | TPM attestation of hosts, VMs and containers |
| [auth/](auth/) | Platform authentication — mTLS identity extraction and the per-transport auth seams |
| [barrier/](barrier/) | The platform barrier — init, Shamir, unseal, seal, rekey, recovery — and the `platformd` start-up gate |
| [sdn/bgp/](sdn/bgp/) | The BGP speaker — gatewayd's transit sessions and the overlay's EVPN control plane |
| [bmc/](bmc/) | Baseboard management — IPMI, Redfish, vendor quirks |
| [bootstrap/](bootstrap/) | Trust bootstrap, day-zero orchestration, first boot |
| [ca/](ca/) | Certificate authority and ACME (re-export frontage) |
| [cache/](cache/user.md) | Statistics, settings and eviction of the data plane's cache ([user](cache/user.md), [engineering](cache/engineering.md)); no `quicbaas.transport` serves it today |
| [cluster/](cluster/) | This repo's half of clustering (consensus itself is owned below) |
| [compute/](compute/) | VM and container orchestration |
| [daemon/](daemon/) | The seven binaries, the multi-protocol API server — **and the canonical QUIC opcode and authorization reference** |
| [device/](device/) | Device profiles, identity and inventory |
| [p2p/](p2p/) | **FUTURE** — the P2P network (letstrust.net): design only, no implementation; its files do not follow the five-file layout |
| [dns/](dns/) | Authoritative DNS and DNSSEC |
| [eab/](eab/) | ACME External Account Binding |
| [factory-image/](factory-image/) | Factory disk images — Raspberry Pi, QEMU virt, U-Boot (`platformctl diskimage`) |
| [firmware/](firmware/) | UEFI, Secure Boot, UKI, Authenticode, module signing, attestation of trusted-firmware (DICE) devices |
| [fips/](fips/) | FIPS 140-3 mode — the `fips` build tag, `fips140=only`, the kernel indicator, and what a FIPS build refuses |
| [gateway/](gateway/) | `gatewayd` edge services and the trusted reverse proxy |
| [health/](health/) | Liveness, readiness and component health |
| [iam/](iam/) | Identity and access management (re-export frontage) |
| [ima/](ima/) | Linux IMA measurement and appraisal |
| [installer/](installer/) | Installer, initrd, ISO building, boot-time unlock |
| [ipxe/](ipxe/) | The PXE/iPXE boot server |
| [kms/](kms/) | Key management (re-export frontage) |
| [kubernetes/](kubernetes/architecture.md) | The layers of the platform and the workload model that Kubernetes support builds on |
| [luks/](luks/) | Runtime LUKS2 key-slot management (`platformctl luks`) |
| [messaging/](messaging/user.md) | Named channels and publishing ([user](messaging/user.md), [engineering](messaging/engineering.md)); served only with `quicbaas.transport` `rest` or `quic` |
| [ntp/](ntp/) | Time synchronisation |
| [objectstorage/](objectstorage/user.md) | Objects put, read, listed and copied on every API transport ([user](objectstorage/user.md), [architecture](objectstorage/architecture.md), [api](objectstorage/api.md), [cli](objectstorage/cli.md), [engineering](objectstorage/engineering.md)); served only with `quicbaas.transport` `embedded`, the default |
| [provisioning/](provisioning/) | Zero-touch provisioning, PXE, installer |
| [proxy/](proxy/) | The trusted reverse proxy engine and proxy authorization |
| [registry/](registry/) | Attestation-gated OCI registry |
| [scheduler/](scheduler/user.md) | Jobs run once, after a delay or on a cron schedule ([user](scheduler/user.md), [engineering](scheduler/engineering.md)); no `quicbaas.transport` serves it today |
| [sdk/](sdk/) | The Go SDK (`sdk/go`) — the client `platformctl` uses to reach `platformd` |
| [sdn/](sdn/) | Bridges, ports, flows, port authentication, overlay |
| [secrets/](secrets/) | Secret-reference resolution |
| [security/](security/) | Rate limiting, input validation, embedded OPA policy |
| [sev-snp/](sev-snp/README.md) | **PLANNED** — AMD SEV-SNP confidential guests ([architecture](sev-snp/architecture.md)) |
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

### Single-page features

Each of these folders describes one feature in its `architecture.md`
(`kubernetes-assess/` has a `README.md` and an `engineering.md`). Most are not
built yet; [SPEC.md](SPEC.md) gives the status of each.

| Feature | What it covers |
|---|---|
| [attestation-api/](attestation-api/architecture.md) | The attestation view that a tenant's auditor reads as a relying party |
| [confidential-node/](confidential-node/architecture.md) | A platform node that runs as a confidential VM |
| [confidential-recovery/](confidential-recovery/architecture.md) | Release of a tenant's state keys to a replacement node on attestation evidence |
| [deployment-modes/](deployment-modes/architecture.md) | Platform services in one process or in separate ones, selected by mode |
| [descriptor-apply/](descriptor-apply/architecture.md) | Apply and diff of a go-quicbaas descriptor from `platformctl` |
| [kubernetes-api/](kubernetes-api/architecture.md) | The Kubernetes API front, run by a plugin |
| [kubernetes-assess/](kubernetes-assess/README.md) | `platformctl kube assess`: how each Kubernetes object maps to the platform ([engineering](kubernetes-assess/engineering.md)) |
| [kubernetes-cluster/](kubernetes-cluster/architecture.md) | Create, scale and delete a full Kubernetes cluster |
| [kubernetes-commands/](kubernetes-commands/architecture.md) | The `platformctl kube` command group |
| [kubernetes-compatibility/](kubernetes-compatibility/architecture.md) | The published evidence behind the compatibility statement of the API front |
| [kubernetes-conformance/](kubernetes-conformance/architecture.md) | The conformance suite, run on full Kubernetes |
| [kubernetes-controllers/](kubernetes-controllers/architecture.md) | The controllers that the API front and full Kubernetes share |
| [kubernetes-csi/](kubernetes-csi/architecture.md) | A CSI driver over the volume feature |
| [kubernetes-dns/](kubernetes-dns/architecture.md) | The cluster zone on the platform DNS |
| [kubernetes-import/](kubernetes-import/architecture.md) | Translation of manifests and rendered Helm charts to the native descriptor |
| [kubernetes-network/](kubernetes-network/architecture.md) | The attachment of each Pod sandbox to the SDN |
| [kubernetes-node-image/](kubernetes-node-image/architecture.md) | The node image of full Kubernetes |
| [kubernetes-upgrade/](kubernetes-upgrade/architecture.md) | Upgrades of full Kubernetes by node replacement |
| [network-function-units/](network-function-units/architecture.md) | A network function as a plugin unit in an SDN service chain |
| [platform-extension-points/](platform-extension-points/architecture.md) | The platform's extension points on the go-quicbaas extension host |
| [platform-iac-contract/](platform-iac-contract/architecture.md) | Read-back of every field that an infrastructure kind lets you set |
| [platform-kinds/](platform-kinds/architecture.md) | Platform objects as registered kinds |
| [platform-provider-seam/](platform-provider-seam/architecture.md) | The SDK surface that an OpenTofu provider is written against |
| [platform-services/](platform-services/architecture.md) | Platform services as supervised units |
| [platform-writer-class/](platform-writer-class/architecture.md) | One writer class for each platform object |
| [plugin-commands/](plugin-commands/architecture.md) | `platformctl` commands that a plugin adds |
| [plugin-console/](plugin-console/architecture.md) | Web console pages that a plugin adds |
| [seed-bootstrap/](seed-bootstrap/architecture.md) | One signed seed kind in `platformctl bootstrap` |
| [seed-trust-measurement/](seed-trust-measurement/architecture.md) | The seed key as part of the measured boot reference values |
| [service-ingress/](service-ingress/architecture.md) | Declared routes for each service on the reverse proxy |
| [service-vip/](service-vip/architecture.md) | A virtual address for each service, balanced by OpenFlow |
| [tdx/](tdx/architecture.md) | Intel TDX confidential guests |
| [tenant-isolation-class/](tenant-isolation-class/architecture.md) | The isolation class as a property of the tenant |
| [workload-network-policy/](workload-network-policy/architecture.md) | One network policy model for native units and Pods, enforced by the SDN |

### The remaining directories are not features

These are cross-cutting sections and collections, so the five-file layout does
not apply to them. Do not add a feature page in their shape.

| Directory | What it holds |
|---|---|
| [api/](api/) | The [JavaScript SDK](api/sdk-javascript.md) |
| [architecture/](architecture/) | [System design](architecture/architecture.md), the [reference architecture](architecture/reference.md), boot flow and deployment references |
| [assets/](assets/) | The diagrams that the pages show |
| [cli/](cli/README.md) | The command names that `platformctl` shares with `quicbaas`, `xkmsctl` and `qrdb`, and what each means here |
| [configuration/](configuration/) | The [build guide](configuration/build.md) and the [build tags](configuration/build-tags.md) |
| [operations/](operations/) | [Monitoring](operations/monitoring.md), [backup and restore](operations/backup-restore.md), [upgrade](operations/upgrade.md), [gateway bring-up](gateway/user.md#bringing-up-a-gateway-beside-the-existing-routers) and [overlay operations](sdn/overlay/operations.md) |
| [plans/](plans/) | The implementation plans of SPEC rows, by issue number |
| [public-surface/](public-surface/README.md) | The public surfaces, with the version, stability level and guard of each |
| [reference/](reference/README.md) | The standards the platform follows, with the packages that implement them |
| [test/](test/integration.md) | The integration test strategy |

`cache/`, `messaging/` and `scheduler/` hold an engineering.md and a user.md; their
commands are in [sdk/cli.md](sdk/cli.md).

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

## Key Documents

- [802.1X Authentication](sdn/engineering.md#8021x-port-authentication-in-the-policy-engine) - Certificate-based network access
- [Reference Architecture](architecture/reference.md) - IoT hybrid cloud reference architecture
- [CLI Reference](daemon/cli.md) - `platformctl` global flags and command tree; the seven binaries; each command group's `cli.md`

---

## Documentation Conventions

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

1. [Trusted Platform Module 2.0 Library, version 185, Part 1: Architecture](https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification)
2. [Trusted Platform Module 2.0 Library, version 185, Part 2: Structures](https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification)
3. [Trusted Platform Module 2.0 Library, version 185, Part 3: Commands](https://www.trustedcomputinggroup.org/resources/documents/tpm-library-specification)
4. [TPM 2.0 Keys for Device Identity and Attestation, version 1.1](https://www.trustedcomputinggroup.org/resources/documents/tpm-2-0-keys-for-device-identity-and-attestation)
5. [Registry of Reserved TPM 2.0 Handles and Localities, version 1.2](https://cdn.trustedcomputinggroup.org/production/Registry_of_Reserved_TPM_2_0_Handles_and_Localities_Version_1_2_Revision_1_00_pub_bb6e41125e.pdf)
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
