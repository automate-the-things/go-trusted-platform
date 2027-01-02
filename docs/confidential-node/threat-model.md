# Confidential tier: threat model

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-28
> Conflicts with this document are defects. Fix them here first.

Planned, not built. This page is the threat model of every guest the platform launches in a confidential class: a confidential node (`confidential-node`) and a unit of isolation class `confidential-vm` (`plugin-unit-isolation`). The product's own threat model is [security/threat-model.md](../security/threat-model.md); it covers the platform as an operator deploys it and does not assume a hostile host.

The rule of this tier: **the host and the hypervisor are assumed compromised.** Everything about the guest is protected as far as the hardware allows, and what cannot be protected is stated as a limit, never implied.

## 1. Tiers

| Tier | A guest is in it when | The hypervisor or provider is |
|---|---|---|
| `confidential` | It runs under AMD SEV-SNP or Intel TDX and produces its hardware evidence itself, inside the guest | outside the trusted base |
| `measured-boot` | Its evidence is a TPM or vTPM quote from a device the host or provider runs | trusted |

Nothing else is admitted as a node.

- Plain SEV and SEV-ES are **not** confidential classes. They have no memory integrity: the hypervisor can remap and replay guest pages, and attestation is at launch only, delivered to the launcher. A guest on one is in the measured-boot tier. It may be said that its memory is encrypted against a passive reader of host memory; it may not be said that it is protected from the hypervisor or the operator, that it has integrity, or that it gives runtime evidence.
- A guest with a host vTPM (`vtpm`) is in the measured-boot tier. Its manifest names the host's own (`host-guest-linkage`), because the host is in its trusted base, and it never satisfies a policy that asks for a confidential class.

## 2. Trusted base of the confidential tier

**Outside:** the host operating system; the hypervisor and its device model; host firmware and the baseboard controller; the provider's operators and control plane; a host or provider vTPM; the host's storage and network; every other guest; on a node that several tenants share, the units of the other tenants.

**Inside:** the processor and its security firmware at the appraised TCB; the measured launch image (the SVSM where present, guest firmware, kernel, initrd, command line); the node agent and what it measures; go-xkms as Verifier and as the releaser of keys; the tenant's own administrators.

## 3. The measurement register, by platform

The register a guest's launch measurements are extended into is guest-owned. Its classes, its boundaries and its evidence are go-xkms `measurement-register`; the platform implements none of them and reads the class from the appraisal result, never from the guest's own statement.

| Platform | Register | Where | Its integrity rests on |
|---|---|---|---|
| SEV-SNP | `svsm-vtpm`: the vTPM of an SVSM at the most privileged guest level (`in-guest-vtpm`) | A host of ours whose released kernel and QEMU can run a guest with several privilege levels; one measured IGVM image carries the SVSM and the firmware | The processor and the measured SVSM. The guest kernel cannot alter its registers or keys |
| SEV-SNP | `report-bound`: a register the node agent keeps in the guest, whose head every SNP report binds in its report data | Any SEV-SNP guest with no SVSM: a host of ours on a released kernel, and cloud instances that give the raw report | The processor and the measured guest image. A compromised guest kernel can forge later entries; a compromised host cannot |
| SEV-SNP | A provider's paravisor vTPM | A cloud whose paravisor runs inside the guest's protected memory | The processor and the provider's paravisor, which is then in the reported trusted base (go-xkms `confidential-vm-appraisal`) |
| SEV-SNP | A host or provider vTPM beside the guest | Anywhere | The hypervisor. It is never the register of a confidential guest, and evidence from it is ignored for key release |
| TDX | `tdx-rtmr`: the TD's runtime measurement registers, extended by the firmware and the node agent | Any TD | The processor. No TPM is needed and none is claimed |

- SEV-SNP has no runtime-extendable register of its own, only the launch measurement, the host data and the report data. That is why it has more than one class.
- SEV-SNP ships on `report-bound` first. `svsm-vtpm` is added when the host kernel support is in a released upstream kernel. **No patched host kernel is carried.**
- A workload that needs a TPM interface inside a TD is refused the confidential class until an in-guest TPM for a TD exists upstream.

### 3.1 How a quote chains to the processor

Appraisal is go-xkms's (`confidential-vm-appraisal`). What the platform relies on:

1. The guest asks the SVSM for an attestation of its vTPM service. The SVSM requests an SNP report from the most privileged guest level whose report data is a hash of the Verifier's nonce and a manifest of the vTPM's keys.
2. The report is signed by the processor's key, which chains to AMD's root.
3. The report's launch measurement covers the image the guest was launched from, the SVSM and the firmware as one file, and can be computed from the build.
4. The Verifier checks the chain, the signature, the TCB floor, that debug is off, the measurement against signed reference values, the privilege level of the report, and that the report data is the hash of its nonce and the manifest it was given. The keys in the manifest are then endorsed by hardware.
5. A TPM quote signed by one of those keys, over registers the firmware, the kernel and the node agent extended, is evidence rooted in the processor.

No certificate authority of ours endorses an in-guest vTPM. The endorsement is the report. The host-side issuance of a vTPM endorsement certificate (`vtpm`, `vtpm-host-binding`) has no part in the confidential tier.

### 3.2 An in-guest vTPM is ephemeral

- Nothing durable is sealed to an in-guest vTPM. It has a new endorsement key at every boot, and the platform keeps no state and no identity for it.
- A node's durable secrets are released at each boot by go-xkms on evidence (go-xkms `attested-key-release`, `luks-key-release`). Release is decided by a Verifier against current reference values and a TCB floor, can be revoked, and is audited.
- A rebooted node is a new attestation subject. Node identity is the certificate issued on evidence; monotonic state is the Verifier's; a sealed object is replaced by a release.
- Persistent in-guest vTPM state is a non-goal for these reasons. The SEV-SNP derived key (go-xkms `confidential-vm-provider`) stays a node-local cache protector and is never the only copy of a key.

## 4. Host channels

Every way the host reaches the guest is a row. "Today" is the code on main for an ordinary guest.

| ID | Channel | Today | Requirement for the confidential tier | Row | Residual risk |
|---|---|---|---|---|---|
| C1 | vTPM | A host swtpm (`pkg/swtpm`, `pkg/vtpm`); the host issues its endorsement certificate; the host quotes it for the guest (`pkg/compute/qemu_attest.go`) | A guest-owned register per §3. A host swtpm, a host-issued endorsement and the host-driven quote are refused for the class with typed errors | `in-guest-vtpm`, `vtpm`, `confidential-node` | None for confidentiality. The host can deny service |
| C2 | Measurement register | A register of the host swtpm | The register is guest-owned and names its class | go-xkms `measurement-register` | On `report-bound`, a compromised guest kernel can forge later entries; the result says so |
| C3 | Guest firmware | Firmware from host paths; the host writes Secure Boot keys into the guest's variable store (`pkg/vtpm`) | The firmware, and the SVSM where present, are in the launch measurement and appraised against signed reference values. No host-written variable store: Secure Boot keys are built into the measured firmware | `measured-direct-boot` | On a cloud the firmware is the provider's and is the first measured stage; the result names it |
| C4 | Kernel, initrd, command line | Booted from the guest disk through firmware (`pkg/qemu`) | Measured direct boot of a signed unified kernel image; reference values from the image build | `measured-direct-boot`, `node-image-reference-values` | None known where the launch measurement covers the image. On a cloud, what binds the image is stated per class (`cloud-node-image`) |
| C5 | Disk | A host-visible image | LUKS2 opened inside the guest with a key released on evidence; the host and the storage backend hold ciphertext. The root file system is read-only under dm-verity with its root hash in the measured command line | `volume`, `measured-direct-boot`, go-xkms `luks-key-release` | The host can deny, and can roll a whole data volume back to an older authentic state. A data volume carries an integrity mode by default, so a changed block fails to read; the tenant may set the mode to none for a volume, and the manifest then states it (§6) |
| C6 | Network | A host bridge and OVS | Every channel is mutually authenticated TLS 1.3 or QUIC with a certificate issued on evidence; overlay tunnels end inside the guest; no service port in plain text | `confidential-node`, `tls13-only` | Traffic analysis, drop and delay |
| C7 | Clock | Host-provided | Secure TSC is requested where the processor offers it. Evidence freshness and certificate validity are judged by the Verifier's clock and nonces, never by the guest's wall clock | `sev-snp` | A guest without Secure TSC can be shown a wrong time; the result says whether it was on |
| C8 | Entropy | A virtio device fed from the host's generator (`pkg/qemu/qemu.go`) | No host entropy device. The guest uses the processor's generator | `confidential-device-model` | Trust in the processor's generator |
| C9 | Device model | A full machine: display or VNC, USB with an emulated security key, device pass-through | A minimal fixed set: virtio block and virtio net. No hot-plug, no USB, no display, no pass-through without device attestation. The guest kernel is built with drivers for that set only | `confidential-device-model` | Defects in the remaining drivers when fed hostile input |
| C10 | Migration, suspend, snapshot | Supported (`pkg/qemu`, `pkg/compute`) | Refused for the class. A node is replaced, never migrated | `confidential-node`, `sev-snp`, `vtpm-migration` | None known |
| C11 | Console and monitor | A serial port to a host socket or file; a monitor socket on the host | No serial console and no guest agent. Logs and diagnostics leave only over the attested channel. The monitor stays, as the host's control of its own process, and can only deny service | `confidential-device-model` | Output of the earliest boot stages is lost by design |
| C12 | Memory ballooning and hot-plug | Absent | Stays absent for the class. Memory is fixed at launch and accepted by the guest | `confidential-device-model` | None known |
| C13 | Seed and metadata | A signed seed that carries no private key (`seed-bootstrap`, `cloud-seed-delivery`) | The seed is signed and carries no secret; the key it is checked against is measured (`seed-trust-measurement`); the metadata address is blocked for units; anything secret arrives only by key release | `seed-bootstrap`, `seed-trust-measurement`, `cloud-seed-delivery` | The host can withhold the seed. Replay of an older signed seed waits for the owner (§6) |
| C14 | Node agent | Runs on the host for containers | Runs inside the guest and is measured. A host-side agent has only the launch and delete verbs for the class | `confidential-node`, `confidential-device-model` | None known |
| C15 | Interrupt and exception injection | Not considered | Restricted or alternate injection is requested where the processor and the host offer it; the appraised guest policy and the TCB floor require the firmware that mitigates the published attacks | `sev-snp`, `tdx`, go-xkms `confidential-vm-appraisal` | §5 |
| C16 | Host identity and placement | Stated by the host | What the host says of itself is information about a confidential guest, never part of its trust | `host-guest-linkage` | None known |
| C17 | Firmware configuration channel (`fw_cfg`) | The ACPI tables, the memory map and the processor count come from the host unmeasured | **Measured:** the hashes of the kernel, the initrd and the command line, and the first state of each processor. **Checked by the guest:** the image against those hashes and its signature; every memory page, which the processor refuses when the host has not assigned it to this guest. Of all other files the firmware starts none. The full list of what it reads is in the [builder's README](../../build/docker/guest-firmware-builder/README.md#what-the-firmware-takes-from-the-host) | `measured-direct-boot` | The ACPI tables are neither measured nor checked. They hold code (AML) that the guest kernel interprets and that can name any address, so a hostile host can reach guest memory through it. Closed by slice `firmware-owns-its-tables` of [plan 4053](../plans/4053.md): the firmware then brings the tables itself, inside the launch measurement, and reads none from the host. Open until that slice is on main (§9). A wrong map or count denies service |

## 5. Limits stated for every confidential guest

These cannot be removed. The attestation manifest of a confidential guest states them.

- **Availability.** The host can stop, starve or isolate the guest at any time.
- **Side channels and fault attacks on the processor.** Attacks are published against both SEV-SNP and TDX. Their mitigations are firmware and injection features, which is why the TCB floor is an input of appraisal.
- **The shared kernel,** on a node that several tenants share: their units are separated by the kernel of the guest and not by the processor. The manifest says `shared`. A tenant that must not share a kernel asks for a node of its own (row `confidential-node`).
- **Traffic metadata,** timing, and the size and time of every I/O.
- **The processor vendor,** its firmware and its certificate service are trusted.
- **On a cloud,** the provider's firmware, or its paravisor, is the first measured stage.
- **Cryptography that is not the stack's choice.** Hardware evidence is signed with the vendor's algorithm (ECDSA with P-384 for an SNP report, ECDSA with P-256 for a TD quote). It is classical only; the hybrid default of the stack does not apply to it until a vendor offers one. The identified parameter is the evidence format (go-xkms `docs/crypto-agility/engineering.md`).

## 6. Waits for the owner

Block integrity of a data volume (C5) is decided: a volume is made with AES-XTS and HMAC-SHA-256 unless the tenant names another mode of go-luks2 `integrity`, or none (company ruling 2310). One requirement of the table is not decided here. Nothing below is built on an assumed answer.

| Point | What waits | What is blocked until it is answered |
|---|---|---|
| Replay of an older signed seed (C13) | Whether, and how, a node started from a seed other than the one in force is refused a key | The replay part of `seed-trust-measurement` (#2981) and `cloud-seed-delivery` (#3851) |

## 7. Out of scope

- **ARM CCA realms.** No hardware is available and host support is not in a released kernel. The register and the evidence formats are registries (go-xkms `measurement-register`), so a realm is a new registered backend with no interface change.
- **A firmware TPM in a secure world** (the i.MX 95). It is the device case, covered by trusted-imx95 and go-xkms `hardware-root-endorsement`.
- **Confinement of a process inside the guest.** go-enclave detects the platform and checks confinement; it returns no evidence.
- **The measured-boot tier,** covered by [vtpm/architecture.md](../vtpm/architecture.md) and [attestation/architecture.md](../attestation/architecture.md).

## 8. Upstream state the tier depends on

Re-read each line before a slice depends on it. "Confirmed" is a primary source; "secondary" is a secondary source only.

| Fact | Status |
|---|---|
| AMD's SVSM specification (publication 58019, revision 1.01) fixes the vTPM protocol and the attestation protocol, with service manifest versions 0 and 1 | Confirmed, from a mirror copy |
| COCONUT-SVSM is the open-source SVSM, with a TPM 2.0 inside | Confirmed |
| KVM SEV-SNP hosts are in Linux 6.11; QEMU runs SEV-SNP guests from 9.1 and reads IGVM files from 10.1 | Confirmed |
| A Linux guest runs under an SVSM from 6.11; the SVSM vTPM driver is in 6.16 | Confirmed |
| A KVM host that runs a guest with several privilege levels is not in a released kernel; the SVSM project carries its own host kernel and QEMU branches | Confirmed when read; not re-read since |
| Linux exposes the TDX runtime registers for reading and extending from 6.16 | Confirmed |
| Which TDX runtime register holds which boot stage | Secondary; sources differ |
| Intel's service-TD vTPM is discontinued; TD partitioning is not in upstream KVM | Confirmed |
| KVM TDX hosts are in Linux 6.16 | Secondary |
| Secure TSC for SEV-SNP guests is in Linux 6.14 | Confirmed |
| SNP live migration is not upstream | Confirmed |

## 9. Not verified

- The field layout of the SNP report, and the exact first kernel for the report interface's service attributes.
- Whether each cloud offers a provider vTPM on its SEV-SNP instances.
- That the guest's kernel runs on the tables of the firmware alone (C17). The first commit of slice `firmware-owns-its-tables` of [plan 4053](../plans/4053.md) shows it.
- No SEV-SNP or TDX guest has been launched by the platform. The throughput of LUKS2 inside a guest and the boot time of the SVSM path are not measured.

## 10. Related

- Rows `confidential-node`, `sev-snp`, `tdx`, `in-guest-vtpm`, `measured-direct-boot`, `confidential-device-model`, `host-guest-linkage`, `cloud-confidential-class` of [SPEC.md](../SPEC.md).
- [sev-snp/architecture.md](../sev-snp/architecture.md), [tdx/architecture.md](../tdx/architecture.md), [kubernetes/architecture.md §4.5](../kubernetes/architecture.md#45-isolation-per-node-confidential-vms-by-default).
