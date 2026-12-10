# Confidential node

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Builds on `sev-snp` (and `tdx`). Appraisal of the guest's evidence is go-xkms's, reached through the go-quicbaas SDK. It does not run a confidential VM per unit; that is the `confidential-vm` isolation class of go-quicbaas `unit-isolation`. Design: [architecture](../kubernetes/architecture.md#45-isolation-per-node-confidential-vms-by-default).

## Acceptance

Run a platform node as a confidential VM with the node agent, an OVS instance and LUKS2 inside the guest, images pulled, decrypted and unpacked only inside it, launch measurements in a guest-owned register (go-quicbaas `measurement-register`), and encrypted tunnels to other nodes. A unit's port is attached by tenant network, not VLAN, through the go-quicbaas `SandboxNetworkAttacher` seam, and a port whose policy flows fail to install is removed. The guest's evidence is produced inside the guest and appraised by go-xkms (`confidential-vm-appraisal`); the host-driven VM quote is refused for it with a typed error, no guest starts on an anonymous vTPM, and the node agent and the embedded key and data services refuse to request or hold a released key unless go-enclave's confinement check reports confinement. Dedicate each node to one tenant and label it with its attested platform class; replace a node rather than live-migrate it and refuse the migrate verb for it; publish its measured overhead against an ordinary guest on the same host. The platform class is a value from go-xkms's registry of evidence formats, so a new hardware platform is a new registered format and no change to this row; SEV-SNP (`sev-snp`) and TDX (`tdx`) are the confidential classes of this row, each accepted on a confidential VM of the class, a local QEMU/KVM guest or a cloud instance. Its volumes take their cipher and integrity mode as parameters (`volume`); with the default they are confidential, not integrity-protected. Depends on tenant VRFs (`tenant`) and the overlay service (`gateway`).
