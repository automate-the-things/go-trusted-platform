# Confidential node

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Builds on `sev-snp` (and `tdx`). Appraisal of the guest's evidence is go-xkms's, reached through the go-quicbaas SDK. It does not run a confidential VM per unit; that is a later isolation class. Design: [architecture](../kubernetes/architecture.md#45-isolation-per-node-confidential-vms-by-default).

## Acceptance

Run a platform node as a confidential VM with the node agent, OVS and LUKS2 inside the guest, images pulled, decrypted and unpacked only inside it, launch measurements in a guest-owned register, and encrypted tunnels to other nodes; dedicate each node to one tenant and label it with its attested platform class; replace a node rather than live-migrate it and refuse the migrate verb for it; publish its measured overhead against an ordinary guest on the same host.
