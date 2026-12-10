# Seed in bootstrap

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Bare-metal day zero stays `platformctl bootstrap`; this row makes its seed phase use the stack's one seed kind. Seams: go-quicbaas `seed`, go-xkms `seed-signing`, go-qrdb `firstboot-seed`. Design: [architecture](../kubernetes/architecture.md#112-infrastructure-as-code).

## Acceptance

`platformctl bootstrap` hydrates the control plane with the same signed seed kind go-quicbaas `seed` applies at first boot (cluster-wide settings, the first tenants each with its first administrator, the automation principal) and reads the same `node` module output as go-quicbaas `node-package`; the platform has no second seed format, the seed holds certificates or signing requests and never a private key, and an unsigned or wrongly signed seed leaves the node uninitialised. The seed carries a serial the Verifier checks, so a replayed older seed is refused; the delivery channel is assumed readable and replayable by the host or provider. Role templates and per-node profiles stay bootstrap configuration.
