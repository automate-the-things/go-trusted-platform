# Seed in bootstrap

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today `platformctl bootstrap` exists without support for a signed seed. Its `seed` phase (`Seeder` in `pkg/bootstrap/seeder.go`) uploads role templates and per-node profiles to the control plane, which is not the seed this page means.

## Scope

Bare-metal day zero stays `platformctl bootstrap`; this row will add the stack's one signed seed kind to it. Role templates and per-node profiles stay bootstrap configuration. Seams: go-quicbaas `seed`, go-xkms `seed-signing`, go-qrdb `firstboot-seed`. Design: [architecture](../kubernetes/architecture.md#112-infrastructure-as-code).

## Acceptance

See the row `seed-bootstrap` in the [feature table of the SPEC](../SPEC.md#features).
