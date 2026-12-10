# GCP compute backend

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Compute Engine under the driver contract, behind its build tag. Builds on `pkg/compute/gcp`.

## Acceptance

The Compute Engine backend, behind its build tag, meets the driver contract: full lifecycle with reboot and resize, disk attach, detach and resize, disk-only snapshots declared as such, seed through instance metadata, image registration, quota read before create, network interfaces fixed at create and declared so in the descriptor, and credentials only from the provider account's identity source; a key file in configuration is refused in a production build; the backend verifies no evidence itself (`attestation`). Acceptances: fake seam (the backend passes `compute-conformance` on its fake client seam in CI on every pull request); cloud (the same suite on GCP, run only when an account and a spend ceiling are configured; with none configured the job skips and says so, neither failing nor passing).
