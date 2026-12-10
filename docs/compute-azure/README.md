# Azure compute backend

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Azure virtual machines under the driver contract, behind its build tag. Builds on `pkg/compute/azure`.

## Acceptance

The Azure backend, behind its build tag, meets the driver contract: full lifecycle with reboot and resize, managed-disk attach, detach and resize, disk-only snapshots declared as such, seed through custom data, image registration, quota read before create, and credentials only from the provider account's identity source; the backend verifies no evidence itself (`attestation`). Acceptances: fake seam (the backend passes `compute-conformance` on its fake client seam in CI on every pull request); cloud (the same suite on Azure, run only when an account and a spend ceiling are configured; with none configured the job skips and says so, neither failing nor passing).
