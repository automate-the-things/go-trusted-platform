# Compute conformance suite

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The one suite every compute backend passes, exported so that a backend in another module runs it. It replaces the per-provider test copies as the statement of what a backend must do.

## Acceptance

One exported package runs every backend through the driver contract: lifecycle (create, start, stop, reboot, resize, delete, list, get, wait), seed delivery, disks, snapshots, network attachment, placement, quota refusal, the error taxonomy, and one section per ability in the descriptor; a claimed ability that fails is a failure and a denied one must return the typed unsupported error. Acceptances: fake seam (CI builds every compute tag and runs the suite on every pull request against the local backends and against each cloud backend on its fake client seam, and on an emulator where one covers the call, inside the CI time budget); cloud (the suite against each cloud backend on its provider, deleting what it created, run only when an account and a spend ceiling are configured; with none configured the job skips and says so, neither failing nor passing).
