# Compute provider seam

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The contract a compute backend implements and how one is added. It replaces the local-virtualisation types in `Orchestrator` (`pkg/compute/orchestrator.go`), the per-cloud blocks in `OrchestratorConfig` and the provider switches in `pkg/compute/provider.go`.

## Acceptance

A compute backend implements one driver contract whose instance specification (class, image, size, placement, seed, disks, network attachments) carries no device-profile, QEMU or OVS type; it returns a capability descriptor (provider, backend, each optional ability, the confidential classes it offers); it decodes its own settings block; and it returns errors of one taxonomy with the SDK error in the chain. The registration function is exported from `sdk/go`; core compute code names no provider and holds no per-provider type, which an architecture test enforces together with a ban on cloud SDK imports outside tagged files. A shipped backend whose tag is off returns the typed not-compiled error naming the tag on every transport. Acceptance: a test module outside the repository registers a backend and passes `compute-conformance` with no edit here.
