# Kubernetes conformance run

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today: no workflow runs the Kubernetes conformance suite.

## Scope

Requirement for evidence, not a claim. It applies to full Kubernetes on kubelet nodes only. It will be built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#64-full-kubernetes).

## Acceptance

The requirement is row `kubernetes-conformance` of [SPEC.md](../SPEC.md).
