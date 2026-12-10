# Kubernetes conformance run

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Requirement for evidence, not a claim. It applies to full Kubernetes on kubelet nodes only. It is built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#64-full-kubernetes).

## Acceptance

Run the upstream Kubernetes conformance suite against full Kubernetes on kubelet nodes (a tenant cluster of three control nodes and kubelet workers) for each supported minor in a scheduled job and publish each result; the API-compatible front is never the subject of the run. The only statement made is the published result of a passing run, and nothing is described as certified.
