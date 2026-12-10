# Kubernetes conformance run

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Requirement for evidence, not a claim. Whether to seek certification is decided separately. It is built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#64-full-kubernetes).

## Acceptance

Run the CNCF Kubernetes conformance suite against a tenant cluster for each supported minor in a scheduled job and publish each result; nothing is described as conformant or certified except on a published passing run.
