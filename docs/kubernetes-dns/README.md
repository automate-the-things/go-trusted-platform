# Kubernetes DNS

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Uses the platform's `dns` row; no separate DNS deployment in the cluster. It is built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#63-api-front).

## Acceptance

The platform DNS serves the cluster zone at the cluster DNS address in the tenant's VRF, with no DNS add-on running in the cluster.
