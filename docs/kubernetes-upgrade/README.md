# Kubernetes upgrades

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The platform supports the three newest upstream minors. Nodes are replaced, never upgraded in place or live-migrated. It is built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#64-full-kubernetes).

## Acceptance

Upgrade the control plane to a new minor as a signed release of its services, roll nodes by cordon, drain and replacement with the new node image, and refuse an upgrade that would break the upstream version-skew policy.
