# Workload network policy

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

One policy model for native units and Pods, enforced by the SDN; Kubernetes NetworkPolicy translates into it. There is no second enforcer in the guest. Design: [architecture](../kubernetes/architecture.md#51-network).

## Acceptance

Enforce one selector policy over unit labels, namespaces and service identities at each instance's port, compiled to OpenFlow and deny by default; admit a port only for an instance whose launch is in an affirming attestation result, and close it when the result stops being affirming.
