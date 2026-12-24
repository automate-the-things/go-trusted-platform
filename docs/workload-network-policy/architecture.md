# Workload network policy

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today no code on main reads a workload network policy. `pkg/sdn/policy` compiles OpenFlow rules between zones, not between workloads; its compiler, `pkg/sdn/policy/zoneflows`, is the package this row will build beside. The security groups in `pkg/compute/container/network.go` are used by no daemon.

## Scope

One policy model for native units and Pods, to be enforced by the SDN; Kubernetes NetworkPolicy will translate into it, as a `workload-network` document the controllers of plugin `quicbaas.kube` will write. There will be no second enforcer in the guest. Design: [architecture](../kubernetes/architecture.md#51-network).

## Acceptance

See the row `workload-network-policy` in the [feature table of the SPEC](../SPEC.md#features).
