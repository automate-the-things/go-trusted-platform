# Workload network policy

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Built in part. Today no code on main reads a workload network policy document. A library exists, `pkg/sdn/workloadpolicy`: it compiles the resolved policy of one port to OpenFlow rules, deny by default in both directions, and installs, replaces and removes them. It takes addresses, not selectors, and no daemon uses it yet. `pkg/sdn/policy` works between zones, not between workloads. The security groups in `pkg/compute/container/network.go` are used by no daemon.

## Scope

One policy model for native units and Pods, to be enforced by the SDN; Kubernetes NetworkPolicy will translate into it, as a `workload-network` document the controllers of plugin `quicbaas.kube` will write. There will be no second enforcer in the guest. Design: [architecture](../kubernetes/architecture.md#51-network).

## Acceptance

See the row `workload-network-policy` in the [feature table of the SPEC](../SPEC.md#features).
