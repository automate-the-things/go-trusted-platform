# Workload network policy

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

One policy model for native units and Pods, enforced by the SDN; Kubernetes NetworkPolicy translates into it, as a `workload-network` document the controllers of plugin `quicbaas.kube` write. There is no second enforcer in the guest. Design: [architecture](../kubernetes/architecture.md#51-network).

## Acceptance

Enforce the selector policy of the policy model (go-quicbaas `docs/service-policy/engineering.md`) over unit labels, namespaces and service identities at each instance's port, compiled to OpenFlow and deny by default; read the signed `workload-network` documents and the instance records through the go-quicbaas SDK and keep no policy store; express security groups in the same model; admit a port only for an instance whose launch is in an affirming attestation result, close it when the result stops being affirming, and fail the attach when a flow fails to install. On a node with the platform this enforcement replaces the node agent's (go-quicbaas `unit-network`); a node has one or the other, and the documents are the same. Depends on tenant VRFs (`tenant`) and the overlay service (`gateway`).
