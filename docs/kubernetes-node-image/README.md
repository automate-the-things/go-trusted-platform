# Kubernetes node image

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today: nothing builds a node image. `pkg/nodeimage` lists the upstream kubelet release and its SHA-256 for each supported Kubernetes minor, under the `kubernetes` build tag; no image build reads the list yet. Its rules are in [engineering.md](engineering.md).

## Scope

The node of full Kubernetes. The CRI endpoint will be go-quicbaas `kubernetes-cri`; appraisal will be go-xkms's. It will be built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#64-full-kubernetes).

## Acceptance

The requirement is row `kubernetes-node-image` of [SPEC.md](../SPEC.md).
