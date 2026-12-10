# Kubernetes node image

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The node of full Kubernetes. The CRI endpoint is go-quicbaas `kubernetes-cri`; appraisal is go-xkms's. It is built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#64-full-kubernetes).

## Acceptance

Build a signed node image per supported Kubernetes minor (the three newest upstream minors, none older than 1.36) carrying the upstream kubelet with `containerRuntimeEndpoint` set to the go-quicbaas CRI endpoint and no other container runtime, with its reference values registered; a node of that image boots as a confidential VM and joins only after appraisal, with its kubelet certificates issued through ACME and no bootstrap token; on minors that serve the stable pod certificate API, Pods receive their workload identity as pod certificates from go-xkms (`kubernetes-pod-certificates`). Each image is built as one artefact per provider image format (`cloud-node-image`), and its reference values are published by `node-image-reference-values`.
