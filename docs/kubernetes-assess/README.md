# Kubernetes assess

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The first step of migration. It reads and reports; it changes nothing. It is built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#62-assess-and-import).

## Acceptance

`platformctl kube assess` classifies every object of a manifest set, a rendered chart or a live cluster read through a read-only kubeconfig as native after import, API front, full Kubernetes or unsupported, naming the field and the reason, and lists every image with whether it is signed and has provenance. Manifests and rendered charts are read without linking a Kubernetes module; a live cluster is read by a separate binary (`kubernetes-commands`).
