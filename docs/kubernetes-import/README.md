# Kubernetes import

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Translates Kubernetes manifests and rendered Helm charts into the canonical native descriptor, following the mapping table. Custom resources are refused; they are served by the API front. It is built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#62-assess-and-import).

## Acceptance

`platformctl kube import` turns the documented kinds into native descriptors and refuses any other kind or field with a typed error naming it.
