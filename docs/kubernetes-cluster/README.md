# Kubernetes cluster lifecycle

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The tenant's datastore runs on the tenant's own control nodes through go-qrdb `serving-set-placement`. It is built only under the shared `kubernetes` build tag, on in the server build and off in device and appliance profiles. Design: [architecture](../kubernetes/architecture.md#65-where-a-tenants-control-plane-and-datastore-run).

## Acceptance

`platformctl kube cluster create` builds a tenant's cluster on the tenant's three control nodes and returns an admin kubeconfig, after which `kubectl get nodes` shows the workers Ready; `platformctl kube cluster scale` and `delete` change and remove it; a cluster of fewer than three control nodes is refused.
