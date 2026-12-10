# Platform extension points

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The platform adds extension points to the one extension host in go-quicbaas and never grows a host of its own. Builds on go-quicbaas `plugin-host`, `plugin-manifest` and `plugin-capabilities`; the contract is go-quicbaas `docs/plugin-host/engineering.md`. Design: [architecture](../kubernetes/architecture.md#18-managed-services-as-plugins).

## Acceptance

Register the platform's extension points (console panels, network functions, compute drivers, DNS-record providers, load-balancer providers, node-image recipes) with the go-quicbaas extension host through `sdk/go`, each as an id, a contract, a level, a scope and the provider classes allowed, and obtain the providers of a point only from the host, as a client for the point's contract. The platform has no plugin loader, registry, grant store or proxy of its own, and an architecture test refuses one. A compute driver is a provider of one seam whether it drives a local QEMU/KVM host or a cloud. The compute, DNS-record and load-balancer points are go-quicbaas `plugin-providers` points, each with its exported conformance suite (`compute-conformance`, `dns-provider`, `cloud-load-balancer`): a provider plugin of a verified publisher serves the same contract as a compiled-in backend and passes the same suite through the host; it receives its own credentials and the instance specification and never a key, a secret or a tenant's plaintext; a node it launches is released no key before its own evidence is appraised. Acceptance: a test provider plugin registered through the host passes `compute-conformance`, and a node it launches is released no key before its evidence is appraised. Depends on `daemon` (the platform's API as a module of the unified node) and on go-quicbaas `plugin-host`, `plugin-manifest`, `plugin-capabilities` and `plugin-providers`.
