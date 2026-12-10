# Platform provider seam

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

The SDK surface a provider is written against. The provider is a separate repository. Design: [architecture](../kubernetes/architecture.md#112-infrastructure-as-code).

## Acceptance

The OpenTofu provider for platform objects, `terraform-provider-trustedplatform`, consumes only go-trusted-platform `sdk/go`; every kind of `platform-iac-contract` is reachable through that surface with no other import, and the provider has no resource that applies a descriptor. The provider's own rows live in its repository. Follows the go-quicbaas first slice (`node-package`, `seed`, `iac-contract`, `writer-class`).
