# Service ingress

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Declared routes per service on the trusted reverse proxy (`proxy`, `gateway`). Kubernetes Ingress and HTTPRoute objects reach it through `kubernetes-controllers`. Design: [architecture](../kubernetes/architecture.md#51-network).

## Acceptance

Route HTTP by host and path from a service's declared routes through gatewayd's reverse proxy with a certificate issued by ACME; for a tenant on confidential nodes, TLS terminates in a proxy unit on the tenant's own nodes and the provider's edge forwards at the transport layer only.
