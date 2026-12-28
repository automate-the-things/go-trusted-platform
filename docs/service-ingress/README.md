# Service ingress

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today no service declares a route. The reverse proxy `pkg/proxy`, which this row will build on, routes by host and path from routes an operator writes in the configuration or through the API; gatewayd runs it through `pkg/sdn/gateway/proxysvc`.

## Scope

Declared routes per service on the trusted reverse proxy (`proxy`, `gateway`). Kubernetes Ingress and HTTPRoute objects will reach it as the `routes` documents the controllers of plugin `quicbaas.kube` will write (`kubernetes-controllers`). Design: [architecture](../kubernetes/architecture.md#51-network). Plan: [2959](../plans/2959.md).

## Acceptance

See the row `service-ingress` in the [feature table of the SPEC](../SPEC.md#features).
