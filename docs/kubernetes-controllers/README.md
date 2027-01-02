# Kubernetes controllers

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Shared by the API front and full Kubernetes. The controllers are plugin `quicbaas.kube`'s and write native documents; the logic lives in the platform rows, so native services get it too. Design: [architecture](../kubernetes/architecture.md#63-api-front).

## Acceptance

The controllers are plugin `quicbaas.kube`'s. Each writes a native document and calls no platform row: Service and EndpointSlice objects become exposure documents (`cluster`, `headless`, `loadBalancer`), Ingress and HTTPRoute become `routes`, NetworkPolicy becomes a `workload-network` policy document, PersistentVolumeClaim becomes a volume claim, and Node objects come from the tenant's nodes. The platform's side is enforcing those documents exactly as it does for a native service: `service-vip`, the gateway load balancer, `service-ingress`, `workload-network-policy` and the volume row. A document the platform cannot serve is refused at apply with a typed error naming the field, and the plugin puts the reason on the object's status. The platform holds no Kubernetes controller, and no networking or storage logic that only a Kubernetes object reaches.
