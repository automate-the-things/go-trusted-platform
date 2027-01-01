# Gateway inspection

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Scope

The planned feature lets a tenant see inside the outbound TLS of its workloads that have a network interface on the platform's network. The gateway has an inspection service section, off by default, and no traffic is inspected yet. The section is to inspect with go-quicbaas's inspection package through `sdk/go`. It holds no minting, rule, record or authority of its own; the contract is go-quicbaas `docs/traffic-inspection/engineering.md`. A plugin instance has no network interface and is inspected by its host, not here. Builds on `gateway`, `sdn` and `workload-network-policy`.

## What is built

The section and its process. Everything else in the row is planned.

- `gateway.inspection.enabled` turns the section on. It is off by default, and a gateway without it starts none of it. The key says nothing about tenants or rules: those are in each tenant's signed `inspection` document.
- An enabled section runs the backend that `HostRuntime.Inspection` builds (`pkg/sdn/gateway/inspection_service.go`). A backend that is missing, cannot be built or cannot start refuses the gateway's start.
- Under `process.enabled: true` the section runs in the child process `inspection`, as the service account and with no capability ([supervisor.md](../gateway/supervisor.md)).

`gatewayd` supplies no backend yet, so it refuses to start with the section enabled. The backend is go-quicbaas's inspection package; linking it is the plan's slice `link`.

## Acceptance

The acceptance is the row `gateway-inspection` in [SPEC.md](../SPEC.md).

Plan: [plans/3678.md](../plans/3678.md)
