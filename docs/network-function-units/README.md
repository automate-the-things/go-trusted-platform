# Network function units

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-23
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today no code on main attaches a unit to the SDN as a network function, and there is no service chain. The edge gateway's own firewall and NAT services (`pkg/sdn/gateway/services`) are part of gatewayd, not plugin units.

## Scope

A network function (a firewall, an inspection or translation service) will be a plugin unit attached to the SDN as a port in a service chain. It will not be a datapath plugin: OpenFlow compilation stays the platform's. Will build on `workload-network-policy` and `platform-extension-points`. Design: [architecture](../kubernetes/architecture.md#18-managed-services-as-plugins).

## Acceptance

See the row `network-function-units` in the [feature table of the SPEC](../SPEC.md#features).
