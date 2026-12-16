# Network function units

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

A network function (a firewall, an inspection or translation service) is a plugin unit attached to the SDN as a port in a service chain. It is not a datapath plugin: OpenFlow compilation stays the platform's. Builds on `workload-network-policy` and `platform-extension-points`. Design: [architecture](../kubernetes/architecture.md#18-managed-services-as-plugins).

## Acceptance

Steer the traffic a signed policy names through a plugin unit's port and nothing else: the chain is declared by a signed `workload-network` policy document, the unit sees only the traffic the policy steers to it, and a unit that fails leaves the chain by the policy's stated mode, open or closed. Providers are verified publishers, at the isolation floor of the capability grant contract (go-quicbaas `docs/plugin-capabilities/engineering.md`). Depends on `workload-network-policy`, `platform-extension-points`, tenant VRFs (`tenant`) and the overlay service (`gateway`).
