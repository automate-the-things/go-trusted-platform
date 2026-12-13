# Cross-provider placement

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Uses the placement engine's spread constraint for instances and go-qrdb `serving-set-placement` for Raft groups, with provider attributes as topology labels. Latency between providers is the tenant's placement choice; a tenant that needs low latency constrains placement to one site. Design: [architecture](../kubernetes/architecture.md#121-what-workload-hosting-adds-to-the-network).

## Acceptance

Spread a service's instances over independent providers by operator, site, hardware vendor and jurisdiction labels through the go-quicbaas placement engine, and a tenant's Raft groups through go-qrdb `serving-set-placement`; fleet-role placement (go-quicbaas `declarative-placement`) reads the same attested capability labels; join nodes at different providers to one tenant VRF through encrypted node tunnels, and release no key to a provider node before the consumer's own Verifier has appraised it. Depends on tenant VRFs (`tenant`) and the overlay service (`gateway`).
