# Platform extension points

> **Status: NORMATIVE** · Scope: go-trusted-platform · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

Planned, not built. Today no code on main registers an extension point or talks to an extension host. `sdk/go/plugin/unit` holds the host side of a unit (`unit.Host`): it opens only the listen addresses the unit's grant names, and keeps the unit's state in the system tenant's store. Nothing in the platform uses it yet.

## Scope

The platform will add extension points to the one extension host in go-quicbaas and never grow a host of its own. Will build on `daemon` and on go-quicbaas `plugin-host`, `plugin-manifest` and `plugin-capabilities`; the contract is go-quicbaas `docs/plugin-host/engineering.md`. Design: [architecture](../kubernetes/architecture.md#18-managed-services-as-plugins).

## Acceptance

See the row `platform-extension-points` in the [feature table of the SPEC](../SPEC.md#features).
